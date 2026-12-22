using Picket.Engine;
using Picket.Rules;
using System.Globalization;

namespace Picket.Compat;

/// <summary>
/// Loads a config for a strict Gitleaks-compatible scan as Gitleaks 8.30.1 does: <c>initConfig</c> and
/// <c>Config</c> in cmd/root.go, then <c>ViperConfig.Translate</c> and its extend steps in config/config.go.
/// </summary>
/// <remarks>
/// The TOML is read with <see cref="GitleaksViperConfigReader" />, so keys are case-insensitive and values are
/// weakly typed as viper and mapstructure read them, and failures carry Gitleaks' log text: a fatal line for an
/// error, or the panic value for a regex that <c>regexp.MustCompile</c> rejects. Picket's native config keys are
/// ignored, as Gitleaks ignores unknown keys.
/// </remarks>
internal static class GitleaksStrictConfigLoader
{
    private const string GitleaksVersion = "8.30.1";
    private const int MaxExtendDepth = 2;

    // A goroutine stack can grow to 512 MiB, the last doubling under Go's 1,000,000,000-byte limit, so Gitleaks reads
    // configs nested far deeper than a .NET main thread's stack allows. .NET frames are smaller than Go's, so a 128 MiB
    // stack lets the linux-x64 Native AOT build read about 1,200,000 nested arrays where Gitleaks 8.30.1 reads 945,000,
    // and it keeps a deeper config from running for minutes before it stops.
    private const int LoadStackBytes = 128 << 20;

    // viper.SupportedExts, the order viper's searchInPath tries {source}/.gitleaks.<ext>.
    private static readonly string[] s_supportedExtensions =
        ["json", "toml", "yaml", "yml", "properties", "props", "prop", "hcl", "tfvars", "dotenv", "env", "ini"];

    /// <summary>
    /// Loads the config Gitleaks would use for a scan of <paramref name="source" />.
    /// </summary>
    /// <param name="configFlagValue">The <c>--config</c> value, or <see langword="null" /> when the flag was not set.</param>
    /// <param name="source">The scan source.</param>
    /// <returns>The rules, or the log line, panic, or fatal error Gitleaks would end with.</returns>
    internal static GitleaksStrictConfigResult Load(string? configFlagValue, string source)
    {
        return Load(configFlagValue, source, LoadStackBytes);
    }

    /// <summary>
    /// Loads the config Gitleaks would use for a scan of <paramref name="source" /> on a thread with the given stack size.
    /// </summary>
    /// <param name="configFlagValue">The <c>--config</c> value, or <see langword="null" /> when the flag was not set.</param>
    /// <param name="source">The scan source.</param>
    /// <param name="maxStackSize">The stack size of the thread that reads the config.</param>
    /// <returns>The rules, or the log line, panic, or fatal error Gitleaks would end with.</returns>
    internal static GitleaksStrictConfigResult Load(string? configFlagValue, string source, int maxStackSize)
    {
        // Go's fatal error ends Gitleaks where the stack ran out, so the stack-overflow result is taken there rather
        // than after the thread unwinds every level.
        var warnings = new List<GitleaksConfigLogEntry>();
        return GoDeepStack.Run(
            () => LoadWithStackGuard(configFlagValue, source, warnings),
            () => new GitleaksStrictConfigResult { Warnings = [.. warnings], StackOverflow = true },
            maxStackSize);
    }

    private static GitleaksStrictConfigResult LoadWithStackGuard(
        string? configFlagValue,
        string source,
        List<GitleaksConfigLogEntry> warnings)
    {
        try
        {
            return LoadConfig(configFlagValue, source, warnings);
        }
        catch (GitleaksConfigStackOverflowException)
        {
            return new GitleaksStrictConfigResult { Warnings = warnings, StackOverflow = true };
        }
    }

    private static GitleaksStrictConfigResult LoadConfig(string? configFlagValue, string source, List<GitleaksConfigLogEntry> warnings)
    {
        string configPath = configFlagValue ?? string.Empty;
        byte[] toml;
        string configFileUsed;
        string? environmentPath = Environment.GetEnvironmentVariable("GITLEAKS_CONFIG");
        string? environmentToml = Environment.GetEnvironmentVariable("GITLEAKS_CONFIG_TOML");
        if (configPath.Length != 0 || !string.IsNullOrEmpty(environmentPath))
        {
            configFileUsed = configPath.Length != 0 ? configPath : environmentPath!;
            warnings.Add(Debug(configPath.Length != 0
                ? $"using gitleaks config {configPath} from `--config`"
                : $"using gitleaks config from GITLEAKS_CONFIG env var: {environmentPath}"));
            if (!TryReadConfigFile(configFileUsed, out toml, out string? readError))
            {
                return FatalResult(warnings, ReadInConfigFailure(readError));
            }
        }
        else if (!string.IsNullOrEmpty(environmentToml))
        {
            configFileUsed = string.Empty;

            // The TOML parser reads the variable's bytes, as it reads a config file's, so a byte that is not valid
            // UTF-8 fails it as in Gitleaks. The content field shows U+FFFD for that byte, as zerolog writes it.
            toml = GoEnvironment.GetBytes("GITLEAKS_CONFIG_TOML") ?? GitleaksText.GetBytes(environmentToml);
            if (!GoTomlParser.TryParse(toml, out _, out string? parseError))
            {
                // viper.ReadConfig wraps the decoder error as ConfigParseError.
                return FatalResult(warnings, new GitleaksConfigLogEntry(
                    GitleaksConfigLogLevel.Fatal,
                    "unable to load gitleaks config from GITLEAKS_CONFIG_TOML env var",
                    [("error", string.Concat("While parsing config: ", parseError)), ("content", environmentToml)]));
            }

            warnings.Add(Debug(
                "using gitleaks config from GITLEAKS_CONFIG_TOML env var content",
                ("content", environmentToml)));
        }
        else
        {
            if (!GoFileErrorText.TryStat(source, out bool isDirectory, out string? statError, out _))
            {
                return FatalResult(warnings, new GitleaksConfigLogEntry(GitleaksConfigLogLevel.Fatal, statError, []));
            }

            // initConfig falls back to the default config only when os.Stat reports that {source}/.gitleaks.toml does
            // not exist; any other stat error, such as a symbolic link loop, goes on to viper's search.
            string sourceConfigText = GitleaksViperConfigPath.Join(source, ".gitleaks.toml");
            if (!isDirectory || IsNotExist(sourceConfigText))
            {
                warnings.Add(Debug(isDirectory
                    ? $"no gitleaks config found in path {sourceConfigText}, using default gitleaks config"
                    : $"unable to load gitleaks config from {sourceConfigText} since --source={source} is a file, using default config"));
                configFileUsed = string.Empty;
                toml = GitleaksText.GetBytes(EmbeddedGitleaksConfig.Toml);
            }
            else
            {
                warnings.Add(Debug($"using existing gitleaks config {sourceConfigText} from `(--source)/.gitleaks.toml`"));

                // viper.AddConfigPath(source) and SetConfigName(".gitleaks"): the first regular file named
                // .gitleaks.<ext> in SupportedExts order, read as TOML, so .gitleaks.json wins over .gitleaks.toml.
                // viper searches the expanded, absolute form of the source.
                string directory = GitleaksViperConfigPath.AbsPathify(source);
                string? found = FindConfigFile(directory);
                if (found is null)
                {
                    return FatalResult(warnings, ReadInConfigFailure(GitleaksViperConfigPath.NotFoundError(directory)));
                }

                configFileUsed = found;
                if (!TryReadConfigFile(found, out toml, out string? readError))
                {
                    return FatalResult(warnings, ReadInConfigFailure(readError));
                }
            }
        }

        if (!GitleaksViperConfigReader.TryRead(toml, configFlagValue, out GitleaksViperConfig? viperConfig, out GitleaksViperConfigError? error))
        {
            return error.Kind switch
            {
                GitleaksViperConfigErrorKind.Parse => FatalResult(warnings, ReadInConfigFailure(error.Message)),
                GitleaksViperConfigErrorKind.Panic => new GitleaksStrictConfigResult { Warnings = warnings, Panic = error.Message },
                _ => FatalResult(warnings, LoadFailure(error.Message)),
            };
        }

        var state = new TranslateState(configFlagValue, warnings);
        try
        {
            TranslatedConfig config = Translate(viperConfig, configFileUsed, state);
            RuleSet ruleSet = CreateRuleSet(config);
            return new GitleaksStrictConfigResult { RuleSet = ruleSet, ReportRules = CreateReportRules(config, ruleSet), Warnings = warnings };
        }
        catch (GitleaksConfigException exception)
        {
            return FatalResult(warnings, LoadFailure(exception.Message));
        }
        catch (GitleaksViperPanicException exception)
        {
            return new GitleaksStrictConfigResult { Warnings = warnings, Panic = exception.Message };
        }
    }

    private static GitleaksConfigLogEntry Debug(string message, params (string Name, string Value)[] fields)
    {
        return new GitleaksConfigLogEntry(GitleaksConfigLogLevel.Debug, message, fields);
    }

    private static GitleaksStrictConfigResult FatalResult(List<GitleaksConfigLogEntry> warnings, GitleaksConfigLogEntry fatal)
    {
        return new GitleaksStrictConfigResult { Warnings = warnings, Fatal = fatal };
    }

    private static GitleaksConfigLogEntry ReadInConfigFailure(string error)
    {
        return new GitleaksConfigLogEntry(GitleaksConfigLogLevel.Fatal, $"unable to load gitleaks config, err: {error}", []);
    }

    private static GitleaksConfigLogEntry LoadFailure(string error)
    {
        return new GitleaksConfigLogEntry(GitleaksConfigLogLevel.Fatal, "Failed to load config", [("error", error)]);
    }

    private static bool IsNotExist(string path)
    {
        return !GoFileErrorText.TryStat(path, out _, out _, out bool notExist) && notExist;
    }

    private static string? FindConfigFile(string directory)
    {
        foreach (string extension in s_supportedExtensions)
        {
            string candidate = Path.Combine(directory, string.Concat(".gitleaks.", extension));
            if (IsConfigFile(candidate))
            {
                return candidate;
            }
        }

        string bare = Path.Combine(directory, ".gitleaks");
        return IsConfigFile(bare) ? bare : null;
    }

    private static bool IsConfigFile(string path)
    {
        // viper's exists: os.Stat follows symbolic links, and anything but a directory counts; errors count as absent.
        return GoFileErrorText.TryStat(path, out bool isDirectory, out _, out _) && !isDirectory;
    }

    private static bool TryReadConfigFile(string path, out byte[] content, [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out string? error)
    {
        try
        {
            content = File.ReadAllBytes(path);
            error = null;
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // ArgumentException covers a NUL in an [extend] path, which Go's open rejects with EINVAL.
            content = [];
            error = GoFileErrorText.Describe(path, exception);
            return false;
        }
    }

    /// <summary>
    /// Ports <c>ViperConfig.Translate</c>, including <c>extendDefault</c>, <c>extendPath</c>, and validation.
    /// </summary>
    private static TranslatedConfig Translate(GitleaksViperConfig viperConfig, string configPath, TranslateState state)
    {
        var config = new TranslatedConfig();
        foreach (GitleaksViperRule viperRule in viperConfig.Rules ?? [])
        {
            int subexpCount = 0;
            if (viperRule.Path.Length != 0)
            {
                _ = MustCompile(viperRule.Path);
            }

            if (viperRule.Regex.Length != 0)
            {
                subexpCount = MustCompile(viperRule.Regex);
            }

            var rule = new GitleaksTranslatedRule
            {
                RuleId = viperRule.ID,
                Description = viperRule.Description,
                Regex = viperRule.Regex,
                RegexSubexpCount = subexpCount,
                SecretGroup = viperRule.SecretGroup,
                Entropy = viperRule.Entropy,
                Path = viperRule.Path,
                Keywords = [.. (viperRule.Keywords ?? []).Select(static keyword => keyword.ToLowerInvariant())],
                Tags = [.. viperRule.Tags ?? []],
                SkipReport = viperRule.SkipReport,
            };

            List<GitleaksViperRuleAllowlist> allowlists = [.. viperRule.Allowlists ?? []];
            if (viperRule.AllowList is not null)
            {
                if (allowlists.Count > 0)
                {
                    throw new GitleaksConfigException(
                        $"{rule.RuleId}: [rules.allowlist] is deprecated, it cannot be used alongside [[rules.allowlist]]");
                }

                allowlists.Add(viperRule.AllowList);
            }

            foreach (GitleaksViperRuleAllowlist allowlist in allowlists)
            {
                if (!TryParseAllowlist(allowlist, out SecretAllowlist? parsed, out string? allowlistError))
                {
                    throw new GitleaksConfigException($"{rule.RuleId}: [[rules.allowlists]] {allowlistError}");
                }

                rule.Allowlists.Add(parsed);
            }

            foreach (GitleaksViperRequired required in viperRule.Required ?? [])
            {
                if (required.ID.Length == 0)
                {
                    throw new GitleaksConfigException($"{rule.RuleId}: [[rules.required]] rule ID is empty");
                }

                // Gitleaks does not check withinLines or withinColumns; a negative distance is never satisfied.
                rule.RequiredRules.Add(SecretRequiredRule.CreateGitleaks(required.ID, ClampInt(required.WithinLines), ClampInt(required.WithinColumns)));
            }

            config.OrderedRules.Add(rule.RuleId);
            config.Rules[rule.RuleId] = rule;
        }

        // Go ranges over a map here, so which missing ID Gitleaks reports first is random; Picket uses rule order.
        foreach (string ruleId in config.OrderedRules)
        {
            GitleaksTranslatedRule rule = config.Rules[ruleId];
            foreach (SecretRequiredRule required in rule.RequiredRules)
            {
                if (!config.Rules.ContainsKey(required.Id))
                {
                    throw new GitleaksConfigException($"{rule.RuleId}: [[rules.required]] rule ID '{required.Id}' does not exist");
                }
            }
        }

        ValidateMinVersion(viperConfig.MinVersion, configPath, state);

        List<GitleaksViperGlobalAllowlist> globalAllowlists = [.. viperConfig.Allowlists ?? []];
        if (viperConfig.AllowList is not null)
        {
            if (globalAllowlists.Count > 0)
            {
                throw new GitleaksConfigException("[allowlist] is deprecated, it cannot be used alongside [[allowlists]]");
            }

            globalAllowlists.Add(viperConfig.AllowList);
        }

        var targeted = new List<(string RuleId, SecretAllowlist Allowlist)>();
        foreach (GitleaksViperGlobalAllowlist allowlist in globalAllowlists)
        {
            if (!TryParseAllowlist(allowlist, out SecretAllowlist? parsed, out string? allowlistError))
            {
                throw new GitleaksConfigException($"[[allowlists]] {allowlistError}");
            }

            if (allowlist.TargetRules is { Count: > 0 } targetRules)
            {
                foreach (string ruleId in targetRules)
                {
                    targeted.Add((ruleId, parsed));
                }
            }
            else
            {
                config.Allowlists.Add(parsed);
            }
        }

        // Gitleaks keeps extendDepth in a package variable that each extend step increments.
        int currentExtendDepth = state.ExtendDepth;
        if (currentExtendDepth != MaxExtendDepth)
        {
            GitleaksViperExtend extend = viperConfig.Extend;
            if (extend.Path.Length != 0 && extend.UseDefault)
            {
                throw new GitleaksConfigException("unable to load config due to extend.path and extend.useDefault being set");
            }

            if (extend.UseDefault)
            {
                state.ExtendDepth++;
                if (!GitleaksViperConfigReader.TryRead(
                    GitleaksText.GetBytes(EmbeddedGitleaksConfig.Toml),
                    state.ConfigFlagValue,
                    out GitleaksViperConfig? defaultConfig,
                    out GitleaksViperConfigError? defaultError))
                {
                    ThrowExtendFailure("failed to load extended default config, err: ", defaultError!);
                }

                TranslatedConfig extension = TranslateExtension(defaultConfig!, string.Empty, state, "failed to load extended default config, err: ");
                state.Warnings.Add(Debug("extending config with default config"));
                Extend(config, extension, extend, "default", state);
            }
            else if (extend.Path.Length != 0)
            {
                state.ExtendDepth++;
                if (!TryReadConfigFile(extend.Path, out byte[] extensionToml, out string? readError))
                {
                    throw new GitleaksConfigException($"failed to load extended config, err: {readError}");
                }

                if (!GitleaksViperConfigReader.TryRead(extensionToml, state.ConfigFlagValue, out GitleaksViperConfig? extensionConfig, out GitleaksViperConfigError? extensionError))
                {
                    ThrowExtendFailure("failed to load extended config, err: ", extensionError!);
                }

                // extendPath logs before it translates the extension, so the extension's own lines follow.
                state.Warnings.Add(Debug($"extending config with {extend.Path}"));
                TranslatedConfig extension = TranslateExtension(extensionConfig!, extend.Path, state, "failed to load extended config, err: ");
                Extend(config, extension, extend, extend.Path, state);
            }
        }

        if (currentExtendDepth == 0)
        {
            // Go validates rules in map order; Picket uses the rule order, so the first invalid rule is reported.
            foreach (string ruleId in config.OrderedRules.Distinct(StringComparer.Ordinal))
            {
                ValidateRule(config.Rules[ruleId]);
            }

            foreach ((string ruleId, SecretAllowlist allowlist) in targeted)
            {
                if (!config.Rules.TryGetValue(ruleId, out GitleaksTranslatedRule? rule))
                {
                    throw new GitleaksConfigException($"[[allowlists]] target rule ID '{ruleId}' does not exist");
                }

                rule.Allowlists.Add(allowlist);
            }
        }

        return config;
    }

    private static TranslatedConfig TranslateExtension(GitleaksViperConfig viperConfig, string configPath, TranslateState state, string prefix)
    {
        try
        {
            return Translate(viperConfig, configPath, state);
        }
        catch (GitleaksConfigException exception)
        {
            throw new GitleaksConfigException(string.Concat(prefix, exception.Message), exception);
        }
    }

    private static void ThrowExtendFailure(string prefix, GitleaksViperConfigError error)
    {
        if (error.Kind == GitleaksViperConfigErrorKind.Panic)
        {
            throw new GitleaksViperPanicException(error.Message);
        }

        throw new GitleaksConfigException(string.Concat(prefix, error.Message));
    }

    /// <summary>
    /// Ports <c>Config.extend</c>: base rules are merged under the current config's values.
    /// </summary>
    private static void Extend(TranslatedConfig config, TranslatedConfig extension, GitleaksViperExtend extend, string configName, TranslateState state)
    {
        var disabled = new HashSet<string>(StringComparer.Ordinal);
        foreach (string id in extend.DisabledRules ?? [])
        {
            if (!extension.Rules.ContainsKey(id))
            {
                state.Warnings.Add(new GitleaksConfigLogEntry(
                    GitleaksConfigLogLevel.Warn,
                    "Disabled rule doesn't exist in extended config.",
                    [("rule-id", id), ("config", configName)]));
            }

            disabled.Add(id);
        }

        foreach (string ruleId in extension.OrderedRules.Distinct(StringComparer.Ordinal))
        {
            if (disabled.Contains(ruleId))
            {
                state.Warnings.Add(Debug("Ignoring rule from extended config.", ("rule-id", ruleId), ("config", configName)));
                continue;
            }

            GitleaksTranslatedRule baseRule = extension.Rules[ruleId];
            if (!config.Rules.TryGetValue(ruleId, out GitleaksTranslatedRule? currentRule))
            {
                config.Rules[ruleId] = baseRule;
                config.OrderedRules.Add(ruleId);
                continue;
            }

            if (currentRule.Description.Length != 0)
            {
                baseRule.Description = currentRule.Description;
            }

            if (currentRule.Entropy != 0)
            {
                baseRule.Entropy = currentRule.Entropy;
            }

            if (currentRule.SecretGroup != 0)
            {
                baseRule.SecretGroup = currentRule.SecretGroup;
            }

            if (currentRule.Regex.Length != 0)
            {
                baseRule.Regex = currentRule.Regex;
                baseRule.RegexSubexpCount = currentRule.RegexSubexpCount;
            }

            if (currentRule.Path.Length != 0)
            {
                baseRule.Path = currentRule.Path;
            }

            baseRule.Tags.AddRange(currentRule.Tags);
            baseRule.Keywords.AddRange(currentRule.Keywords);
            baseRule.Allowlists.AddRange(currentRule.Allowlists);
            config.Rules[ruleId] = baseRule;
        }

        config.Allowlists.AddRange(extension.Allowlists);
        config.OrderedRules.Sort(StringComparer.Ordinal);
    }

    /// <summary>
    /// Ports <c>Rule.Validate</c>.
    /// </summary>
    private static void ValidateRule(GitleaksTranslatedRule rule)
    {
        if (rule.RuleId.Trim().Length == 0)
        {
            throw new GitleaksConfigException(GitleaksRuleDefinition.CreateMissingIdMessage(rule.Description, rule.Regex, rule.Path));
        }

        if (rule.Regex.Length == 0 && rule.Path.Length == 0)
        {
            throw new GitleaksConfigException($"{rule.RuleId}: both |regex| and |path| are empty, this rule will have no effect");
        }

        if (rule.Regex.Length != 0 && rule.SecretGroup > rule.RegexSubexpCount)
        {
            throw new GitleaksConfigException(string.Create(
                CultureInfo.InvariantCulture,
                $"{rule.RuleId}: invalid regex secret group {rule.SecretGroup}, max regex secret group {rule.RegexSubexpCount}"));
        }
    }

    /// <summary>
    /// Ports <c>ViperConfig.parseAllowlist</c> and <c>Allowlist.Validate</c>.
    /// </summary>
    private static bool TryParseAllowlist(
        GitleaksViperRuleAllowlist allowlist,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out SecretAllowlist? parsed,
        [System.Diagnostics.CodeAnalysis.NotNullWhen(false)] out string? error)
    {
        parsed = null;
        AllowlistCondition condition;
        switch (allowlist.Condition.ToUpperInvariant())
        {
            case "AND" or "&&":
                condition = AllowlistCondition.And;
                break;
            case "" or "OR" or "||":
                condition = AllowlistCondition.Or;
                break;
            default:
                error = $"unknown allowlist |condition| '{allowlist.Condition}' (expected 'and', 'or')";
                return false;
        }

        AllowlistRegexTarget regexTarget;
        switch (allowlist.RegexTarget)
        {
            case "" or "secret":
                regexTarget = AllowlistRegexTarget.Secret;
                break;
            case "match":
                regexTarget = AllowlistRegexTarget.Match;
                break;
            case "line":
                regexTarget = AllowlistRegexTarget.Line;
                break;
            default:
                error = $"unknown allowlist |regexTarget| '{allowlist.RegexTarget}' (expected 'match', 'line')";
                return false;
        }

        IReadOnlyList<string> regexes = allowlist.Regexes ?? [];
        IReadOnlyList<string> paths = allowlist.Paths ?? [];
        foreach (string regex in regexes)
        {
            _ = MustCompile(regex);
        }

        foreach (string path in paths)
        {
            _ = MustCompile(path);
        }

        IReadOnlyList<string> commits = allowlist.Commits ?? [];
        IReadOnlyList<string> stopWords = allowlist.StopWords ?? [];
        if (commits.Count == 0 && paths.Count == 0 && regexes.Count == 0 && stopWords.Count == 0)
        {
            error = "must contain at least one check for: commits, paths, regexes, or stopwords";
            return false;
        }

        // Validate joins each list into (?:a|b) with joinRegexOr, compiles it again, and matches only the joined pattern
        // (config/allowlist.go PathAllowed and RegexAllowed). Flags such as (?i) set in one pattern therefore also
        // apply to the patterns after it.
        string[] joinedPaths = [];
        if (paths.Count > 0)
        {
            joinedPaths = [string.Concat("(?:", string.Join('|', paths), ")")];
            _ = MustCompile(joinedPaths[0]);
        }

        string[] joinedRegexes = [];
        if (regexes.Count > 0)
        {
            joinedRegexes = [string.Concat("(?:", string.Join('|', regexes), ")")];
            _ = MustCompile(joinedRegexes[0]);
        }

        parsed = SecretAllowlist.CreateGitleaks(allowlist.Description, condition, commits, joinedPaths, regexTarget, joinedRegexes, stopWords);
        error = null;
        return true;
    }

    /// <summary>
    /// Checks a pattern as <c>regexp.MustCompile</c> does, returning its capture count.
    /// </summary>
    private static int MustCompile(string pattern)
    {
        if (!GoRegexpParser.TryParse(GitleaksText.GetBytes(pattern), out string[]? subexpNames, out GoRegexpSyntaxError? error))
        {
            throw new GitleaksViperPanicException(error!.PanicMessage);
        }

        return subexpNames!.Length - 1;
    }

    /// <summary>
    /// Ports <c>validateMinVersion</c> for a release build whose version is 8.30.1.
    /// </summary>
    private static void ValidateMinVersion(string minVersion, string configPath, TranslateState state)
    {
        if (minVersion.Length == 0)
        {
            state.Warnings.Add(Debug(
                "no minVersion specified in config... consider adding minVersion to ensure compatibility.",
                ("config path", configPath)));
            return;
        }

        GoVersionSemver? required = GoVersionSemver.Parse(minVersion, out string? error);
        if (required is null)
        {
            throw new GitleaksConfigException($"invalid minVersion '{minVersion}': {error}");
        }

        GoVersionSemver current = GoVersionSemver.Parse(GitleaksVersion, out _)!;
        if (current.LessThan(required))
        {
            state.Warnings.Add(new GitleaksConfigLogEntry(
                GitleaksConfigLogLevel.Warn,
                "config requires a newer Gitleaks version...",
                [("required", minVersion), ("current", GitleaksVersion), ("config path", configPath)]));
        }
    }

    private static int? ClampInt(long? value)
    {
        return value is null ? null : (int)Math.Clamp(value.Value, int.MinValue, int.MaxValue);
    }

    private static List<SecretRule> CreateReportRules(TranslatedConfig config, RuleSet ruleSet)
    {
        // config.go GetOrderedRules walks OrderedRules, so a rule ID defined twice is listed twice with its last
        // definition. The SARIF report lists these rules even when --enable-rule narrows the detector's rules.
        var byId = new Dictionary<string, SecretRule>(StringComparer.Ordinal);
        foreach (SecretRule rule in ruleSet.Rules)
        {
            byId[rule.Id] = rule;
        }

        var rules = new List<SecretRule>(config.OrderedRules.Count);
        foreach (string ruleId in config.OrderedRules)
        {
            if (byId.TryGetValue(ruleId, out SecretRule? rule))
            {
                rules.Add(rule);
            }
        }

        return rules;
    }

    private static RuleSet CreateRuleSet(TranslatedConfig config)
    {
        // Detection uses Gitleaks' rule map, so a rule ID defined twice runs once with its last definition.
        var rules = new List<SecretRule>(config.Rules.Count);
        foreach (string ruleId in config.OrderedRules.Distinct(StringComparer.Ordinal))
        {
            GitleaksTranslatedRule rule = config.Rules[ruleId];
            (string regex, string path) = GetRulePatterns(rule);
            rules.Add(new SecretRule(
                rule.RuleId,
                rule.Description,
                regex,
                secretGroup: GetSecretGroup(rule.SecretGroup),
                entropy: GetEntropyThreshold(rule.Entropy),
                pathPattern: path,
                allowlists: rule.Allowlists,
                keywords: rule.Keywords,
                tags: rule.Tags,
                skipReport: rule.SkipReport,
                requiredRules: rule.RequiredRules)
            {
                RequiresKeywordMatch = rule.Keywords.Count != 0,
            });
        }

        return new RuleSet(rules, config.Allowlists, regexesPrevalidated: true);
    }

    private static int GetSecretGroup(long secretGroup)
    {
        // detectRule uses group r.SecretGroup only when it is above 0, otherwise the first non-empty group, so a
        // negative secretGroup, which Validate accepts, acts as 0 (detect/detect.go).
        return secretGroup <= 0 ? 0 : (int)Math.Min(secretGroup, int.MaxValue);
    }

    private static double GetEntropyThreshold(double entropy)
    {
        // detectRule skips a finding when r.Entropy != 0 and its Shannon entropy <= r.Entropy (detect/detect.go).
        // Shannon entropy is finite and never negative, so a negative or NaN threshold skips nothing, as 0 does,
        // and +Inf skips every finding, as the largest finite threshold does.
        if (!(entropy > 0))
        {
            return 0;
        }

        return double.IsPositiveInfinity(entropy) ? double.MaxValue : entropy;
    }

    private static (string Regex, string Path) GetRulePatterns(GitleaksTranslatedRule rule)
    {
        // Validate accepts any non-empty regex or path, including white space, which SecretRule rejects. A
        // non-capturing group around a white-space pattern matches the same text with the same groups.
        if (!string.IsNullOrWhiteSpace(rule.Regex) || !string.IsNullOrWhiteSpace(rule.Path))
        {
            return (rule.Regex, rule.Path);
        }

        return rule.Regex.Length != 0
            ? (string.Concat("(?:", rule.Regex, ")"), rule.Path)
            : (rule.Regex, string.Concat("(?:", rule.Path, ")"));
    }
}

using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Rules;
using Picket.Verify;
using System.Text;

namespace Picket;

internal static partial class Program
{
    private static readonly string[] s_githubClassicTokenRuleIds = [
        "github-app-token",
        "github-oauth",
        "github-pat",
        "github-refresh-token",
        "picket-github-app-token",
        "picket-github-oauth-token",
        "picket-github-personal-access-token",
        "picket-github-refresh-token"
    ];

    private static readonly string[] s_githubFineGrainedTokenRuleIds = [
        "github-fine-grained-pat",
        "picket-github-fine-grained-personal-access-token"
    ];

    private static readonly string[] s_githubLiveTokenRuleIds = [
        .. s_githubClassicTokenRuleIds,
        .. s_githubFineGrainedTokenRuleIds
    ];

    static int RunRules(string[] args)
    {
        if (args.Length == 0 || IsHelp(args[0]))
        {
            WriteRulesHelp();
            return 0;
        }

        string subcommand = args[0];
        if (subcommand.Equals("check", StringComparison.OrdinalIgnoreCase))
        {
            return RunRulesCheck(args[1..]);
        }

        if (subcommand.Equals("test", StringComparison.OrdinalIgnoreCase))
        {
            return RunRulesTest(args[1..]);
        }

        Console.Error.WriteLine($"unknown rules command: {subcommand}");
        return UnknownFlagExitCode;
    }

    static int RunRulesCheck(string[] args)
    {
        if (!TryResolveNativeProfile(args, defaultNativeProfile: true, out bool nativeMode))
        {
            return UnknownFlagExitCode;
        }

        string? configPath = null;
        string source = ".";
        List<string> additionalRulePacks = [];
        bool printConfig = false;
        bool sourceSet = false;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (IsHelp(arg))
            {
                WriteRulesCheckHelp();
                return 0;
            }

            if (IsConfigFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--config", out configPath))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsProfileFlag(arg))
            {
                if (!TryReadProfileFlag(args, ref i, out _))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsRulePackFlag(arg))
            {
                if (!nativeMode)
                {
                    Console.Error.WriteLine("--rule-pack requires --profile picket");
                    return UnknownFlagExitCode;
                }

                if (!TryReadRulePackFlag(args, ref i, additionalRulePacks))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsPrintConfigFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--print-config", out printConfig))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"unknown flag: {arg}");
                return UnknownFlagExitCode;
            }

            if (sourceSet)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return UnknownFlagExitCode;
            }

            source = arg;
            sourceSet = true;
        }

        try
        {
            RuleSet ruleSet = nativeMode
                ? PicketConfigLoader.LoadRuleSet(configPath, source, [.. additionalRulePacks])
                : GitleaksConfigLoader.LoadRuleSet(configPath, source);
            ValidateRulesWithScout(ruleSet, nativeMode);
            if (printConfig)
            {
                Console.Out.Write(GitleaksConfigWriter.Write(ruleSet));
                return 0;
            }

            int ruleCount = ruleSet.Rules.Count;
            string noun = ruleCount == 1 ? "rule" : "rules";
            Console.Out.WriteLine($"rules ok: {ruleCount} {noun}");
            return 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    static int RunRulesTest(string[] args)
    {
        if (!TryResolveNativeProfile(args, defaultNativeProfile: true, out bool nativeMode))
        {
            return UnknownFlagExitCode;
        }

        string? configPath = null;
        string fileName = "rules-test.txt";
        string? reportFormat = null;
        string? reportPath = null;
        var reportPaths = new List<string>();
        List<string> additionalRulePacks = [];
        string source = ".";
        int maxDecodeDepth = 5;
        long? maxTargetBytes = null;
        bool ignoreGitleaksAllow = false;
        bool printConfig = false;
        int redactionPercent = 0;
        var positional = new List<string>(2);
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (IsHelp(arg))
            {
                WriteRulesTestHelp();
                return 0;
            }

            if (arg.Equals("--", StringComparison.Ordinal))
            {
                while (++i < args.Length)
                {
                    if (positional.Count == 2)
                    {
                        Console.Error.WriteLine($"unexpected argument: {args[i]}");
                        return UnknownFlagExitCode;
                    }

                    positional.Add(args[i]);
                }

                break;
            }

            if (IsConfigFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--config", out configPath))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsProfileFlag(arg))
            {
                if (!TryReadProfileFlag(args, ref i, out _))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsRulePackFlag(arg))
            {
                if (!nativeMode)
                {
                    Console.Error.WriteLine("--rule-pack requires --profile picket");
                    return UnknownFlagExitCode;
                }

                if (!TryReadRulePackFlag(args, ref i, additionalRulePacks))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsReportFormatFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--report-format", out reportFormat))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (arg is "-r" or "--report-path" || arg.StartsWith("--report-path=", StringComparison.Ordinal))
            {
                if (!TryReadStringFlag(args, ref i, "--report-path", out string? value))
                {
                    return UnknownFlagExitCode;
                }

                reportPath = value;
                if (nativeMode)
                {
                    reportPaths.Add(value);
                }

                continue;
            }

            if (IsSourceFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--source", out string? sourceValue))
                {
                    return UnknownFlagExitCode;
                }

                source = sourceValue.Length == 0 ? "." : sourceValue;
                continue;
            }

            if (IsRulesTestPathFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--path", out string? pathValue))
                {
                    return UnknownFlagExitCode;
                }

                fileName = pathValue;
                continue;
            }

            if (IsPrintConfigFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--print-config", out printConfig))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsIgnoreGitleaksAllowFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--ignore-gitleaks-allow", out ignoreGitleaksAllow))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsMaxDecodeDepthFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--max-decode-depth", out maxDecodeDepth))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsMaxTargetMegabytesFlag(arg))
            {
                if (!TryReadMegabytesFlag(args, ref i, out maxTargetBytes))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (IsRedactFlag(arg))
            {
                if (!TryReadRedactionPercent(args, ref i, allowSeparateValue: true, out redactionPercent))
                {
                    return UnknownFlagExitCode;
                }

                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"unknown flag: {arg}");
                return UnknownFlagExitCode;
            }

            if (positional.Count == 2)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return UnknownFlagExitCode;
            }

            positional.Add(arg);
        }

        if (positional.Count != 2)
        {
            Console.Error.WriteLine("rules test requires a rule ID and input");
            return UnknownFlagExitCode;
        }

        string ruleId = positional[0];
        string input = positional[1];
        try
        {
            RuleSet ruleSet = nativeMode
                ? PicketConfigLoader.LoadRuleSet(configPath, source, [.. additionalRulePacks])
                : GitleaksConfigLoader.LoadRuleSet(configPath, source);
            ValidateRulesWithScout(ruleSet, nativeMode);
            RuleSet selectedRuleSet = FilterEnabledRules(ruleSet, [ruleId]);
            if (printConfig)
            {
                Console.Out.Write(GitleaksConfigWriter.Write(selectedRuleSet));
                return 0;
            }

            byte[] inputBytes = Encoding.UTF8.GetBytes(input);
            CompiledRuleSet compiledRuleSet = CompiledRuleSet.Compile(selectedRuleSet);
            IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
                inputBytes,
                fileName,
                compiledRuleSet,
                ignoreGitleaksAllow,
                maxDecodeDepth: maxDecodeDepth,
                maxTargetBytes: maxTargetBytes,
                enableCSharpStringConcatenation: nativeMode)
            {
                EnableNativeDetectors = nativeMode,
                EnableNativeDecoding = nativeMode,
                EnableNativePredicates = nativeMode,
                EnableRandomnessScoring = nativeMode,
                PositionKind = nativeMode
                    ? FindingPositionKind.UnicodeCodePointsExclusive
                    : FindingPositionKind.GitleaksUtf8BytesInclusive,
            });
            if (nativeMode)
            {
                findings = OfflineSecretValidator.AnnotateAll(findings);
                findings = SecretRandomnessFindingProcessor.Apply(findings, compiledRuleSet);
            }

            if (redactionPercent > 0)
            {
                findings = GitleaksFindingRedactor.Redact(findings, redactionPercent, requirePartialMask: nativeMode);
            }

            if (!TryWriteReports(findings, selectedRuleSet.Rules, reportPath, reportPaths, reportFormat, reportTemplatePath: null, nativeMode))
            {
                return 1;
            }

            return 0;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }

    static RuleSet FilterEnabledRules(RuleSet ruleSet, IReadOnlyList<string> enabledRuleIds)
    {
        if (enabledRuleIds.Count == 0)
        {
            return ruleSet;
        }

        var requestedRuleIds = new HashSet<string>(enabledRuleIds, StringComparer.Ordinal);
        var enabledRules = new List<SecretRule>();
        foreach (SecretRule rule in ruleSet.Rules)
        {
            if (requestedRuleIds.Remove(rule.Id))
            {
                enabledRules.Add(rule);
            }
        }

        if (requestedRuleIds.Count != 0)
        {
            string missingRuleId = requestedRuleIds.First();
            throw new InvalidDataException($"Requested rule {missingRuleId} not found in rules");
        }

        return new RuleSet(
            enabledRules,
            ruleSet.Allowlists,
            ruleSet.RegexesPrevalidated,
            ruleSet.Prefilter,
            ruleSet.Filter);
    }

    static void ValidateRulesWithScout(
        RuleSet ruleSet,
        bool validateNativePredicates)
    {
        HashSet<string> ruleIds = ValidateUniqueRuleIds(ruleSet.Rules);
        ValidateRuleQuality(ruleSet, ruleIds);
        CompiledRuleSet compiledRuleSet = CompiledRuleSet.Compile(new RuleSet(
            ruleSet.Rules,
            ruleSet.Allowlists,
            prefilter: ruleSet.Prefilter,
            filter: ruleSet.Filter));
        if (validateNativePredicates)
        {
            compiledRuleSet.ValidateNativePredicates();
        }

        ValidateRuleExamples(ruleSet.Rules, compiledRuleSet);
    }

    static void ValidateRuleQuality(RuleSet ruleSet, HashSet<string> ruleIds)
    {
        ValidateAllowlists("global allowlist", ruleSet.Allowlists);
        foreach (SecretRule rule in ruleSet.Rules)
        {
            ValidateTextEntries(rule.Id, "keyword", rule.Keywords, StringComparer.OrdinalIgnoreCase);
            ValidateTextEntries(rule.Id, "tag", rule.Tags, StringComparer.Ordinal);
            ValidateTextEntries(rule.Id, "example", rule.Examples, StringComparer.Ordinal);
            ValidateTextEntries(rule.Id, "negative example", rule.NegativeExamples, StringComparer.Ordinal);
            ValidateRuleTemplates(rule);
            ValidateRulePerformance(rule);
            ValidateNativeRuleExamples(rule);
            ValidateRequiredRules(rule, ruleIds);
            ValidateAllowlists($"rule {rule.Id} allowlist", rule.Allowlists);
        }
    }

    static void ValidateRuleTemplates(SecretRule rule)
    {
        ValidateTextEntries(rule.Id, "validation template", rule.Validation, StringComparer.Ordinal);
        ValidateTextEntries(rule.Id, "revocation template", rule.Revocation, StringComparer.Ordinal);
        for (int i = 0; i < rule.Validation.Count; i++)
        {
            if (!IsSupportedValidationTemplateForRule(rule.Id, rule.Validation[i]))
            {
                throw new InvalidDataException($"rule {rule.Id}: unsupported validation template: {rule.Validation[i]}");
            }
        }

        for (int i = 0; i < rule.Revocation.Count; i++)
        {
            if (!IsSupportedRevocationTemplateForRule(rule.Id, rule.Revocation[i]))
            {
                throw new InvalidDataException($"rule {rule.Id}: unsupported revocation template: {rule.Revocation[i]}");
            }
        }
    }

    static bool IsSupportedValidationTemplateForRule(string ruleId, string template)
    {
        return template switch
        {
            "offline:anthropic-oauth-token" => ruleId is "picket-anthropic-oauth-access-token"
                or "picket-anthropic-oauth-refresh-token",
            "offline:aws-access-key-id" => ruleId.Equals("aws-access-token", StringComparison.Ordinal),
            "offline:aws-access-key-pair" => ruleId.Equals("picket-aws-access-key-pair", StringComparison.Ordinal),
            "offline:azure-storage-connection-string" => ruleId.Equals("picket-azure-storage-connection-string", StringComparison.Ordinal),
            "offline:buildkite-token" => ruleId is "picket-buildkite-service-token"
                or "picket-buildkite-user-access-token",
            "offline:cast-ai-api-key" => ruleId.Equals("picket-cast-ai-api-key", StringComparison.Ordinal),
            "offline:claude-code-session-url" => ruleId.Equals("picket-claude-code-session-url", StringComparison.Ordinal),
            "offline:codex-access-token" => ruleId.Equals("picket-openai-codex-access-token", StringComparison.Ordinal),
            "offline:codex-refresh-token" => ruleId.Equals("picket-openai-codex-refresh-token", StringComparison.Ordinal),
            "offline:database-connection-url" => ruleId.Equals("picket-database-connection-url", StringComparison.Ordinal),
            "offline:docker-hub-access-token" => ruleId is "picket-docker-hub-organization-access-token"
                or "picket-docker-hub-personal-access-token",
            "offline:docker-registry-auth" => ruleId.Equals("picket-docker-registry-auth", StringComparison.Ordinal),
            "offline:gcp-api-key" => ruleId is "gcp-api-key" or "picket-google-api-key",
            "offline:gcp-service-account-key-json" => ruleId.Equals("picket-gcp-service-account-key", StringComparison.Ordinal),
            "offline:github-classic-token" => ContainsRuleId(s_githubClassicTokenRuleIds, ruleId),
            "offline:github-app-token" => ruleId is "github-app-token" or "picket-github-app-token",
            "offline:github-fine-grained-pat" => ContainsRuleId(s_githubFineGrainedTokenRuleIds, ruleId),
            "offline:groq-api-key" => ruleId.Equals("picket-groq-api-key", StringComparison.Ordinal),
            "offline:jwk-private-key" => ruleId.Equals("picket-jwk-private-key", StringComparison.Ordinal),
            "offline:jwt" => ruleId.Equals("jwt", StringComparison.Ordinal),
            "offline:jwt-base64" => ruleId.Equals("jwt-base64", StringComparison.Ordinal),
            "offline:kubernetes-secret" => ruleId.Equals("picket-kubernetes-secret", StringComparison.Ordinal),
            "offline:langsmith-api-key" => ruleId is "picket-langsmith-personal-access-token"
                or "picket-langsmith-service-key",
            "offline:mcp-server-credential" => ruleId.Equals("picket-mcp-server-credential", StringComparison.Ordinal),
            "offline:npm-auth-token" => ruleId.Equals("picket-npm-auth-token", StringComparison.Ordinal),
            "offline:npm-basic-auth" => ruleId.Equals("picket-npm-basic-auth", StringComparison.Ordinal),
            "offline:nvidia-api-key" => ruleId.Equals("picket-nvidia-api-key", StringComparison.Ordinal),
            "offline:openai-admin-api-key" => ruleId.Equals("picket-openai-admin-api-key", StringComparison.Ordinal),
            "offline:openai-legacy-api-key" => ruleId.Equals("picket-openai-legacy-api-key", StringComparison.Ordinal),
            "offline:openai-project-api-key" => ruleId.Equals("picket-openai-project-api-key", StringComparison.Ordinal),
            "offline:openai-service-account-api-key" => ruleId.Equals(
                "picket-openai-service-account-api-key",
                StringComparison.Ordinal),
            "offline:openrouter-api-key" => ruleId.Equals("picket-openrouter-api-key", StringComparison.Ordinal),
            "offline:private-key-envelope" => ruleId.Equals("private-key", StringComparison.Ordinal),
            "offline:replicate-api-token" => ruleId.Equals("picket-replicate-api-token", StringComparison.Ordinal),
            "offline:sourcegraph-access-token" => ruleId.Equals("picket-sourcegraph-access-token", StringComparison.Ordinal),
            "offline:tailscale-api-key" => ruleId.Equals("picket-tailscale-api-key", StringComparison.Ordinal),
            "offline:vercel-token" => ruleId is "picket-vercel-ai-gateway-key"
                or "picket-vercel-app-access-token"
                or "picket-vercel-app-refresh-token"
                or "picket-vercel-integration-token"
                or "picket-vercel-personal-access-token",
            "offline:xai-api-key" => ruleId.Equals("picket-xai-api-key", StringComparison.Ordinal),
            "live:github-rest-user-v1" => ContainsRuleId(s_githubLiveTokenRuleIds, ruleId),
            _ => false,
        };
    }

    static bool IsSupportedRevocationTemplateForRule(string ruleId, string template)
    {
        return template switch
        {
            "revocation:aws-iam-access-key" => ruleId.Equals("picket-aws-access-key-pair", StringComparison.Ordinal),
            "revocation:azure-storage-account-key" => ruleId.Equals("picket-azure-storage-connection-string", StringComparison.Ordinal),
            "revocation:gcp-api-key" => ruleId.Equals("picket-google-api-key", StringComparison.Ordinal),
            "revocation:gcp-service-account-key" => ruleId.Equals("picket-gcp-service-account-key", StringComparison.Ordinal),
            "revocation:github-credentials-api" => ruleId.StartsWith("github-", StringComparison.Ordinal)
                || ruleId.StartsWith("picket-github-", StringComparison.Ordinal),
            _ => false,
        };
    }

    static bool ContainsRuleId(string[] ruleIds, string ruleId)
    {
        for (int i = 0; i < ruleIds.Length; i++)
        {
            if (ruleIds[i].Equals(ruleId, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    static void ValidateRulePerformance(SecretRule rule)
    {
        if (!IsPicketNativeRule(rule) || rule.Pattern.Length == 0)
        {
            return;
        }

        if (rule.Keywords.Count == 0)
        {
            throw new InvalidDataException($"rule {rule.Id}: native content rules require at least one keyword prefilter");
        }

        int unboundedWildcardIndex = FindUnboundedWildcardSpan(rule.Pattern);
        if (unboundedWildcardIndex >= 0)
        {
            throw new InvalidDataException($"rule {rule.Id}: regex contains an unbounded wildcard span near index {unboundedWildcardIndex}");
        }
    }

    static int FindUnboundedWildcardSpan(string pattern)
    {
        bool escaped = false;
        bool inCharacterClass = false;
        for (int i = 0; i < pattern.Length - 1; i++)
        {
            char current = pattern[i];
            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (current == '\\')
            {
                escaped = true;
                continue;
            }

            if (inCharacterClass)
            {
                if (current == ']')
                {
                    inCharacterClass = false;
                }

                continue;
            }

            if (current == '[')
            {
                inCharacterClass = true;
                continue;
            }

            if (current == '.' && pattern[i + 1] is '*' or '+')
            {
                return i;
            }
        }

        return -1;
    }

    static void ValidateNativeRuleExamples(SecretRule rule)
    {
        if (!IsPicketNativeRule(rule))
        {
            return;
        }

        if (rule.Examples.Count == 0)
        {
            throw new InvalidDataException($"rule {rule.Id}: native rules require at least one positive example");
        }

        if (rule.NegativeExamples.Count == 0)
        {
            throw new InvalidDataException($"rule {rule.Id}: native rules require at least one negative example");
        }
    }

    static bool IsPicketNativeRule(SecretRule rule)
    {
        return rule.Id.StartsWith("picket-", StringComparison.Ordinal)
            || rule.RulePack.StartsWith("picket-", StringComparison.Ordinal);
    }

    static void ValidateRuleExamples(IReadOnlyList<SecretRule> rules, CompiledRuleSet compiledRuleSet)
    {
        foreach (SecretRule rule in rules)
        {
            for (int i = 0; i < rule.Examples.Count; i++)
            {
                if (!RuleMatchesExample(rule, rule.Examples[i], compiledRuleSet))
                {
                    throw new InvalidDataException($"rule {rule.Id}: example {i + 1} did not produce a finding");
                }
            }

            for (int i = 0; i < rule.NegativeExamples.Count; i++)
            {
                if (RuleMatchesExample(rule, rule.NegativeExamples[i], compiledRuleSet))
                {
                    throw new InvalidDataException($"rule {rule.Id}: negative example {i + 1} produced a finding");
                }
            }
        }
    }

    static bool RuleMatchesExample(SecretRule rule, string example, CompiledRuleSet compiledRuleSet)
    {
        byte[] input;
        string fileName;
        if (rule.Pattern.Length == 0)
        {
            input = [];
            fileName = example;
        }
        else
        {
            input = Encoding.UTF8.GetBytes(example);
            fileName = "rules-example.txt";
        }

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            fileName,
            compiledRuleSet)
        {
            EnableNativeDetectors = true,
            EnableNativeDecoding = true,
            EnableNativePredicates = true,
            EnableRandomnessScoring = true,
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        });
        foreach (Finding finding in findings)
        {
            if (finding.RuleID.Equals(rule.Id, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    static HashSet<string> ValidateUniqueRuleIds(IReadOnlyList<SecretRule> rules)
    {
        var ruleIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (SecretRule rule in rules)
        {
            if (!ruleIds.Add(rule.Id))
            {
                throw new InvalidDataException($"duplicate rule ID: {rule.Id}");
            }
        }

        return ruleIds;
    }

    static void ValidateRequiredRules(SecretRule rule, HashSet<string> ruleIds)
    {
        var requiredRuleIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (SecretRequiredRule requiredRule in rule.RequiredRules)
        {
            if (requiredRule.Id.Equals(rule.Id, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"rule {rule.Id}: required rule must not reference itself");
            }

            if (!requiredRuleIds.Add(requiredRule.Id))
            {
                throw new InvalidDataException($"rule {rule.Id}: duplicate required rule: {requiredRule.Id}");
            }

            if (!ruleIds.Contains(requiredRule.Id))
            {
                throw new InvalidDataException($"rule {rule.Id}: required rule does not exist: {requiredRule.Id}");
            }
        }
    }

    static void ValidateAllowlists(string scope, IReadOnlyList<SecretAllowlist> allowlists)
    {
        for (int i = 0; i < allowlists.Count; i++)
        {
            SecretAllowlist allowlist = allowlists[i];
            ValidatePatternEntries(scope, "path allowlist pattern", allowlist.PathPatterns);
            ValidatePatternEntries(scope, "regex allowlist pattern", allowlist.RegexPatterns);
        }
    }

    static void ValidatePatternEntries(string scope, string field, IReadOnlyList<string> values)
    {
        for (int i = 0; i < values.Count; i++)
        {
            if (string.IsNullOrWhiteSpace(values[i]))
            {
                throw new InvalidDataException($"{scope}: {field} entries must not be empty");
            }
        }
    }

    static void ValidateTextEntries(string ruleId, string field, IReadOnlyList<string> values, StringComparer comparer)
    {
        var seen = new HashSet<string>(comparer);
        for (int i = 0; i < values.Count; i++)
        {
            string value = values[i];
            if (string.IsNullOrWhiteSpace(value))
            {
                throw new InvalidDataException($"rule {ruleId}: {field} entries must not be empty");
            }

            if (!seen.Add(value))
            {
                throw new InvalidDataException($"rule {ruleId}: duplicate {field}: {value}");
            }
        }
    }
}

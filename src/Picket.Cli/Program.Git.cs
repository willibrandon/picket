using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Sources;
using Picket.Verify;

namespace Picket;

internal static partial class Program
{
    static int RunGit(string[] args)
    {
        if (ContainsHelp(args))
        {
            WriteGitHelp();
            return 0;
        }

        if (!TryResolveNativeProfile(args, defaultNativeProfile: false, out bool nativeMode))
        {
            return 1;
        }

        var consoleOptions = new CompatibilityConsoleOptions();
        string? baselinePath = null;
        GitleaksBaselineComparisonMode baselineComparisonMode = GitleaksBaselineComparisonMode.Exact;
        string? configPath = null;
        string? diagnostics = null;
        string? diagnosticsDir = null;
        string? hookContext = null;
        string? reportPath = null;
        string? reportFormat = null;
        string? reportTemplatePath = null;
        string? logOptions = null;
        string? platform = null;
        List<string> enabledRuleIds = [];
        List<string> additionalRulePacks = [];
        string gitleaksIgnorePath = ".";
        string root = ".";
        int exitCode = 1;
        bool ignoreGitleaksAllow = false;
        int maxArchiveEntries = DefaultNativeMaxArchiveEntries;
        long? maxArchiveBytes = DefaultNativeMaxArchiveBytes;
        int maxArchiveCompressionRatio = DefaultNativeMaxArchiveCompressionRatio;
        int maxArchiveDepth = nativeMode ? DefaultNativeMaxArchiveDepth : 0;
        int maxDecodeDepth = 5;
        bool preCommit = false;
        bool rootProvided = false;
        bool staged = false;
        long? maxTargetBytes = null;
        int redactionPercent = 0;
        int timeoutSeconds = 0;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (!nativeMode && arg.Equals("--", StringComparison.Ordinal))
            {
                // GitleaksCommandLine puts the one positional argument after "--".
                if (i + 1 < args.Length)
                {
                    root = args[i + 1].Length == 0 ? "." : args[i + 1];
                    rootProvided = true;
                }

                break;
            }

            if (IsBaselinePathFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--baseline-path", out baselinePath))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsBaselineModeFlag(arg))
            {
                if (!nativeMode)
                {
                    Console.Error.WriteLine("--baseline-mode requires --profile picket");
                    return GetOperationalExitCode(nativeMode);
                }

                if (!TryReadBaselineComparisonMode(args, ref i, out baselineComparisonMode))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsConfigFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--config", out configPath))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsProfileFlag(arg))
            {
                if (!TryReadProfileFlag(args, ref i, out _))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (arg.Equals("--exit-code", StringComparison.Ordinal) || arg.StartsWith("--exit-code=", StringComparison.Ordinal))
            {
                if (!TryReadIntFlag(args, ref i, "--exit-code", out exitCode))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsEnableRuleFlag(arg))
            {
                if (!TryReadRuleIdFlag(args, ref i, enabledRuleIds, splitValues: nativeMode))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsRulePackFlag(arg))
            {
                if (!nativeMode)
                {
                    Console.Error.WriteLine("--rule-pack requires --profile picket");
                    return GetOperationalExitCode(nativeMode);
                }

                if (!TryReadRulePackFlag(args, ref i, additionalRulePacks))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsReportFormatFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--report-format", out reportFormat))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsReportTemplateFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--report-template", out reportTemplatePath))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (arg is "-r" or "--report-path" || arg.StartsWith("--report-path=", StringComparison.Ordinal))
            {
                if (!TryReadStringFlag(args, ref i, "--report-path", out reportPath))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsGitleaksIgnorePathFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--gitleaks-ignore-path", out string? value))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                gitleaksIgnorePath = value;
                continue;
            }

            if (IsHookContextFlag(arg))
            {
                if (!TryReadHookContext(args, ref i, out hookContext))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsIgnoreGitleaksAllowFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--ignore-gitleaks-allow", out ignoreGitleaksAllow))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsLogOptionsFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--log-opts", out logOptions))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsPlatformFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--platform", out platform))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsPreCommitFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--pre-commit", out preCommit))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsStagedFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--staged", out staged))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsMaxTargetMegabytesFlag(arg))
            {
                if (!TryReadMaxTargetMegabytesFlag(args, ref i, nativeMode, out maxTargetBytes))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsRedactFlag(arg))
            {
                if (!TryReadRedactionPercent(args, ref i, allowSeparateValue: nativeMode, out redactionPercent))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsMaxDecodeDepthFlag(arg))
            {
                if (!TryReadScanLimitFlag(args, ref i, "--max-decode-depth", nativeMode, out maxDecodeDepth))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsMaxArchiveDepthFlag(arg))
            {
                if (!TryReadScanLimitFlag(args, ref i, "--max-archive-depth", nativeMode, out maxArchiveDepth, keepNegative: true))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsMaxArchiveEntriesFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--max-archive-entries", out maxArchiveEntries))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsMaxArchiveMegabytesFlag(arg))
            {
                if (!TryReadMegabytesFlag(args, ref i, "--max-archive-megabytes", out maxArchiveBytes))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsMaxArchiveRatioFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--max-archive-ratio", out maxArchiveCompressionRatio))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsTimeoutFlag(arg))
            {
                if (!TryReadScanLimitFlag(args, ref i, "--timeout", nativeMode, out timeoutSeconds))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsDiagnosticsFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--diagnostics", out diagnostics))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsDiagnosticsDirFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--diagnostics-dir", out diagnosticsDir))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (!TryHandleCommonCompatibilityFlag(
                args,
                ref i,
                out bool handledCommonFlag,
                nativeMode ? null : consoleOptions))
            {
                return GetOperationalExitCode(nativeMode);
            }

            if (handledCommonFlag)
            {
                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"unknown flag: {arg}");
                return UnknownFlagExitCode;
            }

            if (rootProvided)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return GetOperationalExitCode(nativeMode);
            }

            root = arg.Length == 0 ? "." : arg;
            rootProvided = true;
        }

        if (nativeMode && exitCode == NativeOperationalExitCode)
        {
            Console.Error.WriteLine("--exit-code 2 is reserved for incomplete or failed native scans");
            return NativeOperationalExitCode;
        }

        if (nativeMode && !staged && !preCommit && !TryValidatePlatform(platform))
        {
            return GetOperationalExitCode(nativeMode);
        }

        if (!nativeMode)
        {
            CompatibilityConsoleWriter.WriteBanner(consoleOptions);
        }

        if (!CompatibilityDiagnosticsSession.TryStart(diagnostics, diagnosticsDir, "git", Console.Error, out CompatibilityDiagnosticsSession? diagnosticsSession))
        {
            return GetOperationalExitCode(nativeMode);
        }

        // Strict scans load the baseline where Gitleaks does: after the config and before --enable-rule.
        GitleaksBaseline? strictBaseline = null;
        GitleaksIgnore? strictGitleaksIgnore = null;
        Action? loadStrictBaseline = nativeMode
            ? null
            : () =>
            {
                strictGitleaksIgnore = LoadStrictGitleaksIgnore(gitleaksIgnorePath, root, consoleOptions);
                TryLoadBaseline(baselinePath, baselineComparisonMode, out GitleaksBaseline? loaded, consoleOptions);
                strictBaseline = loaded;
            };
        consoleOptions.LogRedactionPercent = redactionPercent;
        if (!TryLoadRules(
            configPath,
            root,
            enabledRuleIds,
            additionalRulePacks,
            nativeConfig: nativeMode,
            out CompiledRuleSet? rules,
            nativeMode ? null : consoleOptions,
            loadStrictBaseline))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        if (!nativeMode && !TryValidateGitleaksReportOptions(consoleOptions, reportPath, reportFormat, reportTemplatePath))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        GitleaksBaseline? baseline = strictBaseline;
        if (baseline is null && !TryLoadBaseline(baselinePath, baselineComparisonMode, out baseline))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        long timeoutTimestamp = CreateTimeoutTimestamp(timeoutSeconds);
        GitleaksIgnore gitleaksIgnore = strictGitleaksIgnore ?? LoadGitleaksIgnore(gitleaksIgnorePath, root);

        // Gitleaks creates the git command, then reads --platform, after it loads the config, baseline, and ignore file
        // (cmd/git.go runGit).
        string gitleaksGitCommand = string.Empty;
        if (!nativeMode)
        {
            if (!staged && !preCommit)
            {
                WriteQuotedGitLogOptionsWarning(consoleOptions, logOptions);
            }

            gitleaksGitCommand = FormatGitleaksGitCommand(root, staged, preCommit, logOptions);
            CompatibilityConsoleWriter.WriteDebug(consoleOptions, "executing: " + gitleaksGitCommand);
        }

        if (!nativeMode && !staged && !preCommit && !TryValidateGitleaksPlatform(consoleOptions, ref platform))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        string?[]? gitleaksControlPaths = nativeMode ? null : GetGitleaksControlPaths(configPath, root, baselinePath, strictBaseline);
        string scmPlatform;
        string remoteUrl;
        if (nativeMode)
        {
            CreateGitLinkContext(root, staged || preCommit, platform, out scmPlatform, out remoteUrl);
        }
        else
        {
            CreateGitleaksLinkContext(root, staged || preCommit, platform, consoleOptions, out scmPlatform, out remoteUrl);
        }

        var findings = new List<Finding>();
        List<Finding>? streamedHookFindings = hookContext is null || nativeMode ? null : [];
        SortedDictionary<int, (IReadOnlyList<Finding> Report, IReadOnlyList<Finding> Hook)>?
            orderedCompatibilityFindings = nativeMode ? null : [];
        bool timedOut = false;
        int fragmentCount;
        int commitCount;
        try
        {
            GitScanOptions sourceOptions = new(
                    root,
                    logOptions: logOptions,
                    staged: staged,
                    preCommit: preCommit,
                    maxArchiveDepth: Math.Max(0, maxArchiveDepth),
                    maxArchiveEntries: maxArchiveEntries,
                    maxArchiveBytes: maxArchiveBytes,
                    maxArchiveCompressionRatio: maxArchiveCompressionRatio,
                    maxTargetBytes: maxTargetBytes,
                    isPathAllowed: rules.IsGlobalPathAllowed,
                    warningSink: nativeMode
                        ? Console.Error.WriteLine
                        : warning => CompatibilityConsoleWriter.WriteWarning(consoleOptions, warning),
                    isCancellationRequested: () => IsTimedOut(timeoutTimestamp),
                    identifyArchivesByContent: nativeMode,
                    reportBinaryFiles: nativeMode,
                    skippedArchiveSink: nativeMode
                        ? null
                        : path => CompatibilityConsoleWriter.WriteSkippedArchive(consoleOptions, maxArchiveDepth, path))
            {
                // Gitleaks logs each Git error line and keeps the findings it has (sources/git.go listenForStdErr).
                ErrorLineSink = nativeMode ? null : line => CompatibilityConsoleWriter.WriteError(consoleOptions, "[git] " + line),
                ExitSink = nativeMode
                    ? null
                    : (gitExitCode, hadGitErrors) => WriteGitleaksGitExit(consoleOptions, gitleaksGitCommand, gitExitCode, hadGitErrors),
                DiffFileCommitSink = nativeMode || s_gitleaksDebugLog is not { IsTraceEnabled: true }
                    ? null
                    : commit => WriteGitleaksAllowedCommit(rules, commit),
            };
            (commitCount, fragmentCount, timedOut) = ScanGitFragments(
                sourceOptions,
                nativeMode ? 1 : GetScanDegree(int.MaxValue, diagnosticsSession),
                fragment =>
                {
                    if (gitleaksControlPaths is not null
                        && SkipGitleaksControlFragment(fragment, gitleaksControlPaths, consoleOptions.Metrics))
                    {
                        return ([], false);
                    }

                    IReadOnlyList<Finding> fragmentFindings = ScanGitFragment(
                        fragment,
                        rules,
                        ignoreGitleaksAllow,
                        maxTargetBytes,
                        maxDecodeDepth,
                        nativeMode,
                        timeoutTimestamp,
                        scmPlatform,
                        remoteUrl,
                        nativeMode ? null : consoleOptions.Metrics,
                        out bool fragmentTimedOut);
                    return (fragmentFindings, fragmentTimedOut);
                },
                (fragmentIndex, fragmentFindings) =>
                {
                    if (nativeMode)
                    {
                        findings.AddRange(fragmentFindings);
                    }
                    else
                    {
                        IReadOnlyList<Finding> filteredFragmentFindings = FilterGitleaksFindings(
                            fragmentFindings,
                            gitleaksIgnore,
                            baseline,
                            redactionPercent,
                            s_gitleaksDebugLog);
                        IReadOnlyList<Finding> hookFragmentFindings = filteredFragmentFindings;
                        if (redactionPercent > 0)
                        {
                            filteredFragmentFindings = GitleaksFindingRedactor.Redact(
                                filteredFragmentFindings,
                                redactionPercent);
                        }

                        orderedCompatibilityFindings!.Add(
                            fragmentIndex,
                            (filteredFragmentFindings, hookFragmentFindings));
                        CompatibilityConsoleWriter.WriteVerboseFindings(consoleOptions, filteredFragmentFindings);
                    }
                });
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or ArgumentException)
        {
            Console.Error.WriteLine(ex.Message);
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        if (orderedCompatibilityFindings is not null)
        {
            foreach ((IReadOnlyList<Finding> reportFindings, IReadOnlyList<Finding> orderedHookFindings)
                in orderedCompatibilityFindings.Values)
            {
                findings.AddRange(reportFindings);
                streamedHookFindings?.AddRange(orderedHookFindings);
            }
        }

        diagnosticsSession?.RecordScanInputs(fragmentCount);
        timedOut |= IsTimedOut(timeoutTimestamp);
        IReadOnlyList<Finding> filteredFindings = findings;
        IReadOnlyList<Finding>? hookFindings = streamedHookFindings;
        if (nativeMode)
        {
            filteredFindings = baseline.Filter(gitleaksIgnore.Filter(findings), redactionPercent);
            filteredFindings = OfflineSecretValidator.AnnotateAll(filteredFindings);
            filteredFindings = SecretRandomnessFindingProcessor.Apply(filteredFindings, rules);
            hookFindings = hookContext is null ? null : filteredFindings;
            if (redactionPercent > 0)
            {
                filteredFindings = GitleaksFindingRedactor.Redact(
                    filteredFindings,
                    redactionPercent,
                    requirePartialMask: true);
            }
        }

        diagnosticsSession?.RecordFindingCount(filteredFindings.Count);
        if (!nativeMode)
        {
            CompatibilityConsoleWriter.WriteGitCommitCount(consoleOptions, commitCount);
            CompatibilityConsoleWriter.WriteSummary(consoleOptions, filteredFindings, partialScan: timedOut);
        }

        if (!TryWriteReport(filteredFindings, rules.Rules, reportPath, reportFormat, reportTemplatePath, nativeMode))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        if (timedOut)
        {
            Console.Error.WriteLine(TimeoutErrorMessage);
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        if (hookContext is not null && hookFindings?.Count > 0)
        {
            WriteHookFindingSummary(Console.Error, hookFindings, hookContext);
        }

        return CompleteRun(filteredFindings.Count == 0 ? 0 : exitCode, diagnosticsSession);
    }
}

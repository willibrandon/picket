using Picket.Analyze;
using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Sources;
using Picket.Store;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;

namespace Picket;

internal static partial class Program
{
    static int RunDirectory(
        string[] args,
        bool nativeReportFormats = false,
        string diagnosticsCommand = "dir",
        string? defaultRoot = null,
        bool allowValidationResultFilters = false,
        LiveVerificationConfiguration? liveVerification = null,
        bool allowReportInput = false,
        NativeSourceProvider? sourceFileProvider = null,
        Func<IReadOnlyList<Finding>, string?, List<string>, string?, string?, IReadOnlyDictionary<string, CredentialAnalysisMetadata>?, bool>? nativeResultWriter = null,
        bool sourceUsesLocalIgnoreFiles = false,
        bool mergeGitChangeFindings = false,
        CancellationToken cancellationToken = default)
    {
        if (ContainsHelp(args))
        {
            WriteDirectoryHelp();
            return 0;
        }

        if (!TryResolveNativeProfile(args, nativeReportFormats, out bool nativeMode))
        {
            return GetOperationalExitCode(nativeReportFormats);
        }

        var consoleOptions = new CompatibilityConsoleOptions();
        string? baselinePath = null;
        GitleaksBaselineComparisonMode baselineComparisonMode = GitleaksBaselineComparisonMode.Exact;
        string? cacheDir = null;
        string? checkpointPath = null;
        string? configPath = null;
        string? diagnostics = null;
        string? diagnosticsDir = null;
        string? reportPath = null;
        string? reportFormat = null;
        string? reportTemplatePath = null;
        var reportPaths = new List<string>();
        var validationResults = new HashSet<string>(StringComparer.Ordinal);
        List<string> enabledRuleIds = [];
        List<string> additionalRulePacks = [];
        string gitleaksIgnorePath = ".";
        var nativeIgnorePaths = new List<string>();
        int exitCode = 1;
        bool followSymlinks = false;
        bool ignoreGitleaksAllow = false;
        bool resetCheckpoint = false;
        bool respectNativeIgnoreFiles = nativeMode;
        ScanCacheStorageMode cacheStorageMode = ScanCacheStorageMode.SecretHashOnly;
        int maxArchiveEntries = DefaultNativeMaxArchiveEntries;
        long? maxArchiveBytes = DefaultNativeMaxArchiveBytes;
        int maxArchiveCompressionRatio = DefaultNativeMaxArchiveCompressionRatio;
        int maxArchiveDepth = nativeMode ? DefaultNativeMaxArchiveDepth : 0;
        int maxDecodeDepth = 5;
        long? maxTargetBytes = null;
        int redactionPercent = 0;
        int timeoutSeconds = 0;
        string? root = null;
        int positionalCount = 0;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (!nativeMode && arg.Equals("--", StringComparison.Ordinal))
            {
                // GitleaksCommandLine puts positional arguments after "--".
                for (i++; i < args.Length; i++)
                {
                    positionalCount++;
                    root ??= args[i];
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

            if (nativeMode && IsCacheDirFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--cache-dir", out cacheDir))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsCacheModeFlag(arg))
            {
                if (!TryReadScanCacheStorageMode(args, ref i, out cacheStorageMode))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsCheckpointPathFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--checkpoint", out checkpointPath))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (nativeMode && IsCheckpointResetFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--checkpoint-reset", out resetCheckpoint))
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
                    Console.Error.WriteLine("--rule-pack requires a native command or --profile picket");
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
                if (!TryReadStringFlag(args, ref i, "--report-path", out string? value))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                reportPath = value;
                if (nativeMode)
                {
                    reportPaths.Add(value);
                }

                continue;
            }

            if (nativeMode && IsNativeIgnorePathFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--ignore-path", out string? value))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                nativeIgnorePaths.Add(value);
                continue;
            }

            if (nativeMode && IsNoIgnoreFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--no-ignore", out bool disableIgnore))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                respectNativeIgnoreFiles = !disableIgnore;
                continue;
            }

            if (allowValidationResultFilters && IsValidationResultsFlag(arg))
            {
                if (!TryReadValidationResultsFlag(args, ref i, validationResults))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (allowValidationResultFilters && IsOnlyVerifiedFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--only-verified", out bool onlyVerified))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                if (onlyVerified)
                {
                    validationResults.Clear();
                    validationResults.Add("active");
                    validationResults.Add("structurally-valid");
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

            if (IsIgnoreGitleaksAllowFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--ignore-gitleaks-allow", out ignoreGitleaksAllow))
                {
                    return GetOperationalExitCode(nativeMode);
                }

                continue;
            }

            if (IsFollowSymlinksFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--follow-symlinks", out followSymlinks))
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

            positionalCount++;
            if (nativeMode && root is not null)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return GetOperationalExitCode(nativeMode);
            }

            root ??= arg;
        }

        // Gitleaks dir declares no argument validator and scans its path argument only when exactly one is
        // present; otherwise it scans the current directory (gitleaks cmd/directory.go runDirectory). This is
        // also how "dir --redact 0 ." behaves, because --redact takes "0" only in its --redact=0 form.
        if (string.IsNullOrEmpty(root) || (!nativeMode && positionalCount != 1))
        {
            root = defaultRoot ?? ".";
        }

        if (nativeMode && exitCode == NativeOperationalExitCode)
        {
            Console.Error.WriteLine("--exit-code 2 is reserved for incomplete or failed native scans");
            return NativeOperationalExitCode;
        }

        if (resetCheckpoint && string.IsNullOrWhiteSpace(checkpointPath))
        {
            Console.Error.WriteLine("--checkpoint-reset requires --checkpoint");
            return GetOperationalExitCode(nativeMode);
        }

        if (!string.IsNullOrWhiteSpace(checkpointPath))
        {
            if (checkpointPath.Equals("-", StringComparison.Ordinal))
            {
                Console.Error.WriteLine("--checkpoint requires a file path");
                return GetOperationalExitCode(nativeMode);
            }

            if (sourceFileProvider is null)
            {
                Console.Error.WriteLine("--checkpoint requires a native source option such as --github-repository, --s3-bucket, or --registry-image");
                return GetOperationalExitCode(nativeMode);
            }

            bool collidesWithReport;
            try
            {
                collidesWithReport = ReportPathsContainCheckpoint(reportPath, reportPaths, checkpointPath);
            }
            catch (Exception exception) when (exception is ArgumentException or NotSupportedException or PathTooLongException)
            {
                Console.Error.WriteLine($"invalid checkpoint path: {exception.Message}");
                return GetOperationalExitCode(nativeMode);
            }

            if (collidesWithReport)
            {
                Console.Error.WriteLine("checkpoint path must be different from every report path");
                return GetOperationalExitCode(nativeMode);
            }
        }

        if (!nativeMode)
        {
            CompatibilityConsoleWriter.WriteBanner(consoleOptions);
        }

        if (!CompatibilityDiagnosticsSession.TryStart(diagnostics, diagnosticsDir, diagnosticsCommand, Console.Error, out CompatibilityDiagnosticsSession? diagnosticsSession))
        {
            return GetOperationalExitCode(nativeMode);
        }

        long timeoutTimestamp = CreateTimeoutTimestamp(timeoutSeconds);
        // Strict scans load the baseline where Gitleaks does: after the config and before --enable-rule. Gitleaks'
        // dir timer starts before Detector loads the baseline, so the load time is added back when the timer restarts.
        GitleaksBaseline? strictBaseline = null;
        GitleaksIgnore? strictGitleaksIgnore = null;
        long strictBaselineTicks = 0;
        Action? loadStrictBaseline = nativeMode
            ? null
            : () =>
            {
                long baselineStart = Stopwatch.GetTimestamp();
                strictGitleaksIgnore = LoadStrictGitleaksIgnore(gitleaksIgnorePath, root, consoleOptions);
                TryLoadBaseline(baselinePath, baselineComparisonMode, out GitleaksBaseline? loaded, consoleOptions);
                strictBaseline = loaded;
                strictBaselineTicks = Stopwatch.GetTimestamp() - baselineStart;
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

        if (!nativeMode)
        {
            rules.CompileDeferredRegexes();
            consoleOptions.RestartTiming(strictBaselineTicks);
            rules.PrepareKeywordPrefilter();
        }

        if (allowReportInput && File.Exists(root) && ReportFindingReader.TryRead(root, out List<Finding>? reportInputFindings))
        {
            string reportInputRoot = Path.GetDirectoryName(Path.GetFullPath(root)) ?? ".";
            GitleaksIgnore reportInputIgnore = LoadGitleaksIgnore(gitleaksIgnorePath, reportInputRoot);
            if (!TryLoadPicketIgnore(reportInputRoot, nativeIgnorePaths, respectNativeIgnoreFiles, out PicketIgnore? reportInputPicketIgnore))
            {
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }

            if (!TryLoadBaseline(baselinePath, baselineComparisonMode, out GitleaksBaseline? reportInputBaseline))
            {
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }

            diagnosticsSession?.RecordScanInput();
            return CompleteFindingsRun(
                reportInputFindings,
                rules,
                reportInputBaseline,
                reportInputIgnore,
                reportInputPicketIgnore,
                redactionPercent,
                validationResults,
                liveVerification,
                cacheDir,
                reportPath,
                reportPaths,
                reportFormat,
                reportTemplatePath,
                nativeMode,
                timeoutTimestamp,
                diagnosticsSession,
                nativeResultWriter,
                exitCode,
                hadScanError: false);
        }

        if (allowReportInput && File.Exists(root) && TryGetSummaryOnlyReportFormat(root, out string? summaryOnlyReportFormat))
        {
            Console.Error.WriteLine($"report input format '{summaryOnlyReportFormat}' does not preserve raw secret material; use picket view for summary-only reports");
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        PicketScanCache? scanCache = null;
        if (nativeMode && !string.IsNullOrWhiteSpace(cacheDir))
        {
            try
            {
                WarnIfRawScanCacheMode(cacheStorageMode);
                scanCache = PicketScanCache.Open(cacheDir, CreateNativeScanCacheKey(rules, maxDecodeDepth, maxTargetBytes, ignoreGitleaksAllow, cacheStorageMode));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Console.Error.WriteLine($"failed to open cache: {ex.Message}");
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }
        }

        PicketIgnore picketIgnore;
        IReadOnlyList<SourceFile> files;
        if (sourceFileProvider is null)
        {
            if (!TryLoadPicketIgnore(root, nativeIgnorePaths, respectNativeIgnoreFiles, out PicketIgnore? loadedPicketIgnore))
            {
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }

            picketIgnore = loadedPicketIgnore;
            long? enumerationMaxTargetBytes = GetEnumerationMaxTargetBytes(maxTargetBytes, nativeMode);
            var directoryScanOptions = new DirectoryScanOptions(
                root,
                maxTargetBytes: enumerationMaxTargetBytes,
                followSymbolicLinks: followSymlinks,
                maxArchiveDepth: Math.Max(0, maxArchiveDepth),
                maxArchiveEntries: maxArchiveEntries,
                maxArchiveBytes: maxArchiveBytes,
                maxArchiveCompressionRatio: maxArchiveCompressionRatio,
                isPathAllowed: rules.IsGlobalPathAllowed,
                readPicketIgnoreFiles: respectNativeIgnoreFiles,
                readIgnoreFiles: respectNativeIgnoreFiles,
                readGitIgnoreFiles: respectNativeIgnoreFiles,
                readGlobalGitIgnore: respectNativeIgnoreFiles,
                ignoreHidden: respectNativeIgnoreFiles,
                readParentIgnoreFiles: respectNativeIgnoreFiles,
                ignoreFilePaths: respectNativeIgnoreFiles ? nativeIgnorePaths : [],
                warningSink: Console.Error.WriteLine,
                isCancellationRequested: () => IsScanStopped(timeoutTimestamp, cancellationToken),
                identifyArchivesByContent: nativeMode,
                preserveSourcePaths: !nativeMode,
                skippedArchiveSink: nativeMode
                    ? null
                    : path => CompatibilityConsoleWriter.WriteSkippedArchive(consoleOptions, maxArchiveDepth, path),
                skippedLargeFileSink: nativeMode || enumerationMaxTargetBytes is not long maxFileBytes
                    ? null
                    : (path, length) => CompatibilityConsoleWriter.WriteSkippedLargeFile(consoleOptions, maxFileBytes, path, length))
            {
                UseGitleaksTraversal = !nativeMode,
                Log = nativeMode ? null : consoleOptions.Log,
            };
            if (!TryEnumerateDirectorySource(directoryScanOptions, out files))
            {
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }
        }
        else
        {
            if (sourceUsesLocalIgnoreFiles)
            {
                if (!TryLoadPicketIgnore(root, nativeIgnorePaths, respectNativeIgnoreFiles, out PicketIgnore? loadedPicketIgnore))
                {
                    return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
                }

                picketIgnore = loadedPicketIgnore;
            }
            else
            {
                if (!TryLoadPicketIgnore(nativeIgnorePaths, respectNativeIgnoreFiles, out PicketIgnore? loadedPicketIgnore))
                {
                    return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
                }

                picketIgnore = loadedPicketIgnore;
            }
            try
            {
                files = RemoteScanManifest.OrderFiles(sourceFileProvider(
                    root,
                    rules,
                    maxTargetBytes,
                    Math.Max(0, maxArchiveDepth),
                    maxArchiveEntries,
                    maxArchiveBytes,
                    maxArchiveCompressionRatio,
                    timeoutTimestamp,
                    cancellationToken));
            }
            catch (Exception ex) when (ex is ArgumentException or HttpRequestException or IOException or InvalidOperationException or TaskCanceledException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine(ex.Message);
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }
        }

        GitleaksIgnore gitleaksIgnore = strictGitleaksIgnore ?? LoadGitleaksIgnore(gitleaksIgnorePath, root);
        GitleaksBaseline? baseline = strictBaseline;
        if (baseline is null && !TryLoadBaseline(baselinePath, baselineComparisonMode, out baseline))
        {
            return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
        }

        Action<IReadOnlyList<Finding>>? compatibilityFindingSink = null;
        if (!nativeMode && consoleOptions.Verbose)
        {
            object consoleLock = new();
            compatibilityFindingSink = sourceFindings =>
            {
                lock (consoleLock)
                {
                    IReadOnlyList<Finding> visibleFindings =
                        baseline.Filter(gitleaksIgnore.Filter(sourceFindings), redactionPercent);
                    if (redactionPercent > 0)
                    {
                        visibleFindings = GitleaksFindingRedactor.Redact(visibleFindings, redactionPercent);
                    }

                    CompatibilityConsoleWriter.WriteVerboseFindings(consoleOptions, visibleFindings);
                }
            };
        }

        List<CheckpointSourceFile>? checkpointFiles = null;
        RemoteScanCheckpoint? openedCheckpoint = null;
        if (!string.IsNullOrWhiteSpace(checkpointPath))
        {
            WarnIfCheckpointEnabled();
            try
            {
                checkpointFiles = RemoteScanManifest.CreateFiles(files);
                string manifestFingerprint = RemoteScanManifest.CreateFingerprint(checkpointFiles);
                string scanFingerprint = CreateRemoteCheckpointScanFingerprint(
                    rules,
                    maxDecodeDepth,
                    maxTargetBytes,
                    ignoreGitleaksAllow);
                openedCheckpoint = RemoteScanCheckpoint.Open(
                    checkpointPath,
                    new RemoteScanCheckpointKey(scanFingerprint, manifestFingerprint),
                    resetCheckpoint);
            }
            catch (Exception exception) when (exception is ArgumentException or IOException or InvalidDataException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"failed to open checkpoint: {exception.Message}");
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }
        }

        using RemoteScanCheckpoint? scanCheckpoint = openedCheckpoint;

        string? baselineDisplayPath = CreateControlFileDisplayPath(root, baselinePath);
        string? configDisplayPath = CreateControlFileDisplayPath(root, ResolveConfigControlPath(configPath, root));
        if (!nativeMode)
        {
            string?[] gitleaksControlPaths = GetGitleaksControlPaths(configPath, root, baselinePath, strictBaseline);
            configDisplayPath = gitleaksControlPaths[0];
            baselineDisplayPath = gitleaksControlPaths[1];
        }

        List<string?> reportDisplayPaths = CreateControlFileDisplayPaths(
            root,
            reportPath,
            reportPaths,
            preserveSourcePath: !nativeMode);
        List<string?> nativeIgnoreDisplayPaths = respectNativeIgnoreFiles
            ? CreateControlFileDisplayPaths(root, reportPath: null, nativeIgnorePaths)
            : [];
        string? cacheDisplayPath = nativeMode ? CreateControlFileDisplayPath(root, cacheDir) : null;
        string?[] controlDisplayPaths = [baselineDisplayPath, configDisplayPath, .. reportDisplayPaths, .. nativeIgnoreDisplayPaths];
        var findings = new List<Finding>();
        int startFileIndex = 0;
        if (scanCheckpoint is not null)
        {
            try
            {
                if (scanCheckpoint.CompletedFileCount > checkpointFiles!.Count)
                {
                    throw new InvalidDataException("Checkpoint low-water mark exceeds the current source manifest.");
                }

                for (; startFileIndex < scanCheckpoint.CompletedFileCount; startFileIndex++)
                {
                    CheckpointSourceFile checkpointFile = checkpointFiles![startFileIndex];
                    SourceFile sourceFile = checkpointFile.SourceFile;
                    if (!scanCheckpoint.TryRestoreFile(
                        startFileIndex,
                        sourceFile.DisplayPath,
                        sourceFile.SymlinkDisplayPath,
                        checkpointFile.Content,
                        out List<Finding>? restoredFindings))
                    {
                        throw new InvalidDataException("Checkpoint ended before its recorded low-water mark.");
                    }

                    IReadOnlyList<Finding> restoredSourceFindings =
                        ApplySourceProvenance(restoredFindings, sourceFile);
                    findings.AddRange(restoredSourceFindings);
                    compatibilityFindingSink?.Invoke(restoredSourceFindings);
                    diagnosticsSession?.RecordScanInput();
                }

                if (startFileIndex != 0)
                {
                    Console.Error.WriteLine($"resuming checkpoint: {startFileIndex} of {checkpointFiles!.Count} files completed");
                }
            }
            catch (InvalidDataException exception)
            {
                Console.Error.WriteLine($"failed to restore checkpoint: {exception.Message}");
                return CompleteRun(GetOperationalExitCode(nativeMode), diagnosticsSession);
            }
        }

        bool hadScanError = IsScanStopped(timeoutTimestamp, cancellationToken);
        if (hadScanError)
        {
            WriteScanStoppedMessage(timeoutTimestamp, cancellationToken);
        }

        int sourceFileCount = checkpointFiles?.Count ?? files.Count;
        if (scanCheckpoint is null)
        {
            if (!hadScanError)
            {
                if (!nativeMode)
                {
                    AddCompatibilityControlFileBytes(
                        files,
                        configDisplayPath,
                        baselineDisplayPath,
                        consoleOptions.Metrics);
                }

                int parallelScanDegree = GetScanDegree(sourceFileCount - startFileIndex, diagnosticsSession);
                bool completed = ScanSourceFiles(
                    files,
                    startFileIndex,
                    file => IsControlFile(file, controlDisplayPaths)
                        || IsControlDirectoryFile(file, cacheDisplayPath)
                        || (respectNativeIgnoreFiles && IsNativeIgnoreFile(file)),
                    rules,
                    picketIgnore,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    maxTargetBytes,
                    nativeMode,
                    timeoutTimestamp,
                    parallelScanDegree,
                    scanCache,
                    diagnosticsSession,
                    findings,
                    nativeMode ? null : consoleOptions.Metrics,
                    compatibilityFindingSink,
                    out bool stopped,
                    out Exception? scanError,
                    cancellationToken);
                if (!completed)
                {
                    if (stopped)
                    {
                        WriteScanStoppedMessage(timeoutTimestamp, cancellationToken);
                    }
                    else if (scanError is not null)
                    {
                        Console.Error.WriteLine(scanError.Message);
                    }

                    hadScanError = true;
                }
            }
        }
        else
        {
            for (int fileIndex = startFileIndex; fileIndex < sourceFileCount; fileIndex++)
            {
                CheckpointSourceFile? checkpointFile = checkpointFiles?[fileIndex];
                SourceFile file = checkpointFile?.SourceFile ?? files[fileIndex];
                if (hadScanError)
                {
                    break;
                }

                if (IsScanStopped(timeoutTimestamp, cancellationToken))
                {
                    WriteScanStoppedMessage(timeoutTimestamp, cancellationToken);
                    hadScanError = true;
                    break;
                }

                if (IsControlFile(file, controlDisplayPaths)
                    || IsControlDirectoryFile(file, cacheDisplayPath)
                    || (respectNativeIgnoreFiles && IsNativeIgnoreFile(file)))
                {
                    try
                    {
                        scanCheckpoint?.AppendCompletedFile(file.DisplayPath, file.SymlinkDisplayPath, checkpointFile!.Content, []);
                    }
                    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                    {
                        Console.Error.WriteLine(exception.Message);
                        hadScanError = true;
                    }

                    continue;
                }

                try
                {
                    if (checkpointFile is null && file.Length > SourceFragmentReader.DefaultBufferSize)
                    {
                        List<Finding> fragmentFindings = ScanSourceFileFragments(
                            file,
                            rules,
                            picketIgnore,
                            ignoreGitleaksAllow,
                            maxDecodeDepth,
                            maxTargetBytes,
                            nativeMode,
                            timeoutTimestamp,
                            scanCache,
                            diagnosticsSession,
                            nativeMode ? null : consoleOptions.Metrics,
                            out bool stopped,
                            cancellationToken);
                        if (stopped)
                        {
                            WriteScanStoppedMessage(timeoutTimestamp, cancellationToken);
                            hadScanError = true;
                            break;
                        }

                        IReadOnlyList<Finding> fragmentSourceFindings = ApplySourceProvenance(fragmentFindings, file);
                        findings.AddRange(fragmentSourceFindings);
                        compatibilityFindingSink?.Invoke(fragmentSourceFindings);
                        continue;
                    }

                    byte[] input = checkpointFile?.Content ?? file.ReadAllBytes();
                    if (picketIgnore.TryIgnoreContentHash(input))
                    {
                        scanCheckpoint?.AppendCompletedFile(file.DisplayPath, file.SymlinkDisplayPath, input, []);
                        continue;
                    }

                    if (ShouldSkipFileContent(input, nativeMode, file.DisplayPath))
                    {
                        IReadOnlyList<Finding> skippedSourceFindings = ApplySourceProvenance(
                            ScanSkippedSourceContent(
                                file,
                                input,
                                rules,
                                ignoreGitleaksAllow,
                                nativeMode,
                                timeoutTimestamp,
                                cancellationToken),
                            file);
                        findings.AddRange(skippedSourceFindings);
                        scanCheckpoint?.AppendCompletedFile(file.DisplayPath, file.SymlinkDisplayPath, input, skippedSourceFindings);
                        continue;
                    }

                    if (!nativeMode)
                    {
                        consoleOptions.Metrics.AddBytes(input.LongLength);
                    }

                    diagnosticsSession?.RecordScanInput();
                    if (scanCache is not null && scanCache.TryRead(input, file.DisplayPath, file.SymlinkDisplayPath, out List<Finding>? cachedFindings))
                    {
                        diagnosticsSession?.RecordCacheHit();
                        IReadOnlyList<Finding> cachedSourceFindings = ApplySourceProvenance(cachedFindings, file);
                        findings.AddRange(cachedSourceFindings);
                        compatibilityFindingSink?.Invoke(cachedSourceFindings);
                        scanCheckpoint?.AppendCompletedFile(file.DisplayPath, file.SymlinkDisplayPath, input, cachedSourceFindings);
                        continue;
                    }

                    if (scanCache is not null)
                    {
                        diagnosticsSession?.RecordCacheMiss();
                    }

                    IReadOnlyList<Finding> scannedFindings = SecretScanner.Scan(new ScanRequest(
                        input,
                        file.DisplayPath,
                        rules,
                        ignoreGitleaksAllow,
                        maxDecodeDepth: maxDecodeDepth,
                        maxTargetBytes: maxTargetBytes,
                        symlinkFile: file.SymlinkDisplayPath,
                        enableCSharpStringConcatenation: nativeMode,
                        useGitleaksMaxTargetSemantics: !nativeMode,
                        isCancellationRequested: () => IsScanStopped(timeoutTimestamp, cancellationToken),
                        cancellationToken: cancellationToken)
                    {
                        Log = nativeMode ? null : s_gitleaksDebugLog,
                        EnableNativeDetectors = nativeMode,
                        EnableNativeDecoding = nativeMode,
                        EnableNativePredicates = nativeMode,
                        EnableRandomnessScoring = nativeMode,
                        PositionKind = nativeMode
                            ? FindingPositionKind.UnicodeCodePointsExclusive
                            : FindingPositionKind.GitleaksUtf8BytesInclusive,
                    });
                    if (IsScanStopped(timeoutTimestamp, cancellationToken))
                    {
                        WriteScanStoppedMessage(timeoutTimestamp, cancellationToken);
                        hadScanError = true;
                        break;
                    }

                    if (scanCache is not null && nativeMode)
                    {
                        scannedFindings = AnnotateFindingsForNativeCache(scannedFindings);
                    }

                    IReadOnlyList<Finding> scannedSourceFindings = ApplySourceProvenance(scannedFindings, file);
                    findings.AddRange(scannedSourceFindings);
                    compatibilityFindingSink?.Invoke(scannedSourceFindings);
                    if (scanCache is not null)
                    {
                        scanCache.Write(input, file.DisplayPath, scannedFindings);
                        diagnosticsSession?.RecordCacheWrite();
                    }

                    scanCheckpoint?.AppendCompletedFile(file.DisplayPath, file.SymlinkDisplayPath, input, scannedSourceFindings);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Console.Error.WriteLine(ex.Message);
                    hadScanError = true;
                }
            }
        }

        if (nativeMode && respectNativeIgnoreFiles && !hadScanError)
        {
            WritePicketIgnoreStaleWarnings(picketIgnore);
        }

        IReadOnlyList<Finding> completedFindings = mergeGitChangeFindings
            ? MergeGitChangeFindings(findings)
            : findings;
        return CompleteFindingsRun(
            completedFindings,
            rules,
            baseline,
            gitleaksIgnore,
            picketIgnore,
            redactionPercent,
            validationResults,
            liveVerification,
            cacheDir,
            reportPath,
            reportPaths,
            reportFormat,
            reportTemplatePath,
            nativeMode,
            timeoutTimestamp,
            diagnosticsSession,
            nativeResultWriter,
            exitCode,
            hadScanError,
            scanCheckpoint is null
                ? null
                : () => CompleteRemoteScanCheckpoint(scanCheckpoint),
            nativeMode ? null : consoleOptions,
            verboseFindingsAlreadyWritten: compatibilityFindingSink is not null);
    }

    private static void AddCompatibilityControlFileBytes(
        IReadOnlyList<SourceFile> files,
        string? configDisplayPath,
        string? baselineDisplayPath,
        CompatibilityScanMetrics metrics)
    {
        string?[] controlDisplayPaths = [configDisplayPath, baselineDisplayPath];
        for (int i = 0; i < files.Count; i++)
        {
            SourceFile file = files[i];
            if (IsControlFile(file, controlDisplayPaths))
            {
                // DetectContext counts the config's or baseline's bytes before it skips the file, with a trace line
                // that has no fields.
                metrics.AddBytes(file.Length);
                s_gitleaksDebugLog?.Trace("skipping file: matches config or baseline path");
            }
        }
    }

    /// <summary>
    /// Returns the file size limit of the directory walk. Gitleaks' walk skips a file larger than
    /// <c>--max-target-megabytes</c> times 1,000,000 bytes (sources/files.go <c>scanTargets</c>); only its per-fragment
    /// check compares whole megabytes.
    /// </summary>
    private static long? GetEnumerationMaxTargetBytes(long? maxTargetBytes, bool nativeMode)
    {
        return !nativeMode && maxTargetBytes == 0 ? null : maxTargetBytes;
    }

    private static bool IsScanStopped(long timeoutTimestamp, CancellationToken cancellationToken)
    {
        return cancellationToken.IsCancellationRequested || IsTimedOut(timeoutTimestamp);
    }

    private static void WriteScanStoppedMessage(long timeoutTimestamp, CancellationToken cancellationToken)
    {
        Console.Error.WriteLine(cancellationToken.IsCancellationRequested && !IsTimedOut(timeoutTimestamp)
            ? "scan canceled"
            : TimeoutErrorMessage);
    }

    static bool TryGetSummaryOnlyReportFormat(string path, [NotNullWhen(true)] out string? format)
    {
        try
        {
            ReportSummary summary = ReportSummaryReader.Read(path);
            if (summary.Format is "picket-json" or "picket-jsonl" or "gitleaks-json")
            {
                format = null;
                return false;
            }

            format = summary.Format;
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            format = null;
            return false;
        }
    }
}

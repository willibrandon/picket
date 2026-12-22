using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using Picket.Store;
using Picket.Verify;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Picket;

internal static partial class Program
{
    private static bool s_checkpointWarningWritten;
    private static bool s_rawScanCacheWarningWritten;

    static bool IsHelp(string arg)
    {
        return arg is "-h" or "--help" or "help";
    }

    static bool ContainsHelp(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--", StringComparison.Ordinal))
            {
                break;
            }

            if (IsHelp(args[i]))
            {
                return true;
            }
        }

        return false;
    }

    static long CreateTimeoutTimestamp(int timeoutSeconds)
    {
        return timeoutSeconds == 0 ? 0 : Stopwatch.GetTimestamp() + timeoutSeconds * Stopwatch.Frequency;
    }

    static bool IsTimedOut(long timeoutTimestamp)
    {
        return timeoutTimestamp != 0 && Stopwatch.GetTimestamp() >= timeoutTimestamp;
    }

    static int CompleteRun(int exitCode, CompatibilityDiagnosticsSession? diagnosticsSession)
    {
        if (diagnosticsSession is null)
        {
            return exitCode;
        }

        return diagnosticsSession.TryComplete(exitCode, Console.Error) ? exitCode : 1;
    }

    static bool LooksBinary(ReadOnlySpan<byte> input, bool allowUtf16Bom = false)
    {
        if (allowUtf16Bom && Utf16BomTranscoder.HasBom(input))
        {
            return false;
        }

        int length = Math.Min(input.Length, BinaryProbeLength);
        for (int i = 0; i < length; i++)
        {
            if (input[i] == 0)
            {
                return true;
            }
        }

        return false;
    }

    static bool ShouldSkipFileContent(ReadOnlySpan<byte> input, bool nativeMode, string? logPath = null)
    {
        if (nativeMode)
        {
            return LooksBinary(input, allowUtf16Bom: true);
        }

        if (input.IsEmpty)
        {
            return true;
        }

        if (!GitleaksFileTypeClassifier.TryGetApplicationMimeType(
            input[..Math.Min(input.Length, Sources.SourceFragmentReader.DefaultBufferSize)],
            out string mimeType))
        {
            return false;
        }

        // sources/file.go logs the MIME value of each file it skips as binary.
        if (logPath is not null)
        {
            s_gitleaksDebugLog?.Debug("skipping binary file", ("mime_type", mimeType), ("path", logPath));
        }

        return true;
    }

    static bool TryParseMegabytes(string value, out long? bytes)
    {
        if (!long.TryParse(value, out long megabytes) || megabytes < 0)
        {
            bytes = null;
            return false;
        }

        bytes = megabytes == 0 ? null : megabytes * 1_000_000;
        return true;
    }

    static bool TryReadMegabytesFlag(string[] args, ref int index, out long? maxTargetBytes)
    {
        return TryReadMegabytesFlag(args, ref index, "--max-target-megabytes", out maxTargetBytes);
    }

    static bool TryReadMegabytesFlag(string[] args, ref int index, string longName, out long? bytes)
    {
        if (TryReadStringFlag(args, ref index, longName, out string? value)
            && TryParseMegabytes(value, out bytes))
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires a non-negative integer value");
        bytes = null;
        return false;
    }

    static bool TryResolveNativeProfile(string[] args, bool defaultNativeProfile, out bool nativeProfile)
    {
        nativeProfile = defaultNativeProfile;
        for (int i = 0; i < args.Length; i++)
        {
            if (!IsProfileFlag(args[i]))
            {
                continue;
            }

            if (!TryReadProfileFlag(args, ref i, out bool parsedNativeProfile))
            {
                return false;
            }

            nativeProfile = parsedNativeProfile;
        }

        return true;
    }

    static bool TryReadProfileFlag(string[] args, ref int index, out bool nativeProfile)
    {
        nativeProfile = false;
        if (!TryReadStringFlag(args, ref index, "--profile", out string? value))
        {
            return false;
        }

        if (value.Equals("picket", StringComparison.OrdinalIgnoreCase))
        {
            nativeProfile = true;
            return true;
        }

        Console.Error.WriteLine($"unsupported profile: {value} (supported profiles: picket; omit --profile for strict Gitleaks compatibility on git, dir, and stdin)");
        return false;
    }

    static bool TryReadStringFlag(string[] args, ref int index, string longName, [NotNullWhen(true)] out string? value)
    {
        string arg = args[index];
        string longNameWithEquals = string.Concat(longName, "=");
        if (arg.StartsWith(longNameWithEquals, StringComparison.Ordinal))
        {
            value = arg[longNameWithEquals.Length..];
            return true;
        }

        if (index + 1 >= args.Length)
        {
            Console.Error.WriteLine($"{arg} requires a value");
            value = null;
            return false;
        }

        value = args[++index];
        return true;
    }

    static bool TryReadStringFlagWithShort(
        string[] args,
        ref int index,
        string shortName,
        string longName,
        [NotNullWhen(true)] out string? value)
    {
        string arg = args[index];
        string shortNameWithEquals = string.Concat(shortName, "=");
        if (arg.StartsWith(shortNameWithEquals, StringComparison.Ordinal))
        {
            value = arg[shortNameWithEquals.Length..];
            return true;
        }

        return TryReadStringFlag(args, ref index, longName, out value);
    }

    static bool TryReadUriFlag(string[] args, ref int index, string longName, [NotNullWhen(true)] out Uri? value)
    {
        value = null;
        if (!TryReadStringFlag(args, ref index, longName, out string? text))
        {
            return false;
        }

        if (Uri.TryCreate(text, UriKind.Absolute, out value))
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires an absolute URI value");
        return false;
    }

    static bool TryReadLiveTlsModeFlag(string[] args, ref int index, out GitHubSecretLiveValidatorTlsMode value)
    {
        if (!TryReadStringFlag(args, ref index, "--live-tls-mode", out string? text))
        {
            value = GitHubSecretLiveValidatorTlsMode.System;
            return false;
        }

        string normalized = text.Trim().ToLowerInvariant();
        if (normalized is "system" or "default")
        {
            value = GitHubSecretLiveValidatorTlsMode.System;
            return true;
        }

        if (normalized is "tls12-plus" or "tls12-or-later")
        {
            value = GitHubSecretLiveValidatorTlsMode.Tls12OrLater;
            return true;
        }

        Console.Error.WriteLine($"unsupported live TLS mode: {text}");
        value = GitHubSecretLiveValidatorTlsMode.System;
        return false;
    }

    static bool TryReadIntFlag(string[] args, ref int index, string longName, out int value)
    {
        if (TryReadStringFlag(args, ref index, longName, out string? text) && int.TryParse(text, out value))
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires an integer value");
        value = 0;
        return false;
    }

    static bool TryReadNonNegativeIntFlag(string[] args, ref int index, string longName, out int value)
    {
        if (!TryReadIntFlag(args, ref index, longName, out value))
        {
            return false;
        }

        if (value >= 0)
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires a non-negative integer value");
        value = 0;
        return false;
    }

    /// <summary>
    /// Reads a scan limit: native commands require a non-negative integer, while Gitleaks-compatible commands accept
    /// any Go integer, as pflag does.
    /// </summary>
    /// <remarks>
    /// Gitleaks treats a negative decode depth or timeout like zero, and skips every archive, with a warning, for a
    /// negative archive depth (detect/detect.go, cmd/root.go, sources/file.go).
    /// </remarks>
    static bool TryReadScanLimitFlag(
        string[] args,
        ref int index,
        string longName,
        bool nativeMode,
        out int value,
        bool keepNegative = false)
    {
        if (nativeMode)
        {
            return TryReadNonNegativeIntFlag(args, ref index, longName, out value);
        }

        if (TryReadStringFlag(args, ref index, longName, out string? text) && GoIntegerParser.TryParseInt64(text, out long parsed))
        {
            value = (int)Math.Clamp(parsed, keepNegative ? int.MinValue : 0, int.MaxValue);
            return true;
        }

        Console.Error.WriteLine($"{longName} requires an integer value");
        value = 0;
        return false;
    }

    /// <summary>
    /// Reads <c>--max-target-megabytes</c>; Gitleaks-compatible commands accept any Go integer and apply no limit
    /// unless it is positive (detect/detect.go, sources/files.go).
    /// </summary>
    static bool TryReadMaxTargetMegabytesFlag(string[] args, ref int index, bool nativeMode, out long? maxTargetBytes)
    {
        if (nativeMode)
        {
            return TryReadMegabytesFlag(args, ref index, out maxTargetBytes);
        }

        if (TryReadStringFlag(args, ref index, "--max-target-megabytes", out string? text)
            && GoIntegerParser.TryParseInt64(text, out long megabytes))
        {
            maxTargetBytes = megabytes <= 0
                ? null
                : megabytes > long.MaxValue / 1_000_000 ? long.MaxValue : megabytes * 1_000_000;
            return true;
        }

        Console.Error.WriteLine("--max-target-megabytes requires an integer value");
        maxTargetBytes = null;
        return false;
    }

    static bool TryReadPositiveIntFlag(string[] args, ref int index, string longName, out int value)
    {
        if (!TryReadIntFlag(args, ref index, longName, out value))
        {
            return false;
        }

        if (value > 0)
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires a positive integer value");
        value = 0;
        return false;
    }

    static bool TryReadNonNegativeMillisecondsFlag(string[] args, ref int index, string longName, out TimeSpan value)
    {
        if (TryReadNonNegativeIntFlag(args, ref index, longName, out int milliseconds))
        {
            value = TimeSpan.FromMilliseconds(milliseconds);
            return true;
        }

        value = TimeSpan.Zero;
        return false;
    }

    /// <summary>
    /// Reads <c>--enable-rule</c>. Native commands split a value on commas and trim each ID; strict commands read the one
    /// ID per token that <see cref="GitleaksCommandLine" /> wrote after reading the value as CSV, as pflag does.
    /// </summary>
    static bool TryReadRuleIdFlag(string[] args, ref int index, List<string> enabledRuleIds, bool splitValues = true)
    {
        if (!TryReadStringFlag(args, ref index, "--enable-rule", out string? value))
        {
            return false;
        }

        if (!splitValues)
        {
            enabledRuleIds.Add(value);
            return true;
        }

        foreach (string ruleId in value.Split(','))
        {
            string trimmedRuleId = ruleId.Trim();
            if (trimmedRuleId.Length != 0)
            {
                enabledRuleIds.Add(trimmedRuleId);
            }
        }

        return true;
    }

    static bool TryReadRulePackFlag(string[] args, ref int index, List<string> additionalRulePacks)
    {
        if (!TryReadStringFlag(args, ref index, "--rule-pack", out string? value))
        {
            return false;
        }

        foreach (string rulePack in value.Split(','))
        {
            string normalizedRulePack = rulePack.Trim().ToLowerInvariant();
            if (normalizedRulePack.Length == 0)
            {
                continue;
            }

            if (normalizedRulePack is not PicketRulePackNames.Strict and not PicketRulePackNames.Experimental)
            {
                Console.Error.WriteLine($"unsupported additional rule pack: {normalizedRulePack}");
                return false;
            }

            if (!additionalRulePacks.Contains(normalizedRulePack, StringComparer.Ordinal))
            {
                additionalRulePacks.Add(normalizedRulePack);
            }
        }

        if (additionalRulePacks.Count != 0)
        {
            return true;
        }

        Console.Error.WriteLine("--rule-pack requires picket-strict or picket-experimental");
        return false;
    }

    static bool TryReadValidationResultsFlag(string[] args, ref int index, HashSet<string> validationResults)
    {
        if (!TryReadStringFlag(args, ref index, "--results", out string? value))
        {
            return false;
        }

        foreach (string result in value.Split(','))
        {
            string normalizedResult = result.Trim();
            if (normalizedResult.Length == 0)
            {
                continue;
            }

            if (!IsSupportedValidationResult(normalizedResult))
            {
                Console.Error.WriteLine($"unsupported verification result: {normalizedResult}");
                return false;
            }

            validationResults.Add(normalizedResult);
        }

        if (validationResults.Count != 0)
        {
            return true;
        }

        Console.Error.WriteLine("--results requires at least one verification result");
        return false;
    }

    static bool TryReadCacheOptions(
        string[] args,
        bool allowPruneOptions,
        out string? cacheDir,
        out string? configPath,
        out List<string> additionalRulePacks,
        out string source,
        out int maxDecodeDepth,
        out long? maxTargetBytes,
        out bool ignoreGitleaksAllow,
        out ScanCacheStorageMode cacheStorageMode,
        out bool pruneOtherKeys,
        out int? olderThanDays)
    {
        cacheDir = null;
        configPath = null;
        additionalRulePacks = [];
        source = ".";
        maxDecodeDepth = 5;
        maxTargetBytes = null;
        ignoreGitleaksAllow = false;
        cacheStorageMode = ScanCacheStorageMode.SecretHashOnly;
        pruneOtherKeys = false;
        olderThanDays = null;
        bool sourceRead = false;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (IsCacheDirFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--cache-dir", out cacheDir))
                {
                    return false;
                }

                continue;
            }

            if (IsConfigFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--config", out configPath))
                {
                    return false;
                }

                continue;
            }

            if (IsRulePackFlag(arg))
            {
                if (!TryReadRulePackFlag(args, ref i, additionalRulePacks))
                {
                    return false;
                }

                continue;
            }

            if (IsSourceFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--source", out string? sourceValue))
                {
                    return false;
                }

                source = sourceValue.Length == 0 ? "." : sourceValue;
                sourceRead = true;
                continue;
            }

            if (IsMaxDecodeDepthFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--max-decode-depth", out maxDecodeDepth))
                {
                    return false;
                }

                continue;
            }

            if (IsMaxTargetMegabytesFlag(arg))
            {
                if (!TryReadMegabytesFlag(args, ref i, out maxTargetBytes))
                {
                    return false;
                }

                continue;
            }

            if (IsIgnoreGitleaksAllowFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--ignore-gitleaks-allow", out ignoreGitleaksAllow))
                {
                    return false;
                }

                continue;
            }

            if (IsCacheModeFlag(arg))
            {
                if (!TryReadScanCacheStorageMode(args, ref i, out cacheStorageMode))
                {
                    return false;
                }

                continue;
            }

            if (allowPruneOptions && IsOtherKeysFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--other-keys", out pruneOtherKeys))
                {
                    return false;
                }

                continue;
            }

            if (allowPruneOptions && IsOlderThanDaysFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--older-than-days", out int value))
                {
                    return false;
                }

                olderThanDays = value;
                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"unknown flag: {arg}");
                return false;
            }

            if (sourceRead)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return false;
            }

            source = arg.Length == 0 ? "." : arg;
            sourceRead = true;
        }

        return true;
    }

    static bool TryReadCacheTransferOptions(
        string[] args,
        string archiveFlag,
        out string? cacheDir,
        out string? configPath,
        out List<string> additionalRulePacks,
        out string source,
        out int maxDecodeDepth,
        out long? maxTargetBytes,
        out bool ignoreGitleaksAllow,
        out ScanCacheStorageMode cacheStorageMode,
        out string? archivePath)
    {
        cacheDir = null;
        configPath = null;
        additionalRulePacks = [];
        source = ".";
        maxDecodeDepth = 5;
        maxTargetBytes = null;
        ignoreGitleaksAllow = false;
        cacheStorageMode = ScanCacheStorageMode.SecretHashOnly;
        archivePath = null;
        bool sourceRead = false;
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (IsCacheDirFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--cache-dir", out cacheDir))
                {
                    return false;
                }

                continue;
            }

            if (IsConfigFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--config", out configPath))
                {
                    return false;
                }

                continue;
            }

            if (IsRulePackFlag(arg))
            {
                if (!TryReadRulePackFlag(args, ref i, additionalRulePacks))
                {
                    return false;
                }

                continue;
            }

            if (IsSourceFlag(arg))
            {
                if (!TryReadStringFlag(args, ref i, "--source", out string? sourceValue))
                {
                    return false;
                }

                source = sourceValue.Length == 0 ? "." : sourceValue;
                sourceRead = true;
                continue;
            }

            if (IsMaxDecodeDepthFlag(arg))
            {
                if (!TryReadNonNegativeIntFlag(args, ref i, "--max-decode-depth", out maxDecodeDepth))
                {
                    return false;
                }

                continue;
            }

            if (IsMaxTargetMegabytesFlag(arg))
            {
                if (!TryReadMegabytesFlag(args, ref i, out maxTargetBytes))
                {
                    return false;
                }

                continue;
            }

            if (IsIgnoreGitleaksAllowFlag(arg))
            {
                if (!TryReadBooleanFlag(arg, "--ignore-gitleaks-allow", out ignoreGitleaksAllow))
                {
                    return false;
                }

                continue;
            }

            if (IsCacheModeFlag(arg))
            {
                if (!TryReadScanCacheStorageMode(args, ref i, out cacheStorageMode))
                {
                    return false;
                }

                continue;
            }

            if (IsCacheArchiveFlag(arg, archiveFlag))
            {
                if (!TryReadStringFlag(args, ref i, archiveFlag, out archivePath))
                {
                    return false;
                }

                continue;
            }

            if (arg.StartsWith('-'))
            {
                Console.Error.WriteLine($"unknown flag: {arg}");
                return false;
            }

            if (sourceRead)
            {
                Console.Error.WriteLine($"unexpected argument: {arg}");
                return false;
            }

            source = arg.Length == 0 ? "." : arg;
            sourceRead = true;
        }

        return true;
    }

    static bool IsSupportedValidationResult(string value)
    {
        return value is "unknown"
            or "structurally-valid"
            or "test-credential"
            or "invalid"
            or "active"
            or "inactive"
            or "skipped"
            or "error";
    }

    static List<Finding> FilterValidationResults(IReadOnlyList<Finding> findings, HashSet<string> validationResults)
    {
        var filtered = new List<Finding>(findings.Count);
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            string validationState = finding.ValidationState.Length == 0 ? "unknown" : finding.ValidationState;
            if (validationResults.Contains(validationState))
            {
                filtered.Add(finding);
            }
        }

        return filtered;
    }

    static bool IsBaselinePathFlag(string arg)
    {
        return arg is "-b" or "--baseline-path"
            || arg.StartsWith("--baseline-path=", StringComparison.Ordinal);
    }

    static bool IsBaselineModeFlag(string arg)
    {
        return arg.Equals("--baseline-mode", StringComparison.Ordinal)
            || arg.StartsWith("--baseline-mode=", StringComparison.Ordinal);
    }

    static bool TryReadBaselineComparisonMode(
        string[] args,
        ref int index,
        out GitleaksBaselineComparisonMode comparisonMode)
    {
        if (!TryReadStringFlag(args, ref index, "--baseline-mode", out string? value))
        {
            comparisonMode = GitleaksBaselineComparisonMode.Exact;
            return false;
        }

        comparisonMode = value switch
        {
            "exact" => GitleaksBaselineComparisonMode.Exact,
            "portable" => GitleaksBaselineComparisonMode.PortableLineEndings,
            _ => (GitleaksBaselineComparisonMode)(-1),
        };
        if (comparisonMode >= GitleaksBaselineComparisonMode.Exact
            && comparisonMode <= GitleaksBaselineComparisonMode.PortableLineEndings)
        {
            return true;
        }

        Console.Error.WriteLine("baseline mode must be 'exact' or 'portable'");
        return false;
    }

    static bool IsConfigFlag(string arg)
    {
        return arg is "-c" or "--config"
            || arg.StartsWith("--config=", StringComparison.Ordinal);
    }

    static bool IsCacheDirFlag(string arg)
    {
        return arg.Equals("--cache-dir", StringComparison.Ordinal)
            || arg.StartsWith("--cache-dir=", StringComparison.Ordinal);
    }

    static bool IsCacheModeFlag(string arg)
    {
        return arg.Equals("--cache-mode", StringComparison.Ordinal)
            || arg.StartsWith("--cache-mode=", StringComparison.Ordinal);
    }

    static bool IsCheckpointPathFlag(string arg)
    {
        return arg.Equals("--checkpoint", StringComparison.Ordinal)
            || arg.StartsWith("--checkpoint=", StringComparison.Ordinal);
    }

    static bool IsCheckpointResetFlag(string arg)
    {
        return arg.Equals("--checkpoint-reset", StringComparison.Ordinal)
            || arg.StartsWith("--checkpoint-reset=", StringComparison.Ordinal);
    }

    static bool IsOtherKeysFlag(string arg)
    {
        return arg.Equals("--other-keys", StringComparison.Ordinal)
            || arg.StartsWith("--other-keys=", StringComparison.Ordinal);
    }

    static bool IsOlderThanDaysFlag(string arg)
    {
        return arg.Equals("--older-than-days", StringComparison.Ordinal)
            || arg.StartsWith("--older-than-days=", StringComparison.Ordinal);
    }

    static bool IsCacheArchiveFlag(string arg, string longName)
    {
        return arg.Equals(longName, StringComparison.Ordinal)
            || arg.StartsWith(string.Concat(longName, "="), StringComparison.Ordinal);
    }

    static bool IsRulesTestPathFlag(string arg)
    {
        return arg.Equals("--path", StringComparison.Ordinal)
            || arg.StartsWith("--path=", StringComparison.Ordinal);
    }

    static bool IsGitleaksIgnorePathFlag(string arg)
    {
        return arg is "-i" or "--gitleaks-ignore-path"
            || arg.StartsWith("--gitleaks-ignore-path=", StringComparison.Ordinal);
    }

    static bool IsIgnoreGitleaksAllowFlag(string arg)
    {
        return arg.Equals("--ignore-gitleaks-allow", StringComparison.Ordinal)
            || arg.StartsWith("--ignore-gitleaks-allow=", StringComparison.Ordinal);
    }

    static bool IsMaxTargetMegabytesFlag(string arg)
    {
        return arg.Equals("--max-target-megabytes", StringComparison.Ordinal)
            || arg.StartsWith("--max-target-megabytes=", StringComparison.Ordinal);
    }

    static bool IsReportFormatFlag(string arg)
    {
        return arg is "-f" or "--report-format"
            || arg.StartsWith("--report-format=", StringComparison.Ordinal);
    }

    static bool IsReportTemplateFlag(string arg)
    {
        return arg.Equals("--report-template", StringComparison.Ordinal)
            || arg.StartsWith("--report-template=", StringComparison.Ordinal);
    }

    static bool IsEnableRuleFlag(string arg)
    {
        return arg.Equals("--enable-rule", StringComparison.Ordinal)
            || arg.StartsWith("--enable-rule=", StringComparison.Ordinal);
    }

    static bool IsRulePackFlag(string arg)
    {
        return arg.Equals("--rule-pack", StringComparison.Ordinal)
            || arg.StartsWith("--rule-pack=", StringComparison.Ordinal);
    }

    static bool IsLogLevelFlag(string arg)
    {
        return arg is "-l" or "--log-level"
            || arg.StartsWith("-l=", StringComparison.Ordinal)
            || arg.StartsWith("--log-level=", StringComparison.Ordinal);
    }

    static bool IsHookContextFlag(string arg)
    {
        return arg.Equals("--hook-context", StringComparison.Ordinal)
            || arg.StartsWith("--hook-context=", StringComparison.Ordinal);
    }

    static bool IsVerboseFlag(string arg)
    {
        return arg is "-v" or "--verbose"
            || arg.StartsWith("-v=", StringComparison.Ordinal)
            || arg.StartsWith("--verbose=", StringComparison.Ordinal);
    }

    static bool IsNoColorFlag(string arg)
    {
        return arg.Equals("--no-color", StringComparison.Ordinal)
            || arg.StartsWith("--no-color=", StringComparison.Ordinal);
    }

    static bool IsNoBannerFlag(string arg)
    {
        return arg.Equals("--no-banner", StringComparison.Ordinal)
            || arg.StartsWith("--no-banner=", StringComparison.Ordinal);
    }

    static bool IsMaxDecodeDepthFlag(string arg)
    {
        return arg.Equals("--max-decode-depth", StringComparison.Ordinal)
            || arg.StartsWith("--max-decode-depth=", StringComparison.Ordinal);
    }

    static bool IsMaxArchiveDepthFlag(string arg)
    {
        return arg.Equals("--max-archive-depth", StringComparison.Ordinal)
            || arg.StartsWith("--max-archive-depth=", StringComparison.Ordinal);
    }

    static bool IsMaxArchiveEntriesFlag(string arg)
    {
        return arg.Equals("--max-archive-entries", StringComparison.Ordinal)
            || arg.StartsWith("--max-archive-entries=", StringComparison.Ordinal);
    }

    static bool IsMaxArchiveMegabytesFlag(string arg)
    {
        return arg.Equals("--max-archive-megabytes", StringComparison.Ordinal)
            || arg.StartsWith("--max-archive-megabytes=", StringComparison.Ordinal);
    }

    static bool IsMaxArchiveRatioFlag(string arg)
    {
        return arg.Equals("--max-archive-ratio", StringComparison.Ordinal)
            || arg.StartsWith("--max-archive-ratio=", StringComparison.Ordinal);
    }

    static bool IsTimeoutFlag(string arg)
    {
        return arg.Equals("--timeout", StringComparison.Ordinal)
            || arg.StartsWith("--timeout=", StringComparison.Ordinal);
    }

    static bool IsDiagnosticsFlag(string arg)
    {
        return arg.Equals("--diagnostics", StringComparison.Ordinal)
            || arg.StartsWith("--diagnostics=", StringComparison.Ordinal);
    }

    static bool IsDiagnosticsDirFlag(string arg)
    {
        return arg.Equals("--diagnostics-dir", StringComparison.Ordinal)
            || arg.StartsWith("--diagnostics-dir=", StringComparison.Ordinal);
    }

    static bool IsOfflineVerificationFlag(string arg)
    {
        return arg.Equals("--offline", StringComparison.Ordinal)
            || arg.StartsWith("--offline=", StringComparison.Ordinal);
    }

    static bool IsLiveVerificationFlag(string arg)
    {
        return arg.Equals("--live", StringComparison.Ordinal)
            || arg.StartsWith("--live=", StringComparison.Ordinal);
    }

    static bool IsVerifyFlag(string arg)
    {
        return arg.Equals("--verify", StringComparison.Ordinal)
            || arg.StartsWith("--verify=", StringComparison.Ordinal);
    }

    static bool IsGitHubApiEndpointFlag(string arg)
    {
        return arg.Equals("--github-api-endpoint", StringComparison.Ordinal)
            || arg.StartsWith("--github-api-endpoint=", StringComparison.Ordinal);
    }

    static bool IsGitHubApiProxyFlag(string arg)
    {
        return arg.Equals("--github-api-proxy", StringComparison.Ordinal)
            || arg.StartsWith("--github-api-proxy=", StringComparison.Ordinal);
    }

    static bool IsLiveTlsModeFlag(string arg)
    {
        return arg.Equals("--live-tls-mode", StringComparison.Ordinal)
            || arg.StartsWith("--live-tls-mode=", StringComparison.Ordinal);
    }

    static bool IsLiveRateLimitMillisecondsFlag(string arg)
    {
        return arg.Equals("--live-rate-limit-ms", StringComparison.Ordinal)
            || arg.StartsWith("--live-rate-limit-ms=", StringComparison.Ordinal);
    }

    static bool IsLiveProviderRateLimitMillisecondsFlag(string arg)
    {
        return arg.Equals("--live-provider-rate-limit-ms", StringComparison.Ordinal)
            || arg.StartsWith("--live-provider-rate-limit-ms=", StringComparison.Ordinal);
    }

    static bool IsLiveMaxRequestsFlag(string arg)
    {
        return arg.Equals("--live-max-requests", StringComparison.Ordinal)
            || arg.StartsWith("--live-max-requests=", StringComparison.Ordinal);
    }

    static bool IsLiveMaxRequestsPerProviderFlag(string arg)
    {
        return arg.Equals("--live-max-requests-per-provider", StringComparison.Ordinal)
            || arg.StartsWith("--live-max-requests-per-provider=", StringComparison.Ordinal);
    }

    static bool IsAllowNonPublicProviderEndpointsFlag(string arg)
    {
        return arg.Equals("--allow-non-public-endpoints", StringComparison.Ordinal)
            || arg.StartsWith("--allow-non-public-endpoints=", StringComparison.Ordinal);
    }

    static bool IsValidationResultsFlag(string arg)
    {
        return arg.Equals("--results", StringComparison.Ordinal)
            || arg.StartsWith("--results=", StringComparison.Ordinal);
    }

    static bool IsOnlyVerifiedFlag(string arg)
    {
        return arg.Equals("--only-verified", StringComparison.Ordinal)
            || arg.StartsWith("--only-verified=", StringComparison.Ordinal);
    }

    static bool IsPrintConfigFlag(string arg)
    {
        return arg.Equals("--print-config", StringComparison.Ordinal)
            || arg.StartsWith("--print-config=", StringComparison.Ordinal);
    }

    static bool IsSourceFlag(string arg)
    {
        return arg is "-s" or "--source"
            || arg.StartsWith("--source=", StringComparison.Ordinal);
    }

    static bool IsProfileFlag(string arg)
    {
        return arg.Equals("--profile", StringComparison.Ordinal)
            || arg.StartsWith("--profile=", StringComparison.Ordinal);
    }

    static bool IsHooksRepoFlag(string arg)
    {
        return arg.Equals("--repo", StringComparison.Ordinal)
            || arg.StartsWith("--repo=", StringComparison.Ordinal);
    }

    static bool IsHookCommandFlag(string arg)
    {
        return arg.Equals("--command", StringComparison.Ordinal)
            || arg.StartsWith("--command=", StringComparison.Ordinal);
    }

    static bool IsForceFlag(string arg)
    {
        return arg.Equals("--force", StringComparison.Ordinal)
            || arg.StartsWith("--force=", StringComparison.Ordinal);
    }

    static bool IsNativeIgnorePathFlag(string arg)
    {
        return arg.Equals("--ignore-path", StringComparison.Ordinal)
            || arg.StartsWith("--ignore-path=", StringComparison.Ordinal);
    }

    static bool IsNoIgnoreFlag(string arg)
    {
        return arg.Equals("--no-ignore", StringComparison.Ordinal)
            || arg.StartsWith("--no-ignore=", StringComparison.Ordinal);
    }

    static bool IsOpenFlag(string arg)
    {
        return arg.Equals("--open", StringComparison.Ordinal)
            || arg.StartsWith("--open=", StringComparison.Ordinal);
    }

    static bool IsNoGitFlag(string arg)
    {
        return arg.Equals("--no-git", StringComparison.Ordinal)
            || arg.StartsWith("--no-git=", StringComparison.Ordinal);
    }

    static bool IsPipeFlag(string arg)
    {
        return arg.Equals("--pipe", StringComparison.Ordinal)
            || arg.StartsWith("--pipe=", StringComparison.Ordinal);
    }

    static bool IsFollowSymlinksFlag(string arg)
    {
        return arg.Equals("--follow-symlinks", StringComparison.Ordinal)
            || arg.StartsWith("--follow-symlinks=", StringComparison.Ordinal);
    }

    static bool IsLogOptionsFlag(string arg)
    {
        return arg.Equals("--log-opts", StringComparison.Ordinal)
            || arg.StartsWith("--log-opts=", StringComparison.Ordinal);
    }

    static bool IsPlatformFlag(string arg)
    {
        return arg.Equals("--platform", StringComparison.Ordinal)
            || arg.StartsWith("--platform=", StringComparison.Ordinal);
    }

    static bool IsPreCommitFlag(string arg)
    {
        return arg.Equals("--pre-commit", StringComparison.Ordinal)
            || arg.StartsWith("--pre-commit=", StringComparison.Ordinal);
    }

    static bool IsStagedFlag(string arg)
    {
        return arg.Equals("--staged", StringComparison.Ordinal)
            || arg.StartsWith("--staged=", StringComparison.Ordinal);
    }

    static bool TryReadBooleanFlag(string arg, string longName, out bool value)
    {
        if (arg.Equals(longName, StringComparison.Ordinal))
        {
            value = true;
            return true;
        }

        string longNameWithEquals = string.Concat(longName, "=");
        string text = arg[longNameWithEquals.Length..];
        if (bool.TryParse(text, out value))
        {
            return true;
        }

        Console.Error.WriteLine($"{longName} requires a boolean value");
        return false;
    }

    static bool TryReadBooleanFlagWithShort(string arg, string shortName, string longName, out bool value)
    {
        if (arg.Equals(shortName, StringComparison.Ordinal))
        {
            value = true;
            return true;
        }

        string shortNameWithEquals = string.Concat(shortName, "=");
        if (arg.StartsWith(shortNameWithEquals, StringComparison.Ordinal))
        {
            string text = arg[shortNameWithEquals.Length..];
            if (bool.TryParse(text, out value))
            {
                return true;
            }

            Console.Error.WriteLine($"{shortName} requires a boolean value");
            return false;
        }

        return TryReadBooleanFlag(arg, longName, out value);
    }

    static bool TryHandleCommonCompatibilityFlag(
        string[] args,
        ref int index,
        out bool handled,
        CompatibilityConsoleOptions? consoleOptions = null)
    {
        string arg = args[index];
        handled = true;
        if (IsLogLevelFlag(arg))
        {
            if (!TryReadStringFlagWithShort(args, ref index, "-l", "--log-level", out string? value))
            {
                return false;
            }

            consoleOptions?.LogLevel = ParseCompatibilityLogLevel(value);

            return true;
        }

        if (IsVerboseFlag(arg))
        {
            if (!TryReadBooleanFlagWithShort(arg, "-v", "--verbose", out bool value))
            {
                return false;
            }

            consoleOptions?.Verbose = value;

            return true;
        }

        if (IsNoColorFlag(arg))
        {
            if (!TryReadBooleanFlag(arg, "--no-color", out bool value))
            {
                return false;
            }

            consoleOptions?.NoColor = value;

            return true;
        }

        if (IsNoBannerFlag(arg))
        {
            if (!TryReadBooleanFlag(arg, "--no-banner", out bool value))
            {
                return false;
            }

            consoleOptions?.NoBanner = value;

            return true;
        }

        handled = false;
        return true;
    }

    private static CompatibilityLogLevel ParseCompatibilityLogLevel(string value)
    {
        if (value.Equals("trace", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Trace;
        }

        if (value.Equals("debug", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Debug;
        }

        if (value.Equals("info", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Info;
        }

        if (value.Equals("warn", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Warn;
        }

        if (value.Equals("err", StringComparison.OrdinalIgnoreCase)
            || value.Equals("error", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Error;
        }

        if (value.Equals("fatal", StringComparison.OrdinalIgnoreCase))
        {
            return CompatibilityLogLevel.Fatal;
        }

        CompatibilityConsoleWriter.WriteUnknownLogLevel(value);
        return CompatibilityLogLevel.Info;
    }

    static bool IsRedactFlag(string arg)
    {
        return arg.Equals("--redact", StringComparison.Ordinal)
            || arg.StartsWith("--redact=", StringComparison.Ordinal);
    }

    static bool TryReadRedactionPercent(string[] args, ref int index, bool allowSeparateValue, out int redactionPercent)
    {
        string arg = args[index];
        string value;
        if (arg.Equals("--redact", StringComparison.Ordinal))
        {
            // Gitleaks declares --redact with NoOptDefVal = "100", so strict compatibility
            // commands treat a following token as a positional argument. Picket-native
            // commands follow the advertised "--redact <n>" form when the next token is an integer
            // that does not name an existing file or directory, so "--redact 2024" still scans a
            // directory named 2024, with the default full redaction.
            if (!allowSeparateValue
                || index + 1 >= args.Length
                || !IsIntegerToken(args[index + 1])
                || File.Exists(args[index + 1])
                || Directory.Exists(args[index + 1]))
            {
                redactionPercent = 100;
                return true;
            }

            value = args[++index];
        }
        else
        {
            value = arg["--redact=".Length..];
        }

        // Gitleaks reads --redact as an unsigned Go integer and redacts everything above 100 percent
        // (report/finding.go Redact).
        if (!allowSeparateValue && GoIntegerParser.TryParseUInt64(value, out ulong gitleaksPercent))
        {
            redactionPercent = (int)Math.Min(gitleaksPercent, 100);
            return true;
        }

        if (allowSeparateValue && TryParseRedactionPercent(value, out redactionPercent))
        {
            return true;
        }

        redactionPercent = 0;
        Console.Error.WriteLine("--redact requires an integer value from 0 through 100");
        return false;
    }

    static bool IsIntegerToken(string value)
    {
        ReadOnlySpan<char> digits = value.StartsWith('-') || value.StartsWith('+') ? value.AsSpan(1) : value;
        if (digits.IsEmpty)
        {
            return false;
        }

        foreach (char character in digits)
        {
            if (!char.IsAsciiDigit(character))
            {
                return false;
            }
        }

        return true;
    }

    static bool TryParseRedactionPercent(string value, out int redactionPercent)
    {
        if (!int.TryParse(value, out redactionPercent) || !IsValidRedactionPercent(redactionPercent))
        {
            redactionPercent = 0;
            return false;
        }

        return true;
    }

    static bool IsValidRedactionPercent(int redactionPercent)
    {
        return redactionPercent is >= 0 and <= 100;
    }

    static bool TryReadScanCacheStorageMode(string[] args, ref int index, out ScanCacheStorageMode mode)
    {
        if (!TryReadStringFlag(args, ref index, "--cache-mode", out string? value))
        {
            mode = ScanCacheStorageMode.SecretHashOnly;
            return false;
        }

        if (TryParseScanCacheStorageMode(value, out mode))
        {
            return true;
        }

        Console.Error.WriteLine("unsupported cache mode: {0}", value);
        return false;
    }

    static bool TryParseScanCacheStorageMode(string value, out ScanCacheStorageMode mode)
    {
        string normalized = value.Trim().ToLowerInvariant();
        if (normalized.Equals("raw", StringComparison.Ordinal))
        {
            mode = ScanCacheStorageMode.Raw;
            return true;
        }

        if (normalized.Equals("default", StringComparison.Ordinal))
        {
            mode = ScanCacheStorageMode.SecretHashOnly;
            return true;
        }

        if (normalized is "secret-hash-only" or "hash-only")
        {
            mode = ScanCacheStorageMode.SecretHashOnly;
            return true;
        }

        mode = ScanCacheStorageMode.SecretHashOnly;
        return false;
    }

    static void WarnIfRawScanCacheMode(ScanCacheStorageMode mode)
    {
        if (mode != ScanCacheStorageMode.Raw || s_rawScanCacheWarningWritten)
        {
            return;
        }

        s_rawScanCacheWarningWritten = true;
        Console.Error.WriteLine("warning: raw scan-cache mode stores finding match, secret, and line text; use secret-hash-only for shared or public caches");
    }

    static void WarnIfCheckpointEnabled()
    {
        if (s_checkpointWarningWritten)
        {
            return;
        }

        s_checkpointWarningWritten = true;
        Console.Error.WriteLine("warning: checkpoints temporarily store encrypted finding match, secret, and line text; protect the checkpoint and user profile state paths");
    }

    static bool TryValidatePlatform(string? platform)
    {
        if (TryNormalizeScmPlatform(platform, out _))
        {
            return true;
        }

        Console.Error.WriteLine($"invalid scm platform value: {platform}");
        return false;
    }

    static bool TryValidateGitleaksPlatform(CompatibilityConsoleOptions consoleOptions, ref string? platform)
    {
        // cmd/scm/scm.go PlatformFromString lowercases with strings.ToLower and does not trim.
        string value = platform ?? string.Empty;
        var lower = new StringBuilder(value.Length);
        foreach (Rune rune in value.EnumerateRunes())
        {
            lower.Append(char.ConvertFromUtf32(GoUnicode.ToLower(rune.Value)));
        }

        string normalized = lower.ToString();
        if (normalized is "" or "unknown" or "none" or "github" or "gitlab" or "azuredevops" or "gitea" or "bitbucket")
        {
            platform = normalized;
            return true;
        }

        CompatibilityConsoleWriter.WriteFatal(consoleOptions, string.Empty, ("error", "invalid scm platform value: " + value));
        return false;
    }

    static string NormalizeScmPlatform(string? platform)
    {
        return TryNormalizeScmPlatform(platform, out string? normalizedPlatform) ? normalizedPlatform : "unknown";
    }

    static bool TryNormalizeScmPlatform(string? platform, [NotNullWhen(true)] out string? normalizedPlatform)
    {
        if (string.IsNullOrWhiteSpace(platform))
        {
            normalizedPlatform = "unknown";
            return true;
        }

        normalizedPlatform = platform.Trim().ToLowerInvariant();
        if (normalizedPlatform is "unknown" or "none" or "github" or "gitlab" or "azuredevops" or "gitea" or "bitbucket")
        {
            return true;
        }

        normalizedPlatform = null;
        return false;
    }

    static string GetScmPlatformFromRemoteUrl(string remoteUrl)
    {
        if (!Uri.TryCreate(remoteUrl, UriKind.Absolute, out Uri? uri))
        {
            return "unknown";
        }

        return uri.Host.ToLowerInvariant() switch
        {
            "github.com" => "github",
            "gitlab.com" => "gitlab",
            "dev.azure.com" => "azuredevops",
            "visualstudio.com" => "azuredevops",
            "gitea.com" => "gitea",
            "code.forgejo.org" => "gitea",
            "codeberg.org" => "gitea",
            "bitbucket.org" => "bitbucket",
            _ => "unknown",
        };
    }

    static bool TryLoadRules(
        string? configPath,
        string source,
        IReadOnlyList<string> enabledRuleIds,
        List<string> additionalRulePacks,
        bool nativeConfig,
        [NotNullWhen(true)] out CompiledRuleSet? rules,
        CompatibilityConsoleOptions? consoleOptions = null,
        Action? beforeEnabledRules = null)
    {
        if (!nativeConfig && consoleOptions is not null)
        {
            return TryLoadGitleaksRules(configPath, source, enabledRuleIds, consoleOptions, beforeEnabledRules, out rules);
        }

        try
        {
            RuleSet ruleSet = nativeConfig
                ? PicketConfigLoader.LoadRuleSet(configPath, source, [.. additionalRulePacks])
                : GitleaksConfigLoader.LoadRuleSet(configPath, source);
            ruleSet = FilterEnabledRules(ruleSet, enabledRuleIds);
            rules = CompiledRuleSet.Compile(ruleSet);
            if (nativeConfig)
            {
                rules.ValidateNativePredicates();
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            Console.Error.WriteLine(ex.Message);
            rules = null;
            return false;
        }
    }

    /// <summary>
    /// Loads rules for a strict scan as Gitleaks does, writing its log lines for config warnings and failures and for
    /// <c>--enable-rule</c> (cmd/root.go initConfig, Config, and Detector).
    /// </summary>
    /// <exception cref="GoRuntimeExitException">The config panics in Gitleaks, as a regex that regexp.MustCompile
    /// rejects does.</exception>
    static bool TryLoadGitleaksRules(
        string? configPath,
        string source,
        IReadOnlyList<string> enabledRuleIds,
        CompatibilityConsoleOptions consoleOptions,
        Action? beforeEnabledRules,
        [NotNullWhen(true)] out CompiledRuleSet? rules)
    {
        rules = null;

        // initConfig names the regex engine before it reads the config; Picket reproduces Go's stdlib regexp.
        CompatibilityConsoleWriter.WriteDebug(consoleOptions, "using stdlib regex engine");
        GitleaksStrictConfigResult result;
        try
        {
            result = GitleaksStrictConfigLoader.Load(configPath, source);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            // Every config Gitleaks reads should map to its own result; report anything else on one line, not as a crash.
            CompatibilityConsoleWriter.WriteFatal(consoleOptions, "Failed to load config", ("error", ex.Message));
            return false;
        }

        foreach (GitleaksConfigLogEntry warning in result.Warnings)
        {
            if (warning.Level == GitleaksConfigLogLevel.Debug)
            {
                CompatibilityConsoleWriter.WriteDebug(consoleOptions, warning.Message, [.. warning.Fields]);
            }
            else
            {
                CompatibilityConsoleWriter.WriteWarning(consoleOptions, warning.Message, [.. warning.Fields]);
            }
        }

        if (result.Panic is not null)
        {
            throw GoRuntimeExitException.Panic(result.Panic);
        }

        if (result.StackOverflow)
        {
            // A config nested deeper than the goroutine stack allows ends Gitleaks with Go's fatal stack overflow.
            throw GoRuntimeExitException.Fatal("stack overflow");
        }

        if (result.Fatal is { } fatal)
        {
            CompatibilityConsoleWriter.WriteFatal(consoleOptions, fatal.Message, [.. fatal.Fields]);
            return false;
        }

        RuleSet ruleSet = result.RuleSet!;
        s_gitleaksSarifRules = result.ReportRules;

        // Detector rebuilds the logger without color for --no-color before it logs anything; every line before it,
        // including the config's warnings and failures above, keeps color (cmd/root.go).
        consoleOptions.ApplyNoColorToLog();
        s_gitleaksDebugLog = consoleOptions.DebugLog;

        // Detector loads the .gitleaksignore files and the baseline before it applies --enable-rule.
        beforeEnabledRules?.Invoke();
        if (enabledRuleIds.Count > 0)
        {
            CompatibilityConsoleWriter.WriteInfo(consoleOptions, string.Concat("Overriding enabled rules: ", string.Join(", ", enabledRuleIds)));
            var byId = new HashSet<string>(StringComparer.Ordinal);
            foreach (SecretRule rule in ruleSet.Rules)
            {
                byId.Add(rule.Id);
            }

            var requested = new HashSet<string>(StringComparer.Ordinal);
            foreach (string ruleId in enabledRuleIds)
            {
                if (!byId.Contains(ruleId))
                {
                    CompatibilityConsoleWriter.WriteFatal(consoleOptions, $"Requested rule {ruleId} not found in rules");
                    return false;
                }

                requested.Add(ruleId);
            }

            var selected = new List<SecretRule>(requested.Count);
            foreach (SecretRule rule in ruleSet.Rules)
            {
                if (requested.Contains(rule.Id))
                {
                    selected.Add(rule);
                }
            }

            ruleSet = new RuleSet(selected, ruleSet.Allowlists, ruleSet.RegexesPrevalidated, ruleSet.Prefilter, ruleSet.Filter);
        }

        try
        {
            rules = CompiledRuleSet.Compile(ruleSet);
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException or NotSupportedException or ArgumentException)
        {
            Console.Error.WriteLine(ex.Message);
            return false;
        }
    }

    static bool TryOpenNativeScanCache(
        string cacheDir,
        string? configPath,
        List<string> additionalRulePacks,
        string source,
        int maxDecodeDepth,
        long? maxTargetBytes,
        bool ignoreGitleaksAllow,
        ScanCacheStorageMode cacheStorageMode,
        [NotNullWhen(true)] out PicketScanCache? scanCache)
    {
        scanCache = null;
        if (!TryLoadRules(configPath, source, [], additionalRulePacks, nativeConfig: true, out CompiledRuleSet? rules))
        {
            return false;
        }

        try
        {
            WarnIfRawScanCacheMode(cacheStorageMode);
            scanCache = PicketScanCache.Open(cacheDir, CreateNativeScanCacheKey(rules, maxDecodeDepth, maxTargetBytes, ignoreGitleaksAllow, cacheStorageMode));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Console.Error.WriteLine($"failed to open cache: {ex.Message}");
            return false;
        }
    }

    static ScanCacheKey CreateNativeScanCacheKey(
        CompiledRuleSet rules,
        int maxDecodeDepth,
        long? maxTargetBytes,
        bool ignoreGitleaksAllow,
        ScanCacheStorageMode cacheStorageMode)
    {
        return ScanCacheKey.Create(
            rules.Fingerprint,
            maxDecodeDepth,
            maxTargetBytes,
            ignoreGitleaksAllow,
            CreateNativeScanCacheAddressMode(rules, maxDecodeDepth),
            cacheStorageMode,
            OfflineSecretValidator.ModelVersion);
    }

    static ScanCacheAddressMode CreateNativeScanCacheAddressMode(CompiledRuleSet rules, int maxDecodeDepth)
    {
        ArgumentNullException.ThrowIfNull(rules);
        if (rules.UsesPathSensitiveMatching)
        {
            return ScanCacheAddressMode.Path;
        }

        return maxDecodeDepth > 0 ? ScanCacheAddressMode.FileExtension : ScanCacheAddressMode.Content;
    }
}

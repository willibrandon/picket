using Picket.Rules;
using Scout.Text.Regex;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// Byte-oriented secret scanner.
/// </summary>
public sealed class SecretScanner
{
    /// <summary>
    /// Gets the stable version of matching behavior that participates in cache and checkpoint identities.
    /// </summary>
    public const string MatchingBehaviorVersion = "picket.matching.v11";

    private static readonly List<CompiledAllowlist> s_emptyAllowlists = [];

    /// <summary>
    /// Scans a byte buffer and returns findings in rule evaluation order.
    /// </summary>
    public static IReadOnlyList<Finding> Scan(ScanRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        long? maxTargetBytes = GetEffectiveMaxTargetBytes(request);
        Func<bool>? isCancellationRequested = CreateCancellationPredicate(request);
        if (IsCancellationRequested(isCancellationRequested))
        {
            return [];
        }

        var predicateContext = new NativePredicateEvaluationContext(
            request.FileName,
            request.SymlinkFile);
        if (request.EnableNativePredicates
            && request.RuleSet.NativePrefilter?.Evaluate(predicateContext) == true)
        {
            return [];
        }

        byte[] fileNameBytes = Encoding.UTF8.GetBytes(request.FileName);
        byte[] windowsFileNameBytes = CreateWindowsFileNameBytes(request.FileName);
        if (IsCommitOrPathAllowed(
            request.RuleSet.Allowlists,
            fileNameBytes,
            windowsFileNameBytes,
            request.Commit))
        {
            return [];
        }

        bool isNativeUtf16 = request.PositionKind == FindingPositionKind.UnicodeCodePointsExclusive
            && Utf16BomTranscoder.HasBom(request.Input.Span);
        if (isNativeUtf16
            && IsTooLargeForContentScan(request.Input.Length, maxTargetBytes))
        {
            return [];
        }

        var blobIdentity = new SourceBlobIdentity(request.Input, request.BlobSha256);
        bool canceled = false;
        using Utf16BomBuffer? utf16Input =
            isNativeUtf16
                ? Utf16BomTranscoder.Create(request.Input.Span, isCancellationRequested, out canceled)
                : null;
        if (canceled)
        {
            return [];
        }

        ReadOnlyMemory<byte> scanInput = utf16Input is null ? request.Input : utf16Input.Memory;
        ReadOnlySpan<byte> originalInput = scanInput.Span;
        SourceLineIndex originalLineIndex = SourceLineIndex.Create(
            originalInput,
            request.SourceStartLine,
            request.SourceStartColumn,
            request.PositionKind);
        var findings = new List<Finding>();
        Dictionary<string, List<Finding>>? requiredFindingsByRuleId =
            CreateRequiredFindingsByRuleId(request.RuleSet);

        ScanPass(
            originalInput,
            originalInput,
            originalLineIndex,
            null,
            request.FileName,
            fileNameBytes,
            windowsFileNameBytes,
            request.RuleSet,
            request.IgnoreGitleaksAllow,
            request.Commit,
            maxTargetBytes,
            request.SymlinkFile,
            blobIdentity,
            findings,
            requiredFindingsByRuleId,
            request.EnableNativeDetectors,
            request.EnableNativePredicates,
            request.EnableRandomnessScoring,
            request.EvaluateContentRules,
            predicateContext,
            isCancellationRequested);

        if (request.MaxDecodeDepth == 0
            || !request.EvaluateContentRules
            || IsTooLargeForContentScan(originalInput.Length, maxTargetBytes)
            || IsCancellationRequested(isCancellationRequested))
        {
            return CompleteScan(request, findings, requiredFindingsByRuleId);
        }

        DecodedInput? current = null;
        for (int depth = 0; depth < request.MaxDecodeDepth; depth++)
        {
            bool enableCSharpStringConcatenation = depth == 0
                && request.EnableCSharpStringConcatenation
                && IsCSharpSourceFile(request.FileName);
            DecodedInput? decoded = depth == 0
                ? SecretDecoder.DecodeOriginal(originalInput, enableCSharpStringConcatenation)
                : SecretDecoder.Decode(current!, enableCSharpStringConcatenation);
            if (decoded is null)
            {
                break;
            }

            ScanPass(
                decoded.Bytes,
                originalInput,
                originalLineIndex,
                decoded,
                request.FileName,
                fileNameBytes,
                windowsFileNameBytes,
                request.RuleSet,
                request.IgnoreGitleaksAllow,
                request.Commit,
                maxTargetBytes,
                request.SymlinkFile,
                blobIdentity,
                findings,
                requiredFindingsByRuleId,
                request.EnableNativeDetectors,
                request.EnableNativePredicates,
                request.EnableRandomnessScoring,
                evaluateContentRules: true,
                predicateContext,
                isCancellationRequested);
            if (IsTooLargeForContentScan(decoded.Bytes.Length, maxTargetBytes)
                || IsCancellationRequested(isCancellationRequested))
            {
                break;
            }

            current = decoded;
        }

        return CompleteScan(request, findings, requiredFindingsByRuleId);
    }

    private static List<Finding> CompleteScan(
        ScanRequest request,
        List<Finding> findings,
        Dictionary<string, List<Finding>>? requiredFindingsByRuleId)
    {
        List<Finding> resolvedFindings = ResolveRequiredFindings(
            findings,
            request.RuleSet,
            requiredFindingsByRuleId);
        List<Finding> completedFindings = request.EnableRandomnessScoring
            ? SecretRandomnessFindingProcessor.Apply(resolvedFindings, request.RuleSet)
            : resolvedFindings;
        return request.EnableNativeDetectors
            ? ApplyNativeFindingPrecedence(completedFindings, request.RuleSet)
            : ApplyGitleaksGenericRulePrecedence(completedFindings);
    }

    private static Dictionary<string, List<Finding>>? CreateRequiredFindingsByRuleId(
        CompiledRuleSet ruleSet)
    {
        Dictionary<string, List<Finding>>? requiredFindingsByRuleId = null;
        foreach (CompiledRule compiledRule in ruleSet.CompiledRules)
        {
            foreach (SecretRequiredRule requiredRule in compiledRule.Rule.RequiredRules)
            {
                requiredFindingsByRuleId ??= new Dictionary<string, List<Finding>>(StringComparer.Ordinal);
                requiredFindingsByRuleId.TryAdd(requiredRule.Id, []);
            }
        }

        return requiredFindingsByRuleId;
    }

    /// <summary>
    /// Drops generic-rule findings whose secret is reported on the same line by a non-generic rule.
    /// </summary>
    /// <param name="findings">The findings to filter.</param>
    /// <returns>The retained findings.</returns>
    /// <remarks>
    /// Gitleaks drops a finding from a rule whose ID contains <c>generic</c> when a rule whose ID does not reports a
    /// secret that contains it on the same line and commit (<c>detect/utils.go</c> <c>filter</c>). Strict Gitleaks
    /// compatibility applies exactly that check.
    /// </remarks>
    internal static List<Finding> ApplyGitleaksGenericRulePrecedence(List<Finding> findings)
    {
        if (findings.Count < 2)
        {
            return findings;
        }

        Dictionary<(int StartLine, string Commit), List<Finding>>? specificFindingsByLocation = null;
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            if (SecretRule.IsGitleaksGenericRuleId(finding.RuleID))
            {
                continue;
            }

            specificFindingsByLocation ??= [];
            (int StartLine, string Commit) key = (finding.StartLine, finding.Commit);
            if (!specificFindingsByLocation.TryGetValue(key, out List<Finding>? specificFindings))
            {
                specificFindings = [];
                specificFindingsByLocation.Add(key, specificFindings);
            }

            specificFindings.Add(finding);
        }

        if (specificFindingsByLocation is null)
        {
            return findings;
        }

        List<Finding>? filteredFindings = null;
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            if (SecretRule.IsGitleaksGenericRuleId(finding.RuleID)
                && specificFindingsByLocation.TryGetValue((finding.StartLine, finding.Commit), out List<Finding>? specificFindings)
                && ContainsSpecificSecret(specificFindings, finding))
            {
                if (filteredFindings is null)
                {
                    filteredFindings = new List<Finding>(findings.Count - 1);
                    for (int precedingIndex = 0; precedingIndex < i; precedingIndex++)
                    {
                        filteredFindings.Add(findings[precedingIndex]);
                    }
                }

                continue;
            }

            filteredFindings?.Add(finding);
        }

        return filteredFindings ?? findings;
    }

    /// <summary>
    /// Keeps one finding for each secret, reported by the most specific rule.
    /// </summary>
    /// <param name="findings">The findings to filter.</param>
    /// <param name="ruleSet">The rules that produced the findings.</param>
    /// <returns>The retained findings.</returns>
    /// <remarks>
    /// Native scans compare where each secret starts and ends in the file rather than the line a match starts on, and
    /// take rule precedence from the rule definitions. See <see cref="NativeFindingPrecedence" />.
    /// </remarks>
    internal static List<Finding> ApplyNativeFindingPrecedence(List<Finding> findings, CompiledRuleSet ruleSet)
    {
        return NativeFindingPrecedence.Apply(findings, ruleSet);
    }

    private static bool ContainsSpecificSecret(List<Finding> specificFindings, Finding finding)
    {
        for (int i = 0; i < specificFindings.Count; i++)
        {
            Finding specificFinding = specificFindings[i];
            if (!string.Equals(specificFinding.RuleID, finding.RuleID, StringComparison.Ordinal)
                && specificFinding.Secret.Contains(finding.Secret, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static FindingSecretLocation CreateSecretLocation(
        DecodedInput? decodedInput,
        SourceLineIndex originalLineIndex,
        int secretStart,
        int secretEnd,
        int reportStart,
        int reportEnd)
    {
        int originalStart = secretStart;
        int originalEnd = secretEnd;
        bool isExact = true;
        if (decodedInput is not null
            && !decodedInput.TryMapRange(secretStart, secretEnd, out originalStart, out originalEnd, out isExact))
        {
            originalStart = reportStart;
            originalEnd = reportEnd;
            isExact = false;
        }

        return new FindingSecretLocation(
            originalLineIndex.FromOffset(originalStart),
            originalLineIndex.FromOffset(originalEnd),
            isExact);
    }

    private static SecretRandomnessAssessment? CreateRandomnessAssessment(
        ReadOnlySpan<byte> secret,
        bool enableRandomnessScoring)
    {
        return enableRandomnessScoring && !secret.IsEmpty
            ? SecretRandomnessScorer.Assess(secret)
            : null;
    }

    private static Func<bool>? CreateCancellationPredicate(ScanRequest request)
    {
        if (!request.CancellationToken.CanBeCanceled)
        {
            return request.IsCancellationRequested;
        }

        if (request.IsCancellationRequested is null)
        {
            return () => request.CancellationToken.IsCancellationRequested;
        }

        return () => request.CancellationToken.IsCancellationRequested || request.IsCancellationRequested();
    }

    private static void ScanPass(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        CompiledRuleSet ruleSet,
        bool ignoreGitleaksAllow,
        string commit,
        long? maxTargetBytes,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        List<Finding> findings,
        Dictionary<string, List<Finding>>? requiredFindingsByRuleId,
        bool enableNativeDetectors,
        bool enableNativePredicates,
        bool enableRandomnessScoring,
        bool evaluateContentRules,
        NativePredicateEvaluationContext predicateContext,
        Func<bool>? isCancellationRequested)
    {
        NativeDetectorScanContext? detectorContext = enableNativeDetectors
            ? new NativeDetectorScanContext()
            : null;

        int ruleCount = ruleSet.CompiledRules.Count;
        Span<bool> keywordCandidates = ruleCount <= 512
            ? stackalloc bool[ruleCount]
            : new bool[ruleCount];
        ruleSet.KeywordPrefilter.PopulateCandidates(input, keywordCandidates);
        for (int ruleIndex = 0; ruleIndex < ruleCount; ruleIndex++)
        {
            CompiledRule compiledRule = ruleSet.CompiledRules[ruleIndex];
            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }

            if (!keywordCandidates[ruleIndex])
            {
                continue;
            }

            if (enableNativePredicates
                && compiledRule.NativePrefilter?.Evaluate(predicateContext) == true)
            {
                continue;
            }

            if (IsCommitOrPathAllowed(
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                commit))
            {
                continue;
            }

            List<CompiledAllowlist> globalAllowlists = GetGlobalAllowlists(ruleSet, compiledRule);
            List<Finding>? requiredRuleFindings = null;
            bool includeSkipReport = requiredFindingsByRuleId is not null
                && requiredFindingsByRuleId.TryGetValue(compiledRule.Rule.Id, out requiredRuleFindings);
            List<Finding> ruleFindings = ScanCompiledRule(
                input,
                originalInput,
                originalLineIndex,
                decodedInput,
                fileName,
                fileNameBytes,
                windowsFileNameBytes,
                globalAllowlists,
                ignoreGitleaksAllow,
                commit,
                maxTargetBytes,
                symlinkFile,
                blobIdentity,
                compiledRule,
                detectorContext,
                includeSkipReport,
                enableRandomnessScoring,
                evaluateContentRules,
                isCancellationRequested);
            if (enableNativePredicates && ruleFindings.Count != 0)
            {
                ruleFindings = ApplyNativeFilters(
                    ruleFindings,
                    ruleSet.NativeFilter,
                    compiledRule.NativeFilter,
                    compiledRule.Rule,
                    predicateContext);
            }

            requiredRuleFindings?.AddRange(ruleFindings);
            if (!compiledRule.Rule.SkipReport)
            {
                findings.AddRange(ruleFindings);
            }

            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }
        }
    }

    private static List<Finding> ApplyNativeFilters(
        List<Finding> findings,
        NativePredicateProgram? globalFilter,
        NativePredicateProgram? ruleFilter,
        SecretRule rule,
        NativePredicateEvaluationContext sourceContext)
    {
        if (globalFilter is null && ruleFilter is null)
        {
            return findings;
        }

        List<Finding>? retainedFindings = null;
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            NativePredicateEvaluationContext findingContext =
                sourceContext.WithFinding(finding, rule);
            bool suppress = globalFilter?.Evaluate(findingContext) == true
                || ruleFilter?.Evaluate(findingContext) == true;
            if (suppress)
            {
                if (retainedFindings is null)
                {
                    retainedFindings = new List<Finding>(findings.Count - 1);
                    for (int precedingIndex = 0; precedingIndex < i; precedingIndex++)
                    {
                        retainedFindings.Add(findings[precedingIndex]);
                    }
                }

                continue;
            }

            retainedFindings?.Add(finding);
        }

        return retainedFindings ?? findings;
    }

    private static List<Finding> ScanCompiledRule(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        List<CompiledAllowlist> globalAllowlists,
        bool ignoreGitleaksAllow,
        string commit,
        long? maxTargetBytes,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        CompiledRule compiledRule,
        NativeDetectorScanContext? detectorContext,
        bool includeSkipReport,
        bool enableRandomnessScoring,
        bool evaluateContentRules,
        Func<bool>? isCancellationRequested)
    {
        var findings = new List<Finding>();
        if (IsCancellationRequested(isCancellationRequested)
            || (compiledRule.Rule.SkipReport && !includeSkipReport))
        {
            return findings;
        }

        if (!IsPathCandidate(compiledRule, fileNameBytes, windowsFileNameBytes))
        {
            return findings;
        }

        if (!compiledRule.HasContentPattern)
        {
            if (decodedInput is not null)
            {
                return findings;
            }

            if (!IsAllowed(
                globalAllowlists,
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                [],
                [],
                [],
                string.Empty,
                commit))
            {
                findings.Add(CreatePathFinding(
                    fileName,
                    symlinkFile,
                    compiledRule.Rule,
                    commit,
                    blobIdentity.Sha256,
                    originalLineIndex.PositionKind));
            }

            return findings;
        }

        if (!evaluateContentRules || IsTooLargeForContentScan(input.Length, maxTargetBytes))
        {
            return findings;
        }

        if (detectorContext is not null && compiledRule.Rule.Detector.Length != 0)
        {
            ByteRegex detectorRegex = compiledRule.Regex ?? throw new InvalidOperationException("Structured detector prefilter regex was not compiled.");
            if (detectorRegex.IsMatch(input))
            {
                ScanNativeDetectorRule(
                    input,
                    originalInput,
                    originalLineIndex,
                    decodedInput,
                    fileName,
                    fileNameBytes,
                    windowsFileNameBytes,
                    globalAllowlists,
                    ignoreGitleaksAllow,
                    commit,
                    symlinkFile,
                    blobIdentity,
                    compiledRule,
                    detectorContext,
                    findings,
                    enableRandomnessScoring,
                    isCancellationRequested);
            }

            return findings;
        }

        if (compiledRule.UsesAwsCredentialPairMatcher)
        {
            ScanAwsCredentialPairRule(
                input,
                originalInput,
                originalLineIndex,
                decodedInput,
                fileName,
                fileNameBytes,
                windowsFileNameBytes,
                globalAllowlists,
                ignoreGitleaksAllow,
                commit,
                symlinkFile,
                blobIdentity,
                compiledRule,
                findings,
                enableRandomnessScoring,
                isCancellationRequested);

            return findings;
        }

        if (compiledRule.UsesGcpServiceAccountKeyMatcher)
        {
            ScanGcpServiceAccountKeyRule(
                input,
                originalInput,
                originalLineIndex,
                decodedInput,
                fileName,
                fileNameBytes,
                windowsFileNameBytes,
                globalAllowlists,
                ignoreGitleaksAllow,
                commit,
                symlinkFile,
                blobIdentity,
                compiledRule,
                findings,
                enableRandomnessScoring,
                isCancellationRequested);

            return findings;
        }

        ByteRegex contentRegex = compiledRule.Regex ?? throw new InvalidOperationException("Content rule regex was not compiled.");
        ScanRule(
            input,
            originalInput,
            originalLineIndex,
            decodedInput,
            fileName,
            fileNameBytes,
            windowsFileNameBytes,
            globalAllowlists,
            ignoreGitleaksAllow,
            commit,
            symlinkFile,
            blobIdentity,
            compiledRule,
            contentRegex,
            findings,
            enableRandomnessScoring,
            isCancellationRequested);

        return findings;
    }

    private static List<Finding> ResolveRequiredFindings(
        List<Finding> findings,
        CompiledRuleSet ruleSet,
        Dictionary<string, List<Finding>>? requiredFindingsByRuleId)
    {
        if (findings.Count == 0 || requiredFindingsByRuleId is null)
        {
            return findings;
        }

        var requiredRulesByRuleId =
            new Dictionary<string, IReadOnlyList<SecretRequiredRule>>(StringComparer.Ordinal);
        foreach (CompiledRule compiledRule in ruleSet.CompiledRules)
        {
            if (compiledRule.Rule.RequiredRules.Count != 0)
            {
                requiredRulesByRuleId.TryAdd(
                    compiledRule.Rule.Id,
                    compiledRule.Rule.RequiredRules);
            }
        }

        var resolvedFindings = new List<Finding>(findings.Count);
        foreach (Finding finding in findings)
        {
            if (!requiredRulesByRuleId.TryGetValue(
                finding.RuleID,
                out IReadOnlyList<SecretRequiredRule>? requiredRules))
            {
                resolvedFindings.Add(finding);
                continue;
            }

            if (TryCollectRequiredFindings(
                finding,
                requiredRules,
                requiredFindingsByRuleId,
                out List<RequiredFinding>? requiredFindings))
            {
                resolvedFindings.Add(finding.WithRequiredFindings(requiredFindings));
            }
        }

        return resolvedFindings;
    }

    private static bool TryCollectRequiredFindings(
        Finding primaryFinding,
        IReadOnlyList<SecretRequiredRule> requiredRules,
        Dictionary<string, List<Finding>> requiredFindingsByRuleId,
        out List<RequiredFinding> supportingFindings)
    {
        supportingFindings = [];
        var foundRuleIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (SecretRequiredRule requiredRule in requiredRules)
        {
            if (!requiredFindingsByRuleId.TryGetValue(requiredRule.Id, out List<Finding>? requiredFindings))
            {
                continue;
            }

            foreach (Finding requiredFinding in requiredFindings)
            {
                if (IsWithinProximity(primaryFinding, requiredFinding, requiredRule))
                {
                    foundRuleIds.Add(requiredRule.Id);
                    supportingFindings.Add(new RequiredFinding(
                        requiredFinding.RuleID,
                        requiredFinding.StartLine,
                        requiredFinding.Secret));
                }
            }
        }

        if (foundRuleIds.Count == 0)
        {
            return false;
        }

        foreach (SecretRequiredRule requiredRule in requiredRules)
        {
            if (!foundRuleIds.Contains(requiredRule.Id))
            {
                supportingFindings = [];
                return false;
            }
        }

        return true;
    }

    private static List<CompiledAllowlist> GetGlobalAllowlists(CompiledRuleSet ruleSet, CompiledRule? compiledRule)
    {
        return compiledRule?.AppliesGlobalAllowlists == true
            ? ruleSet.Allowlists
            : s_emptyAllowlists;
    }

    private static bool IsWithinProximity(Finding primaryFinding, Finding requiredFinding, SecretRequiredRule requiredRule)
    {
        if (requiredRule.WithinLines is null && requiredRule.WithinColumns is null)
        {
            return true;
        }

        if (requiredRule.WithinLines is int withinLines
            && Math.Abs(primaryFinding.StartLine - requiredFinding.StartLine) > withinLines)
        {
            return false;
        }

        if (requiredRule.WithinColumns is not int withinColumns)
        {
            return true;
        }

        return primaryFinding.StartLine == requiredFinding.StartLine
            && Math.Abs(primaryFinding.StartColumn - requiredFinding.StartColumn) <= withinColumns;
    }

    private static void ScanAwsCredentialPairRule(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        List<CompiledAllowlist> globalAllowlists,
        bool ignoreGitleaksAllow,
        string commit,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        CompiledRule compiledRule,
        List<Finding> findings,
        bool enableRandomnessScoring,
        Func<bool>? isCancellationRequested)
    {
        SecretRule rule = compiledRule.Rule;
        int offset = 0;
        while (AwsCredentialPairMatcher.TryFind(input, offset, isCancellationRequested, out int matchStart, out int matchEnd, out int secretStart, out int secretEnd))
        {
            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }

            if (!TryMapMatch(
                decodedInput,
                matchStart,
                matchEnd,
                out int reportStart,
                out int reportEnd,
                out IReadOnlyList<string> decodeTags,
                out IReadOnlyList<string> decodePath))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            ReadOnlySpan<byte> secretBytes = input[secretStart..secretEnd];
            ReadOnlySpan<byte> entropyBytes = input[secretStart..secretEnd];
            double entropy = GitleaksShannonEntropy.Calculate(entropyBytes);
            if (rule.Entropy > 0 && entropy <= rule.Entropy)
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            ReadOnlySpan<byte> reportInput = decodedInput is null ? input : originalInput;
            SourcePosition start = originalLineIndex.FromOffset(reportStart);
            SourcePosition end = originalLineIndex.FromExclusiveEndOffset(reportStart, reportEnd);
            ReadOnlySpan<byte> matchBytes = input[matchStart..matchEnd];
            ReadOnlySpan<byte> lineBytes = ExtractLineSpan(reportInput, reportStart, reportEnd);
            ReadOnlySpan<byte> allowlistLineBytes = ExtractLineSpan(input, matchStart, matchEnd);
            if (!ignoreGitleaksAllow && ContainsGitleaksAllow(lineBytes))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            string matchText = DecodeReportText(matchBytes);
            string secretText = DecodeReportText(secretBytes);
            string lineText = DecodeReportText(lineBytes);
            if (IsAllowed(
                globalAllowlists,
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                matchBytes,
                secretBytes,
                allowlistLineBytes,
                secretText,
                commit))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            findings.Add(new Finding(
                rule.Id,
                rule.Description,
                start.Line,
                end.Line,
                start.Column,
                end.Column,
                matchText,
                secretText,
                fileName,
                symlinkFile,
                commit,
                ToGitleaksEntropy(entropy),
                string.Empty,
                string.Empty,
                string.Empty,
                string.Empty,
                CombineTags(rule.Tags, decodeTags),
                CreateFingerprint(commit, fileName, rule.Id, start.Line),
                lineText,
                blobSha256: blobIdentity.Sha256,
                decodePath: decodePath,
                randomness: CreateRandomnessAssessment(entropyBytes, enableRandomnessScoring),
                positionKind: originalLineIndex.PositionKind)
            {
                SecretLocation = CreateSecretLocation(decodedInput, originalLineIndex, secretStart, secretEnd, reportStart, reportEnd),
            });

            offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
        }
    }

    private static void ScanGcpServiceAccountKeyRule(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        List<CompiledAllowlist> globalAllowlists,
        bool ignoreGitleaksAllow,
        string commit,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        CompiledRule compiledRule,
        List<Finding> findings,
        bool enableRandomnessScoring,
        Func<bool>? isCancellationRequested)
    {
        SecretRule rule = compiledRule.Rule;
        int offset = 0;
        while (GcpServiceAccountKeyMatcher.TryFind(input, offset, isCancellationRequested, out int matchStart, out int matchEnd))
        {
            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }

            if (!TryMapMatch(
                decodedInput,
                matchStart,
                matchEnd,
                out int reportStart,
                out int reportEnd,
                out IReadOnlyList<string> decodeTags,
                out IReadOnlyList<string> decodePath))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            ReadOnlySpan<byte> secretBytes = input[matchStart..matchEnd];
            ReadOnlySpan<byte> entropyBytes = input[matchStart..matchEnd];
            double entropy = GitleaksShannonEntropy.Calculate(entropyBytes);
            if (rule.Entropy > 0 && entropy <= rule.Entropy)
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            ReadOnlySpan<byte> reportInput = decodedInput is null ? input : originalInput;
            SourcePosition start = originalLineIndex.FromOffset(reportStart);
            SourcePosition end = originalLineIndex.FromExclusiveEndOffset(reportStart, reportEnd);
            ReadOnlySpan<byte> lineBytes = ExtractLineSpan(reportInput, reportStart, reportEnd);
            ReadOnlySpan<byte> allowlistLineBytes = ExtractLineSpan(input, matchStart, matchEnd);
            if (!ignoreGitleaksAllow && ContainsGitleaksAllow(lineBytes))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            string matchText = DecodeReportText(secretBytes);
            string lineText = DecodeReportText(lineBytes);
            if (IsAllowed(
                globalAllowlists,
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                secretBytes,
                secretBytes,
                allowlistLineBytes,
                matchText,
                commit))
            {
                offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
                continue;
            }

            findings.Add(new Finding(
                rule.Id,
                rule.Description,
                start.Line,
                end.Line,
                start.Column,
                end.Column,
                matchText,
                matchText,
                fileName,
                symlinkFile,
                commit,
                ToGitleaksEntropy(entropy),
                string.Empty,
                string.Empty,
                string.Empty,
                string.Empty,
                CombineTags(rule.Tags, decodeTags),
                CreateFingerprint(commit, fileName, rule.Id, start.Line),
                lineText,
                blobSha256: blobIdentity.Sha256,
                decodePath: decodePath,
                randomness: CreateRandomnessAssessment(entropyBytes, enableRandomnessScoring),
                positionKind: originalLineIndex.PositionKind)
            {
                SecretLocation = CreateSecretLocation(decodedInput, originalLineIndex, matchStart, matchEnd, reportStart, reportEnd),
            });

            offset = AdvanceAfterMatch(matchStart, matchEnd, input.Length);
        }
    }

    private static void ScanNativeDetectorRule(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        List<CompiledAllowlist> globalAllowlists,
        bool ignoreGitleaksAllow,
        string commit,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        CompiledRule compiledRule,
        NativeDetectorScanContext detectorContext,
        List<Finding> findings,
        bool enableRandomnessScoring,
        Func<bool>? isCancellationRequested)
    {
        SecretRule rule = compiledRule.Rule;
        IReadOnlyList<NativeDetectorMatch> matches = detectorContext.GetMatches(rule, input, fileName, isCancellationRequested);
        for (int i = 0; i < matches.Count; i++)
        {
            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }

            NativeDetectorMatch match = matches[i];
            if (!IsValidDetectorMatch(match, input.Length)
                || !TryMapMatch(
                    decodedInput,
                    match.MatchStart,
                    match.MatchEnd,
                    out int reportStart,
                    out int reportEnd,
                    out IReadOnlyList<string> decodeTags,
                    out IReadOnlyList<string> decodePath))
            {
                continue;
            }

            byte[] entropyBytes = Encoding.UTF8.GetBytes(match.SecretText);
            double entropy = GitleaksShannonEntropy.Calculate(entropyBytes);
            if (rule.Entropy > 0 && entropy <= rule.Entropy)
            {
                continue;
            }

            ReadOnlySpan<byte> reportInput = decodedInput is null ? input : originalInput;
            SourcePosition start = originalLineIndex.FromOffset(reportStart);
            SourcePosition end = originalLineIndex.FromExclusiveEndOffset(reportStart, reportEnd);
            ReadOnlySpan<byte> matchBytes = input[match.MatchStart..match.MatchEnd];
            ReadOnlySpan<byte> secretBytes = input[match.SecretStart..match.SecretEnd];
            ReadOnlySpan<byte> lineBytes = ExtractLineSpan(reportInput, reportStart, reportEnd);
            ReadOnlySpan<byte> allowlistLineBytes = ExtractLineSpan(input, match.MatchStart, match.MatchEnd);
            if (!ignoreGitleaksAllow && ContainsGitleaksAllow(lineBytes))
            {
                continue;
            }

            if (IsAllowed(
                globalAllowlists,
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                matchBytes,
                secretBytes,
                allowlistLineBytes,
                match.SecretText,
                commit))
            {
                continue;
            }

            IReadOnlyList<string> detectorTags = CreateDetectorTags(match.Tags, match.DecodePath);
            findings.Add(new Finding(
                rule.Id,
                rule.Description,
                start.Line,
                end.Line,
                start.Column,
                end.Column,
                match.MatchText,
                match.SecretText,
                fileName,
                symlinkFile,
                commit,
                ToGitleaksEntropy(entropy),
                string.Empty,
                string.Empty,
                string.Empty,
                string.Empty,
                CombineTags(rule.Tags, CombineTags(decodeTags, detectorTags)),
                CreateFingerprint(commit, fileName, rule.Id, start.Line),
                DecodeReportText(lineBytes),
                blobSha256: blobIdentity.Sha256,
                decodePath: CombineDecodePaths(decodePath, match.DecodePath),
                randomness: CreateRandomnessAssessment(entropyBytes, enableRandomnessScoring),
                positionKind: originalLineIndex.PositionKind)
            {
                SecretLocation = CreateSecretLocation(decodedInput, originalLineIndex, match.SecretStart, match.SecretEnd, reportStart, reportEnd),
            });
        }
    }

    private static void ScanRule(
        ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> originalInput,
        SourceLineIndex originalLineIndex,
        DecodedInput? decodedInput,
        string fileName,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        List<CompiledAllowlist> globalAllowlists,
        bool ignoreGitleaksAllow,
        string commit,
        string symlinkFile,
        SourceBlobIdentity blobIdentity,
        CompiledRule compiledRule,
        ByteRegex regex,
        List<Finding> findings,
        bool enableRandomnessScoring,
        Func<bool>? isCancellationRequested)
    {
        SecretRule rule = compiledRule.Rule;
        int offset = 0;
        while (offset <= input.Length)
        {
            if (IsCancellationRequested(isCancellationRequested))
            {
                return;
            }

            ByteRegexCaptures? captures = regex.FindCaptures(input, offset);
            if (captures is null)
            {
                return;
            }

            ByteRegexMatch match = captures.Match;
            ReadOnlySpan<byte> rawMatchBytes = match.Value(input);
            ReadOnlySpan<byte> matchBytes = TrimLineFeeds(rawMatchBytes, out int trimmedMatchStart);
            int effectiveMatchEnd = match.Start + matchBytes.Length;
            if (!TryMapMatch(
                decodedInput,
                match.Start,
                effectiveMatchEnd,
                out int reportStart,
                out int reportEnd,
                out IReadOnlyList<string> decodeTags,
                out IReadOnlyList<string> decodePath))
            {
                offset = AdvanceAfterMatch(match, input.Length);
                continue;
            }

            ByteRegexCaptures? normalizedCaptures = regex.FindCaptures(matchBytes, 0);
            ReadOnlySpan<byte> secretBytes = ResolveSecret(
                normalizedCaptures,
                matchBytes,
                match.Start + trimmedMatchStart,
                rule.SecretGroup,
                out int secretStart,
                out int secretEnd);
            ReadOnlySpan<byte> entropyBytes = input[secretStart..secretEnd];
            double entropy = GitleaksShannonEntropy.Calculate(entropyBytes);
            if (rule.Entropy > 0 && entropy <= rule.Entropy)
            {
                offset = AdvanceAfterMatch(match, input.Length);
                continue;
            }

            ReadOnlySpan<byte> reportInput = decodedInput is null ? input : originalInput;
            SourcePosition start = originalLineIndex.FromOffset(reportStart);
            SourcePosition end = originalLineIndex.FromExclusiveEndOffset(reportStart, reportEnd);
            ReadOnlySpan<byte> lineBytes = ExtractLineSpan(reportInput, reportStart, reportEnd);
            ReadOnlySpan<byte> allowlistLineBytes = ExtractLineSpan(input, match.Start, effectiveMatchEnd);
            if (!ignoreGitleaksAllow && ContainsGitleaksAllow(lineBytes))
            {
                offset = AdvanceAfterMatch(match, input.Length);
                continue;
            }

            string matchText = DecodeReportText(matchBytes);
            string secretText = DecodeReportText(secretBytes);
            string lineText = DecodeReportText(lineBytes);
            if (IsAllowed(
                globalAllowlists,
                compiledRule.Allowlists,
                fileNameBytes,
                windowsFileNameBytes,
                matchBytes,
                secretBytes,
                allowlistLineBytes,
                secretText,
                commit))
            {
                offset = AdvanceAfterMatch(match, input.Length);
                continue;
            }

            findings.Add(new Finding(
                rule.Id,
                rule.Description,
                start.Line,
                end.Line,
                start.Column,
                end.Column,
                matchText,
                secretText,
                fileName,
                symlinkFile,
                commit,
                ToGitleaksEntropy(entropy),
                string.Empty,
                string.Empty,
                string.Empty,
                string.Empty,
                CombineTags(rule.Tags, decodeTags),
                CreateFingerprint(commit, fileName, rule.Id, start.Line),
                lineText,
                blobSha256: blobIdentity.Sha256,
                decodePath: decodePath,
                randomness: CreateRandomnessAssessment(entropyBytes, enableRandomnessScoring),
                positionKind: originalLineIndex.PositionKind)
            {
                SecretLocation = CreateSecretLocation(decodedInput, originalLineIndex, secretStart, secretEnd, reportStart, reportEnd),
            });

            offset = AdvanceAfterMatch(match, input.Length);
        }
    }

    private static bool TryMapMatch(
        DecodedInput? decodedInput,
        int matchStart,
        int matchEnd,
        out int reportStart,
        out int reportEnd,
        out IReadOnlyList<string> decodeTags,
        out IReadOnlyList<string> decodePath)
    {
        if (decodedInput is null)
        {
            reportStart = matchStart;
            reportEnd = matchEnd;
            decodeTags = [];
            decodePath = [];
            return true;
        }

        bool hasOverlap = false;
        int originalStart = int.MaxValue;
        int originalEnd = 0;
        int depth = 0;
        DecodedEncoding encodings = DecodedEncoding.None;
        IReadOnlyList<string> bestDecodePath = [];
        foreach (DecodedSegment segment in decodedInput.Segments)
        {
            if (!segment.OverlapsDecoded(matchStart, matchEnd))
            {
                continue;
            }

            hasOverlap = true;
            originalStart = Math.Min(originalStart, segment.OriginalStart);
            originalEnd = Math.Max(originalEnd, segment.OriginalEnd);
            if (segment.Depth >= depth)
            {
                depth = segment.Depth;
                bestDecodePath = segment.DecodePath;
            }

            encodings |= segment.Encodings;
        }

        if (!hasOverlap)
        {
            reportStart = 0;
            reportEnd = 0;
            decodeTags = [];
            decodePath = [];
            return false;
        }

        reportStart = originalStart;
        reportEnd = originalEnd;
        decodeTags = CreateDecodeTags(encodings, depth);
        decodePath = bestDecodePath;
        return true;
    }

    private static double ToGitleaksEntropy(double entropy)
    {
        return (float)entropy;
    }

    private static bool IsCancellationRequested(Func<bool>? isCancellationRequested)
    {
        return isCancellationRequested is not null && isCancellationRequested();
    }

    private static List<string> CreateDecodeTags(DecodedEncoding encodings, int depth)
    {
        var tags = new List<string>(4);
        if ((encodings & DecodedEncoding.Percent) != 0)
        {
            tags.Add("decoded:percent");
        }

        if ((encodings & DecodedEncoding.Unicode) != 0)
        {
            tags.Add("decoded:unicode");
        }

        if ((encodings & DecodedEncoding.Hex) != 0)
        {
            tags.Add("decoded:hex");
        }

        if ((encodings & DecodedEncoding.Base64) != 0)
        {
            tags.Add("decoded:base64");
        }

        if ((encodings & DecodedEncoding.CSharpStringConcat) != 0)
        {
            tags.Add("decoded:csharp-string-concat");
        }

        tags.Add($"decode-depth:{depth}");
        return tags;
    }

    private static bool IsCSharpSourceFile(string fileName)
    {
        return fileName.EndsWith(".cs", StringComparison.OrdinalIgnoreCase);
    }

    private static IReadOnlyList<string> CombineTags(IReadOnlyList<string> ruleTags, IReadOnlyList<string> decodeTags)
    {
        if (decodeTags.Count == 0)
        {
            return ruleTags;
        }

        var tags = new List<string>(ruleTags.Count + decodeTags.Count);
        tags.AddRange(ruleTags);
        tags.AddRange(decodeTags);
        return tags;
    }

    private static IReadOnlyList<string> CombineDecodePaths(
        IReadOnlyList<string> scanDecodePath,
        IReadOnlyList<string> detectorDecodePath)
    {
        if (scanDecodePath.Count == 0)
        {
            return detectorDecodePath;
        }

        if (detectorDecodePath.Count == 0)
        {
            return scanDecodePath;
        }

        var decodePath = new List<string>(scanDecodePath.Count + detectorDecodePath.Count);
        decodePath.AddRange(scanDecodePath);
        decodePath.AddRange(detectorDecodePath);
        return decodePath;
    }

    private static IReadOnlyList<string> CreateDetectorTags(
        IReadOnlyList<string> tags,
        IReadOnlyList<string> detectorDecodePath)
    {
        if (detectorDecodePath.Count == 0)
        {
            return tags;
        }

        var combinedTags = new List<string>(tags.Count + detectorDecodePath.Count);
        combinedTags.AddRange(tags);
        for (int i = 0; i < detectorDecodePath.Count; i++)
        {
            combinedTags.Add($"decoded:{detectorDecodePath[i]}");
        }

        return combinedTags;
    }

    private static bool IsValidDetectorMatch(NativeDetectorMatch match, int inputLength)
    {
        return (uint)match.MatchStart <= (uint)match.MatchEnd
            && match.MatchEnd <= inputLength
            && match.MatchStart < match.MatchEnd
            && match.SecretStart >= match.MatchStart
            && match.SecretEnd <= match.MatchEnd
            && match.SecretStart < match.SecretEnd;
    }

    private static bool IsAllowed(
        List<CompiledAllowlist> globalAllowlists,
        List<CompiledAllowlist> ruleAllowlists,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        ReadOnlySpan<byte> matchBytes,
        ReadOnlySpan<byte> secretBytes,
        ReadOnlySpan<byte> lineBytes,
        string secretText,
        string commit)
    {
        return IsAllowed(globalAllowlists, fileNameBytes, windowsFileNameBytes, matchBytes, secretBytes, lineBytes, secretText, commit)
            || IsAllowed(ruleAllowlists, fileNameBytes, windowsFileNameBytes, matchBytes, secretBytes, lineBytes, secretText, commit);
    }

    private static bool IsAllowed(
        List<CompiledAllowlist> allowlists,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        ReadOnlySpan<byte> matchBytes,
        ReadOnlySpan<byte> secretBytes,
        ReadOnlySpan<byte> lineBytes,
        string secretText,
        string commit)
    {
        foreach (CompiledAllowlist allowlist in allowlists)
        {
            if (IsAllowed(allowlist, fileNameBytes, windowsFileNameBytes, matchBytes, secretBytes, lineBytes, secretText, commit))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsCommitOrPathAllowed(
        List<CompiledAllowlist> allowlists,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        string commit)
    {
        if (fileNameBytes.IsEmpty && commit.Length == 0)
        {
            return false;
        }

        foreach (CompiledAllowlist compiledAllowlist in allowlists)
        {
            SecretAllowlist allowlist = compiledAllowlist.Allowlist;
            bool commitAllowed = IsCommitAllowed(allowlist, commit);
            bool pathAllowed = IsPathAllowed(compiledAllowlist, fileNameBytes, windowsFileNameBytes);
            if (allowlist.Condition == AllowlistCondition.Or)
            {
                if (commitAllowed || pathAllowed)
                {
                    return true;
                }

                continue;
            }

            if (allowlist.RegexPatterns.Count != 0 || allowlist.StopWords.Count != 0)
            {
                continue;
            }

            if (IsConfiguredCheckAllowed(allowlist.Commits.Count, commitAllowed)
                && IsConfiguredCheckAllowed(allowlist.PathPatterns.Count, pathAllowed))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsAllowed(
        CompiledAllowlist compiledAllowlist,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes,
        ReadOnlySpan<byte> matchBytes,
        ReadOnlySpan<byte> secretBytes,
        ReadOnlySpan<byte> lineBytes,
        string secretText,
        string commit)
    {
        SecretAllowlist allowlist = compiledAllowlist.Allowlist;
        bool commitAllowed = IsCommitAllowed(allowlist, commit);
        bool pathAllowed = IsPathAllowed(compiledAllowlist, fileNameBytes, windowsFileNameBytes);
        bool regexAllowed = IsRegexAllowed(compiledAllowlist, allowlist.RegexTarget switch
        {
            AllowlistRegexTarget.Match => matchBytes,
            AllowlistRegexTarget.Line => lineBytes,
            _ => secretBytes,
        });
        bool stopWordAllowed = ContainsStopWord(allowlist, secretText);

        if (allowlist.Condition == AllowlistCondition.Or)
        {
            return regexAllowed || stopWordAllowed;
        }

        return IsConfiguredCheckAllowed(allowlist.Commits.Count, commitAllowed)
            && IsConfiguredCheckAllowed(allowlist.PathPatterns.Count, pathAllowed)
            && IsConfiguredCheckAllowed(allowlist.RegexPatterns.Count, regexAllowed)
            && IsConfiguredCheckAllowed(allowlist.StopWords.Count, stopWordAllowed);
    }

    private static bool IsConfiguredCheckAllowed(int count, bool isAllowed)
    {
        return count == 0 || isAllowed;
    }

    private static bool IsCommitAllowed(SecretAllowlist allowlist, string commit)
    {
        return commit.Length != 0
            && allowlist.Commits.Contains(commit.ToLowerInvariant(), StringComparer.Ordinal);
    }

    private static bool IsPathAllowed(
        CompiledAllowlist allowlist,
        ReadOnlySpan<byte> fileNameBytes,
        ReadOnlySpan<byte> windowsFileNameBytes)
    {
        return AnyRegexMatches(allowlist.PathRegexes, fileNameBytes)
            || (!windowsFileNameBytes.IsEmpty && AnyRegexMatches(allowlist.PathRegexes, windowsFileNameBytes));
    }

    private static bool IsRegexAllowed(CompiledAllowlist allowlist, ReadOnlySpan<byte> target)
    {
        return !target.IsEmpty && AnyRegexMatches(allowlist.Regexes, target);
    }

    private static bool AnyRegexMatches(List<ByteRegex> regexes, ReadOnlySpan<byte> input)
    {
        foreach (ByteRegex regex in regexes)
        {
            if (regex.IsMatch(input))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsStopWord(SecretAllowlist allowlist, string secretText)
    {
        if (secretText.Length == 0)
        {
            return false;
        }

        foreach (string stopWord in allowlist.StopWords)
        {
            if (secretText.Contains(stopWord, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsGitleaksAllow(ReadOnlySpan<byte> lineBytes)
    {
        return lineBytes.IndexOf("gitleaks:allow"u8) >= 0;
    }

    private static bool IsPathCandidate(CompiledRule compiledRule, ReadOnlySpan<byte> fileNameBytes, ReadOnlySpan<byte> windowsFileNameBytes)
    {
        if (compiledRule.PathRegex is null)
        {
            return true;
        }

        if (compiledRule.PathRegex.IsMatch(fileNameBytes))
        {
            return true;
        }

        return !windowsFileNameBytes.IsEmpty
            && compiledRule.PathRegex.IsMatch(windowsFileNameBytes);
    }

    private static bool IsTooLargeForContentScan(int inputLength, long? maxTargetBytes)
    {
        return maxTargetBytes.HasValue && inputLength > maxTargetBytes.Value;
    }

    private static Finding CreatePathFinding(
        string fileName,
        string symlinkFile,
        SecretRule rule,
        string commit,
        string blobSha256,
        FindingPositionKind positionKind)
    {
        return new Finding(
            rule.Id,
            rule.Description,
            0,
            0,
            0,
            0,
            $"file detected: {fileName}",
            string.Empty,
            fileName,
            symlinkFile,
            commit,
            0,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            rule.Tags,
            CreateFingerprint(commit, fileName, rule.Id, 0),
            blobSha256: blobSha256,
            positionKind: positionKind);
    }

    private static string CreateFingerprint(string commit, string fileName, string ruleId, int startLine)
    {
        return commit.Length == 0
            ? $"{fileName}:{ruleId}:{startLine}"
            : $"{commit}:{fileName}:{ruleId}:{startLine}";
    }

    private static ReadOnlySpan<byte> ResolveSecret(
        ByteRegexCaptures? captures,
        ReadOnlySpan<byte> matchBytes,
        int matchBaseOffset,
        int secretGroup,
        out int secretStart,
        out int secretEnd)
    {
        if (captures is null || captures.GroupCount < 2)
        {
            secretStart = matchBaseOffset;
            secretEnd = matchBaseOffset + matchBytes.Length;
            return matchBytes;
        }

        if (secretGroup > 0)
        {
            ByteRegexMatch? group = captures.GetGroup(secretGroup);
            if (group is null)
            {
                secretStart = matchBaseOffset;
                secretEnd = matchBaseOffset;
                return [];
            }

            secretStart = matchBaseOffset + group.Value.Start;
            secretEnd = matchBaseOffset + group.Value.End;
            return group.Value.Value(matchBytes);
        }

        for (int groupIndex = 1; groupIndex < captures.GroupCount; groupIndex++)
        {
            ByteRegexMatch? group = captures.GetGroup(groupIndex);
            if (group is { Length: > 0 })
            {
                secretStart = matchBaseOffset + group.Value.Start;
                secretEnd = matchBaseOffset + group.Value.End;
                return group.Value.Value(matchBytes);
            }
        }

        secretStart = matchBaseOffset;
        secretEnd = matchBaseOffset + matchBytes.Length;
        return matchBytes;
    }

    private static int AdvanceAfterMatch(ByteRegexMatch match, int inputLength)
    {
        return AdvanceAfterMatch(match.Start, match.End, inputLength);
    }

    private static int AdvanceAfterMatch(int matchStart, int matchEnd, int inputLength)
    {
        if (matchEnd == matchStart)
        {
            return matchEnd < inputLength ? matchEnd + 1 : inputLength + 1;
        }

        return matchEnd;
    }

    private static string DecodeReportText(ReadOnlySpan<byte> bytes)
    {
        return Encoding.UTF8.GetString(bytes);
    }

    private static ReadOnlySpan<byte> TrimLineFeeds(ReadOnlySpan<byte> input, out int trimmedStart)
    {
        int start = 0;
        while (start < input.Length && input[start] == (byte)'\n')
        {
            start++;
        }

        int end = input.Length;
        while (end > start && input[end - 1] == (byte)'\n')
        {
            end--;
        }

        trimmedStart = start;
        return input[start..end];
    }

    private static ReadOnlySpan<byte> ExtractLineSpan(ReadOnlySpan<byte> input, int startOffset, int endOffset)
    {
        int start = startOffset;
        while (start > 0 && input[start - 1] != (byte)'\n')
        {
            start--;
        }

        int end = Math.Max(startOffset, endOffset);
        while (end < input.Length && input[end] != (byte)'\n')
        {
            end++;
        }

        return input[start..end];
    }

    private static long? GetEffectiveMaxTargetBytes(ScanRequest request)
    {
        long? maxTargetBytes = request.MaxTargetBytes;
        if (!request.UseGitleaksMaxTargetSemantics || !maxTargetBytes.HasValue)
        {
            return maxTargetBytes;
        }

        if (maxTargetBytes.Value == 0)
        {
            return null;
        }

        const long GitleaksMegabyteWindow = 999_999;
        return maxTargetBytes.Value > long.MaxValue - GitleaksMegabyteWindow
            ? long.MaxValue
            : maxTargetBytes.Value + GitleaksMegabyteWindow;
    }

    private static byte[] CreateWindowsFileNameBytes(string fileName)
    {
        return fileName.Contains('/')
            ? Encoding.UTF8.GetBytes(fileName.Replace('/', '\\'))
            : [];
    }
}

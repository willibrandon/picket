using Picket.Engine;
using Picket.Sources;
using Picket.Store;
using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Picket;

internal static partial class Program
{
    private const int NativeFragmentOverlapBytes = 64 * 1024;
    private const int SourceFragmentForceCutBytes = SourceFragmentReader.DefaultBufferSize + SourceFragmentReader.DefaultMaxPeekBytes;
    private const int SourceHashBufferSize = 128 * 1024;

    static List<Finding> ScanSourceFileFragments(
        SourceFile file,
        CompiledRuleSet rules,
        PicketIgnore picketIgnore,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        bool nativeMode,
        long timeoutTimestamp,
        PicketScanCache? scanCache,
        CompatibilityDiagnosticsSession? diagnosticsSession,
        CompatibilityScanMetrics? metrics,
        out bool stopped,
        CancellationToken cancellationToken)
    {
        stopped = false;

        // Strict scans check --max-target-megabytes once, against the walked entry, as Gitleaks does
        // (sources/files.go scanTargets); a followed symbolic link to a larger file is scanned in full.
        if (nativeMode && maxTargetBytes.HasValue && file.Length > maxTargetBytes.Value)
        {
            return [];
        }

        using Stream stream = file.OpenRead();
        string blobSha256 = string.Empty;
        if (picketIgnore.ContentHashCount != 0 || scanCache is not null)
        {
            blobSha256 = ComputeSourceStreamSha256(stream, timeoutTimestamp, out stopped, cancellationToken);
            if (stopped || picketIgnore.TryIgnoreContentHash(blobSha256))
            {
                return [];
            }

            stream.Position = 0;
        }

        using IncrementalHash scannedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using Stream? nativeStream = nativeMode
            ? new Utf16BomTranscodingStream(stream, scannedHash, leaveOpen: true)
            : null;
        using var reader = new SourceFragmentReader(
            nativeStream ?? stream,
            useUnicodeCodePointColumns: nativeMode);
        SourceFragment? firstFragment = reader.ReadNext(cancellationToken);
        try
        {
            if (firstFragment is not null
                && ShouldSkipFileContent(
                    firstFragment.Content.Span[..Math.Min(
                        firstFragment.Content.Length,
                        SourceFragmentReader.DefaultBufferSize)],
                    nativeMode,
                    file.DisplayPath))
            {
                if (!nativeMode)
                {
                    return [];
                }

                string knownBlobSha256 = blobSha256;
                List<Finding> binaryFindings = ScanNativeBinarySourcePathRules(
                    file.DisplayPath,
                    file.SymlinkDisplayPath,
                    rules,
                    ignoreGitleaksAllow,
                    timeoutTimestamp,
                    cancellationToken);
                if (binaryFindings.Count == 0)
                {
                    return binaryFindings;
                }

                if (knownBlobSha256.Length == 0)
                {
                    using Stream hashStream = file.OpenRead();
                    knownBlobSha256 = ComputeSourceStreamSha256(hashStream, timeoutTimestamp, out stopped, cancellationToken);
                    if (stopped)
                    {
                        return [];
                    }
                }

                return WithBlobSha256(binaryFindings, knownBlobSha256);
            }

            diagnosticsSession?.RecordScanInput();
            if (scanCache is not null
                && scanCache.TryRead(blobSha256, file.DisplayPath, file.SymlinkDisplayPath, out List<Finding>? cachedFindings))
            {
                diagnosticsSession?.RecordCacheHit();
                return cachedFindings;
            }

            if (scanCache is not null)
            {
                diagnosticsSession?.RecordCacheMiss();
            }

            List<Finding> findings;
            HashSet<int>? forceCutLines = null;
            HashSet<int>? forceCutAllowedLines = null;
            if (firstFragment is null)
            {
                findings = [.. ScanSourceFragment(
                    ReadOnlyMemory<byte>.Empty,
                    file.DisplayPath,
                    file.SymlinkDisplayPath,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    nativeMode,
                    maxTargetBytes: null,
                    sourceStartLine: 1,
                    sourceStartColumn: 1,
                    blobSha256,
                    timeoutTimestamp,
                    cancellationToken)];
            }
            else if (nativeMode)
            {
                forceCutLines = [];
                forceCutAllowedLines = [];
                SourceFragment ownedFirstFragment = firstFragment;
                firstFragment = null;
                findings = ScanNativeSourceFragments(
                    reader,
                    ownedFirstFragment,
                    file.DisplayPath,
                    file.SymlinkDisplayPath,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    maxTargetBytes: null,
                    blobSha256,
                    forceCutLines,
                    forceCutAllowedLines,
                    timeoutTimestamp,
                    out stopped,
                    cancellationToken);
            }
            else
            {
                SourceFragment ownedFirstFragment = firstFragment;
                firstFragment = null;
                findings = ScanCompatibleSourceFragments(
                    reader,
                    ownedFirstFragment,
                    file.DisplayPath,
                    file.SymlinkDisplayPath,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    maxTargetBytes: null,
                    blobSha256,
                    scannedHash,
                    metrics,
                    timeoutTimestamp,
                    checkFirstFragmentType: false,
                    out stopped,
                    cancellationToken);
            }

            if (stopped || IsScanStopped(timeoutTimestamp, cancellationToken))
            {
                stopped = true;
                return [];
            }

            string scannedBlobSha256 = Convert.ToHexStringLower(scannedHash.GetHashAndReset());
            if (blobSha256.Length != 0 && !blobSha256.Equals(scannedBlobSha256, StringComparison.Ordinal))
            {
                throw new IOException($"source changed while scanning: {file.DisplayPath}");
            }

            if (!ignoreGitleaksAllow
                && findings.Count != 0
                && forceCutLines is { Count: > 0 }
                && forceCutAllowedLines is { Count: > 0 })
            {
                findings.RemoveAll(finding => forceCutLines.Contains(finding.StartLine)
                    && forceCutAllowedLines.Contains(finding.StartLine));
            }

            blobSha256 = scannedBlobSha256;
            if (findings.Count != 0)
            {
                for (int i = 0; i < findings.Count; i++)
                {
                    findings[i] = findings[i].WithBlobSha256(blobSha256);
                }
            }

            if (scanCache is not null && nativeMode)
            {
                findings = AnnotateFindingsForNativeCache(findings);
            }

            if (scanCache is not null)
            {
                scanCache.Write(blobSha256, file.DisplayPath, findings);
                diagnosticsSession?.RecordCacheWrite();
            }

            return findings;
        }
        finally
        {
            firstFragment?.Dispose();
        }
    }

    static List<Finding> ScanStandardInputFragments(
        Stream stream,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        bool nativeMode,
        long timeoutTimestamp,
        CompatibilityScanMetrics? metrics,
        out bool stopped,
        CancellationToken cancellationToken)
    {
        stopped = false;
        using MaxLengthReadStream? limitedStream = nativeMode && maxTargetBytes.HasValue
            ? new MaxLengthReadStream(stream, maxTargetBytes.Value)
            : null;
        using IncrementalHash scannedHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using Stream? nativeStream = nativeMode
            ? new Utf16BomTranscodingStream(limitedStream ?? stream, scannedHash, leaveOpen: true)
            : null;
        using var reader = new SourceFragmentReader(
            nativeStream ?? limitedStream ?? stream,
            leaveOpen: true,
            useUnicodeCodePointColumns: nativeMode);
        SourceFragment? firstFragment = reader.ReadNext(cancellationToken);
        try
        {
            List<Finding> findings;
            HashSet<int>? forceCutLines = null;
            HashSet<int>? forceCutAllowedLines = null;
            if (firstFragment is null)
            {
                findings = [.. ScanSourceFragment(
                    ReadOnlyMemory<byte>.Empty,
                    string.Empty,
                    string.Empty,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    nativeMode,
                    nativeMode ? null : maxTargetBytes,
                    sourceStartLine: 1,
                    sourceStartColumn: 1,
                    blobSha256: string.Empty,
                    timeoutTimestamp,
                    cancellationToken)];
            }
            else if (nativeMode)
            {
                forceCutLines = [];
                forceCutAllowedLines = [];
                SourceFragment ownedFirstFragment = firstFragment;
                firstFragment = null;
                findings = ScanNativeSourceFragments(
                    reader,
                    ownedFirstFragment,
                    string.Empty,
                    string.Empty,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    maxTargetBytes: null,
                    blobSha256: string.Empty,
                    forceCutLines,
                    forceCutAllowedLines,
                    timeoutTimestamp,
                    out stopped,
                    cancellationToken);
            }
            else
            {
                SourceFragment ownedFirstFragment = firstFragment;
                firstFragment = null;
                findings = ScanCompatibleSourceFragments(
                    reader,
                    ownedFirstFragment,
                    string.Empty,
                    string.Empty,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    maxTargetBytes,
                    blobSha256: string.Empty,
                    scannedHash,
                    metrics,
                    timeoutTimestamp,
                    checkFirstFragmentType: true,
                    out stopped,
                    cancellationToken);
            }

            if (stopped || IsScanStopped(timeoutTimestamp, cancellationToken))
            {
                stopped = true;
                return [];
            }

            if (limitedStream?.LimitExceeded == true)
            {
                return [];
            }

            if (!ignoreGitleaksAllow
                && findings.Count != 0
                && forceCutLines is { Count: > 0 }
                && forceCutAllowedLines is { Count: > 0 })
            {
                findings.RemoveAll(finding => forceCutLines.Contains(finding.StartLine)
                    && forceCutAllowedLines.Contains(finding.StartLine));
            }

            string blobSha256 = Convert.ToHexStringLower(scannedHash.GetHashAndReset());
            for (int i = 0; i < findings.Count; i++)
            {
                findings[i] = findings[i].WithBlobSha256(blobSha256);
            }

            return findings;
        }
        finally
        {
            firstFragment?.Dispose();
        }
    }

    private static List<Finding> ScanCompatibleSourceFragments(
        SourceFragmentReader reader,
        SourceFragment firstFragment,
        string displayPath,
        string symlinkDisplayPath,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        string blobSha256,
        IncrementalHash scannedHash,
        CompatibilityScanMetrics? metrics,
        long timeoutTimestamp,
        bool checkFirstFragmentType,
        out bool stopped,
        CancellationToken cancellationToken)
    {
        stopped = false;
        var findings = new List<Finding>();
        SourceFragment? fragment = firstFragment;
        bool checkFileType = checkFirstFragmentType;
        while (fragment is not null)
        {
            // sources/file.go checks the file type of every chunk read before the first line feed, and stops reading
            // the file at an application type.
            if (checkFileType
                && fragment.StartLine == 1
                && ShouldSkipFileContent(
                    fragment.Content.Span[..Math.Min(fragment.Content.Length, SourceFragmentReader.DefaultBufferSize)],
                    nativeMode: false,
                    displayPath))
            {
                while (fragment is not null)
                {
                    using (fragment)
                    {
                        scannedHash.AppendData(fragment.Content.Span);
                    }

                    fragment = reader.ReadNext(cancellationToken);
                }

                return findings;
            }

            checkFileType = true;
            using (fragment)
            {
                metrics?.AddBytes(fragment.Content.Length);
                scannedHash.AppendData(fragment.Content.Span);
                findings.AddRange(ScanSourceFragment(
                    fragment.Content,
                    displayPath,
                    symlinkDisplayPath,
                    rules,
                    ignoreGitleaksAllow,
                    maxDecodeDepth,
                    nativeMode: false,
                    maxTargetBytes,
                    fragment.StartLine,
                    sourceStartColumn: 1,
                    blobSha256,
                    timeoutTimestamp,
                    cancellationToken));
            }

            if (IsScanStopped(timeoutTimestamp, cancellationToken))
            {
                stopped = true;
                return [];
            }

            fragment = reader.ReadNext(cancellationToken);
        }

        return findings;
    }

    private static List<Finding> ScanNativeSourceFragments(
        SourceFragmentReader reader,
        SourceFragment firstFragment,
        string displayPath,
        string symlinkDisplayPath,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        string blobSha256,
        HashSet<int> forceCutLines,
        HashSet<int> forceCutAllowedLines,
        long timeoutTimestamp,
        out bool stopped,
        CancellationToken cancellationToken)
    {
        stopped = false;
        var findings = new List<Finding>();
        var seen = new HashSet<(string RuleId, int StartLine, int EndLine, int StartColumn, int EndColumn, string Match, string Secret, string DecodePath)>();
        byte[]? overlap = null;
        int overlapLength = 0;
        int overlapStartColumn = 1;
        int overlapStartLine = 1;
        List<Finding> deferredFindings = [];
        SourceFragment? fragment = firstFragment;
        int allowLine = firstFragment.StartLine;
        int allowMarkerOffset = 0;
        try
        {
            while (fragment is not null)
            {
                using (fragment)
                {
                    RecordForceCutLine(fragment, forceCutLines);
                    if (!ignoreGitleaksAllow)
                    {
                        RecordGitleaksAllowLines(
                            fragment.Content.Span,
                            forceCutAllowedLines,
                            ref allowLine,
                            ref allowMarkerOffset);
                    }

                    IReadOnlyList<Finding> fragmentFindings;
                    if (overlap is not null)
                    {
                        fragmentFindings = ScanCombinedSourceFragment(
                            overlap,
                            overlapLength,
                            fragment,
                            displayPath,
                            symlinkDisplayPath,
                            rules,
                            ignoreGitleaksAllow,
                            maxDecodeDepth,
                            maxTargetBytes,
                            overlapStartLine,
                            overlapStartColumn,
                            blobSha256,
                            timeoutTimestamp,
                            cancellationToken);
                        ArrayPool<byte>.Shared.Return(overlap, clearArray: true);
                        overlap = null;
                    }
                    else
                    {
                        fragmentFindings = ScanSourceFragment(
                            fragment.Content,
                            displayPath,
                            symlinkDisplayPath,
                            rules,
                            ignoreGitleaksAllow,
                            maxDecodeDepth,
                            nativeMode: true,
                            maxTargetBytes,
                            fragment.StartLine,
                            fragment.StartColumn,
                            blobSha256,
                            timeoutTimestamp,
                            cancellationToken);
                    }

                    overlap = CreateOverlap(fragment, out overlapLength, out overlapStartLine, out overlapStartColumn);
                    deferredFindings = AddFinalizedFindings(
                        findings,
                        seen,
                        fragmentFindings,
                        overlapStartLine,
                        overlapStartColumn);
                }

                if (IsScanStopped(timeoutTimestamp, cancellationToken))
                {
                    stopped = true;
                    return [];
                }

                fragment = reader.ReadNext(cancellationToken);
            }

            AddUniqueFindings(findings, seen, deferredFindings);
            return SecretScanner.ApplyNativeFindingPrecedence(findings, rules);
        }
        finally
        {
            fragment?.Dispose();
            if (overlap is not null)
            {
                ArrayPool<byte>.Shared.Return(overlap, clearArray: true);
            }
        }
    }

    private static IReadOnlyList<Finding> ScanCombinedSourceFragment(
        byte[] overlap,
        int overlapLength,
        SourceFragment fragment,
        string displayPath,
        string symlinkDisplayPath,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        int sourceStartLine,
        int sourceStartColumn,
        string blobSha256,
        long timeoutTimestamp,
        CancellationToken cancellationToken)
    {
        int combinedLength = checked(overlapLength + fragment.Content.Length);
        byte[] combined = ArrayPool<byte>.Shared.Rent(combinedLength);
        try
        {
            overlap.AsSpan(0, overlapLength).CopyTo(combined);
            fragment.Content.Span.CopyTo(combined.AsSpan(overlapLength));
            return SecretScanner.Scan(new ScanRequest(
                combined.AsMemory(0, combinedLength),
                displayPath,
                rules,
                ignoreGitleaksAllow,
                maxDecodeDepth: maxDecodeDepth,
                maxTargetBytes: maxTargetBytes,
                symlinkFile: symlinkDisplayPath,
                enableCSharpStringConcatenation: true,
                useGitleaksMaxTargetSemantics: false,
                isCancellationRequested: () => IsScanStopped(timeoutTimestamp, cancellationToken),
                cancellationToken: cancellationToken)
            {
                BlobSha256 = blobSha256,
                EnableNativeDetectors = true,
                EnableNativeDecoding = true,
                EnableNativePredicates = true,
                EnableRandomnessScoring = true,
                PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
                SourceStartColumn = sourceStartColumn,
                SourceStartLine = sourceStartLine,
            });
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(combined, clearArray: true);
        }
    }

    private static IReadOnlyList<Finding> ScanSourceFragment(
        ReadOnlyMemory<byte> content,
        string displayPath,
        string symlinkDisplayPath,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        bool nativeMode,
        long? maxTargetBytes,
        int sourceStartLine,
        int sourceStartColumn,
        string blobSha256,
        long timeoutTimestamp,
        CancellationToken cancellationToken)
    {
        return SecretScanner.Scan(new ScanRequest(
            content,
            displayPath,
            rules,
            ignoreGitleaksAllow,
            maxDecodeDepth: maxDecodeDepth,
            maxTargetBytes: maxTargetBytes,
            symlinkFile: symlinkDisplayPath,
            enableCSharpStringConcatenation: nativeMode,
            useGitleaksMaxTargetSemantics: !nativeMode,
            isCancellationRequested: () => IsScanStopped(timeoutTimestamp, cancellationToken),
            cancellationToken: cancellationToken)
        {
            BlobSha256 = blobSha256,
            Log = nativeMode ? null : s_gitleaksDebugLog,
            EnableNativeDetectors = nativeMode,
            EnableNativeDecoding = nativeMode,
            EnableNativePredicates = nativeMode,
            EnableRandomnessScoring = nativeMode,
            PositionKind = nativeMode
                ? FindingPositionKind.UnicodeCodePointsExclusive
                : FindingPositionKind.GitleaksUtf8BytesInclusive,
            SourceStartColumn = sourceStartColumn,
            SourceStartLine = sourceStartLine,
        });
    }

    /// <summary>
    /// Evaluates only path-only rules for a native source whose content is classified as binary.
    /// </summary>
    /// <remarks>
    /// Native scans do not text-scan binary content, but path-only rules such as <c>pkcs12-file</c> describe the
    /// file itself. The returned findings carry an empty-input blob hash until the caller supplies the source hash.
    /// </remarks>
    static List<Finding> ScanNativeBinarySourcePathRules(
        string displayPath,
        string symlinkDisplayPath,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        long timeoutTimestamp,
        CancellationToken cancellationToken)
    {
        return [.. SecretScanner.Scan(new ScanRequest(
            ReadOnlyMemory<byte>.Empty,
            displayPath,
            rules,
            ignoreGitleaksAllow,
            maxDecodeDepth: 0,
            symlinkFile: symlinkDisplayPath,
            isCancellationRequested: () => IsScanStopped(timeoutTimestamp, cancellationToken),
            cancellationToken: cancellationToken)
        {
            EnableNativeDetectors = true,
            EnableNativeDecoding = true,
            EnableNativePredicates = true,
            EnableRandomnessScoring = true,
            EvaluateContentRules = false,
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        })];
    }

    /// <summary>
    /// Returns path-only findings for an in-memory source whose content is skipped as binary.
    /// </summary>
    /// <remarks>
    /// Strict compatibility follows Gitleaks and reports nothing for skipped content. Native scans still evaluate
    /// path-only rules and attribute the findings to the complete source hash.
    /// </remarks>
    static List<Finding> ScanSkippedSourceContent(
        SourceFile file,
        byte[] input,
        CompiledRuleSet rules,
        bool ignoreGitleaksAllow,
        bool nativeMode,
        long timeoutTimestamp,
        CancellationToken cancellationToken)
    {
        if (!nativeMode)
        {
            return [];
        }

        List<Finding> findings = ScanNativeBinarySourcePathRules(
            file.DisplayPath,
            file.SymlinkDisplayPath,
            rules,
            ignoreGitleaksAllow,
            timeoutTimestamp,
            cancellationToken);
        return findings.Count == 0
            ? findings
            : WithBlobSha256(findings, Convert.ToHexStringLower(SHA256.HashData(input)));
    }

    static List<Finding> WithBlobSha256(List<Finding> findings, string blobSha256)
    {
        for (int i = 0; i < findings.Count; i++)
        {
            findings[i] = findings[i].WithBlobSha256(blobSha256);
        }

        return findings;
    }

    private static byte[] CreateOverlap(
        SourceFragment fragment,
        out int overlapLength,
        out int overlapStartLine,
        out int overlapStartColumn)
    {
        ReadOnlySpan<byte> content = fragment.Content.Span;
        int overlapStart = Math.Max(0, content.Length - NativeFragmentOverlapBytes);
        int lineBoundary = content[..overlapStart].LastIndexOf((byte)'\n');
        if (lineBoundary >= 0)
        {
            overlapStart = lineBoundary + 1;
        }
        else
        {
            overlapStart = 0;
        }

        CalculatePosition(
            content[..overlapStart],
            fragment.StartLine,
            fragment.StartColumn,
            out overlapStartLine,
            out overlapStartColumn);
        overlapLength = content.Length - overlapStart;
        byte[] overlap = ArrayPool<byte>.Shared.Rent(overlapLength);
        content[overlapStart..].CopyTo(overlap);
        return overlap;
    }

    private static string ComputeSourceStreamSha256(
        Stream stream,
        long timeoutTimestamp,
        out bool stopped,
        CancellationToken cancellationToken)
    {
        stopped = false;
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(SourceHashBufferSize);
        try
        {
            while (true)
            {
                if (IsScanStopped(timeoutTimestamp, cancellationToken))
                {
                    stopped = true;
                    return string.Empty;
                }

                int read = stream.Read(buffer, 0, buffer.Length);
                if (read == 0)
                {
                    return Convert.ToHexStringLower(hash.GetHashAndReset());
                }

                hash.AppendData(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static void AddUniqueFindings(
        List<Finding> destination,
        HashSet<(string RuleId, int StartLine, int EndLine, int StartColumn, int EndColumn, string Match, string Secret, string DecodePath)> seen,
        List<Finding> findings)
    {
        for (int i = 0; i < findings.Count; i++)
        {
            AddUniqueFinding(destination, seen, findings[i]);
        }
    }

    private static List<Finding> AddFinalizedFindings(
        List<Finding> destination,
        HashSet<(string RuleId, int StartLine, int EndLine, int StartColumn, int EndColumn, string Match, string Secret, string DecodePath)> seen,
        IReadOnlyList<Finding> findings,
        int overlapStartLine,
        int overlapStartColumn)
    {
        // The next scan starts at the overlap, so it can find again only the findings that start inside it. A finding
        // that starts earlier is final here even when it runs into the overlap; deferring it would lose it.
        var deferred = new List<Finding>();
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            if (finding.StartLine < overlapStartLine
                || (finding.StartLine == overlapStartLine && finding.StartColumn < overlapStartColumn))
            {
                AddUniqueFinding(destination, seen, finding);
            }
            else
            {
                deferred.Add(finding);
            }
        }

        return deferred;
    }

    private static void AddUniqueFinding(
        List<Finding> destination,
        HashSet<(string RuleId, int StartLine, int EndLine, int StartColumn, int EndColumn, string Match, string Secret, string DecodePath)> seen,
        Finding finding)
    {
        var key = (
            finding.RuleID,
            finding.StartLine,
            finding.EndLine,
            finding.StartColumn,
            finding.EndColumn,
            finding.Match,
            finding.Secret,
            string.Join('\u001f', finding.DecodePath));
        if (seen.Add(key))
        {
            destination.Add(finding);
        }
    }

    private static void RecordForceCutLine(SourceFragment fragment, HashSet<int> forceCutLines)
    {
        ReadOnlySpan<byte> content = fragment.Content.Span;
        if (content.Length != SourceFragmentForceCutBytes || content[^1] == (byte)'\n')
        {
            return;
        }

        CalculatePosition(
            content,
            fragment.StartLine,
            fragment.StartColumn,
            out int line,
            out _);
        forceCutLines.Add(line);
    }

    private static void RecordGitleaksAllowLines(
        ReadOnlySpan<byte> content,
        HashSet<int> allowedLines,
        ref int currentLine,
        ref int markerOffset)
    {
        ReadOnlySpan<byte> marker = "gitleaks:allow"u8;
        for (int i = 0; i < content.Length; i++)
        {
            byte value = content[i];
            if (value == marker[markerOffset])
            {
                markerOffset++;
                if (markerOffset == marker.Length)
                {
                    allowedLines.Add(currentLine);
                    markerOffset = 0;
                }
            }
            else
            {
                markerOffset = value == marker[0] ? 1 : 0;
            }

            if (value == (byte)'\n')
            {
                currentLine++;
                markerOffset = 0;
            }
        }
    }

    private static void CalculatePosition(
        ReadOnlySpan<byte> content,
        int startLine,
        int startColumn,
        out int line,
        out int column)
    {
        line = startLine;
        column = startColumn;
        for (int i = 0; i < content.Length; i++)
        {
            if (content[i] == (byte)'\n')
            {
                line++;
                column = 1;
            }
            else
            {
                column++;
                OperationStatus status = Rune.DecodeFromUtf8(content[i..], out _, out int bytesConsumed);
                if (status == OperationStatus.Done)
                {
                    i += bytesConsumed - 1;
                }
            }
        }
    }
}

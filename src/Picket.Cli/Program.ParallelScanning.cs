using Picket.Engine;
using Picket.Sources;
using Picket.Store;

namespace Picket;

internal static partial class Program
{
    static int GetScanDegree(int workItemCount, CompatibilityDiagnosticsSession? diagnosticsSession)
    {
        ScanParallelismDecision decision = ScanParallelismPolicy.Create(workItemCount);
        diagnosticsSession?.RecordScanParallelism(decision);
        return decision.WorkerCount;
    }

    static bool ScanSourceFiles(
        IReadOnlyList<SourceFile> files,
        int startFileIndex,
        Func<SourceFile, bool> shouldSkip,
        CompiledRuleSet rules,
        PicketIgnore picketIgnore,
        bool ignoreGitleaksAllow,
        int maxDecodeDepth,
        long? maxTargetBytes,
        bool nativeMode,
        long timeoutTimestamp,
        int maxDegreeOfParallelism,
        PicketScanCache? scanCache,
        CompatibilityDiagnosticsSession? diagnosticsSession,
        List<Finding> findings,
        CompatibilityScanMetrics? metrics,
        Action<IReadOnlyList<Finding>>? findingSink,
        out bool stopped,
        out Exception? error,
        CancellationToken cancellationToken)
    {
        int fileCount = files.Count - startFileIndex;
        var fileFindings = new IReadOnlyList<Finding>?[fileCount];
        var fileErrors = new Exception?[fileCount];
        var stoppedFiles = new bool[fileCount];

        void ScanFile(int resultIndex)
        {
            if (IsScanStopped(timeoutTimestamp, cancellationToken))
            {
                stoppedFiles[resultIndex] = true;
                return;
            }

            SourceFile file = files[startFileIndex + resultIndex];
            if (shouldSkip(file))
            {
                fileFindings[resultIndex] = [];
                return;
            }

            try
            {
                IReadOnlyList<Finding> sourceFindings = ApplySourceProvenance(
                    ScanSourceFileForParallelBatch(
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
                        metrics,
                        out stoppedFiles[resultIndex],
                        cancellationToken),
                    file);
                fileFindings[resultIndex] = sourceFindings;
                if (sourceFindings.Count != 0)
                {
                    findingSink?.Invoke(sourceFindings);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                fileErrors[resultIndex] = exception;
            }
        }

        if (maxDegreeOfParallelism == 1)
        {
            for (int resultIndex = 0; resultIndex < fileCount; resultIndex++)
            {
                ScanFile(resultIndex);
            }
        }
        else
        {
            rules.PrepareForScanning();
            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = maxDegreeOfParallelism,
            };
            Parallel.For(0, fileCount, options, ScanFile);
        }

        stopped = false;
        error = null;
        bool failureRecorded = false;
        for (int resultIndex = 0; resultIndex < fileCount; resultIndex++)
        {
            if (fileErrors[resultIndex] is not null)
            {
                if (!failureRecorded)
                {
                    error = fileErrors[resultIndex];
                    failureRecorded = true;
                }

                continue;
            }

            if (stoppedFiles[resultIndex])
            {
                if (!failureRecorded)
                {
                    stopped = true;
                    failureRecorded = true;
                }

                continue;
            }

            findings.AddRange(fileFindings[resultIndex] ?? []);
        }

        return !failureRecorded;
    }

    private static IReadOnlyList<Finding> ScanSourceFileForParallelBatch(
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
        if (file.Length > SourceFragmentReader.DefaultBufferSize)
        {
            return ScanSourceFileFragments(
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
                metrics,
                out stopped,
                cancellationToken);
        }

        stopped = false;
        byte[] input = file.ReadAllBytes();
        if (picketIgnore.TryIgnoreContentHash(input))
        {
            return [];
        }

        if (ShouldSkipFileContent(input, nativeMode, file.DisplayPath))
        {
            return ScanSkippedSourceContent(
                file,
                input,
                rules,
                ignoreGitleaksAllow,
                nativeMode,
                timeoutTimestamp,
                cancellationToken);
        }

        metrics?.AddBytes(input.LongLength);
        diagnosticsSession?.RecordScanInput();
        if (scanCache is not null
            && scanCache.TryRead(input, file.DisplayPath, file.SymlinkDisplayPath, out List<Finding>? cachedFindings))
        {
            diagnosticsSession?.RecordCacheHit();
            return cachedFindings;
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
            stopped = true;
            return [];
        }

        if (scanCache is not null && nativeMode)
        {
            scannedFindings = AnnotateFindingsForNativeCache(scannedFindings);
        }

        if (scanCache is not null)
        {
            scanCache.Write(input, file.DisplayPath, scannedFindings);
            diagnosticsSession?.RecordCacheWrite();
        }

        return scannedFindings;
    }
}

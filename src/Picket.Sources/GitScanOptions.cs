namespace Picket.Sources;

/// <summary>
/// Configures compatibility-mode git patch enumeration.
/// </summary>
/// <param name="root">The git repository path.</param>
/// <param name="logOptions">Optional raw git log options split the same way as Gitleaks.</param>
/// <param name="staged">A value indicating whether staged changes are scanned with <c>git diff --staged</c>.</param>
/// <param name="preCommit">A value indicating whether working tree changes are scanned with <c>git diff</c>.</param>
/// <param name="maxArchiveDepth">The maximum nested archive depth to enumerate.</param>
/// <param name="maxTargetBytes">The maximum archive entry size to yield, or <see langword="null" /> for no cap.</param>
/// <param name="isPathAllowed">An optional predicate that returns <see langword="true" /> for globally allowlisted archive entry paths.</param>
/// <param name="maxArchiveEntries">The maximum number of archive entries to enumerate, or 0 for no cap.</param>
/// <param name="maxArchiveBytes">The maximum number of decompressed archive bytes to enumerate, or <see langword="null" /> for no cap.</param>
/// <param name="warningSink">An optional callback that receives non-fatal source enumeration warnings.</param>
/// <param name="maxArchiveCompressionRatio">The maximum archive expansion ratio, or 0 for no cap.</param>
/// <param name="isCancellationRequested">An optional predicate that stops enumeration when it returns <see langword="true" />.</param>
/// <param name="identifyArchivesByContent">A value indicating whether binary archives are identified from content instead of Gitleaks-compatible path names.</param>
/// <param name="reportBinaryFiles">A value indicating whether added non-archive binary files are yielded as binary fragments so path-only rules can evaluate them.</param>
/// <param name="skippedArchiveSink">An optional callback that receives the path of each archive skipped because it exceeds <paramref name="maxArchiveDepth" />.</param>
public sealed class GitScanOptions(
    string root,
    string? logOptions = null,
    bool staged = false,
    bool preCommit = false,
    int maxArchiveDepth = 0,
    long? maxTargetBytes = null,
    Func<string, bool>? isPathAllowed = null,
    int maxArchiveEntries = ArchiveScanDefaults.DefaultMaxEntries,
    long? maxArchiveBytes = ArchiveScanDefaults.DefaultMaxBytes,
    Action<string>? warningSink = null,
    int maxArchiveCompressionRatio = ArchiveScanDefaults.DefaultMaxCompressionRatio,
    Func<bool>? isCancellationRequested = null,
    bool identifyArchivesByContent = false,
    bool reportBinaryFiles = false,
    Action<string>? skippedArchiveSink = null)
{
    /// <summary>
    /// Gets the full git repository path.
    /// </summary>
    public string Root { get; } = Path.GetFullPath(RequireRoot(root));

    /// <summary>
    /// Gets the optional raw git log options split the same way as Gitleaks.
    /// </summary>
    public string LogOptions { get; } = logOptions ?? string.Empty;

    /// <summary>
    /// Gets a value indicating whether staged changes are scanned with <c>git diff --staged</c>.
    /// </summary>
    public bool Staged { get; } = staged;

    /// <summary>
    /// Gets a value indicating whether working tree changes are scanned with <c>git diff</c>.
    /// </summary>
    public bool PreCommit { get; } = preCommit;

    /// <summary>
    /// Gets the maximum nested archive depth to enumerate.
    /// </summary>
    public int MaxArchiveDepth { get; } = RequireMaxArchiveDepth(maxArchiveDepth);

    /// <summary>
    /// Gets the maximum number of archive entries to enumerate, or 0 for no cap.
    /// </summary>
    public int MaxArchiveEntries { get; } = RequireMaxArchiveEntries(maxArchiveEntries);

    /// <summary>
    /// Gets the maximum number of decompressed archive bytes to enumerate, or <see langword="null" /> for no cap.
    /// </summary>
    public long? MaxArchiveBytes { get; } = RequireMaxArchiveBytes(maxArchiveBytes);

    /// <summary>
    /// Gets the maximum archive expansion ratio, or 0 for no cap.
    /// </summary>
    public int MaxArchiveCompressionRatio { get; } = RequireMaxArchiveCompressionRatio(maxArchiveCompressionRatio);

    /// <summary>
    /// Gets the maximum archive entry size to yield, or <see langword="null" /> for no cap.
    /// </summary>
    public long? MaxTargetBytes { get; } = RequireMaxTargetBytes(maxTargetBytes);

    /// <summary>
    /// Gets a value indicating whether binary archives are identified from content instead of Gitleaks-compatible path names.
    /// </summary>
    public bool IdentifyArchivesByContent { get; } = identifyArchivesByContent;

    /// <summary>
    /// Gets a value indicating whether added non-archive binary files are yielded as binary fragments.
    /// </summary>
    /// <remarks>
    /// Gitleaks skips non-archive binary patches, so strict compatibility leaves this disabled. Picket-native scans
    /// enable it so path-only rules such as <c>pkcs12-file</c> report committed binary files without text-scanning
    /// their bytes.
    /// </remarks>
    public bool ReportBinaryFiles { get; } = reportBinaryFiles;

    internal Func<string, bool>? IsPathAllowed { get; } = isPathAllowed;

    internal Action<string>? WarningSink { get; } = warningSink;

    internal Action<string>? SkippedArchiveSink { get; } = skippedArchiveSink;

    internal Func<bool>? IsCancellationRequested { get; } = isCancellationRequested;

    /// <summary>
    /// Gets the callback that receives each line Git writes to standard error that is not a known warning, as Git
    /// writes it. When set, a Git error or nonzero exit does not throw; <see cref="ExitSink" /> reports it instead, as
    /// Gitleaks logs and continues (sources/git.go <c>listenForStdErr</c>).
    /// </summary>
    internal Action<string>? ErrorLineSink { get; init; }

    /// <summary>
    /// Gets the callback that receives Git's exit code and whether Git wrote an error line, after Git exits, when
    /// <see cref="ErrorLineSink" /> is set.
    /// </summary>
    internal Action<int, bool>? ExitSink { get; init; }

    /// <summary>
    /// Gets the callback that receives the commit of each changed file Gitleaks reads from <c>git log</c>: every file
    /// that is not deleted and is not a binary file other than an archive (sources/git.go <c>Fragments</c>).
    /// </summary>
    internal Action<string>? DiffFileCommitSink { get; init; }

    private static string RequireRoot(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        return value;
    }

    private static int RequireMaxArchiveDepth(int value)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        return value;
    }

    private static int RequireMaxArchiveEntries(int value)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        return value;
    }

    private static long? RequireMaxArchiveBytes(long? value)
    {
        if (value.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value.Value);
        }

        return value;
    }

    private static int RequireMaxArchiveCompressionRatio(int value)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(value);
        return value;
    }

    private static long? RequireMaxTargetBytes(long? value)
    {
        if (value.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value.Value);
        }

        return value;
    }
}

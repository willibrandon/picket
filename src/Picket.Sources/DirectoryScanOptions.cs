using Picket.Engine;

namespace Picket.Sources;

/// <summary>
/// Configures compatibility-mode directory enumeration.
/// </summary>
/// <param name="root">The directory or file path to enumerate.</param>
/// <param name="maxTargetBytes">The maximum file size to yield, or <see langword="null" /> for no cap.</param>
/// <param name="followSymbolicLinks">A value indicating whether symbolic links are followed.</param>
/// <param name="maxArchiveDepth">The maximum nested archive depth to enumerate.</param>
/// <param name="isPathAllowed">An optional predicate that returns <see langword="true" /> for globally allowlisted paths.</param>
/// <param name="readPicketIgnoreFiles">A value indicating whether per-directory <c>.picketignore</c> files are read.</param>
/// <param name="readIgnoreFiles">A value indicating whether Scout-supported <c>.ignore</c>, <c>.rgignore</c>, and <c>.scoutignore</c> files are read.</param>
/// <param name="readGitIgnoreFiles">A value indicating whether Git ignore files are read.</param>
/// <param name="readGlobalGitIgnore">A value indicating whether the configured global Git ignore file is read.</param>
/// <param name="ignoreHidden">A value indicating whether hidden files and directories are ignored.</param>
/// <param name="readParentIgnoreFiles">A value indicating whether ignore files from parent directories above the root are read.</param>
/// <param name="ignoreFilePaths">Explicit ignore files to apply while traversing.</param>
/// <param name="maxArchiveEntries">The maximum number of archive entries to enumerate, or 0 for no cap.</param>
/// <param name="maxArchiveBytes">The maximum number of decompressed archive bytes to enumerate, or <see langword="null" /> for no cap.</param>
/// <param name="warningSink">An optional callback that receives non-fatal source enumeration warnings.</param>
/// <param name="maxArchiveCompressionRatio">The maximum archive expansion ratio, or 0 for no cap.</param>
/// <param name="isCancellationRequested">An optional predicate that stops enumeration when it returns <see langword="true" />.</param>
/// <param name="identifyArchivesByContent">A value indicating whether archive containers are identified from content instead of Gitleaks-compatible path names.</param>
/// <param name="preserveSourcePaths">A value indicating whether display paths preserve the source argument's absolute or working-directory-relative form.</param>
/// <param name="skippedArchiveSink">An optional callback that receives the display path of each archive skipped because it exceeds <paramref name="maxArchiveDepth" />.</param>
/// <param name="skippedLargeFileSink">An optional callback that receives the display path and byte length of each file skipped because it exceeds <paramref name="maxTargetBytes" />.</param>
public sealed class DirectoryScanOptions(
    string root,
    long? maxTargetBytes = null,
    bool followSymbolicLinks = false,
    int maxArchiveDepth = 0,
    Func<string, bool>? isPathAllowed = null,
    bool readPicketIgnoreFiles = false,
    bool readIgnoreFiles = false,
    bool readGitIgnoreFiles = false,
    bool readGlobalGitIgnore = false,
    bool ignoreHidden = false,
    bool readParentIgnoreFiles = false,
    IReadOnlyList<string>? ignoreFilePaths = null,
    int maxArchiveEntries = ArchiveScanDefaults.DefaultMaxEntries,
    long? maxArchiveBytes = ArchiveScanDefaults.DefaultMaxBytes,
    Action<string>? warningSink = null,
    int maxArchiveCompressionRatio = ArchiveScanDefaults.DefaultMaxCompressionRatio,
    Func<bool>? isCancellationRequested = null,
    bool identifyArchivesByContent = false,
    bool preserveSourcePaths = false,
    Action<string>? skippedArchiveSink = null,
    Action<string, long>? skippedLargeFileSink = null)
{
    private readonly string[] _ignoreFilePaths = RequireIgnoreFilePaths(ignoreFilePaths);

    /// <summary>
    /// Gets the full root path to enumerate.
    /// </summary>
    public string Root { get; } = Path.GetFullPath(RequireRoot(root));

    /// <summary>
    /// Gets a value indicating whether display paths preserve the source argument's absolute or working-directory-relative form.
    /// </summary>
    public bool PreserveSourcePaths { get; } = preserveSourcePaths;

    internal bool SourcePathIsFullyQualified { get; } = Path.IsPathFullyQualified(root);

    /// <summary>
    /// Gets the root as the caller gave it, which a Gitleaks walk keeps in the paths it reports.
    /// </summary>
    internal string SourcePath { get; } = root;

    /// <summary>
    /// Gets a value indicating whether the scan walks the root as Gitleaks does, with
    /// <see cref="GitleaksDirectoryWalker" />, instead of with the native walker and its ignore files.
    /// </summary>
    internal bool UseGitleaksTraversal { get; init; }

    /// <summary>
    /// Gets the log of a strict scan, which gets the lines Gitleaks writes while it walks the root.
    /// </summary>
    internal GitleaksLog? Log { get; init; }

    /// <summary>
    /// Gets the maximum file size to yield, or <see langword="null" /> for no cap.
    /// </summary>
    public long? MaxTargetBytes { get; } = RequireMaxTargetBytes(maxTargetBytes);

    /// <summary>
    /// Gets a value indicating whether symbolic links are followed.
    /// </summary>
    public bool FollowSymbolicLinks { get; } = followSymbolicLinks;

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
    /// Gets a value indicating whether archive containers are identified from content instead of Gitleaks-compatible path names.
    /// </summary>
    public bool IdentifyArchivesByContent { get; } = identifyArchivesByContent;

    /// <summary>
    /// Gets a value indicating whether per-directory <c>.picketignore</c> files are read.
    /// </summary>
    public bool ReadPicketIgnoreFiles { get; } = readPicketIgnoreFiles;

    /// <summary>
    /// Gets a value indicating whether Scout-supported <c>.ignore</c>, <c>.rgignore</c>, and <c>.scoutignore</c> files are read.
    /// </summary>
    public bool ReadIgnoreFiles { get; } = readIgnoreFiles;

    /// <summary>
    /// Gets a value indicating whether Git ignore files are read.
    /// </summary>
    public bool ReadGitIgnoreFiles { get; } = readGitIgnoreFiles;

    /// <summary>
    /// Gets a value indicating whether the configured global Git ignore file is read.
    /// </summary>
    public bool ReadGlobalGitIgnore { get; } = readGlobalGitIgnore;

    /// <summary>
    /// Gets a value indicating whether hidden files and directories are ignored.
    /// </summary>
    public bool IgnoreHidden { get; } = ignoreHidden;

    /// <summary>
    /// Gets a value indicating whether ignore files from parent directories above the root are read.
    /// </summary>
    public bool ReadParentIgnoreFiles { get; } = readParentIgnoreFiles;

    /// <summary>
    /// Gets explicit ignore files applied while traversing.
    /// </summary>
    public IReadOnlyList<string> IgnoreFilePaths => _ignoreFilePaths;

    internal Func<string, bool>? IsPathAllowed { get; } = isPathAllowed;

    internal Action<string>? WarningSink { get; } = warningSink;

    internal Action<string>? SkippedArchiveSink { get; } = skippedArchiveSink;

    internal Action<string, long>? SkippedLargeFileSink { get; } = skippedLargeFileSink;

    internal Func<bool>? IsCancellationRequested { get; } = isCancellationRequested;

    private static string RequireRoot(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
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

    private static string[] RequireIgnoreFilePaths(IReadOnlyList<string>? value)
    {
        if (value is null || value.Count == 0)
        {
            return [];
        }

        var paths = new string[value.Count];
        for (int i = 0; i < value.Count; i++)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(value[i]);
            paths[i] = value[i];
        }

        return paths;
    }
}

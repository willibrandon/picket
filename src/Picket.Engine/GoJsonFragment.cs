namespace Picket.Engine;

/// <summary>
/// A Gitleaks 8.30.1 <c>sources.Fragment</c> as Go's <c>json.Unmarshal</c> fills it; <c>WindowsFilePath</c> is tagged
/// <c>json:"-"</c> and never decoded.
/// </summary>
internal sealed class GoJsonFragment
{
    /// <summary>Gets or sets <c>Raw</c>.</summary>
    internal string Raw { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Bytes</c>, decoded from base64 or a number array; <see langword="null" /> for a nil slice.</summary>
    internal byte[]? Bytes { get; set; }

    /// <summary>Gets or sets <c>FilePath</c>.</summary>
    internal string FilePath { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>SymlinkFile</c>.</summary>
    internal string SymlinkFile { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>CommitSHA</c>.</summary>
    internal string CommitSha { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>StartLine</c>.</summary>
    internal long StartLine { get; set; }

    /// <summary>Gets or sets <c>CommitInfo</c>; <see langword="null" /> for a nil pointer.</summary>
    internal GoJsonCommitInfo? CommitInfo { get; set; }

    /// <summary>Gets or sets <c>InheritedFromFinding</c>.</summary>
    internal bool InheritedFromFinding { get; set; }
}

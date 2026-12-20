namespace Picket.Engine;

/// <summary>
/// A Gitleaks 8.30.1 <c>sources.CommitInfo</c> as Go's <c>json.Unmarshal</c> fills it.
/// </summary>
internal sealed class GoJsonCommitInfo
{
    /// <summary>Gets or sets <c>AuthorEmail</c>.</summary>
    internal string AuthorEmail { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>AuthorName</c>.</summary>
    internal string AuthorName { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Date</c>.</summary>
    internal string Date { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Message</c>.</summary>
    internal string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Remote</c>; <see langword="null" /> for a nil pointer.</summary>
    internal GoJsonRemoteInfo? Remote { get; set; }

    /// <summary>Gets or sets <c>SHA</c>.</summary>
    internal string Sha { get; set; } = string.Empty;
}

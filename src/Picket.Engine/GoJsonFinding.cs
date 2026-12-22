namespace Picket.Engine;

/// <summary>
/// A Gitleaks 8.30.1 <c>report.Finding</c> as Go's <c>json.Unmarshal</c> fills it from a baseline report.
/// </summary>
/// <remarks>
/// Only JSON-visible fields appear: <c>Line</c> is tagged <c>json:"-"</c> and <c>requiredFindings</c> is unexported.
/// Go <c>int</c> fields are 64-bit; strings decode to valid UTF-8 text.
/// </remarks>
internal sealed class GoJsonFinding
{
    /// <summary>Gets or sets <c>RuleID</c>.</summary>
    internal string RuleId { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Description</c>.</summary>
    internal string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>StartLine</c>.</summary>
    internal long StartLine { get; set; }

    /// <summary>Gets or sets <c>EndLine</c>.</summary>
    internal long EndLine { get; set; }

    /// <summary>Gets or sets <c>StartColumn</c>.</summary>
    internal long StartColumn { get; set; }

    /// <summary>Gets or sets <c>EndColumn</c>.</summary>
    internal long EndColumn { get; set; }

    /// <summary>Gets or sets <c>Match</c>.</summary>
    internal string Match { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Secret</c>.</summary>
    internal string Secret { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>File</c>.</summary>
    internal string File { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>SymlinkFile</c>.</summary>
    internal string SymlinkFile { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Commit</c>.</summary>
    internal string Commit { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Link</c>.</summary>
    internal string Link { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Entropy</c>, a Go <c>float32</c>.</summary>
    internal float Entropy { get; set; }

    /// <summary>Gets or sets <c>Author</c>.</summary>
    internal string Author { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Email</c>.</summary>
    internal string Email { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Date</c>.</summary>
    internal string Date { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Message</c>.</summary>
    internal string Message { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Tags</c>; <see langword="null" /> for a nil slice.</summary>
    internal List<string>? Tags { get; set; }

    /// <summary>Gets or sets <c>Fingerprint</c>.</summary>
    internal string Fingerprint { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Fragment</c>; <see langword="null" /> for a nil pointer.</summary>
    internal GoJsonFragment? Fragment { get; set; }
}

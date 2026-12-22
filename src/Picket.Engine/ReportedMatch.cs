namespace Picket.Engine;

/// <summary>
/// Where a match is reported in the original source, and the lines that suppression checks read.
/// </summary>
internal readonly struct ReportedMatch(
    int reportStart,
    int reportEnd,
    SourcePosition start,
    SourcePosition end,
    int lineStart,
    int lineEnd,
    int allowlistLineStart,
    int allowlistLineEnd,
    IReadOnlyList<string> decodeTags,
    IReadOnlyList<string> decodePath)
{
    /// <summary>
    /// Gets the reported start offset in the original source.
    /// </summary>
    internal int ReportStart { get; } = reportStart;

    /// <summary>
    /// Gets the reported exclusive end offset in the original source.
    /// </summary>
    internal int ReportEnd { get; } = reportEnd;

    internal SourcePosition Start { get; } = start;

    internal SourcePosition End { get; } = end;

    /// <summary>
    /// Gets the start of the reported line, which <c>gitleaks:allow</c> is checked against, in the original source.
    /// </summary>
    internal int LineStart { get; } = lineStart;

    /// <summary>
    /// Gets the exclusive end of the reported line in the original source.
    /// </summary>
    internal int LineEnd { get; } = lineEnd;

    /// <summary>
    /// Gets the start of the line that line allowlists read, in the scanned pass.
    /// </summary>
    internal int AllowlistLineStart { get; } = allowlistLineStart;

    /// <summary>
    /// Gets the exclusive end of the line that line allowlists read, in the scanned pass.
    /// </summary>
    internal int AllowlistLineEnd { get; } = allowlistLineEnd;

    internal IReadOnlyList<string> DecodeTags { get; } = decodeTags;

    internal IReadOnlyList<string> DecodePath { get; } = decodePath;
}

namespace Picket.Engine;

/// <summary>
/// The position and reported line of a match, computed the way Gitleaks computes them.
/// </summary>
internal readonly struct GitleaksSourceLocation(
    SourcePosition start,
    SourcePosition end,
    int lineStart,
    int lineEnd)
{
    internal SourcePosition Start { get; } = start;

    internal SourcePosition End { get; } = end;

    /// <summary>
    /// Gets the offset where the reported line starts; for a line after the first, that is the line feed before it.
    /// </summary>
    internal int LineStart { get; } = lineStart;

    /// <summary>
    /// Gets the exclusive offset where the reported line ends.
    /// </summary>
    internal int LineEnd { get; } = lineEnd;
}

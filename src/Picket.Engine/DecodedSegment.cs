namespace Picket.Engine;

internal readonly struct DecodedSegment(
    int decodedStart,
    int decodedEnd,
    int originalStart,
    int originalEnd,
    DecodedEncoding encodings,
    int depth,
    IReadOnlyList<string> decodePath,
    int encodedStart,
    int encodedEnd,
    IReadOnlyList<DecodedSegment> predecessors)
{
    internal int DecodedStart { get; } = decodedStart;

    internal int DecodedEnd { get; } = decodedEnd;

    internal int OriginalStart { get; } = originalStart;

    internal int OriginalEnd { get; } = originalEnd;

    internal DecodedEncoding Encodings { get; } = encodings;

    internal int Depth { get; } = depth;

    internal IReadOnlyList<string> DecodePath { get; } = decodePath;

    /// <summary>
    /// Gets the start of the encoded value in the text of the pass it was decoded from.
    /// </summary>
    internal int EncodedStart { get; } = encodedStart;

    /// <summary>
    /// Gets the exclusive end of the encoded value in the text of the pass it was decoded from.
    /// </summary>
    internal int EncodedEnd { get; } = encodedEnd;

    /// <summary>
    /// Gets every segment of the pass this segment was decoded from; empty for a first-pass segment.
    /// </summary>
    internal IReadOnlyList<DecodedSegment> Predecessors { get; } = predecessors;

    internal bool OverlapsDecoded(int start, int end)
    {
        return start < DecodedEnd && end > DecodedStart;
    }

    /// <summary>
    /// Returns whether a range overlaps or touches the decoded value, using Gitleaks' inclusive comparison.
    /// </summary>
    internal bool TouchesDecoded(int start, int end)
    {
        return start <= DecodedEnd && end >= DecodedStart;
    }
}

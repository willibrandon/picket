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

    /// <summary>
    /// Returns the index of the first segment whose decoded value ends at or after a position. A pass lists its
    /// segments in decoded order and they do not overlap, so the segments that overlap or touch a range form one run
    /// that starts at this index and ends before the first segment that starts after the range.
    /// </summary>
    /// <param name="segments">The segments of one pass, or a subset of them, in decoded order.</param>
    /// <param name="start">The start of the range.</param>
    /// <returns>The index, or the segment count when every segment ends before <paramref name="start" />.</returns>
    internal static int FindFirstTouching(IReadOnlyList<DecodedSegment> segments, int start)
    {
        int low = 0;
        int high = segments.Count;
        while (low < high)
        {
            int middle = low + ((high - low) / 2);
            if (segments[middle].DecodedEnd < start)
            {
                low = middle + 1;
            }
            else
            {
                high = middle;
            }
        }

        return low;
    }
}

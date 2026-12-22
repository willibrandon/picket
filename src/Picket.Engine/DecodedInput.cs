namespace Picket.Engine;

internal sealed class DecodedInput(
    byte[] bytes,
    IReadOnlyList<DecodedSourceMapSegment> sourceMap,
    IReadOnlyList<DecodedSegment> segments,
    bool isGitleaksDecoding = false)
{
    internal byte[] Bytes { get; } = bytes;

    internal IReadOnlyList<DecodedSourceMapSegment> SourceMap { get; } = sourceMap;

    internal IReadOnlyList<DecodedSegment> Segments { get; } = segments;

    /// <summary>
    /// Gets a value indicating whether <see cref="GitleaksDecoder" /> produced this pass, so matches map back to the
    /// source with Gitleaks' segment arithmetic instead of the source map.
    /// </summary>
    internal bool IsGitleaksDecoding { get; } = isGitleaksDecoding;

    internal static DecodedInput CreateOriginal(ReadOnlySpan<byte> input)
    {
        byte[] bytes = input.ToArray();
        IReadOnlyList<DecodedSourceMapSegment> sourceMap = bytes.Length == 0
            ? []
            : [new DecodedSourceMapSegment(0, bytes.Length, 0, bytes.Length, isLinear: true)];
        return new DecodedInput(bytes, sourceMap, []);
    }

    /// <summary>
    /// Copies a range of this pass unchanged into the next pass and records where it came from.
    /// </summary>
    internal void CopyRange(int start, int end, List<byte> output, List<DecodedSourceMapSegment> sourceMap)
    {
        if (start == end)
        {
            return;
        }

        int outputStart = output.Count;
        output.AddRange(Bytes.AsSpan(start, end - start));
        AppendSourceMap(start, end, outputStart, sourceMap);
    }

    internal void AppendSourceMap(int start, int end, int outputStart, List<DecodedSourceMapSegment> destination)
    {
        for (int i = FindFirstSourceMapSegmentEndingAfter(start); i < SourceMap.Count; i++)
        {
            DecodedSourceMapSegment segment = SourceMap[i];
            if (segment.DecodedStart >= end)
            {
                break;
            }

            if (!segment.OverlapsDecoded(start, end))
            {
                continue;
            }

            int overlapStart = Math.Max(start, segment.DecodedStart);
            int overlapEnd = Math.Min(end, segment.DecodedEnd);
            int copiedStart = outputStart + overlapStart - start;
            int copiedEnd = copiedStart + overlapEnd - overlapStart;
            int originalStart = segment.IsLinear
                ? segment.OriginalStart + overlapStart - segment.DecodedStart
                : segment.OriginalStart;
            int originalEnd = segment.IsLinear
                ? segment.OriginalStart + overlapEnd - segment.DecodedStart
                : segment.OriginalEnd;
            AppendSegment(destination, new DecodedSourceMapSegment(
                copiedStart,
                copiedEnd,
                originalStart,
                originalEnd,
                segment.IsLinear));
        }
    }

    internal bool TryMapRange(int start, int end, out int originalStart, out int originalEnd)
    {
        return TryMapRange(start, end, out originalStart, out originalEnd, out _, computeExact: false);
    }

    /// <summary>
    /// Maps a decoded range to the original source range it came from.
    /// </summary>
    /// <param name="start">The decoded start offset.</param>
    /// <param name="end">The decoded exclusive end offset.</param>
    /// <param name="originalStart">The original start offset.</param>
    /// <param name="originalEnd">The original exclusive end offset.</param>
    /// <param name="isExact">
    /// <see langword="true" /> when every decoded value the range touches is covered whole, so the original range is
    /// exactly the source text of the decoded range; <see langword="false" /> when the range covers part of a decoded
    /// value and the original range is the whole encoded value.
    /// </param>
    /// <returns><see langword="true" /> when the range maps to original source.</returns>
    internal bool TryMapRange(int start, int end, out int originalStart, out int originalEnd, out bool isExact)
    {
        return TryMapRange(start, end, out originalStart, out originalEnd, out isExact, computeExact: true);
    }

    private bool TryMapRange(
        int start,
        int end,
        out int originalStart,
        out int originalEnd,
        out bool isExact,
        bool computeExact)
    {
        isExact = true;
        originalStart = int.MaxValue;
        originalEnd = 0;
        bool found = false;
        for (int i = FindFirstSourceMapSegmentEndingAfter(start); i < SourceMap.Count; i++)
        {
            DecodedSourceMapSegment segment = SourceMap[i];
            if (segment.DecodedStart >= end)
            {
                break;
            }

            if (!segment.OverlapsDecoded(start, end))
            {
                continue;
            }

            int overlapStart = Math.Max(start, segment.DecodedStart);
            int overlapEnd = Math.Min(end, segment.DecodedEnd);
            int mappedStart = segment.IsLinear
                ? segment.OriginalStart + overlapStart - segment.DecodedStart
                : segment.OriginalStart;
            int mappedEnd = segment.IsLinear
                ? segment.OriginalStart + overlapEnd - segment.DecodedStart
                : segment.OriginalEnd;
            originalStart = Math.Min(originalStart, mappedStart);
            originalEnd = Math.Max(originalEnd, mappedEnd);
            found = true;
        }

        if (found && computeExact)
        {
            isExact = CoversAllDecodedText(start, end, originalStart, originalEnd);
        }

        return found;
    }

    /// <summary>
    /// Returns the index of the first source map segment that ends after a position. The source map lists the text of
    /// the pass in order, so every earlier segment ends at or before the position and cannot overlap a range that
    /// starts there.
    /// </summary>
    private int FindFirstSourceMapSegmentEndingAfter(int start)
    {
        int low = 0;
        int high = SourceMap.Count;
        while (low < high)
        {
            int middle = low + ((high - low) / 2);
            if (SourceMap[middle].DecodedEnd <= start)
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

    private bool CoversAllDecodedText(int start, int end, int originalStart, int originalEnd)
    {
        // The original range is exact only when every decoded byte that came from it lies inside the decoded range. A
        // range that covers part of a decoded value, or one piece of a value that a later pass split, maps to the whole
        // encoded value, which also produced decoded text outside the range.
        foreach (DecodedSourceMapSegment segment in SourceMap)
        {
            if (segment.OriginalStart >= originalEnd && segment.DecodedStart >= end)
            {
                break;
            }

            if (segment.OriginalEnd <= originalStart || segment.OriginalStart >= originalEnd)
            {
                continue;
            }

            int coveredStart;
            int coveredEnd;
            if (segment.IsLinear)
            {
                coveredStart = segment.DecodedStart + Math.Max(0, originalStart - segment.OriginalStart);
                coveredEnd = segment.DecodedEnd - Math.Max(0, segment.OriginalEnd - originalEnd);
            }
            else
            {
                coveredStart = segment.DecodedStart;
                coveredEnd = segment.DecodedEnd;
            }

            if (coveredStart < start || coveredEnd > end)
            {
                return false;
            }
        }

        return true;
    }

    internal static void AppendSegment(
        List<DecodedSourceMapSegment> destination,
        DecodedSourceMapSegment segment)
    {
        if (destination.Count != 0)
        {
            DecodedSourceMapSegment previous = destination[^1];
            if (previous.IsLinear
                && segment.IsLinear
                && previous.DecodedEnd == segment.DecodedStart
                && previous.OriginalEnd == segment.OriginalStart)
            {
                destination[^1] = new DecodedSourceMapSegment(
                    previous.DecodedStart,
                    segment.DecodedEnd,
                    previous.OriginalStart,
                    segment.OriginalEnd,
                    isLinear: true);
                return;
            }
        }

        destination.Add(segment);
    }
}

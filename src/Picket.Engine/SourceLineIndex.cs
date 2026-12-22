using System.Buffers;
using System.Text;

namespace Picket.Engine;

internal sealed class SourceLineIndex
{
    private readonly int _inputLength;
    private readonly int[] _lineStarts;
    private readonly int[] _utf8ContinuationOffsets;
    private readonly int _startColumn;
    private readonly int _startLine;

    private SourceLineIndex(
        int inputLength,
        int[] lineStarts,
        int[] utf8ContinuationOffsets,
        int startLine,
        int startColumn,
        FindingPositionKind positionKind)
    {
        _inputLength = inputLength;
        _lineStarts = lineStarts;
        _utf8ContinuationOffsets = utf8ContinuationOffsets;
        _startLine = startLine;
        _startColumn = startColumn;
        PositionKind = positionKind;
    }

    internal FindingPositionKind PositionKind { get; }

    internal static SourceLineIndex Create(
        ReadOnlySpan<byte> input,
        int startLine = 1,
        int startColumn = 1,
        FindingPositionKind positionKind = FindingPositionKind.GitleaksUtf8BytesInclusive)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(startLine, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(startColumn, 1);

        int lineCount = 1;
        foreach (byte value in input)
        {
            if (value == (byte)'\n')
            {
                lineCount++;
            }
        }

        int[] lineStarts = GC.AllocateUninitializedArray<int>(lineCount);
        lineStarts[0] = 0;
        int lineIndex = 1;
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] == (byte)'\n')
            {
                lineStarts[lineIndex++] = i + 1;
            }
        }

        int[] utf8ContinuationOffsets = positionKind == FindingPositionKind.UnicodeCodePointsExclusive
            ? CreateUtf8ContinuationOffsets(input)
            : [];
        return new SourceLineIndex(input.Length, lineStarts, utf8ContinuationOffsets, startLine, startColumn, positionKind);
    }

    internal SourcePosition FromExclusiveEndOffset(int startOffset, int endOffset)
    {
        if (PositionKind == FindingPositionKind.UnicodeCodePointsExclusive)
        {
            return FromOffset(endOffset);
        }

        return FromOffset(endOffset <= startOffset ? startOffset : endOffset - 1);
    }

    internal SourcePosition FromOffset(int offset)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, _inputLength);

        int lineIndex = Array.BinarySearch(_lineStarts, offset);
        if (lineIndex < 0)
        {
            lineIndex = ~lineIndex - 1;
        }

        int column;
        if (PositionKind == FindingPositionKind.UnicodeCodePointsExclusive)
        {
            int continuationCount = CountUtf8ContinuationOffsets(_lineStarts[lineIndex], offset);
            int firstColumn = lineIndex == 0 ? _startColumn : 1;
            column = offset - _lineStarts[lineIndex] - continuationCount + firstColumn;
        }
        else
        {
            column = lineIndex == 0
                ? offset - _lineStarts[lineIndex] + _startColumn
                : offset - _lineStarts[lineIndex] + 2;
        }

        return new SourcePosition(_startLine + lineIndex, column);
    }

    /// <summary>
    /// Computes the position and reported line of a match the way Gitleaks does.
    /// </summary>
    /// <param name="input">The text the index was created from.</param>
    /// <param name="start">The match start offset.</param>
    /// <param name="end">The exclusive match end offset.</param>
    /// <returns>The Gitleaks position and the range of the reported line.</returns>
    /// <remarks>
    /// This reproduces <c>detect/location.go</c> <c>location</c> and the line extension that follows it in
    /// <c>detect/detect.go</c> <c>detectRule</c>. Gitleaks measures a line from the line feed before it, so an offset on
    /// a line feed belongs to the next line, a match that ends just after a line feed ends at column 1 of the next
    /// line, and the reported line of any line after the first starts with that line feed. A match that runs onto a
    /// last line without a line feed keeps its start line as its end line, with end column 0, and the reported line of
    /// a match that starts on such a line runs from the start of the input.
    /// </remarks>
    internal GitleaksSourceLocation GetGitleaksLocation(ReadOnlySpan<byte> input, int start, int end)
    {
        int newlineCount = _lineStarts.Length - 1;

        // Gitleaks treats text without a line feed as if one followed it.
        int lineCount = newlineCount == 0 ? 1 : newlineCount;
        int startLine = 0;
        int endLine = 0;
        int startColumn = 0;
        int endColumn = 0;
        int lineStart = 0;
        int lineEnd = 0;

        // Line k spans from the line feed before it (or offset 0) up to its own line feed. A start belongs to the
        // first line whose line feed comes after it; an end belongs to the first line whose line feed is at or after
        // it, provided the end is past the line feed before that line.
        int startIndex = FindFirstNewlineAtOrAfter(start + 1, lineCount, newlineCount);
        bool startSet = startIndex < lineCount && GetGitleaksLineOrigin(startIndex, newlineCount) <= start;
        int endIndex = FindFirstNewlineAtOrAfter(end, lineCount, newlineCount);
        bool endSet = endIndex < lineCount && GetGitleaksLineOrigin(endIndex, newlineCount) < end;
        if (startSet)
        {
            startLine = startIndex;
            endLine = startIndex;
            startColumn = start - GetGitleaksLineOrigin(startIndex, newlineCount) + 1;
            lineStart = GetGitleaksLineOrigin(startIndex, newlineCount);
            lineEnd = GetNewlineOffset(startIndex, newlineCount);
        }

        if (endSet)
        {
            // Gitleaks visits lines in order, so an end on the start line or later replaces the start line's end.
            if (!startSet || endIndex >= startIndex)
            {
                endLine = endIndex;
                lineEnd = GetNewlineOffset(endIndex, newlineCount);
            }

            endColumn = end - GetGitleaksLineOrigin(endIndex, newlineCount);
        }

        if (!startSet)
        {
            int lastNewline = GetNewlineOffset(lineCount - 1, newlineCount);
            startColumn = start - lastNewline + 1;
            endColumn = end - lastNewline;
            startLine = lineCount;
            endLine = lineCount;
            lineStart = 0;
            lineEnd = Math.Max(end, 0);
            while (lineEnd < input.Length && input[lineEnd] is not ((byte)'\n' or (byte)'\r'))
            {
                lineEnd++;
            }
        }

        if (end > lineEnd)
        {
            lineEnd = end;
        }

        lineEnd = Math.Clamp(lineEnd, 0, input.Length);
        lineStart = Math.Clamp(lineStart, 0, lineEnd);
        return new GitleaksSourceLocation(
            new SourcePosition(_startLine + startLine, startLine == 0 ? startColumn + _startColumn - 1 : startColumn),
            new SourcePosition(_startLine + endLine, endLine == 0 ? endColumn + _startColumn - 1 : endColumn),
            lineStart,
            lineEnd);
    }

    private int FindFirstNewlineAtOrAfter(int offset, int lineCount, int newlineCount)
    {
        int lower = 0;
        int upper = lineCount;
        while (lower < upper)
        {
            int middle = lower + ((upper - lower) / 2);
            if (GetNewlineOffset(middle, newlineCount) < offset)
            {
                lower = middle + 1;
            }
            else
            {
                upper = middle;
            }
        }

        return lower;
    }

    private int GetNewlineOffset(int lineIndex, int newlineCount)
    {
        return newlineCount == 0 ? _inputLength : _lineStarts[lineIndex + 1] - 1;
    }

    private int GetGitleaksLineOrigin(int lineIndex, int newlineCount)
    {
        return lineIndex == 0 ? 0 : GetNewlineOffset(lineIndex - 1, newlineCount);
    }

    private static int[] CreateUtf8ContinuationOffsets(ReadOnlySpan<byte> input)
    {
        List<int>? offsets = null;
        int position = 0;
        while (position < input.Length)
        {
            OperationStatus status = Rune.DecodeFromUtf8(input[position..], out _, out int consumed);
            if (status != OperationStatus.Done)
            {
                position++;
                continue;
            }

            if (consumed > 1)
            {
                offsets ??= [];
                for (int i = 1; i < consumed; i++)
                {
                    offsets.Add(position + i);
                }
            }

            position += consumed;
        }

        return offsets is null ? [] : [.. offsets];
    }

    private int CountUtf8ContinuationOffsets(int start, int end)
    {
        if (_utf8ContinuationOffsets.Length == 0 || start >= end)
        {
            return 0;
        }

        int startIndex = LowerBound(_utf8ContinuationOffsets, start);
        int endIndex = LowerBound(_utf8ContinuationOffsets, end);
        return endIndex - startIndex;
    }

    private static int LowerBound(int[] values, int value)
    {
        int lower = 0;
        int upper = values.Length;
        while (lower < upper)
        {
            int middle = lower + ((upper - lower) / 2);
            if (values[middle] < value)
            {
                lower = middle + 1;
            }
            else
            {
                upper = middle;
            }
        }

        return lower;
    }
}

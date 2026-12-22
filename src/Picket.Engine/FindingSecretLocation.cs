namespace Picket.Engine;

/// <summary>
/// Describes where a finding's secret starts and ends in the scanned source.
/// </summary>
/// <param name="start">The position of the first secret character.</param>
/// <param name="end">The position just after the last secret character.</param>
/// <param name="isExact">
/// A value indicating whether the location covers exactly the source text the secret came from. A secret found in part
/// of a decoded value is located at the whole encoded value, so its location is not exact.
/// </param>
internal readonly struct FindingSecretLocation(SourcePosition start, SourcePosition end, bool isExact)
{
    internal SourcePosition Start { get; } = start;

    internal SourcePosition End { get; } = end;

    internal bool IsExact { get; } = isExact;

    internal bool Contains(FindingSecretLocation other)
    {
        return Compare(Start, other.Start) <= 0 && Compare(other.End, End) <= 0;
    }

    internal bool Overlaps(FindingSecretLocation other)
    {
        return Compare(Start, other.End) < 0 && Compare(other.Start, End) < 0;
    }

    internal bool IsSameExactLocation(FindingSecretLocation other)
    {
        return IsExact && other.IsExact && Start == other.Start && End == other.End;
    }

    internal static int Compare(SourcePosition left, SourcePosition right)
    {
        return left.Line != right.Line
            ? left.Line.CompareTo(right.Line)
            : left.Column.CompareTo(right.Column);
    }
}

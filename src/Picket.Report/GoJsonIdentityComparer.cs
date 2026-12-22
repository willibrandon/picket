namespace Picket.Report;

/// <summary>
/// Compares cycle-check keys: reference identity for maps and pointers, and
/// backing array plus offset and length for slices, as Go keys slices by
/// data pointer and length.
/// </summary>
internal sealed class GoJsonIdentityComparer : IEqualityComparer<object>
{
    /// <inheritdoc />
    public new bool Equals(object? x, object? y)
    {
        if (x is ValueTuple<GoValue[], int, int> left && y is ValueTuple<GoValue[], int, int> right)
        {
            return ReferenceEquals(left.Item1, right.Item1) && left.Item2 == right.Item2 && left.Item3 == right.Item3;
        }

        return ReferenceEquals(x, y);
    }

    /// <inheritdoc />
    public int GetHashCode(object obj)
    {
        if (obj is ValueTuple<GoValue[], int, int> slice)
        {
            return HashCode.Combine(System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(slice.Item1), slice.Item2, slice.Item3);
        }

        return System.Runtime.CompilerServices.RuntimeHelpers.GetHashCode(obj);
    }
}

namespace Picket.Report;

/// <summary>
/// Compares Go map keys with Go's == semantics.
/// </summary>
internal sealed class GoValueKeyComparer : IEqualityComparer<GoValue>
{
    private GoValueKeyComparer()
    {
    }

    /// <summary>
    /// Gets the shared instance.
    /// </summary>
    public static GoValueKeyComparer Instance { get; } = new();

    /// <inheritdoc />
    public bool Equals(GoValue x, GoValue y)
    {
        return GoValueEquality.Equal(x, y);
    }

    /// <inheritdoc />
    public int GetHashCode(GoValue obj)
    {
        GoValue value = obj.ToInterface();
        switch (value.Kind)
        {
            case GoKind.Invalid:
                return 0;
            case GoKind.String:
                var hash = new HashCode();
                hash.AddBytes(value.StringBytes);
                return hash.ToHashCode();
            case GoKind.Float32:
            case GoKind.Float64:
                double number = value.Float;
                return number == 0 ? 0 : number.GetHashCode();
            case GoKind.Bool:
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                return value.Int.GetHashCode();
            default:
                return value.Type!.GetHashCode();
        }
    }
}

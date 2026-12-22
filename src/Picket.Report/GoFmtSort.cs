namespace Picket.Report;

/// <summary>
/// Orders map entries as Go's internal/fmtsort does for printing and range.
/// </summary>
internal static class GoFmtSort
{
    /// <summary>
    /// Returns the map entries sorted by key.
    /// </summary>
    public static List<KeyValuePair<GoValue, GoValue>> Sort(GoValue map)
    {
        var entries = new List<KeyValuePair<GoValue, GoValue>>(map.Map.Entries());
        entries.Sort((a, b) => Compare(a.Key, b.Key));
        return entries;
    }

    /// <summary>
    /// Compares two keys of the same map.
    /// </summary>
    public static int Compare(GoValue a, GoValue b)
    {
        if (!ReferenceEquals(a.Type, b.Type))
        {
            return -1;
        }

        switch (a.Kind)
        {
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                return a.Int.CompareTo(b.Int);
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                return a.Uint.CompareTo(b.Uint);
            case GoKind.String:
                return a.StringBytes.AsSpan().SequenceCompareTo(b.StringBytes);
            case GoKind.Float32:
            case GoKind.Float64:
                return CompareFloat(a.Float, b.Float);
            case GoKind.Complex64:
            case GoKind.Complex128:
                int real = CompareFloat(a.Complex.Real, b.Complex.Real);
                return real != 0 ? real : CompareFloat(a.Complex.Imaginary, b.Complex.Imaginary);
            case GoKind.Bool:
                return a.Bool == b.Bool ? 0 : a.Bool ? 1 : -1;
            case GoKind.Pointer:
                return (a.Pointer?.Address ?? 0).CompareTo(b.Pointer?.Address ?? 0);
            case GoKind.Struct:
                for (int i = 0; i < a.Type!.Fields.Count; i++)
                {
                    int field = Compare(a.Field(i), b.Field(i));
                    if (field != 0)
                    {
                        return field;
                    }
                }

                return 0;
            case GoKind.Array:
                for (int i = 0; i < a.Len(); i++)
                {
                    int element = Compare(a.Index(i), b.Index(i));
                    if (element != 0)
                    {
                        return element;
                    }
                }

                return 0;
            case GoKind.Interface:
                if (a.IsNil)
                {
                    return b.IsNil ? 0 : -1;
                }

                if (b.IsNil)
                {
                    return 1;
                }

                GoValue innerA = a.Elem();
                GoValue innerB = b.Elem();
                if (!ReferenceEquals(innerA.Type, innerB.Type))
                {
                    return -1;
                }

                return Compare(innerA, innerB);
            default:
                throw new GoCallException("bad type in compare: " + a.Type!.Name);
        }
    }

    private static int CompareFloat(double a, double b)
    {
        bool nanA = double.IsNaN(a);
        bool nanB = double.IsNaN(b);
        if (nanA || nanB)
        {
            return nanA && nanB ? 0 : nanA ? -1 : 1;
        }

        return a < b ? -1 : a > b ? 1 : 0;
    }
}

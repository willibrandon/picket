namespace Picket.Report;

/// <summary>
/// Reproduces Go's numeric conversions on amd64.
/// </summary>
internal static class GoConvert
{
    /// <summary>
    /// Converts like Go's int64(f) on amd64: NaN and out-of-range values give
    /// math.MinInt64.
    /// </summary>
    public static long Float64ToInt64(double value)
    {
        if (double.IsNaN(value) || value >= 9.2233720368547758E18 || value < -9.2233720368547758E18)
        {
            return long.MinValue;
        }

        return (long)value;
    }

    /// <summary>
    /// Converts like Go's uint64(f) on amd64.
    /// </summary>
    public static ulong Float64ToUint64(double value)
    {
        if (double.IsNaN(value))
        {
            return 0x8000000000000000;
        }

        if (value < 9.2233720368547758E18)
        {
            return unchecked((ulong)Float64ToInt64(value));
        }

        double reduced = value - 9.2233720368547758E18;
        return unchecked((ulong)Float64ToInt64(reduced)) ^ 0x8000000000000000;
    }
}

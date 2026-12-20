namespace Picket.Report;

/// <summary>
/// Hands out stable fake heap addresses for printing Go pointers, maps, and slices.
/// </summary>
internal static class GoAddress
{
    private static long s_next = 0xc000010000;

    /// <summary>
    /// Gets the next fake address.
    /// </summary>
    public static ulong Next()
    {
        return (ulong)Interlocked.Add(ref s_next, 0x30);
    }
}

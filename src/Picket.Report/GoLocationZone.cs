namespace Picket.Report;

/// <summary>
/// One zone of a Go <c>time.Location</c>: an abbreviation, an offset, and whether it is daylight saving time.
/// </summary>
/// <param name="name">The abbreviation bytes, such as <c>CET</c>.</param>
/// <param name="offset">The offset in seconds east of UTC.</param>
/// <param name="isDst">Whether the zone is daylight saving time.</param>
internal sealed class GoLocationZone(byte[] name, int offset, bool isDst)
{
    /// <summary>Gets the abbreviation bytes.</summary>
    internal byte[] Name { get; } = name;

    /// <summary>Gets the offset in seconds east of UTC.</summary>
    internal int Offset { get; } = offset;

    /// <summary>Gets whether the zone is daylight saving time.</summary>
    internal bool IsDst { get; } = isDst;
}

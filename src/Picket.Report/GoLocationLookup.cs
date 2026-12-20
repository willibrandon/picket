namespace Picket.Report;

/// <summary>
/// The zone in effect at an instant, as Go's <c>Location.lookup</c> returns it.
/// </summary>
/// <param name="Name">The abbreviation bytes.</param>
/// <param name="Offset">The offset in seconds east of UTC.</param>
/// <param name="Start">The first Unix second of the zone's period, or <see cref="long.MinValue" />.</param>
/// <param name="End">The Unix second after the zone's period, or <see cref="long.MaxValue" />.</param>
/// <param name="IsDst">Whether the zone is daylight saving time.</param>
internal readonly record struct GoLocationLookup(byte[] Name, int Offset, long Start, long End, bool IsDst);

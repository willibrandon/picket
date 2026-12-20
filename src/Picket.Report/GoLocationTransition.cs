namespace Picket.Report;

/// <summary>
/// One transition of a Go <c>time.Location</c>: the Unix second at which a zone takes effect.
/// </summary>
/// <param name="When">The transition time in seconds since the Unix epoch.</param>
/// <param name="Index">The index of the zone that takes effect.</param>
internal readonly record struct GoLocationTransition(long When, byte Index);

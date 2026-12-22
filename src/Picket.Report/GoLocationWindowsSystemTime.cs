namespace Picket.Report;

/// <summary>
/// The fields of a Windows <c>SYSTEMTIME</c> transition date that Go reads for <c>time.Local</c>.
/// </summary>
/// <param name="Month">The month, or 0 when the zone has no daylight saving time.</param>
/// <param name="DayOfWeek">The weekday, 0 for Sunday.</param>
/// <param name="Day">The week of the month, 1 through 5, where 5 means the last.</param>
/// <param name="Hour">The hour.</param>
/// <param name="Minute">The minute.</param>
/// <param name="Second">The second.</param>
internal readonly record struct GoLocationWindowsSystemTime(int Month, int DayOfWeek, int Day, int Hour, int Minute, int Second);

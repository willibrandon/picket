using System.Globalization;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// A TOML offset date-time, as the Go <c>time.Time</c> that go-toml v2 decodes it to.
/// </summary>
/// <remarks>
/// go-toml builds the value with <c>time.Date</c>, which normalizes a leap second (<c>:60</c>) into the next minute,
/// and uses <c>time.UTC</c> for a zero offset and an unnamed fixed zone otherwise. The fields hold the normalized wall
/// clock in that zone.
/// </remarks>
/// <param name="Year">The year.</param>
/// <param name="Month">The month, 1 through 12.</param>
/// <param name="Day">The day of the month.</param>
/// <param name="Hour">The hour, 0 through 23.</param>
/// <param name="Minute">The minute, 0 through 59.</param>
/// <param name="Second">The second, 0 through 59.</param>
/// <param name="Nanosecond">The fraction of the second in nanoseconds.</param>
/// <param name="OffsetSeconds">The zone offset east of UTC in seconds; zero means UTC.</param>
internal readonly record struct GoTomlDateTime(
    int Year,
    int Month,
    int Day,
    int Hour,
    int Minute,
    int Second,
    int Nanosecond,
    int OffsetSeconds)
{
    /// <summary>Gets whether the zone is <c>time.UTC</c>.</summary>
    internal bool IsUtc => OffsetSeconds == 0;

    /// <summary>
    /// Creates a value the way <c>time.Date</c> does for validated TOML fields, carrying a leap second forward.
    /// </summary>
    /// <param name="date">The date.</param>
    /// <param name="time">The time of day.</param>
    /// <param name="offsetSeconds">The zone offset in seconds.</param>
    /// <returns>The normalized value.</returns>
    internal static GoTomlDateTime Create(GoTomlLocalDate date, GoTomlLocalTime time, int offsetSeconds)
    {
        int year = date.Year;
        int month = date.Month;
        int day = date.Day;
        int hour = time.Hour;
        int minute = time.Minute;
        int second = time.Second;
        if (second == 60)
        {
            second = 0;
            minute++;
            if (minute == 60)
            {
                minute = 0;
                hour++;
                if (hour == 24)
                {
                    hour = 0;
                    day++;
                    if (day > GoTomlValueDecoder.DaysIn(month, year))
                    {
                        day = 1;
                        month++;
                        if (month == 13)
                        {
                            month = 1;
                            year++;
                        }
                    }
                }
            }
        }

        return new GoTomlDateTime(year, month, day, hour, minute, second, time.Nanosecond, offsetSeconds);
    }

    /// <summary>
    /// Returns the text Go's <c>time.Time.String</c> returns, such as <c>1979-05-27 07:32:00 +0000 UTC</c> or
    /// <c>1979-05-27 00:32:00.5 -0700 -0700</c>.
    /// </summary>
    /// <returns>The date-time text.</returns>
    public override string ToString()
    {
        var builder = new StringBuilder(40);
        builder.Append(CultureInfo.InvariantCulture, $"{Year:D4}-{Month:D2}-{Day:D2} {Hour:D2}:{Minute:D2}:{Second:D2}");
        if (Nanosecond != 0)
        {
            builder.Append(CultureInfo.InvariantCulture, $".{Nanosecond:D9}");
            builder.Length = builder.ToString().TrimEnd('0').Length;
        }

        string offset = FormatOffset(OffsetSeconds);
        builder.Append(' ').Append(offset).Append(' ').Append(IsUtc ? "UTC" : offset);
        return builder.ToString();
    }

    private static string FormatOffset(int offsetSeconds)
    {
        int minutes = offsetSeconds / 60;
        char sign = '+';
        if (minutes < 0)
        {
            sign = '-';
            minutes = -minutes;
        }

        return string.Create(CultureInfo.InvariantCulture, $"{sign}{minutes / 60:D2}{minutes % 60:D2}");
    }
}

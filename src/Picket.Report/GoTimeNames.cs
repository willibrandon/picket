namespace Picket.Report;

/// <summary>
/// Go 1.24's month and weekday names and the <c>String</c> methods of <c>time.Month</c> and <c>time.Weekday</c>.
/// </summary>
internal static class GoTimeNames
{
    private static readonly byte[][] s_longMonths =
    [
        "January"u8.ToArray(),
        "February"u8.ToArray(),
        "March"u8.ToArray(),
        "April"u8.ToArray(),
        "May"u8.ToArray(),
        "June"u8.ToArray(),
        "July"u8.ToArray(),
        "August"u8.ToArray(),
        "September"u8.ToArray(),
        "October"u8.ToArray(),
        "November"u8.ToArray(),
        "December"u8.ToArray(),
    ];

    private static readonly byte[][] s_longDays =
    [
        "Sunday"u8.ToArray(),
        "Monday"u8.ToArray(),
        "Tuesday"u8.ToArray(),
        "Wednesday"u8.ToArray(),
        "Thursday"u8.ToArray(),
        "Friday"u8.ToArray(),
        "Saturday"u8.ToArray(),
    ];

    /// <summary>Gets the English month names, January first.</summary>
    internal static IReadOnlyList<byte[]> LongMonths => s_longMonths;

    /// <summary>Gets the English weekday names, Sunday first.</summary>
    internal static IReadOnlyList<byte[]> LongDays => s_longDays;

    /// <summary>Formats a month as Go's <c>Month.String</c> does.</summary>
    /// <param name="month">The month value.</param>
    /// <returns>The English name for 1 through 12; otherwise <c>%!Month(n)</c> with <c>n</c> printed as unsigned.</returns>
    internal static byte[] MonthString(long month)
    {
        if (month is >= 1 and <= 12)
        {
            return [.. s_longMonths[month - 1]];
        }

        return [.. "%!Month("u8, .. System.Text.Encoding.ASCII.GetBytes(unchecked((ulong)month).ToString(System.Globalization.CultureInfo.InvariantCulture)), (byte)')'];
    }

    /// <summary>Formats a weekday as Go's <c>Weekday.String</c> does.</summary>
    /// <param name="weekday">The weekday value, 0 for Sunday.</param>
    /// <returns>The English name for 0 through 6; otherwise <c>%!Weekday(n)</c> with <c>n</c> printed as unsigned.</returns>
    internal static byte[] WeekdayString(long weekday)
    {
        if (weekday is >= 0 and <= 6)
        {
            return [.. s_longDays[weekday]];
        }

        return [.. "%!Weekday("u8, .. System.Text.Encoding.ASCII.GetBytes(unchecked((ulong)weekday).ToString(System.Globalization.CultureInfo.InvariantCulture)), (byte)')'];
    }

    /// <summary>Gets the English name of a month in 1 through 12 without copying.</summary>
    /// <param name="month">The month.</param>
    /// <returns>The name.</returns>
    internal static ReadOnlySpan<byte> LongMonth(long month)
    {
        return s_longMonths[month - 1];
    }

    /// <summary>Gets the English name of a weekday in 0 through 6 without copying.</summary>
    /// <param name="weekday">The weekday.</param>
    /// <returns>The name.</returns>
    internal static ReadOnlySpan<byte> LongDay(long weekday)
    {
        return s_longDays[weekday];
    }
}

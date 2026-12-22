namespace Picket.Report;

/// <summary>
/// The proleptic Gregorian calendar arithmetic of Go 1.24's <c>time</c> package, over its unsigned "absolute" day count.
/// </summary>
/// <remarks>
/// Go counts absolute days from March 1 of a year far before year 1 so every reachable date is a non-negative
/// <c>uint64</c>, then splits days into centuries, years in the century, and days in the March-based year with
/// multiply-and-shift steps. The steps wrap exactly as Go's fixed-size integers do, which keeps results identical
/// even for out-of-range dates (see <c>src/time/time.go</c>, <c>dateToAbsDays</c> and <c>absDays.split</c>).
/// </remarks>
internal static class GoTimeCalendar
{
    /// <summary>Seconds per minute.</summary>
    internal const long SecondsPerMinute = 60;

    /// <summary>Seconds per hour.</summary>
    internal const long SecondsPerHour = 60 * SecondsPerMinute;

    /// <summary>Seconds per day.</summary>
    internal const long SecondsPerDay = 24 * SecondsPerHour;

    /// <summary>Days from March 1 through December 31.</summary>
    internal const long MarchThruDecember = 31 + 30 + 31 + 30 + 31 + 31 + 30 + 31 + 30 + 31;

    /// <summary>The year offset that makes absolute days non-negative.</summary>
    internal const ulong AbsoluteYears = 292277022400;

    /// <summary>Seconds from the absolute epoch to the internal epoch (January 1, year 1).</summary>
    internal const long AbsoluteToInternal = -(((long)AbsoluteYears * 365) + ((long)AbsoluteYears / 400 * 97) + MarchThruDecember) * SecondsPerDay;

    /// <summary>Seconds from the internal epoch to the absolute epoch.</summary>
    internal const long InternalToAbsolute = -AbsoluteToInternal;

    /// <summary>Seconds from the Unix epoch to the internal epoch.</summary>
    internal const long UnixToInternal = ((1969 * 365) + (1969 / 4) - (1969 / 100) + (1969 / 400)) * SecondsPerDay;

    /// <summary>Seconds from the internal epoch to the Unix epoch.</summary>
    internal const long InternalToUnix = -UnixToInternal;

    /// <summary>Seconds from the absolute epoch to the Unix epoch.</summary>
    internal const long AbsoluteToUnix = AbsoluteToInternal + InternalToUnix;

    /// <summary>Seconds from the Unix epoch to the absolute epoch.</summary>
    internal const long UnixToAbsolute = UnixToInternal + InternalToAbsolute;

    /// <summary>Seconds from the internal epoch to the monotonic wall-clock base (January 1, 1885).</summary>
    internal const long WallToInternal = ((1884 * 365) + (1884 / 4) - (1884 / 100) + (1884 / 400)) * SecondsPerDay;

    /// <summary>Converts a Unix second count to absolute seconds.</summary>
    /// <param name="unixSeconds">Seconds since the Unix epoch, already shifted to local time.</param>
    /// <returns>The absolute seconds, wrapping as Go does.</returns>
    internal static ulong UnixToAbsoluteSeconds(long unixSeconds)
    {
        return unchecked((ulong)(unixSeconds + UnixToAbsolute));
    }

    /// <summary>Converts a date to absolute days; the month must already be in 1 through 12.</summary>
    /// <param name="year">The year.</param>
    /// <param name="month">The month, 1 through 12.</param>
    /// <param name="day">The day of the month, which may be out of range.</param>
    /// <returns>The absolute day count.</returns>
    internal static ulong DateToAbsoluteDays(long year, long month, long day)
    {
        unchecked
        {
            uint absoluteMonth = (uint)month;
            uint janFeb = absoluteMonth < 3 ? 1u : 0u;
            absoluteMonth += 12 * janFeb;
            ulong shiftedYear = (ulong)year - janFeb + AbsoluteYears;
            uint absoluteYearDay = ((979 * absoluteMonth) - 2919) >> 5;
            ulong century = shiftedYear / 100;
            uint centuryYear = (uint)(shiftedYear % 100);
            uint centuryDay = 1461 * centuryYear / 4;
            ulong centuryDays = 146097 * century / 4;
            return centuryDays + (ulong)((long)(centuryDay + absoluteYearDay) + day - 1);
        }
    }

    /// <summary>Splits absolute days into century, year in century, and day in the March-based year.</summary>
    /// <param name="days">The absolute days.</param>
    /// <param name="century">The century.</param>
    /// <param name="centuryYear">The year within the century.</param>
    /// <param name="yearDay">The zero-based day within the March-based year.</param>
    internal static void Split(ulong days, out ulong century, out long centuryYear, out long yearDay)
    {
        unchecked
        {
            ulong d = (4 * days) + 3;
            century = d / 146097;
            uint centuryDays = (uint)(d % 146097) | 3;
            ulong product = 2939745UL * centuryDays;
            centuryYear = (uint)(product >> 32);
            yearDay = (uint)product / 2939745 / 4;
        }
    }

    /// <summary>Splits a March-based day of the year into a March-based month and day of the month.</summary>
    /// <param name="yearDay">The zero-based day within the March-based year.</param>
    /// <param name="day">The day of the month.</param>
    /// <returns>The March-based month, 3 through 14.</returns>
    internal static long SplitYearDay(long yearDay, out long day)
    {
        unchecked
        {
            uint d = (2141 * (uint)yearDay) + 197913;
            day = 1 + ((d & 0xFFFF) / 2141);
            return d >> 16;
        }
    }

    /// <summary>Gets 1 when the March-based day falls in January or February of the following calendar year.</summary>
    /// <param name="yearDay">The zero-based day within the March-based year.</param>
    /// <returns>1 or 0.</returns>
    internal static long JanFeb(long yearDay)
    {
        return yearDay >= MarchThruDecember ? 1 : 0;
    }

    /// <summary>Gets the calendar year.</summary>
    /// <param name="century">The century.</param>
    /// <param name="centuryYear">The year within the century.</param>
    /// <param name="janFeb">The January/February flag.</param>
    /// <returns>The year.</returns>
    internal static long Year(ulong century, long centuryYear, long janFeb)
    {
        return unchecked((long)((century * 100) - AbsoluteYears) + centuryYear + janFeb);
    }

    /// <summary>Gets 1 for a leap year.</summary>
    /// <param name="century">The century.</param>
    /// <param name="centuryYear">The year within the century.</param>
    /// <returns>1 or 0.</returns>
    internal static long Leap(ulong century, long centuryYear)
    {
        long divisibleBy4 = centuryYear % 4 == 0 ? 1 : 0;
        long notCentury = centuryYear != 0 ? 1 : 0;
        long divisibleBy400 = century % 4 == 0 ? 1 : 0;
        return divisibleBy4 & (notCentury | divisibleBy400);
    }

    /// <summary>Gets the date of absolute days.</summary>
    /// <param name="days">The absolute days.</param>
    /// <param name="month">The month.</param>
    /// <param name="day">The day of the month.</param>
    /// <returns>The year.</returns>
    internal static long Date(ulong days, out long month, out long day)
    {
        Split(days, out ulong century, out long centuryYear, out long yearDay);
        long absoluteMonth = SplitYearDay(yearDay, out day);
        long janFeb = JanFeb(yearDay);
        month = absoluteMonth - (janFeb * 12);
        return Year(century, centuryYear, janFeb);
    }

    /// <summary>Gets the year and one-based day of the year of absolute days.</summary>
    /// <param name="days">The absolute days.</param>
    /// <param name="yearDay">The day of the year, 1 through 366.</param>
    /// <returns>The year.</returns>
    internal static long YearYearDay(ulong days, out long yearDay)
    {
        Split(days, out ulong century, out long centuryYear, out long absoluteYearDay);
        long janFeb = JanFeb(absoluteYearDay);
        long leap = Leap(century, centuryYear);
        yearDay = absoluteYearDay + (1 + 31 + 28) + (leap & ~janFeb) - (365 * janFeb);
        return Year(century, centuryYear, janFeb);
    }

    /// <summary>Gets the weekday of absolute days, 0 for Sunday.</summary>
    /// <param name="days">The absolute days.</param>
    /// <returns>The weekday.</returns>
    internal static long Weekday(ulong days)
    {
        return (long)(unchecked(days + 3) % 7);
    }

    /// <summary>Gets the time of day of absolute seconds.</summary>
    /// <param name="absoluteSeconds">The absolute seconds.</param>
    /// <param name="minute">The minute.</param>
    /// <param name="second">The second.</param>
    /// <returns>The hour.</returns>
    internal static long Clock(ulong absoluteSeconds, out long minute, out long second)
    {
        long seconds = (long)(absoluteSeconds % SecondsPerDay);
        long hour = seconds / SecondsPerHour;
        seconds -= hour * SecondsPerHour;
        minute = seconds / SecondsPerMinute;
        second = seconds - (minute * SecondsPerMinute);
        return hour;
    }

    /// <summary>Reports whether a year is a leap year, as Go's <c>isLeap</c> does.</summary>
    /// <param name="year">The year.</param>
    /// <returns><see langword="true" /> for a leap year.</returns>
    internal static bool IsLeap(long year)
    {
        long mask = year % 25 != 0 ? 3 : 0xF;
        return (year & mask) == 0;
    }

    /// <summary>Gets the days before the first of a month in a non-leap year, as Go's <c>daysBefore</c> does.</summary>
    /// <param name="month">The month.</param>
    /// <returns>The day count.</returns>
    internal static long DaysBefore(long month)
    {
        long adjustment = month >= 3 ? -2 : 0;
        return unchecked(((214 * month) - 211) / 7) + adjustment;
    }

    /// <summary>Gets the days in a month, as Go's <c>daysIn</c> does.</summary>
    /// <param name="month">The month.</param>
    /// <param name="year">The year.</param>
    /// <returns>The day count.</returns>
    internal static long DaysIn(long month, long year)
    {
        if (month == 2)
        {
            return IsLeap(year) ? 29 : 28;
        }

        return 30 + ((month + (month >> 3)) & 1);
    }

    /// <summary>Normalizes <paramref name="low" /> into 0 through <paramref name="numberBase" /> - 1 by carrying into <paramref name="high" />.</summary>
    /// <param name="high">The higher unit.</param>
    /// <param name="low">The lower unit.</param>
    /// <param name="numberBase">The number of lower units per higher unit.</param>
    internal static void Normalize(ref long high, ref long low, long numberBase)
    {
        unchecked
        {
            if (low < 0)
            {
                long n = ((-low - 1) / numberBase) + 1;
                high -= n;
                low += n * numberBase;
            }

            if (low >= numberBase)
            {
                long n = low / numberBase;
                high += n;
                low -= n * numberBase;
            }
        }
    }
}

using Picket.Engine;
using System.Diagnostics;

namespace Picket.Report;

/// <summary>
/// A Go 1.24 <c>time.Time</c>: wall-clock seconds and nanoseconds, a location, and the optional monotonic clock reading
/// that <see cref="Now" /> carries.
/// </summary>
/// <remarks>
/// <para>
/// The fields use Go's exact encoding (<c>src/time/time.go</c>): <c>wall</c> holds the nanoseconds in its low 30 bits
/// and, when its top bit is set, 33 bits of seconds since 1885 with <c>ext</c> holding the monotonic reading; otherwise
/// <c>ext</c> holds seconds since January 1, year 1. A <see langword="null" /> location means UTC. The default value is Go's
/// zero <c>Time</c>.
/// </para>
/// <para>
/// Durations are <see cref="long" /> nanoseconds (see <see cref="GoDuration" />), Go <c>int</c> results are
/// <see cref="long" />, months and weekdays are <see cref="long" /> (see <see cref="GoTimeNames" />), and Go strings are
/// UTF-8 bytes. <see cref="Equals(GoTime)" /> is Go's <c>==</c>, which compares the encoding and location reference;
/// <see cref="Equal" /> is Go's <c>Time.Equal</c>, which compares instants.
/// </para>
/// </remarks>
internal struct GoTime : IEquatable<GoTime>
{
    private const ulong HasMonotonic = 1UL << 63;
    private const long MaxWall = GoTimeCalendar.WallToInternal + ((1L << 33) - 1);
    private const long MinWall = GoTimeCalendar.WallToInternal;
    private const ulong NsecMask = (1UL << 30) - 1;
    private const int NsecShift = 30;
    private const long UnixEpochTicks = 621355968000000000;
    private const byte BinaryVersionV1 = 1;
    private const byte BinaryVersionV2 = 2;

    private static readonly long s_startNano = RuntimeNano() - 1;

    private ulong _wall;
    private long _ext;
    private GoLocation? _loc;

    private GoTime(ulong wall, long ext, GoLocation? loc)
    {
        _wall = wall;
        _ext = ext;
        _loc = loc;
    }

    /// <summary>Gets Go's raw <c>wall</c> field.</summary>
    internal readonly ulong Wall => _wall;

    /// <summary>Gets Go's raw <c>ext</c> field.</summary>
    internal readonly long Ext => _ext;

    /// <summary>Gets Go's raw <c>loc</c> field; <see langword="null" /> means UTC.</summary>
    internal readonly GoLocation? RawLocation => _loc;

    /// <summary>Gets whether the value carries a monotonic clock reading.</summary>
    internal readonly bool HasMonotonicReading => (_wall & HasMonotonic) != 0;

    /// <summary>Gets the monotonic clock reading in nanoseconds since process start, or 0.</summary>
    internal readonly long MonotonicReading => HasMonotonicReading ? _ext : 0;

    /// <summary>Returns the current local time with a monotonic reading, as Go's <c>time.Now</c> does.</summary>
    /// <returns>The time in <see cref="GoLocation.Local" />.</returns>
    internal static GoTime Now()
    {
        long ticks = DateTime.UtcNow.Ticks - UnixEpochTicks;
        long sec = Math.DivRem(ticks, TimeSpan.TicksPerSecond, out long remainder);
        if (remainder < 0)
        {
            sec--;
            remainder += TimeSpan.TicksPerSecond;
        }

        long nsec = remainder * 100;
        long mono = MonotonicNow();
        sec += GoTimeCalendar.UnixToInternal - MinWall;
        if (unchecked((ulong)sec) >> 33 != 0)
        {
            return new GoTime((ulong)nsec, sec + MinWall, GoLocation.Local);
        }

        return new GoTime(HasMonotonic | ((ulong)sec << NsecShift) | (ulong)nsec, mono, GoLocation.Local);
    }

    /// <summary>Creates a time from Go's raw <c>wall</c>, <c>ext</c>, and <c>loc</c> fields, for tests and diagnostics.</summary>
    /// <param name="wall">The <c>wall</c> field.</param>
    /// <param name="ext">The <c>ext</c> field.</param>
    /// <param name="loc">The <c>loc</c> field; <see langword="null" /> means UTC.</param>
    /// <returns>The time.</returns>
    internal static GoTime FromEncoding(ulong wall, long ext, GoLocation? loc)
    {
        return new GoTime(wall, ext, loc);
    }

    /// <summary>Returns the local time of a Unix instant, as Go's <c>time.Unix</c> does.</summary>
    /// <param name="sec">Seconds since the Unix epoch.</param>
    /// <param name="nsec">Nanoseconds, which may be outside 0 through 999999999.</param>
    /// <returns>The time in <see cref="GoLocation.Local" />.</returns>
    internal static GoTime Unix(long sec, long nsec)
    {
        unchecked
        {
            if (nsec < 0 || nsec >= 1_000_000_000)
            {
                long n = nsec / 1_000_000_000;
                sec += n;
                nsec -= n * 1_000_000_000;
                if (nsec < 0)
                {
                    nsec += 1_000_000_000;
                    sec--;
                }
            }

            return UnixTime(sec, (int)nsec);
        }
    }

    /// <summary>Returns the local time of a Unix millisecond count, as Go's <c>time.UnixMilli</c> does.</summary>
    /// <param name="msec">Milliseconds since the Unix epoch.</param>
    /// <returns>The time.</returns>
    internal static GoTime UnixMilli(long msec)
    {
        return Unix(msec / 1000, msec % 1000 * 1_000_000);
    }

    /// <summary>Returns the local time of a Unix microsecond count, as Go's <c>time.UnixMicro</c> does.</summary>
    /// <param name="usec">Microseconds since the Unix epoch.</param>
    /// <returns>The time.</returns>
    internal static GoTime UnixMicro(long usec)
    {
        return Unix(usec / 1_000_000, usec % 1_000_000 * 1000);
    }

    /// <summary>Returns the time of a normalized date in a location, as Go's <c>time.Date</c> does.</summary>
    /// <param name="year">The year.</param>
    /// <param name="month">The month; values outside 1 through 12 carry into the year.</param>
    /// <param name="day">The day of the month; out-of-range values carry.</param>
    /// <param name="hour">The hour.</param>
    /// <param name="min">The minute.</param>
    /// <param name="sec">The second.</param>
    /// <param name="nsec">The nanosecond.</param>
    /// <param name="loc">The location.</param>
    /// <returns>The time.</returns>
    /// <exception cref="GoTimePanicException">When <paramref name="loc" /> is <see langword="null" />.</exception>
    internal static GoTime Date(long year, long month, long day, long hour, long min, long sec, long nsec, GoLocation? loc)
    {
        if (loc is null)
        {
            throw new GoTimePanicException("time: missing Location in call to Date");
        }

        unchecked
        {
            long m = month - 1;
            GoTimeCalendar.Normalize(ref year, ref m, 12);
            month = m + 1;
            GoTimeCalendar.Normalize(ref sec, ref nsec, 1_000_000_000);
            GoTimeCalendar.Normalize(ref min, ref sec, 60);
            GoTimeCalendar.Normalize(ref hour, ref min, 60);
            GoTimeCalendar.Normalize(ref day, ref hour, 24);
            long unix = ((long)GoTimeCalendar.DateToAbsoluteDays(year, month, day) * GoTimeCalendar.SecondsPerDay)
                + ((hour * GoTimeCalendar.SecondsPerHour) + (min * GoTimeCalendar.SecondsPerMinute) + sec)
                + GoTimeCalendar.AbsoluteToUnix;
            GoLocationLookup zone = loc.Lookup(unix);
            int offset = zone.Offset;
            if (offset != 0)
            {
                long utc = unix - offset;
                if (utc < zone.Start || utc >= zone.End)
                {
                    offset = loc.Lookup(utc).Offset;
                }

                unix -= offset;
            }

            GoTime t = UnixTime(unix, (int)nsec);
            t.SetLocation(loc);
            return t;
        }
    }

    /// <summary>Parses a time in UTC, or in the local zone for a matching offset, as Go's <c>time.Parse</c> does.</summary>
    /// <param name="layout">The layout bytes.</param>
    /// <param name="value">The value bytes.</param>
    /// <param name="result">The time; Go's zero time on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParse(ReadOnlySpan<byte> layout, ReadOnlySpan<byte> value, out GoTime result, out byte[]? error)
    {
        return GoTimeParser.TryParse(layout, value, GoLocation.Utc, GoLocation.Local, out result, out error);
    }

    /// <summary>Parses a time in a location, as Go's <c>time.ParseInLocation</c> does.</summary>
    /// <param name="layout">The layout bytes.</param>
    /// <param name="value">The value bytes.</param>
    /// <param name="loc">The location.</param>
    /// <param name="result">The time; Go's zero time on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParseInLocation(ReadOnlySpan<byte> layout, ReadOnlySpan<byte> value, GoLocation loc, out GoTime result, out byte[]? error)
    {
        return GoTimeParser.TryParse(layout, value, loc, loc, out result, out error);
    }

    /// <summary>Returns the time elapsed since <paramref name="t" />, as Go's <c>time.Since</c> does.</summary>
    /// <param name="t">The time.</param>
    /// <returns>The duration in nanoseconds.</returns>
    internal static long Since(GoTime t)
    {
        if (t.HasMonotonicReading)
        {
            return SubtractMonotonic(MonotonicNow(), t._ext);
        }

        return Now().Sub(t);
    }

    /// <summary>Returns the time until <paramref name="t" />, as Go's <c>time.Until</c> does.</summary>
    /// <param name="t">The time.</param>
    /// <returns>The duration in nanoseconds.</returns>
    internal static long Until(GoTime t)
    {
        if (t.HasMonotonicReading)
        {
            return SubtractMonotonic(t._ext, MonotonicNow());
        }

        return t.Sub(Now());
    }

    /// <summary>Reports whether this is the zero time, January 1, year 1, 00:00:00 UTC.</summary>
    /// <returns><see langword="true" /> for the zero time.</returns>
    internal readonly bool IsZero()
    {
        return Sec() == 0 && Nsec() == 0;
    }

    /// <summary>Reports whether this instant is after <paramref name="u" />.</summary>
    /// <param name="u">The other time.</param>
    /// <returns>The comparison.</returns>
    internal readonly bool After(GoTime u)
    {
        if ((_wall & u._wall & HasMonotonic) != 0)
        {
            return _ext > u._ext;
        }

        long ts = Sec();
        long us = u.Sec();
        return ts > us || (ts == us && Nsec() > u.Nsec());
    }

    /// <summary>Reports whether this instant is before <paramref name="u" />.</summary>
    /// <param name="u">The other time.</param>
    /// <returns>The comparison.</returns>
    internal readonly bool Before(GoTime u)
    {
        if ((_wall & u._wall & HasMonotonic) != 0)
        {
            return _ext < u._ext;
        }

        long ts = Sec();
        long us = u.Sec();
        return ts < us || (ts == us && Nsec() < u.Nsec());
    }

    /// <summary>Compares instants: -1 before, 0 equal, +1 after.</summary>
    /// <param name="u">The other time.</param>
    /// <returns>The comparison.</returns>
    internal readonly long Compare(GoTime u)
    {
        long tc;
        long uc;
        if ((_wall & u._wall & HasMonotonic) != 0)
        {
            tc = _ext;
            uc = u._ext;
        }
        else
        {
            tc = Sec();
            uc = u.Sec();
            if (tc == uc)
            {
                tc = Nsec();
                uc = u.Nsec();
            }
        }

        return tc < uc ? -1 : tc > uc ? 1 : 0;
    }

    /// <summary>Reports whether two times are the same instant, as Go's <c>Time.Equal</c> does.</summary>
    /// <param name="u">The other time.</param>
    /// <returns>The comparison.</returns>
    internal readonly bool Equal(GoTime u)
    {
        if ((_wall & u._wall & HasMonotonic) != 0)
        {
            return _ext == u._ext;
        }

        return Sec() == u.Sec() && Nsec() == u.Nsec();
    }

    /// <summary>Gets the year, month, and day.</summary>
    /// <returns>The date.</returns>
    internal readonly (long Year, long Month, long Day) Date()
    {
        long year = GoTimeCalendar.Date(Days(AbsoluteSeconds()), out long month, out long day);
        return (year, month, day);
    }

    /// <summary>Gets the year.</summary>
    /// <returns>The year.</returns>
    internal readonly long Year()
    {
        GoTimeCalendar.Split(Days(AbsoluteSeconds()), out ulong century, out long centuryYear, out long yearDay);
        return GoTimeCalendar.Year(century, centuryYear, GoTimeCalendar.JanFeb(yearDay));
    }

    /// <summary>Gets the month, 1 through 12.</summary>
    /// <returns>The month.</returns>
    internal readonly long Month()
    {
        GoTimeCalendar.Split(Days(AbsoluteSeconds()), out _, out _, out long yearDay);
        long absoluteMonth = GoTimeCalendar.SplitYearDay(yearDay, out _);
        return absoluteMonth - (GoTimeCalendar.JanFeb(yearDay) * 12);
    }

    /// <summary>Gets the day of the month.</summary>
    /// <returns>The day.</returns>
    internal readonly long Day()
    {
        GoTimeCalendar.Split(Days(AbsoluteSeconds()), out _, out _, out long yearDay);
        GoTimeCalendar.SplitYearDay(yearDay, out long day);
        return day;
    }

    /// <summary>Gets the weekday, 0 for Sunday.</summary>
    /// <returns>The weekday.</returns>
    internal readonly long Weekday()
    {
        return GoTimeCalendar.Weekday(Days(AbsoluteSeconds()));
    }

    /// <summary>Gets the ISO 8601 year and week number.</summary>
    /// <returns>The ISO year and week, 1 through 53.</returns>
    internal readonly (long Year, long Week) ISOWeek()
    {
        ulong days = Days(AbsoluteSeconds());
        ulong thursday = unchecked(days + (ulong)(4 - (GoTimeCalendar.Weekday(days - 1) + 1)));
        long year = GoTimeCalendar.YearYearDay(thursday, out long yearDay);
        return (year, ((yearDay - 1) / 7) + 1);
    }

    /// <summary>Gets the hour, minute, and second.</summary>
    /// <returns>The clock.</returns>
    internal readonly (long Hour, long Minute, long Second) Clock()
    {
        long hour = GoTimeCalendar.Clock(AbsoluteSeconds(), out long minute, out long second);
        return (hour, minute, second);
    }

    /// <summary>Gets the hour, 0 through 23.</summary>
    /// <returns>The hour.</returns>
    internal readonly long Hour()
    {
        return (long)(AbsoluteSeconds() % GoTimeCalendar.SecondsPerDay) / GoTimeCalendar.SecondsPerHour;
    }

    /// <summary>Gets the minute, 0 through 59.</summary>
    /// <returns>The minute.</returns>
    internal readonly long Minute()
    {
        return (long)(AbsoluteSeconds() % GoTimeCalendar.SecondsPerHour) / GoTimeCalendar.SecondsPerMinute;
    }

    /// <summary>Gets the second, 0 through 59.</summary>
    /// <returns>The second.</returns>
    internal readonly long Second()
    {
        return (long)(AbsoluteSeconds() % GoTimeCalendar.SecondsPerMinute);
    }

    /// <summary>Gets the nanosecond, 0 through 999999999.</summary>
    /// <returns>The nanosecond.</returns>
    internal readonly long Nanosecond()
    {
        return Nsec();
    }

    /// <summary>Gets the day of the year, 1 through 366.</summary>
    /// <returns>The day of the year.</returns>
    internal readonly long YearDay()
    {
        GoTimeCalendar.YearYearDay(Days(AbsoluteSeconds()), out long yearDay);
        return yearDay;
    }

    /// <summary>Returns the time plus a duration, as Go's <c>Time.Add</c> does.</summary>
    /// <param name="d">The duration in nanoseconds.</param>
    /// <returns>The time.</returns>
    internal readonly GoTime Add(long d)
    {
        unchecked
        {
            GoTime t = this;
            long dsec = d / 1_000_000_000;
            int nsec = t.Nsec() + (int)(d % 1_000_000_000);
            if (nsec >= 1_000_000_000)
            {
                dsec++;
                nsec -= 1_000_000_000;
            }
            else if (nsec < 0)
            {
                dsec--;
                nsec += 1_000_000_000;
            }

            t._wall = (t._wall & ~NsecMask) | (uint)nsec;
            t.AddSeconds(dsec);
            if (t.HasMonotonicReading)
            {
                long te = t._ext + d;
                if ((d < 0 && te > t._ext) || (d > 0 && te < t._ext))
                {
                    t.StripMonotonic();
                }
                else
                {
                    t._ext = te;
                }
            }

            return t;
        }
    }

    /// <summary>Returns this time minus <paramref name="u" />, saturating, as Go's <c>Time.Sub</c> does.</summary>
    /// <param name="u">The other time.</param>
    /// <returns>The duration in nanoseconds.</returns>
    internal readonly long Sub(GoTime u)
    {
        if ((_wall & u._wall & HasMonotonic) != 0)
        {
            return SubtractMonotonic(_ext, u._ext);
        }

        long d = unchecked(((Sec() - u.Sec()) * GoDuration.Second) + (Nsec() - u.Nsec()));
        if (u.Add(d).Equal(this))
        {
            return d;
        }

        return Before(u) ? GoDuration.MinDuration : GoDuration.MaxDuration;
    }

    /// <summary>Adds years, months, and days and normalizes, as Go's <c>Time.AddDate</c> does.</summary>
    /// <param name="years">The years.</param>
    /// <param name="months">The months.</param>
    /// <param name="days">The days.</param>
    /// <returns>The time.</returns>
    internal readonly GoTime AddDate(long years, long months, long days)
    {
        (long year, long month, long day) = Date();
        (long hour, long min, long sec) = Clock();
        return Date(
            unchecked(year + years),
            unchecked(month + months),
            unchecked(day + days),
            hour,
            min,
            sec,
            Nsec(),
            Location());
    }

    /// <summary>Rounds down to a multiple of <paramref name="d" /> since the zero time, as Go's <c>Time.Truncate</c> does.</summary>
    /// <param name="d">The duration in nanoseconds.</param>
    /// <returns>The time, without a monotonic reading.</returns>
    internal readonly GoTime Truncate(long d)
    {
        GoTime t = this;
        t.StripMonotonic();
        if (d <= 0)
        {
            return t;
        }

        Divide(t, d, out long r);
        return t.Add(-r);
    }

    /// <summary>Rounds half up to a multiple of <paramref name="d" /> since the zero time, as Go's <c>Time.Round</c> does.</summary>
    /// <param name="d">The duration in nanoseconds.</param>
    /// <returns>The time, without a monotonic reading.</returns>
    internal readonly GoTime Round(long d)
    {
        GoTime t = this;
        t.StripMonotonic();
        if (d <= 0)
        {
            return t;
        }

        Divide(t, d, out long r);
        if (GoDuration.LessThanHalf(r, d))
        {
            return t.Add(-r);
        }

        return t.Add(unchecked(d - r));
    }

    /// <summary>Returns this instant in UTC.</summary>
    /// <returns>The time.</returns>
    internal readonly GoTime UTC()
    {
        GoTime t = this;
        t.SetLocation(GoLocation.Utc);
        return t;
    }

    /// <summary>Returns this instant in <see cref="GoLocation.Local" />.</summary>
    /// <returns>The time.</returns>
    internal readonly GoTime Local()
    {
        GoTime t = this;
        t.SetLocation(GoLocation.Local);
        return t;
    }

    /// <summary>Returns this instant in a location, as Go's <c>Time.In</c> does.</summary>
    /// <param name="loc">The location.</param>
    /// <returns>The time.</returns>
    /// <exception cref="GoTimePanicException">When <paramref name="loc" /> is <see langword="null" />.</exception>
    internal readonly GoTime In(GoLocation? loc)
    {
        if (loc is null)
        {
            throw new GoTimePanicException("time: missing Location in call to Time.In");
        }

        GoTime t = this;
        t.SetLocation(loc);
        return t;
    }

    /// <summary>Gets the location; UTC when none is set.</summary>
    /// <returns>The location.</returns>
    internal readonly GoLocation Location()
    {
        return _loc ?? GoLocation.Utc;
    }

    /// <summary>Gets the zone abbreviation and offset in effect, as Go's <c>Time.Zone</c> does.</summary>
    /// <returns>The abbreviation bytes and the offset in seconds east of UTC.</returns>
    internal readonly (byte[] Name, long Offset) Zone()
    {
        GoLocationLookup zone = Location().Lookup(UnixSec());
        return (zone.Name.AsSpan().ToArray(), zone.Offset);
    }

    /// <summary>Gets the bounds of the zone period in effect, as Go's <c>Time.ZoneBounds</c> does.</summary>
    /// <returns>The start and end; the zero time for an unbounded side.</returns>
    internal readonly (GoTime Start, GoTime End) ZoneBounds()
    {
        GoLocationLookup zone = Location().Lookup(UnixSec());
        GoTime start = default;
        GoTime end = default;
        if (zone.Start != long.MinValue)
        {
            start = UnixTime(zone.Start, 0);
            start.SetLocation(_loc ?? GoLocation.Utc);
        }

        if (zone.End != long.MaxValue)
        {
            end = UnixTime(zone.End, 0);
            end.SetLocation(_loc ?? GoLocation.Utc);
        }

        return (start, end);
    }

    /// <summary>Reports whether daylight saving time is in effect.</summary>
    /// <returns>The flag.</returns>
    internal readonly bool IsDST()
    {
        return Location().Lookup(UnixSec()).IsDst;
    }

    /// <summary>Gets the seconds since the Unix epoch.</summary>
    /// <returns>The seconds.</returns>
    internal readonly long Unix()
    {
        return UnixSec();
    }

    /// <summary>Gets the milliseconds since the Unix epoch, wrapping as Go does.</summary>
    /// <returns>The milliseconds.</returns>
    internal readonly long UnixMilli()
    {
        return unchecked((UnixSec() * 1000) + (Nsec() / 1_000_000));
    }

    /// <summary>Gets the microseconds since the Unix epoch, wrapping as Go does.</summary>
    /// <returns>The microseconds.</returns>
    internal readonly long UnixMicro()
    {
        return unchecked((UnixSec() * 1_000_000) + (Nsec() / 1000));
    }

    /// <summary>Gets the nanoseconds since the Unix epoch, wrapping as Go does.</summary>
    /// <returns>The nanoseconds.</returns>
    internal readonly long UnixNano()
    {
        return unchecked((UnixSec() * 1_000_000_000) + Nsec());
    }

    /// <summary>Formats the time with a Go layout, as Go's <c>Time.Format</c> does.</summary>
    /// <param name="layout">The layout bytes, such as <c>2006-01-02T15:04:05Z07:00</c>.</param>
    /// <returns>The formatted bytes.</returns>
    internal readonly byte[] Format(ReadOnlySpan<byte> layout)
    {
        var builder = new GoByteBuilder(layout.Length + 10);
        GoTimeFormatter.AppendFormat(builder, this, layout);
        return builder.ToArray();
    }

    /// <summary>Appends the formatted time to a prefix, as Go's <c>Time.AppendFormat</c> does.</summary>
    /// <param name="prefix">The bytes to append to.</param>
    /// <param name="layout">The layout bytes.</param>
    /// <returns>The prefix followed by the formatted bytes.</returns>
    internal readonly byte[] AppendFormat(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> layout)
    {
        var builder = new GoByteBuilder(prefix.Length + layout.Length + 10);
        builder.Append(prefix);
        GoTimeFormatter.AppendFormat(builder, this, layout);
        return builder.ToArray();
    }

    /// <summary>Formats the time as Go's <c>Time.String</c> does, with the monotonic suffix when present.</summary>
    /// <returns>Bytes such as <c>2009-11-10 23:00:00 +0000 UTC m=+0.000000001</c>.</returns>
    internal readonly byte[] String()
    {
        var builder = new GoByteBuilder(64);
        GoTimeFormatter.AppendFormat(builder, this, "2006-01-02 15:04:05.999999999 -0700 MST"u8);
        if (HasMonotonicReading)
        {
            ulong m2 = unchecked((ulong)_ext);
            byte sign = (byte)'+';
            if (_ext < 0)
            {
                sign = (byte)'-';
                m2 = unchecked(0 - m2);
            }

            ulong m1 = m2 / 1_000_000_000;
            m2 %= 1_000_000_000;
            ulong m0 = m1 / 1_000_000_000;
            m1 %= 1_000_000_000;
            builder.Append(" m="u8);
            builder.Append(sign);
            int width = 0;
            if (m0 != 0)
            {
                GoTimeFormatter.AppendInt(builder, (long)m0, 0);
                width = 9;
            }

            GoTimeFormatter.AppendInt(builder, (long)m1, width);
            builder.Append((byte)'.');
            GoTimeFormatter.AppendInt(builder, (long)m2, 9);
        }

        return builder.ToArray();
    }

    /// <summary>Formats the time as Go source, as Go's <c>Time.GoString</c> does.</summary>
    /// <returns>Bytes such as <c>time.Date(2009, time.November, 10, 23, 0, 0, 0, time.UTC)</c>.</returns>
    internal readonly byte[] GoString()
    {
        ulong abs = AbsoluteSeconds();
        long year = GoTimeCalendar.Date(Days(abs), out long month, out long day);
        long hour = GoTimeCalendar.Clock(abs, out long minute, out long second);
        var builder = new GoByteBuilder(72);
        builder.Append("time.Date("u8);
        GoTimeFormatter.AppendInt(builder, year, 0);
        if (month is >= 1 and <= 12)
        {
            builder.Append(", time."u8);
            builder.Append(GoTimeNames.LongMonth(month));
        }
        else
        {
            GoTimeFormatter.AppendInt(builder, month, 0);
        }

        builder.Append(", "u8);
        GoTimeFormatter.AppendInt(builder, day, 0);
        builder.Append(", "u8);
        GoTimeFormatter.AppendInt(builder, hour, 0);
        builder.Append(", "u8);
        GoTimeFormatter.AppendInt(builder, minute, 0);
        builder.Append(", "u8);
        GoTimeFormatter.AppendInt(builder, second, 0);
        builder.Append(", "u8);
        GoTimeFormatter.AppendInt(builder, Nsec(), 0);
        builder.Append(", "u8);
        GoLocation loc = Location();
        if (ReferenceEquals(loc, GoLocation.Utc))
        {
            builder.Append("time.UTC"u8);
        }
        else if (ReferenceEquals(loc, GoLocation.Local))
        {
            builder.Append("time.Local"u8);
        }
        else
        {
            builder.Append("time.Location("u8);
            builder.Append(GoTimeFormatter.Quote(loc.NameSpan()));
            builder.Append((byte)')');
        }

        builder.Append((byte)')');
        return builder.ToArray();
    }

    /// <summary>Encodes the time as a JSON string, as Go's <c>Time.MarshalJSON</c> does.</summary>
    /// <param name="result">The quoted RFC 3339 bytes.</param>
    /// <param name="error">The Go error text for years outside 0 through 9999 or zone hours outside 0 through 23.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal readonly bool TryMarshalJson(out byte[]? result, out byte[]? error)
    {
        var builder = new GoByteBuilder(37);
        builder.Append((byte)'"');
        string? failure = GoTimeFormatter.AppendStrictRfc3339(builder, this);
        builder.Append((byte)'"');
        if (failure is not null)
        {
            result = null;
            error = System.Text.Encoding.UTF8.GetBytes("Time.MarshalJSON: " + failure);
            return false;
        }

        result = builder.ToArray();
        error = null;
        return true;
    }

    /// <summary>Encodes the time as RFC 3339 text, as Go's <c>Time.MarshalText</c> does.</summary>
    /// <param name="result">The RFC 3339 bytes.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal readonly bool TryMarshalText(out byte[]? result, out byte[]? error)
    {
        return TryAppendStrict([], "Time.MarshalText: ", out result, out error);
    }

    /// <summary>Appends RFC 3339 text to a prefix, as Go's <c>Time.AppendText</c> does.</summary>
    /// <param name="prefix">The bytes to append to.</param>
    /// <param name="result">The prefix followed by the RFC 3339 bytes.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal readonly bool TryAppendText(ReadOnlySpan<byte> prefix, out byte[]? result, out byte[]? error)
    {
        return TryAppendStrict(prefix, "Time.AppendText: ", out result, out error);
    }

    /// <summary>Encodes the time in Go's binary form, as <c>Time.MarshalBinary</c> and <c>Time.GobEncode</c> do.</summary>
    /// <param name="result">The bytes.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal readonly bool TryMarshalBinary(out byte[]? result, out byte[]? error)
    {
        bool ok = TryAppendBinary([], out result, out error);
        if (!ok)
        {
            result = null;
        }

        return ok;
    }

    /// <summary>Appends Go's binary form to a prefix, as <c>Time.AppendBinary</c> does.</summary>
    /// <param name="prefix">The bytes to append to.</param>
    /// <param name="result">The prefix followed by the encoding; the prefix alone on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal readonly bool TryAppendBinary(ReadOnlySpan<byte> prefix, out byte[]? result, out byte[]? error)
    {
        short offsetMinutes;
        sbyte offsetSeconds = 0;
        byte version = BinaryVersionV1;
        if (ReferenceEquals(Location(), GoLocation.Utc))
        {
            offsetMinutes = -1;
        }
        else
        {
            long offset = Zone().Offset;
            if (offset % 60 != 0)
            {
                version = BinaryVersionV2;
                offsetSeconds = (sbyte)(offset % 60);
            }

            offset /= 60;
            if (offset is < -32768 or -1 or > 32767)
            {
                result = prefix.ToArray();
                error = "Time.MarshalBinary: unexpected zone offset"u8.ToArray();
                return false;
            }

            offsetMinutes = (short)offset;
        }

        long sec = Sec();
        int nsec = Nsec();
        var builder = new GoByteBuilder(prefix.Length + 16);
        builder.Append(prefix);
        builder.Append(version);
        for (int shift = 56; shift >= 0; shift -= 8)
        {
            builder.Append((byte)(sec >> shift));
        }

        for (int shift = 24; shift >= 0; shift -= 8)
        {
            builder.Append((byte)(nsec >> shift));
        }

        builder.Append((byte)(offsetMinutes >> 8));
        builder.Append((byte)offsetMinutes);
        if (version == BinaryVersionV2)
        {
            builder.Append((byte)offsetSeconds);
        }

        result = builder.ToArray();
        error = null;
        return true;
    }

    /// <summary>Compares the encoding and location reference, as Go's <c>==</c> on <c>time.Time</c> does.</summary>
    /// <param name="other">The other time.</param>
    /// <returns>The comparison.</returns>
    public readonly bool Equals(GoTime other)
    {
        return _wall == other._wall && _ext == other._ext && ReferenceEquals(_loc, other._loc);
    }

    /// <inheritdoc />
    public override readonly bool Equals(object? obj)
    {
        return obj is GoTime other && Equals(other);
    }

    /// <inheritdoc />
    public override readonly int GetHashCode()
    {
        return HashCode.Combine(_wall, _ext, _loc);
    }

    /// <summary>Returns <see cref="String()" /> as text.</summary>
    /// <returns>The text.</returns>
    public override readonly string ToString()
    {
        return System.Text.Encoding.UTF8.GetString(String());
    }

    /// <summary>Compares as Go's <c>==</c> does.</summary>
    /// <param name="left">The left time.</param>
    /// <param name="right">The right time.</param>
    /// <returns>The comparison.</returns>
    public static bool operator ==(GoTime left, GoTime right)
    {
        return left.Equals(right);
    }

    /// <summary>Compares as Go's <c>!=</c> does.</summary>
    /// <param name="left">The left time.</param>
    /// <param name="right">The right time.</param>
    /// <returns>The comparison.</returns>
    public static bool operator !=(GoTime left, GoTime right)
    {
        return !left.Equals(right);
    }

    /// <summary>Gets the zone abbreviation, offset, and absolute seconds, as Go's <c>Time.locabs</c> does.</summary>
    /// <param name="name">The abbreviation bytes.</param>
    /// <param name="offset">The offset in seconds east of UTC.</param>
    /// <returns>The absolute seconds.</returns>
    internal readonly ulong LocationAbsolute(out byte[] name, out int offset)
    {
        GoLocation l = _loc ?? GoLocation.Utc;
        long sec = UnixSec();
        if (!ReferenceEquals(l, GoLocation.Utc))
        {
            GoLocationLookup zone = l.Lookup(sec);
            name = zone.Name;
            offset = zone.Offset;
            sec = unchecked(sec + offset);
        }
        else
        {
            name = "UTC"u8.ToArray();
            offset = 0;
        }

        return GoTimeCalendar.UnixToAbsoluteSeconds(sec);
    }

    /// <summary>Gets the seconds since the Unix epoch.</summary>
    /// <returns>The seconds.</returns>
    internal readonly long UnixSec()
    {
        return unchecked(Sec() + GoTimeCalendar.InternalToUnix);
    }

    /// <summary>Shifts the time by whole seconds, as Go's <c>Time.addSec</c> does.</summary>
    /// <param name="d">The seconds.</param>
    internal void AddSeconds(long d)
    {
        unchecked
        {
            if (HasMonotonicReading)
            {
                long sec = (long)(_wall << 1 >> (NsecShift + 1));
                long dsec = sec + d;
                if (dsec >= 0 && dsec <= (1L << 33) - 1)
                {
                    _wall = (_wall & NsecMask) | ((ulong)dsec << NsecShift) | HasMonotonic;
                    return;
                }

                StripMonotonic();
            }

            long sum = _ext + d;
            if ((sum > _ext) == (d > 0))
            {
                _ext = sum;
            }
            else if (d > 0)
            {
                _ext = long.MaxValue;
            }
            else
            {
                _ext = -long.MaxValue;
            }
        }
    }

    /// <summary>Sets the location and drops the monotonic reading, as Go's <c>Time.setLoc</c> does.</summary>
    /// <param name="loc">The location.</param>
    internal void SetLocation(GoLocation loc)
    {
        StripMonotonic();
        _loc = ReferenceEquals(loc, GoLocation.Utc) ? null : loc;
    }

    /// <summary>Returns the local time of Unix seconds and in-range nanoseconds, as Go's <c>unixTime</c> does.</summary>
    /// <param name="sec">The seconds.</param>
    /// <param name="nsec">The nanoseconds, 0 through 999999999.</param>
    /// <returns>The time.</returns>
    internal static GoTime UnixTime(long sec, int nsec)
    {
        return new GoTime(unchecked((ulong)nsec), unchecked(sec + GoTimeCalendar.UnixToInternal), GoLocation.Local);
    }

    private readonly bool TryAppendStrict(ReadOnlySpan<byte> prefix, string errorPrefix, out byte[]? result, out byte[]? error)
    {
        var builder = new GoByteBuilder(prefix.Length + 35);
        builder.Append(prefix);
        string? failure = GoTimeFormatter.AppendStrictRfc3339(builder, this);
        if (failure is not null)
        {
            result = null;
            error = System.Text.Encoding.UTF8.GetBytes(errorPrefix + failure);
            return false;
        }

        result = builder.ToArray();
        error = null;
        return true;
    }

    private readonly int Nsec()
    {
        return (int)(_wall & NsecMask);
    }

    private readonly long Sec()
    {
        if (HasMonotonicReading)
        {
            return GoTimeCalendar.WallToInternal + (long)(_wall << 1 >> (NsecShift + 1));
        }

        return _ext;
    }

    private void StripMonotonic()
    {
        if (HasMonotonicReading)
        {
            _ext = Sec();
            _wall &= NsecMask;
        }
    }

    private readonly ulong AbsoluteSeconds()
    {
        GoLocation l = _loc ?? GoLocation.Utc;
        long sec = UnixSec();
        if (!ReferenceEquals(l, GoLocation.Utc))
        {
            sec = unchecked(sec + l.Lookup(sec).Offset);
        }

        return GoTimeCalendar.UnixToAbsoluteSeconds(sec);
    }

    private static ulong Days(ulong absoluteSeconds)
    {
        return absoluteSeconds / GoTimeCalendar.SecondsPerDay;
    }

    private static long SubtractMonotonic(long t, long u)
    {
        long d = unchecked(t - u);
        if (d < 0 && t > u)
        {
            return GoDuration.MaxDuration;
        }

        if (d > 0 && t < u)
        {
            return GoDuration.MinDuration;
        }

        return d;
    }

    private static void Divide(GoTime t, long d, out long r)
    {
        unchecked
        {
            bool negative = false;
            int nsec = t.Nsec();
            long sec = t.Sec();
            if (sec < 0)
            {
                negative = true;
                sec = -sec;
                nsec = -nsec;
                if (nsec < 0)
                {
                    nsec += 1_000_000_000;
                    sec--;
                }
            }

            if (d < GoDuration.Second && GoDuration.Second % (d + d) == 0)
            {
                r = nsec % (int)d;
            }
            else if (d % GoDuration.Second == 0)
            {
                long d1 = d / GoDuration.Second;
                r = (sec % d1 * GoDuration.Second) + nsec;
            }
            else
            {
                ulong usec = (ulong)sec;
                ulong tmp = (usec >> 32) * 1_000_000_000;
                ulong u1 = tmp >> 32;
                ulong u0 = tmp << 32;
                tmp = (usec & 0xFFFFFFFF) * 1_000_000_000;
                ulong u0x = u0;
                u0 += tmp;
                if (u0 < u0x)
                {
                    u1++;
                }

                u0x = u0;
                u0 += (ulong)nsec;
                if (u0 < u0x)
                {
                    u1++;
                }

                ulong d1 = (ulong)d;
                while (d1 >> 63 != 1)
                {
                    d1 <<= 1;
                }

                ulong d0 = 0;
                while (true)
                {
                    if (u1 > d1 || (u1 == d1 && u0 >= d0))
                    {
                        u0x = u0;
                        u0 -= d0;
                        if (u0 > u0x)
                        {
                            u1--;
                        }

                        u1 -= d1;
                    }

                    if (d1 == 0 && d0 == (ulong)d)
                    {
                        break;
                    }

                    d0 >>= 1;
                    d0 |= (d1 & 1) << 63;
                    d1 >>= 1;
                }

                r = (long)u0;
            }

            if (negative && r != 0)
            {
                r = d - r;
            }
        }
    }

    private static long MonotonicNow()
    {
        // Read the start first: the static initializer may run lazily at this access and must precede the clock read.
        long start = s_startNano;
        return RuntimeNano() - start;
    }

    private static long RuntimeNano()
    {
        long timestamp = Stopwatch.GetTimestamp();
        long frequency = Stopwatch.Frequency;
        if (frequency == 1_000_000_000)
        {
            return timestamp;
        }

        long seconds = Math.DivRem(timestamp, frequency, out long remainder);
        return unchecked((seconds * 1_000_000_000) + (remainder * 1_000_000_000 / frequency));
    }
}

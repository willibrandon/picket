using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// The date functions of Sprig v3.3.0 (<c>date.go</c>) that Gitleaks report templates can call.
/// </summary>
/// <remarks>
/// <para>
/// Sprig switches on the dynamic type of its <c>interface{}</c> arguments; the template engine does that switch and calls
/// the matching entry point here. For <c>date</c>, <c>dateInZone</c>, <c>htmlDate</c>, and <c>htmlDateInZone</c>, a
/// <c>time.Time</c> or <c>*time.Time</c> passes the time, an <c>int</c>, <c>int32</c>, or <c>int64</c> passes Unix seconds,
/// and any other value, including a string, uses <see cref="GoTime.Now" />. For <c>ago</c>, a <c>time.Time</c> passes the
/// time, an <c>int</c> or <c>int64</c> passes Unix seconds, and anything else uses now. For <c>duration</c>, a string or an
/// <c>int64</c> is accepted and anything else, including an <c>int</c>, is 0. For <c>durationRound</c>, a string, an
/// <c>int64</c> of nanoseconds, or a <c>time.Time</c> is accepted and anything else is 0.
/// </para>
/// <para>
/// Template function names map as follows: <c>now</c> is <see cref="GoTime.Now" />; <c>date_in_zone</c> is
/// <see cref="DateInZone(ReadOnlySpan{byte}, GoTime, ReadOnlySpan{byte})" />; <c>date_modify</c> is
/// <see cref="DateModify" />; <c>must_date_modify</c> is <see cref="TryMustDateModify" />.
/// </para>
/// </remarks>
internal static class SprigDate
{
    /// <summary>Formats a time in the local zone, as Sprig's <c>date</c> does.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="time">The time.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] Date(ReadOnlySpan<byte> layout, GoTime time)
    {
        return DateInZone(layout, time, "Local"u8);
    }

    /// <summary>Formats Unix seconds in the local zone, as Sprig's <c>date</c> does for integer arguments.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="unixSeconds">The Unix seconds.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] Date(ReadOnlySpan<byte> layout, long unixSeconds)
    {
        return DateInZone(layout, GoTime.Unix(unixSeconds, 0), "Local"u8);
    }

    /// <summary>Formats a time as <c>2006-01-02</c> in the local zone, as Sprig's <c>htmlDate</c> does.</summary>
    /// <param name="time">The time.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] HtmlDate(GoTime time)
    {
        return DateInZone("2006-01-02"u8, time, "Local"u8);
    }

    /// <summary>Formats a time as <c>2006-01-02</c> in a zone, as Sprig's <c>htmlDateInZone</c> does.</summary>
    /// <param name="time">The time.</param>
    /// <param name="zone">The zone name bytes; an unknown zone means UTC.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] HtmlDateInZone(GoTime time, ReadOnlySpan<byte> zone)
    {
        return DateInZone("2006-01-02"u8, time, zone);
    }

    /// <summary>Formats a time in a zone, as Sprig's <c>dateInZone</c> and <c>date_in_zone</c> do.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="time">The time.</param>
    /// <param name="zone">The zone name bytes, as <c>time.LoadLocation</c> takes; an unknown zone means UTC.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] DateInZone(ReadOnlySpan<byte> layout, GoTime time, ReadOnlySpan<byte> zone)
    {
        if (!GoLocation.TryLoad(zone, out GoLocation? location, out _))
        {
            location = GoLocation.Utc;
        }

        return time.In(location).Format(layout);
    }

    /// <summary>Formats Unix seconds in a zone, as Sprig's <c>dateInZone</c> does for integer arguments.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="unixSeconds">The Unix seconds.</param>
    /// <param name="zone">The zone name bytes.</param>
    /// <returns>The formatted bytes.</returns>
    internal static byte[] DateInZone(ReadOnlySpan<byte> layout, long unixSeconds, ReadOnlySpan<byte> zone)
    {
        return DateInZone(layout, GoTime.Unix(unixSeconds, 0), zone);
    }

    /// <summary>Adds a parsed duration, or returns the time unchanged when the duration is invalid, as <c>dateModify</c> does.</summary>
    /// <param name="duration">The duration bytes, such as <c>-1.5h</c>.</param>
    /// <param name="time">The time.</param>
    /// <returns>The time.</returns>
    internal static GoTime DateModify(ReadOnlySpan<byte> duration, GoTime time)
    {
        return GoDuration.TryParse(duration, out long d, out _) ? time.Add(d) : time;
    }

    /// <summary>Adds a parsed duration or fails with the parse error, as <c>mustDateModify</c> does.</summary>
    /// <param name="duration">The duration bytes.</param>
    /// <param name="time">The time.</param>
    /// <param name="result">The time; the zero time on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryMustDateModify(ReadOnlySpan<byte> duration, GoTime time, out GoTime result, out byte[]? error)
    {
        if (!GoDuration.TryParse(duration, out long d, out error))
        {
            result = default;
            return false;
        }

        result = time.Add(d);
        return true;
    }

    /// <summary>Formats the time since a time rounded to seconds, as Sprig's <c>ago</c> does.</summary>
    /// <param name="time">The time.</param>
    /// <returns>The duration bytes, such as <c>2h3m4s</c>.</returns>
    internal static byte[] Ago(GoTime time)
    {
        return GoDuration.String(GoDuration.Round(GoTime.Since(time), GoDuration.Second));
    }

    /// <summary>Formats the time since Unix seconds, as Sprig's <c>ago</c> does for integer arguments.</summary>
    /// <param name="unixSeconds">The Unix seconds.</param>
    /// <returns>The duration bytes.</returns>
    internal static byte[] Ago(long unixSeconds)
    {
        return Ago(GoTime.Unix(unixSeconds, 0));
    }

    /// <summary>Formats seconds as a duration, as Sprig's <c>duration</c> does for an <c>int64</c>.</summary>
    /// <param name="seconds">The seconds; the product with one second wraps as Go's does.</param>
    /// <returns>The duration bytes.</returns>
    internal static byte[] Duration(long seconds)
    {
        return GoDuration.String(unchecked(seconds * GoDuration.Second));
    }

    /// <summary>Formats decimal seconds as a duration, as Sprig's <c>duration</c> does for a string.</summary>
    /// <param name="seconds">The decimal bytes; <c>strconv.ParseInt</c> errors are ignored, keeping its clamped value.</param>
    /// <returns>The duration bytes.</returns>
    internal static byte[] Duration(ReadOnlySpan<byte> seconds)
    {
        GoStrconv.TryParseInt(seconds, 10, 64, out long n, out _);
        return Duration(n);
    }

    /// <summary>Formats a nanosecond duration in its largest unit, as Sprig's <c>durationRound</c> does for an <c>int64</c>.</summary>
    /// <param name="duration">The duration in nanoseconds.</param>
    /// <returns>Bytes such as <c>2h</c>, <c>3mo</c>, or <c>0s</c>.</returns>
    internal static byte[] DurationRound(long duration)
    {
        const ulong Second = GoDuration.Second;
        const ulong Minute = GoDuration.Minute;
        const ulong Hour = GoDuration.Hour;
        const ulong Day = Hour * 24;
        const ulong Month = Day * 30;
        const ulong Year = Day * 365;
        ulong u = unchecked((ulong)duration);
        if (duration < 0)
        {
            u = unchecked(0 - u);
        }

        (ulong count, string unit) = u switch
        {
            > Year => (u / Year, "y"),
            > Month => (u / Month, "mo"),
            > Day => (u / Day, "d"),
            > Hour => (u / Hour, "h"),
            > Minute => (u / Minute, "m"),
            > Second => (u / Second, "s"),
            _ => (0UL, "s"),
        };
        return System.Text.Encoding.ASCII.GetBytes(GoStrconv.FormatUint(count) + unit);
    }

    /// <summary>Formats a parsed duration in its largest unit, as Sprig's <c>durationRound</c> does for a string.</summary>
    /// <param name="duration">The duration bytes; an invalid duration is 0.</param>
    /// <returns>The rounded bytes.</returns>
    internal static byte[] DurationRound(ReadOnlySpan<byte> duration)
    {
        GoDuration.TryParse(duration, out long d, out _);
        return DurationRound(d);
    }

    /// <summary>Formats the time since a time in its largest unit, as Sprig's <c>durationRound</c> does for a <c>time.Time</c>.</summary>
    /// <param name="time">The time.</param>
    /// <returns>The rounded bytes.</returns>
    internal static byte[] DurationRound(GoTime time)
    {
        return DurationRound(GoTime.Since(time));
    }

    /// <summary>Parses a time in the local zone, ignoring errors, as Sprig's <c>toDate</c> does.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="value">The value bytes.</param>
    /// <returns>The time; the zero time when parsing fails.</returns>
    internal static GoTime ToDate(ReadOnlySpan<byte> layout, ReadOnlySpan<byte> value)
    {
        GoTime.TryParseInLocation(layout, value, GoLocation.Local, out GoTime result, out _);
        return result;
    }

    /// <summary>Parses a time in the local zone, as Sprig's <c>mustToDate</c> does.</summary>
    /// <param name="layout">The Go layout bytes.</param>
    /// <param name="value">The value bytes.</param>
    /// <param name="result">The time; the zero time on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryMustToDate(ReadOnlySpan<byte> layout, ReadOnlySpan<byte> value, out GoTime result, out byte[]? error)
    {
        return GoTime.TryParseInLocation(layout, value, GoLocation.Local, out result, out error);
    }

    /// <summary>Formats the Unix seconds of a time, as Sprig's <c>unixEpoch</c> does.</summary>
    /// <param name="time">The time.</param>
    /// <returns>The decimal bytes.</returns>
    internal static byte[] UnixEpoch(GoTime time)
    {
        return System.Text.Encoding.ASCII.GetBytes(GoStrconv.FormatInt(time.Unix()));
    }
}

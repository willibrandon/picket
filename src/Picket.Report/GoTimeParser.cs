using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>time.Parse</c> and <c>time.ParseInLocation</c>, including the RFC 3339 fast path and the exact
/// <c>*time.ParseError</c> messages (<c>src/time/format.go</c>, <c>src/time/format_rfc3339.go</c>).
/// </summary>
internal static class GoTimeParser
{
    private static readonly byte[][] s_shortMonths = CreateShortNames(GoTimeNames.LongMonths);
    private static readonly byte[][] s_longMonths = [.. GoTimeNames.LongMonths];
    private static readonly byte[][] s_shortDays = CreateShortNames(GoTimeNames.LongDays);
    private static readonly byte[][] s_longDays = [.. GoTimeNames.LongDays];

    /// <summary>Parses a time.</summary>
    /// <param name="layout">The layout.</param>
    /// <param name="value">The value.</param>
    /// <param name="defaultLocation">The location for values without zone information.</param>
    /// <param name="local">The location whose zones match parsed offsets and abbreviations.</param>
    /// <param name="result">The time; the zero time on failure.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParse(
        ReadOnlySpan<byte> layout,
        ReadOnlySpan<byte> value,
        GoLocation defaultLocation,
        GoLocation local,
        out GoTime result,
        out byte[]? error)
    {
        if ((layout.SequenceEqual(GoTimeFormatter.Rfc3339) || layout.SequenceEqual(GoTimeFormatter.Rfc3339Nano))
            && TryParseRfc3339(value, local, out result))
        {
            error = null;
            return true;
        }

        return TryParseGeneral(layout, value, defaultLocation, local, out result, out error);
    }

    private static bool TryParseGeneral(
        ReadOnlySpan<byte> layout,
        ReadOnlySpan<byte> value,
        GoLocation defaultLocation,
        GoLocation local,
        out GoTime result,
        out byte[]? error)
    {
        ReadOnlySpan<byte> originalLayout = layout;
        ReadOnlySpan<byte> originalValue = value;
        string? rangeError = null;
        bool amSet = false;
        bool pmSet = false;
        long year = 0;
        long month = -1;
        long day = -1;
        long yearDay = -1;
        long hour = 0;
        long min = 0;
        long sec = 0;
        long nsec = 0;
        GoLocation? z = null;
        long zoneOffset = -1;
        ReadOnlySpan<byte> zoneName = default;
        result = default;
        while (true)
        {
            int std = GoTimeFormatter.NextChunk(layout, out int prefixLength, out int suffixStart);
            ReadOnlySpan<byte> prefix = layout[..prefixLength];
            ReadOnlySpan<byte> stdText = layout[prefixLength..suffixStart];
            if (!Skip(ref value, prefix))
            {
                error = ParseError(originalLayout, originalValue, prefix, value, null);
                return false;
            }

            if (std == 0)
            {
                if (!value.IsEmpty)
                {
                    error = ParseError(originalLayout, originalValue, default, value, [.. ": extra text: "u8, .. GoTimeFormatter.Quote(value)]);
                    return false;
                }

                break;
            }

            layout = layout[suffixStart..];
            ReadOnlySpan<byte> hold = value;
            bool bad = false;
            switch (std & GoTimeFormatter.Mask)
            {
                case GoTimeFormatter.Year:
                    if (value.Length < 2)
                    {
                        bad = true;
                        break;
                    }

                    ReadOnlySpan<byte> shortYear = value[..2];
                    value = value[2..];
                    if (!TryAtoi(shortYear, out year))
                    {
                        bad = true;
                        break;
                    }

                    year += year >= 69 ? 1900 : 2000;
                    break;
                case GoTimeFormatter.LongYear:
                    if (value.Length < 4 || !GoTimeFormatter.IsDigit(value, 0))
                    {
                        bad = true;
                        break;
                    }

                    ReadOnlySpan<byte> longYear = value[..4];
                    value = value[4..];
                    bad = !TryAtoi(longYear, out year);
                    break;
                case GoTimeFormatter.Month:
                    bad = !Lookup(s_shortMonths, ref value, out month);
                    month++;
                    break;
                case GoTimeFormatter.LongMonth:
                    bad = !Lookup(s_longMonths, ref value, out month);
                    month++;
                    break;
                case GoTimeFormatter.NumMonth:
                case GoTimeFormatter.ZeroMonth:
                    bad = !GetNumber(ref value, std == GoTimeFormatter.ZeroMonth, out month);
                    if (!bad && (month <= 0 || month > 12))
                    {
                        rangeError = "month";
                    }

                    break;
                case GoTimeFormatter.WeekDay:
                    bad = !Lookup(s_shortDays, ref value, out _);
                    break;
                case GoTimeFormatter.LongWeekDay:
                    bad = !Lookup(s_longDays, ref value, out _);
                    break;
                case GoTimeFormatter.Day:
                case GoTimeFormatter.UnderDay:
                case GoTimeFormatter.ZeroDay:
                    if (std == GoTimeFormatter.UnderDay && !value.IsEmpty && value[0] == ' ')
                    {
                        value = value[1..];
                    }

                    bad = !GetNumber(ref value, std == GoTimeFormatter.ZeroDay, out day);
                    break;
                case GoTimeFormatter.UnderYearDay:
                case GoTimeFormatter.ZeroYearDay:
                    for (int i = 0; i < 2; i++)
                    {
                        if (std == GoTimeFormatter.UnderYearDay && !value.IsEmpty && value[0] == ' ')
                        {
                            value = value[1..];
                        }
                    }

                    bad = !GetNumber3(ref value, std == GoTimeFormatter.ZeroYearDay, out yearDay);
                    break;
                case GoTimeFormatter.Hour:
                    bad = !GetNumber(ref value, false, out hour);
                    if (hour < 0 || hour >= 24)
                    {
                        rangeError = "hour";
                    }

                    break;
                case GoTimeFormatter.Hour12:
                case GoTimeFormatter.ZeroHour12:
                    bad = !GetNumber(ref value, std == GoTimeFormatter.ZeroHour12, out hour);
                    if (hour < 0 || hour > 12)
                    {
                        rangeError = "hour";
                    }

                    break;
                case GoTimeFormatter.Minute:
                case GoTimeFormatter.ZeroMinute:
                    bad = !GetNumber(ref value, std == GoTimeFormatter.ZeroMinute, out min);
                    if (min < 0 || min >= 60)
                    {
                        rangeError = "minute";
                    }

                    break;
                case GoTimeFormatter.Second:
                case GoTimeFormatter.ZeroSecond:
                    if (!GetNumber(ref value, std == GoTimeFormatter.ZeroSecond, out sec))
                    {
                        bad = true;
                        break;
                    }

                    if (sec < 0 || sec >= 60)
                    {
                        rangeError = "second";
                        break;
                    }

                    if (value.Length >= 2 && IsCommaOrPeriod(value[0]) && GoTimeFormatter.IsDigit(value, 1))
                    {
                        int next = GoTimeFormatter.NextChunk(layout, out _, out _) & GoTimeFormatter.Mask;
                        if (next is GoTimeFormatter.FracSecond0 or GoTimeFormatter.FracSecond9)
                        {
                            break;
                        }

                        int n = 2;
                        while (n < value.Length && GoTimeFormatter.IsDigit(value, n))
                        {
                            n++;
                        }

                        bad = !TryParseNanoseconds(value, n, out nsec, out rangeError);
                        value = value[n..];
                    }

                    break;
                case GoTimeFormatter.PM:
                case GoTimeFormatter.LowerPM:
                    if (value.Length < 2)
                    {
                        bad = true;
                        break;
                    }

                    ReadOnlySpan<byte> meridiem = value[..2];
                    value = value[2..];
                    bool upper = std == GoTimeFormatter.PM;
                    if (meridiem.SequenceEqual(upper ? "PM"u8 : "pm"u8))
                    {
                        pmSet = true;
                    }
                    else if (meridiem.SequenceEqual(upper ? "AM"u8 : "am"u8))
                    {
                        amSet = true;
                    }
                    else
                    {
                        bad = true;
                    }

                    break;
                case GoTimeFormatter.ISO8601TZ:
                case GoTimeFormatter.ISO8601ShortTZ:
                case GoTimeFormatter.ISO8601ColonTZ:
                case GoTimeFormatter.ISO8601SecondsTZ:
                case GoTimeFormatter.ISO8601ColonSecondsTZ:
                case GoTimeFormatter.NumTZ:
                case GoTimeFormatter.NumShortTZ:
                case GoTimeFormatter.NumColonTZ:
                case GoTimeFormatter.NumSecondsTZ:
                case GoTimeFormatter.NumColonSecondsTZ:
                    if (std is GoTimeFormatter.ISO8601TZ or GoTimeFormatter.ISO8601ShortTZ or GoTimeFormatter.ISO8601ColonTZ
                        or GoTimeFormatter.ISO8601SecondsTZ or GoTimeFormatter.ISO8601ColonSecondsTZ
                        && !value.IsEmpty && value[0] == 'Z')
                    {
                        value = value[1..];
                        z = GoLocation.Utc;
                        break;
                    }

                    bad = !ParseNumericZone(ref value, std, out zoneOffset, ref rangeError);
                    break;
                case GoTimeFormatter.TZ:
                    if (value.Length >= 3 && value[..3].SequenceEqual("UTC"u8))
                    {
                        z = GoLocation.Utc;
                        value = value[3..];
                        break;
                    }

                    if (!TryParseTimeZone(value, out int zoneLength))
                    {
                        bad = true;
                        break;
                    }

                    zoneName = value[..zoneLength];
                    value = value[zoneLength..];
                    break;
                case GoTimeFormatter.FracSecond0:
                    int digits = 1 + GoTimeFormatter.DigitsLength(std);
                    if (value.Length < digits)
                    {
                        bad = true;
                        break;
                    }

                    bad = !TryParseNanoseconds(value, digits, out nsec, out rangeError);
                    value = value[digits..];
                    break;
                case GoTimeFormatter.FracSecond9:
                    if (value.Length < 2 || !IsCommaOrPeriod(value[0]) || value[1] < '0' || value[1] > '9')
                    {
                        break;
                    }

                    int count = 0;
                    while (count + 1 < value.Length && value[count + 1] >= '0' && value[count + 1] <= '9')
                    {
                        count++;
                    }

                    bad = !TryParseNanoseconds(value, 1 + count, out nsec, out rangeError);
                    value = value[(1 + count)..];
                    break;
            }

            if (rangeError is not null)
            {
                error = ParseError(originalLayout, originalValue, stdText, value, [.. ": "u8, .. System.Text.Encoding.ASCII.GetBytes(rangeError), .. " out of range"u8]);
                return false;
            }

            if (bad)
            {
                error = ParseError(originalLayout, originalValue, stdText, hold, null);
                return false;
            }
        }

        if (pmSet && hour < 12)
        {
            hour += 12;
        }
        else if (amSet && hour == 12)
        {
            hour = 0;
        }

        if (yearDay >= 0)
        {
            long d = 0;
            long m = 0;
            if (GoTimeCalendar.IsLeap(year))
            {
                if (yearDay == 31 + 29)
                {
                    m = 2;
                    d = 29;
                }
                else if (yearDay > 31 + 29)
                {
                    yearDay--;
                }
            }

            if (yearDay < 1 || yearDay > 365)
            {
                error = ParseError(originalLayout, originalValue, default, value, ": day-of-year out of range"u8.ToArray());
                return false;
            }

            if (m == 0)
            {
                m = ((yearDay - 1) / 31) + 1;
                if (GoTimeCalendar.DaysBefore(m + 1) < yearDay)
                {
                    m++;
                }

                d = yearDay - GoTimeCalendar.DaysBefore(m);
            }

            if (month >= 0 && month != m)
            {
                error = ParseError(originalLayout, originalValue, default, value, ": day-of-year does not match month"u8.ToArray());
                return false;
            }

            month = m;
            if (day >= 0 && day != d)
            {
                error = ParseError(originalLayout, originalValue, default, value, ": day-of-year does not match day"u8.ToArray());
                return false;
            }

            day = d;
        }
        else
        {
            if (month < 0)
            {
                month = 1;
            }

            if (day < 0)
            {
                day = 1;
            }
        }

        if (day < 1 || day > GoTimeCalendar.DaysIn(month, year))
        {
            error = ParseError(originalLayout, originalValue, default, value, ": day out of range"u8.ToArray());
            return false;
        }

        error = null;
        if (z is not null)
        {
            result = GoTime.Date(year, month, day, hour, min, sec, nsec, z);
            return true;
        }

        if (zoneOffset != -1)
        {
            GoTime t = GoTime.Date(year, month, day, hour, min, sec, nsec, GoLocation.Utc);
            t.AddSeconds(-zoneOffset);
            GoLocationLookup found = local.Lookup(t.UnixSec());
            if (found.Offset == zoneOffset && (zoneName.IsEmpty || zoneName.SequenceEqual(found.Name)))
            {
                t.SetLocation(local);
                result = t;
                return true;
            }

            t.SetLocation(GoLocation.FixedZone(zoneName, (int)zoneOffset));
            result = t;
            return true;
        }

        if (!zoneName.IsEmpty)
        {
            GoTime t = GoTime.Date(year, month, day, hour, min, sec, nsec, GoLocation.Utc);
            if (local.TryLookupName(zoneName, t.UnixSec(), out int localOffset))
            {
                t.AddSeconds(-localOffset);
                t.SetLocation(local);
                result = t;
                return true;
            }

            long offset = 0;
            if (zoneName.Length > 3 && zoneName[..3].SequenceEqual("GMT"u8))
            {
                TryAtoi(zoneName[3..], out offset);
                offset *= 3600;
            }

            t.SetLocation(GoLocation.FixedZone(zoneName, (int)offset));
            result = t;
            return true;
        }

        result = GoTime.Date(year, month, day, hour, min, sec, nsec, defaultLocation);
        return true;
    }

    private static bool TryParseRfc3339(ReadOnlySpan<byte> s, GoLocation local, out GoTime result)
    {
        result = default;
        bool ok = true;
        if (s.Length < "2006-01-02T15:04:05".Length)
        {
            return false;
        }

        long year = ParseUnsigned(s[0..4], 0, 9999, ref ok);
        long month = ParseUnsigned(s[5..7], 1, 12, ref ok);
        long day = ParseUnsigned(s[8..10], 1, GoTimeCalendar.DaysIn(month, year), ref ok);
        long hour = ParseUnsigned(s[11..13], 0, 23, ref ok);
        long min = ParseUnsigned(s[14..16], 0, 59, ref ok);
        long sec = ParseUnsigned(s[17..19], 0, 59, ref ok);
        if (!ok || !(s[4] == '-' && s[7] == '-' && s[10] == 'T' && s[13] == ':' && s[16] == ':'))
        {
            return false;
        }

        s = s[19..];
        long nsec = 0;
        if (s.Length >= 2 && s[0] == '.' && GoTimeFormatter.IsDigit(s, 1))
        {
            int n = 2;
            while (n < s.Length && GoTimeFormatter.IsDigit(s, n))
            {
                n++;
            }

            TryParseNanoseconds(s, n, out nsec, out _);
            s = s[n..];
        }

        GoTime t = GoTime.Date(year, month, day, hour, min, sec, nsec, GoLocation.Utc);
        if (s.Length != 1 || s[0] != 'Z')
        {
            if (s.Length != "-07:00".Length)
            {
                return false;
            }

            long zoneHour = ParseUnsigned(s[1..3], 0, 23, ref ok);
            long zoneMinute = ParseUnsigned(s[4..6], 0, 59, ref ok);
            if (!ok || !((s[0] == '-' || s[0] == '+') && s[3] == ':'))
            {
                return false;
            }

            long zoneOffset = ((zoneHour * 60) + zoneMinute) * 60;
            if (s[0] == '-')
            {
                zoneOffset = -zoneOffset;
            }

            t.AddSeconds(-zoneOffset);
            if (local.Lookup(t.UnixSec()).Offset == zoneOffset)
            {
                t.SetLocation(local);
            }
            else
            {
                t.SetLocation(GoLocation.FixedZone(default, (int)zoneOffset));
            }
        }

        result = t;
        return true;
    }

    private static long ParseUnsigned(ReadOnlySpan<byte> s, long min, long max, ref bool ok)
    {
        long x = 0;
        foreach (byte c in s)
        {
            if (c is < (byte)'0' or > (byte)'9')
            {
                ok = false;
                return min;
            }

            x = (x * 10) + c - '0';
        }

        if (x < min || x > max)
        {
            ok = false;
            return min;
        }

        return x;
    }

    private static bool ParseNumericZone(ref ReadOnlySpan<byte> value, int std, out long zoneOffset, ref string? rangeError)
    {
        zoneOffset = -1;
        ReadOnlySpan<byte> sign;
        ReadOnlySpan<byte> hourText;
        ReadOnlySpan<byte> minuteText;
        ReadOnlySpan<byte> secondText;
        if (std is GoTimeFormatter.ISO8601ColonTZ or GoTimeFormatter.NumColonTZ)
        {
            if (value.Length < 6 || value[3] != ':')
            {
                return false;
            }

            sign = value[0..1];
            hourText = value[1..3];
            minuteText = value[4..6];
            secondText = "00"u8;
            value = value[6..];
        }
        else if (std is GoTimeFormatter.NumShortTZ or GoTimeFormatter.ISO8601ShortTZ)
        {
            if (value.Length < 3)
            {
                return false;
            }

            sign = value[0..1];
            hourText = value[1..3];
            minuteText = "00"u8;
            secondText = "00"u8;
            value = value[3..];
        }
        else if (std is GoTimeFormatter.ISO8601ColonSecondsTZ or GoTimeFormatter.NumColonSecondsTZ)
        {
            if (value.Length < 9 || value[3] != ':' || value[6] != ':')
            {
                return false;
            }

            sign = value[0..1];
            hourText = value[1..3];
            minuteText = value[4..6];
            secondText = value[7..9];
            value = value[9..];
        }
        else if (std is GoTimeFormatter.ISO8601SecondsTZ or GoTimeFormatter.NumSecondsTZ)
        {
            if (value.Length < 7)
            {
                return false;
            }

            sign = value[0..1];
            hourText = value[1..3];
            minuteText = value[3..5];
            secondText = value[5..7];
            value = value[7..];
        }
        else
        {
            if (value.Length < 5)
            {
                return false;
            }

            sign = value[0..1];
            hourText = value[1..3];
            minuteText = value[3..5];
            secondText = "00"u8;
            value = value[5..];
        }

        long minute = 0;
        long second = 0;
        bool ok = GetNumber(ref hourText, true, out long hour)
            && GetNumber(ref minuteText, true, out minute)
            && GetNumber(ref secondText, true, out second);
        if (hour > 24)
        {
            rangeError = "time zone offset hour";
        }

        if (minute > 60)
        {
            rangeError = "time zone offset minute";
        }

        if (second > 60)
        {
            rangeError = "time zone offset second";
        }

        zoneOffset = (((hour * 60) + minute) * 60) + second;
        switch (sign[0])
        {
            case (byte)'+':
                break;
            case (byte)'-':
                zoneOffset = -zoneOffset;
                break;
            default:
                ok = false;
                break;
        }

        return ok;
    }

    private static bool Skip(ref ReadOnlySpan<byte> value, ReadOnlySpan<byte> prefix)
    {
        while (!prefix.IsEmpty)
        {
            if (prefix[0] == ' ')
            {
                if (!value.IsEmpty && value[0] != ' ')
                {
                    return false;
                }

                prefix = prefix.TrimStart((byte)' ');
                value = value.TrimStart((byte)' ');
                continue;
            }

            if (value.IsEmpty || value[0] != prefix[0])
            {
                return false;
            }

            prefix = prefix[1..];
            value = value[1..];
        }

        return true;
    }

    private static bool Lookup(byte[][] table, ref ReadOnlySpan<byte> value, out long index)
    {
        for (int i = 0; i < table.Length; i++)
        {
            byte[] name = table[i];
            if (value.Length >= name.Length && Match(value[..name.Length], name))
            {
                value = value[name.Length..];
                index = i;
                return true;
            }
        }

        index = -1;
        return false;
    }

    private static bool Match(ReadOnlySpan<byte> s1, ReadOnlySpan<byte> s2)
    {
        for (int i = 0; i < s1.Length; i++)
        {
            byte c1 = s1[i];
            byte c2 = s2[i];
            if (c1 != c2)
            {
                c1 |= 'a' - 'A';
                c2 |= 'a' - 'A';
                if (c1 != c2 || c1 < 'a' || c1 > 'z')
                {
                    return false;
                }
            }
        }

        return true;
    }

    private static bool GetNumber(ref ReadOnlySpan<byte> s, bool fixedWidth, out long number)
    {
        number = 0;
        if (!GoTimeFormatter.IsDigit(s, 0))
        {
            return false;
        }

        if (!GoTimeFormatter.IsDigit(s, 1))
        {
            if (fixedWidth)
            {
                return false;
            }

            number = s[0] - '0';
            s = s[1..];
            return true;
        }

        number = ((s[0] - '0') * 10) + (s[1] - '0');
        s = s[2..];
        return true;
    }

    private static bool GetNumber3(ref ReadOnlySpan<byte> s, bool fixedWidth, out long number)
    {
        long n = 0;
        int i = 0;
        for (; i < 3 && GoTimeFormatter.IsDigit(s, i); i++)
        {
            n = (n * 10) + (s[i] - '0');
        }

        if (i == 0 || (fixedWidth && i != 3))
        {
            number = 0;
            return false;
        }

        number = n;
        s = s[i..];
        return true;
    }

    private static bool TryParseTimeZone(ReadOnlySpan<byte> value, out int length)
    {
        length = 0;
        if (value.Length < 3)
        {
            return false;
        }

        if (value.Length >= 4 && (value[..4].SequenceEqual("ChST"u8) || value[..4].SequenceEqual("MeST"u8)))
        {
            length = 4;
            return true;
        }

        if (value[..3].SequenceEqual("GMT"u8))
        {
            ReadOnlySpan<byte> rest = value[3..];
            length = rest.IsEmpty ? 3 : 3 + ParseSignedOffset(rest);
            return true;
        }

        if (value[0] is (byte)'+' or (byte)'-')
        {
            length = ParseSignedOffset(value);
            return length > 0;
        }

        int upper = 0;
        while (upper < 6 && upper < value.Length && value[upper] >= 'A' && value[upper] <= 'Z')
        {
            upper++;
        }

        switch (upper)
        {
            case 5:
                if (value[4] == 'T')
                {
                    length = 5;
                    return true;
                }

                break;
            case 4:
                if (value[3] == 'T' || value[..4].SequenceEqual("WITA"u8))
                {
                    length = 4;
                    return true;
                }

                break;
            case 3:
                length = 3;
                return true;
        }

        return false;
    }

    private static int ParseSignedOffset(ReadOnlySpan<byte> value)
    {
        if (value[0] is not ((byte)'-' or (byte)'+'))
        {
            return 0;
        }

        ReadOnlySpan<byte> digits = value[1..];
        if (!TryLeadingInt(digits, out ulong x, out int consumed) || consumed == 0)
        {
            return 0;
        }

        if (x > 23)
        {
            return 0;
        }

        return 1 + consumed;
    }

    private static bool IsCommaOrPeriod(byte b)
    {
        return b is (byte)'.' or (byte)',';
    }

    private static bool TryParseNanoseconds(ReadOnlySpan<byte> value, int bytes, out long nanoseconds, out string? rangeError)
    {
        nanoseconds = 0;
        rangeError = null;
        if (!IsCommaOrPeriod(value[0]))
        {
            return false;
        }

        if (bytes > 10)
        {
            value = value[..10];
            bytes = 10;
        }

        if (!TryAtoi(value[1..bytes], out long ns))
        {
            return false;
        }

        if (ns < 0)
        {
            rangeError = "fractional second";
            return true;
        }

        for (int i = 0; i < 10 - bytes; i++)
        {
            ns *= 10;
        }

        nanoseconds = ns;
        return true;
    }

    private static bool TryAtoi(ReadOnlySpan<byte> s, out long x)
    {
        x = 0;
        bool negative = false;
        if (!s.IsEmpty && s[0] is (byte)'-' or (byte)'+')
        {
            negative = s[0] == '-';
            s = s[1..];
        }

        if (!TryLeadingInt(s, out ulong q, out int consumed) || consumed != s.Length)
        {
            return false;
        }

        x = unchecked((long)q);
        if (negative)
        {
            x = unchecked(-x);
        }

        return true;
    }

    private static bool TryLeadingInt(ReadOnlySpan<byte> s, out ulong x, out int consumed)
    {
        x = 0;
        int i = 0;
        for (; i < s.Length; i++)
        {
            byte c = s[i];
            if (c is < (byte)'0' or > (byte)'9')
            {
                break;
            }

            if (x > (1UL << 63) / 10)
            {
                x = 0;
                consumed = 0;
                return false;
            }

            x = (x * 10) + c - '0';
            if (x > 1UL << 63)
            {
                x = 0;
                consumed = 0;
                return false;
            }
        }

        consumed = i;
        return true;
    }

    private static byte[] ParseError(
        ReadOnlySpan<byte> layout,
        ReadOnlySpan<byte> value,
        ReadOnlySpan<byte> layoutElement,
        ReadOnlySpan<byte> valueElement,
        byte[]? message)
    {
        var b = new GoByteBuilder(64 + layout.Length + (2 * value.Length));
        b.Append("parsing time "u8);
        b.Append(GoTimeFormatter.Quote(value));
        if (message is not null)
        {
            b.Append(message);
            return b.ToArray();
        }

        b.Append(" as "u8);
        b.Append(GoTimeFormatter.Quote(layout));
        b.Append(": cannot parse "u8);
        b.Append(GoTimeFormatter.Quote(valueElement));
        b.Append(" as "u8);
        b.Append(GoTimeFormatter.Quote(layoutElement));
        return b.ToArray();
    }

    private static byte[][] CreateShortNames(IReadOnlyList<byte[]> names)
    {
        var shortNames = new byte[names.Count][];
        for (int i = 0; i < shortNames.Length; i++)
        {
            shortNames[i] = names[i][..3];
        }

        return shortNames;
    }
}

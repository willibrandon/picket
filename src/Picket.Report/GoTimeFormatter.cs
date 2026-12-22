using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Go 1.24's layout tokenizer and <c>Time.Format</c> (<c>src/time/format.go</c>, <c>src/time/format_rfc3339.go</c>).
/// </summary>
internal static class GoTimeFormatter
{
    /// <summary>A layout element that needs the year, month, and day.</summary>
    internal const int NeedDate = 1 << 8;

    /// <summary>A layout element that needs the day of the year.</summary>
    internal const int NeedYearDay = 1 << 9;

    /// <summary>A layout element that needs the hour, minute, and second.</summary>
    internal const int NeedClock = 1 << 10;

    /// <summary>The shift of a fractional-second digit count.</summary>
    internal const int ArgShift = 16;

    /// <summary>The shift of the comma-separator flag of a fractional second.</summary>
    internal const int SeparatorShift = 28;

    /// <summary>The mask that removes the arguments of an element.</summary>
    internal const int Mask = (1 << ArgShift) - 1;

    /// <summary><c>January</c>.</summary>
    internal const int LongMonth = 1 + NeedDate;

    /// <summary><c>Jan</c>.</summary>
    internal const int Month = 2 + NeedDate;

    /// <summary><c>1</c>.</summary>
    internal const int NumMonth = 3 + NeedDate;

    /// <summary><c>01</c>.</summary>
    internal const int ZeroMonth = 4 + NeedDate;

    /// <summary><c>Monday</c>.</summary>
    internal const int LongWeekDay = 5 + NeedDate;

    /// <summary><c>Mon</c>.</summary>
    internal const int WeekDay = 6 + NeedDate;

    /// <summary><c>2</c>.</summary>
    internal const int Day = 7 + NeedDate;

    /// <summary><c>_2</c>.</summary>
    internal const int UnderDay = 8 + NeedDate;

    /// <summary><c>02</c>.</summary>
    internal const int ZeroDay = 9 + NeedDate;

    /// <summary><c>__2</c>.</summary>
    internal const int UnderYearDay = 10 + NeedYearDay;

    /// <summary><c>002</c>.</summary>
    internal const int ZeroYearDay = 11 + NeedYearDay;

    /// <summary><c>15</c>.</summary>
    internal const int Hour = 12 + NeedClock;

    /// <summary><c>3</c>.</summary>
    internal const int Hour12 = 13 + NeedClock;

    /// <summary><c>03</c>.</summary>
    internal const int ZeroHour12 = 14 + NeedClock;

    /// <summary><c>4</c>.</summary>
    internal const int Minute = 15 + NeedClock;

    /// <summary><c>04</c>.</summary>
    internal const int ZeroMinute = 16 + NeedClock;

    /// <summary><c>5</c>.</summary>
    internal const int Second = 17 + NeedClock;

    /// <summary><c>05</c>.</summary>
    internal const int ZeroSecond = 18 + NeedClock;

    /// <summary><c>2006</c>.</summary>
    internal const int LongYear = 19 + NeedDate;

    /// <summary><c>06</c>.</summary>
    internal const int Year = 20 + NeedDate;

    /// <summary><c>PM</c>.</summary>
    internal const int PM = 21 + NeedClock;

    /// <summary><c>pm</c>.</summary>
    internal const int LowerPM = 22 + NeedClock;

    /// <summary><c>MST</c>.</summary>
    internal const int TZ = 23;

    /// <summary><c>Z0700</c>.</summary>
    internal const int ISO8601TZ = 24;

    /// <summary><c>Z070000</c>.</summary>
    internal const int ISO8601SecondsTZ = 25;

    /// <summary><c>Z07</c>.</summary>
    internal const int ISO8601ShortTZ = 26;

    /// <summary><c>Z07:00</c>.</summary>
    internal const int ISO8601ColonTZ = 27;

    /// <summary><c>Z07:00:00</c>.</summary>
    internal const int ISO8601ColonSecondsTZ = 28;

    /// <summary><c>-0700</c>.</summary>
    internal const int NumTZ = 29;

    /// <summary><c>-070000</c>.</summary>
    internal const int NumSecondsTZ = 30;

    /// <summary><c>-07</c>.</summary>
    internal const int NumShortTZ = 31;

    /// <summary><c>-07:00</c>.</summary>
    internal const int NumColonTZ = 32;

    /// <summary><c>-07:00:00</c>.</summary>
    internal const int NumColonSecondsTZ = 33;

    /// <summary><c>.0</c>, <c>.00</c>, and so on, keeping trailing zeros.</summary>
    internal const int FracSecond0 = 34;

    /// <summary><c>.9</c>, <c>.99</c>, and so on, trimming trailing zeros.</summary>
    internal const int FracSecond9 = 35;

    private static readonly int[] s_zeroPrefixed = [ZeroMonth, ZeroDay, ZeroHour12, ZeroMinute, ZeroSecond, Year];

    /// <summary>Gets Go's <c>time.RFC3339</c> layout.</summary>
    internal static ReadOnlySpan<byte> Rfc3339 => "2006-01-02T15:04:05Z07:00"u8;

    /// <summary>Gets Go's <c>time.RFC3339Nano</c> layout.</summary>
    internal static ReadOnlySpan<byte> Rfc3339Nano => "2006-01-02T15:04:05.999999999Z07:00"u8;

    /// <summary>Finds the next layout element, as Go's <c>nextStdChunk</c> does.</summary>
    /// <param name="layout">The layout.</param>
    /// <param name="prefixLength">The length of the literal text before the element.</param>
    /// <param name="suffixStart">The index after the element.</param>
    /// <returns>The element code, or 0 when the layout has no more elements.</returns>
    internal static int NextChunk(ReadOnlySpan<byte> layout, out int prefixLength, out int suffixStart)
    {
        for (int i = 0; i < layout.Length; i++)
        {
            switch (layout[i])
            {
                case (byte)'J':
                    if (StartsAt(layout, i, "Jan"u8))
                    {
                        if (StartsAt(layout, i, "January"u8))
                        {
                            return Chunk(i, LongMonth, i + 7, out prefixLength, out suffixStart);
                        }

                        if (!StartsWithLowerCase(layout[(i + 3)..]))
                        {
                            return Chunk(i, Month, i + 3, out prefixLength, out suffixStart);
                        }
                    }

                    break;
                case (byte)'M':
                    if (layout.Length >= i + 3)
                    {
                        if (StartsAt(layout, i, "Mon"u8))
                        {
                            if (StartsAt(layout, i, "Monday"u8))
                            {
                                return Chunk(i, LongWeekDay, i + 6, out prefixLength, out suffixStart);
                            }

                            if (!StartsWithLowerCase(layout[(i + 3)..]))
                            {
                                return Chunk(i, WeekDay, i + 3, out prefixLength, out suffixStart);
                            }
                        }

                        if (StartsAt(layout, i, "MST"u8))
                        {
                            return Chunk(i, TZ, i + 3, out prefixLength, out suffixStart);
                        }
                    }

                    break;
                case (byte)'0':
                    if (layout.Length >= i + 2 && layout[i + 1] >= '1' && layout[i + 1] <= '6')
                    {
                        return Chunk(i, s_zeroPrefixed[layout[i + 1] - '1'], i + 2, out prefixLength, out suffixStart);
                    }

                    if (layout.Length >= i + 3 && layout[i + 1] == '0' && layout[i + 2] == '2')
                    {
                        return Chunk(i, ZeroYearDay, i + 3, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'1':
                    if (layout.Length >= i + 2 && layout[i + 1] == '5')
                    {
                        return Chunk(i, Hour, i + 2, out prefixLength, out suffixStart);
                    }

                    return Chunk(i, NumMonth, i + 1, out prefixLength, out suffixStart);
                case (byte)'2':
                    if (StartsAt(layout, i, "2006"u8))
                    {
                        return Chunk(i, LongYear, i + 4, out prefixLength, out suffixStart);
                    }

                    return Chunk(i, Day, i + 1, out prefixLength, out suffixStart);
                case (byte)'_':
                    if (layout.Length >= i + 2 && layout[i + 1] == '2')
                    {
                        if (StartsAt(layout, i + 1, "2006"u8))
                        {
                            return Chunk(i + 1, LongYear, i + 5, out prefixLength, out suffixStart);
                        }

                        return Chunk(i, UnderDay, i + 2, out prefixLength, out suffixStart);
                    }

                    if (layout.Length >= i + 3 && layout[i + 1] == '_' && layout[i + 2] == '2')
                    {
                        return Chunk(i, UnderYearDay, i + 3, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'3':
                    return Chunk(i, Hour12, i + 1, out prefixLength, out suffixStart);
                case (byte)'4':
                    return Chunk(i, Minute, i + 1, out prefixLength, out suffixStart);
                case (byte)'5':
                    return Chunk(i, Second, i + 1, out prefixLength, out suffixStart);
                case (byte)'P':
                    if (layout.Length >= i + 2 && layout[i + 1] == 'M')
                    {
                        return Chunk(i, PM, i + 2, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'p':
                    if (layout.Length >= i + 2 && layout[i + 1] == 'm')
                    {
                        return Chunk(i, LowerPM, i + 2, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'-':
                    if (StartsAt(layout, i, "-070000"u8))
                    {
                        return Chunk(i, NumSecondsTZ, i + 7, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "-07:00:00"u8))
                    {
                        return Chunk(i, NumColonSecondsTZ, i + 9, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "-0700"u8))
                    {
                        return Chunk(i, NumTZ, i + 5, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "-07:00"u8))
                    {
                        return Chunk(i, NumColonTZ, i + 6, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "-07"u8))
                    {
                        return Chunk(i, NumShortTZ, i + 3, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'Z':
                    if (StartsAt(layout, i, "Z070000"u8))
                    {
                        return Chunk(i, ISO8601SecondsTZ, i + 7, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "Z07:00:00"u8))
                    {
                        return Chunk(i, ISO8601ColonSecondsTZ, i + 9, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "Z0700"u8))
                    {
                        return Chunk(i, ISO8601TZ, i + 5, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "Z07:00"u8))
                    {
                        return Chunk(i, ISO8601ColonTZ, i + 6, out prefixLength, out suffixStart);
                    }

                    if (StartsAt(layout, i, "Z07"u8))
                    {
                        return Chunk(i, ISO8601ShortTZ, i + 3, out prefixLength, out suffixStart);
                    }

                    break;
                case (byte)'.':
                case (byte)',':
                    if (i + 1 < layout.Length && layout[i + 1] is (byte)'0' or (byte)'9')
                    {
                        byte digit = layout[i + 1];
                        int j = i + 1;
                        while (j < layout.Length && layout[j] == digit)
                        {
                            j++;
                        }

                        if (!IsDigit(layout, j))
                        {
                            int code = digit == '9' ? FracSecond9 : FracSecond0;
                            return Chunk(i, FracSecond(code, j - (i + 1), layout[i]), j, out prefixLength, out suffixStart);
                        }
                    }

                    break;
            }
        }

        prefixLength = layout.Length;
        suffixStart = layout.Length;
        return 0;
    }

    /// <summary>Appends a formatted time, as Go's <c>Time.AppendFormat</c> does.</summary>
    /// <param name="b">The buffer.</param>
    /// <param name="t">The time.</param>
    /// <param name="layout">The layout.</param>
    internal static void AppendFormat(GoByteBuilder b, GoTime t, ReadOnlySpan<byte> layout)
    {
        if (layout.SequenceEqual(Rfc3339))
        {
            AppendRfc3339(b, t, false);
            return;
        }

        if (layout.SequenceEqual(Rfc3339Nano))
        {
            AppendRfc3339(b, t, true);
            return;
        }

        ulong abs = t.LocationAbsolute(out byte[] name, out int offset);
        ulong days = abs / GoTimeCalendar.SecondsPerDay;
        long year = -1;
        long month = 0;
        long day = 0;
        long yearDay = -1;
        long hour = -1;
        long min = 0;
        long sec = 0;
        while (!layout.IsEmpty)
        {
            int std = NextChunk(layout, out int prefixLength, out int suffixStart);
            if (prefixLength != 0)
            {
                b.Append(layout[..prefixLength]);
            }

            if (std == 0)
            {
                break;
            }

            layout = layout[suffixStart..];
            if (year < 0 && (std & NeedDate) != 0)
            {
                year = GoTimeCalendar.Date(days, out month, out day);
            }

            if (yearDay < 0 && (std & NeedYearDay) != 0)
            {
                GoTimeCalendar.YearYearDay(days, out yearDay);
            }

            if (hour < 0 && (std & NeedClock) != 0)
            {
                hour = GoTimeCalendar.Clock(abs, out min, out sec);
            }

            switch (std & Mask)
            {
                case Year:
                    AppendInt(b, (year < 0 ? -year : year) % 100, 2);
                    break;
                case LongYear:
                    AppendInt(b, year, 4);
                    break;
                case Month:
                    b.Append(GoTimeNames.LongMonth(month)[..3]);
                    break;
                case LongMonth:
                    b.Append(GoTimeNames.LongMonth(month));
                    break;
                case NumMonth:
                    AppendInt(b, month, 0);
                    break;
                case ZeroMonth:
                    AppendInt(b, month, 2);
                    break;
                case WeekDay:
                    b.Append(GoTimeNames.LongDay(GoTimeCalendar.Weekday(days))[..3]);
                    break;
                case LongWeekDay:
                    b.Append(GoTimeNames.LongDay(GoTimeCalendar.Weekday(days)));
                    break;
                case Day:
                    AppendInt(b, day, 0);
                    break;
                case UnderDay:
                    if (day < 10)
                    {
                        b.Append((byte)' ');
                    }

                    AppendInt(b, day, 0);
                    break;
                case ZeroDay:
                    AppendInt(b, day, 2);
                    break;
                case UnderYearDay:
                    if (yearDay < 100)
                    {
                        b.Append((byte)' ');
                        if (yearDay < 10)
                        {
                            b.Append((byte)' ');
                        }
                    }

                    AppendInt(b, yearDay, 0);
                    break;
                case ZeroYearDay:
                    AppendInt(b, yearDay, 3);
                    break;
                case Hour:
                    AppendInt(b, hour, 2);
                    break;
                case Hour12:
                    AppendInt(b, hour % 12 == 0 ? 12 : hour % 12, 0);
                    break;
                case ZeroHour12:
                    AppendInt(b, hour % 12 == 0 ? 12 : hour % 12, 2);
                    break;
                case Minute:
                    AppendInt(b, min, 0);
                    break;
                case ZeroMinute:
                    AppendInt(b, min, 2);
                    break;
                case Second:
                    AppendInt(b, sec, 0);
                    break;
                case ZeroSecond:
                    AppendInt(b, sec, 2);
                    break;
                case PM:
                    b.Append(hour >= 12 ? "PM"u8 : "AM"u8);
                    break;
                case LowerPM:
                    b.Append(hour >= 12 ? "pm"u8 : "am"u8);
                    break;
                case ISO8601TZ:
                case ISO8601ColonTZ:
                case ISO8601SecondsTZ:
                case ISO8601ShortTZ:
                case ISO8601ColonSecondsTZ:
                case NumTZ:
                case NumColonTZ:
                case NumSecondsTZ:
                case NumShortTZ:
                case NumColonSecondsTZ:
                    AppendNumericZone(b, std, offset);
                    break;
                case TZ:
                    if (name.Length != 0)
                    {
                        b.Append(name);
                        break;
                    }

                    long zone = offset / 60;
                    if (zone < 0)
                    {
                        b.Append((byte)'-');
                        zone = -zone;
                    }
                    else
                    {
                        b.Append((byte)'+');
                    }

                    AppendInt(b, zone / 60, 2);
                    AppendInt(b, zone % 60, 2);
                    break;
                case FracSecond0:
                case FracSecond9:
                    AppendNano(b, t.Nanosecond(), std);
                    break;
            }
        }
    }

    /// <summary>Appends an integer padded with zeros to <paramref name="width" />, as Go's <c>appendInt</c> does.</summary>
    /// <param name="b">The buffer.</param>
    /// <param name="x">The value.</param>
    /// <param name="width">The minimum digit count.</param>
    internal static void AppendInt(GoByteBuilder b, long x, int width)
    {
        ulong u = unchecked((ulong)x);
        if (x < 0)
        {
            b.Append((byte)'-');
            u = unchecked((ulong)-x);
        }

        Span<byte> digits = stackalloc byte[20];
        int position = digits.Length;
        do
        {
            digits[--position] = (byte)('0' + (u % 10));
            u /= 10;
        }
        while (u > 0);

        int count = digits.Length - position;
        b.Append((byte)'0', width - count);
        b.Append(digits[position..]);
    }

    /// <summary>Appends fractional seconds, as Go's <c>appendNano</c> does.</summary>
    /// <param name="b">The buffer.</param>
    /// <param name="nanosecond">The nanoseconds.</param>
    /// <param name="std">The fractional-second element with its digit count and separator.</param>
    internal static void AppendNano(GoByteBuilder b, long nanosecond, int std)
    {
        bool trim = (std & Mask) == FracSecond9;
        int n = DigitsLength(std);
        if (trim && (n == 0 || nanosecond == 0))
        {
            return;
        }

        byte dot = Separator(std);
        b.Append(dot);
        AppendInt(b, nanosecond, 9);
        if (n < 9)
        {
            b.Truncate(b.Length - 9 + n);
        }

        if (trim)
        {
            int length = b.Length;
            while (length > 0 && b[length - 1] == '0')
            {
                length--;
            }

            if (length > 0 && b[length - 1] == dot)
            {
                length--;
            }

            b.Truncate(length);
        }
    }

    /// <summary>Encodes a fractional-second element, as Go's <c>stdFracSecond</c> does.</summary>
    /// <param name="code">The element.</param>
    /// <param name="n">The digit count, kept modulo 4096.</param>
    /// <param name="separator">The separator byte.</param>
    /// <returns>The encoded element.</returns>
    internal static int FracSecond(int code, int n, byte separator)
    {
        int std = code | ((n & 0xFFF) << ArgShift);
        return separator == '.' ? std : std | (1 << SeparatorShift);
    }

    /// <summary>Gets the digit count of a fractional-second element.</summary>
    /// <param name="std">The element.</param>
    /// <returns>The digit count.</returns>
    internal static int DigitsLength(int std)
    {
        return (std >> ArgShift) & 0xFFF;
    }

    /// <summary>Appends RFC 3339 with full fractional seconds and reports Go's strict-encoding error.</summary>
    /// <param name="b">The buffer.</param>
    /// <param name="t">The time.</param>
    /// <returns>The error text without prefix, or <see langword="null" />.</returns>
    internal static string? AppendStrictRfc3339(GoByteBuilder b, GoTime t)
    {
        int start = b.Length;
        AppendRfc3339(b, t, true);
        if (b[start + 4] != '-')
        {
            return "year outside of range [0,9999]";
        }

        if (b[b.Length - 1] != 'Z')
        {
            byte c = b[b.Length - 6];
            int hour = (10 * (b[b.Length - 5] - '0')) + (b[b.Length - 4] - '0');
            if (c is >= (byte)'0' and <= (byte)'9' || (byte)hour >= 24)
            {
                return "timezone hour outside of range [0,23]";
            }
        }

        return null;
    }

    /// <summary>Quotes a string as the <c>time</c> package's private <c>quote</c> does for error messages.</summary>
    /// <param name="s">The bytes.</param>
    /// <returns>The quoted bytes: non-ASCII and control bytes become <c>\xNN</c>.</returns>
    internal static byte[] Quote(ReadOnlySpan<byte> s)
    {
        var b = new GoByteBuilder(s.Length + 2);
        b.Append((byte)'"');
        int i = 0;
        while (i < s.Length)
        {
            int rune = GoUtf8.DecodeRune(s[i..], out int size);
            if (rune >= 0x80 || rune < ' ')
            {
                int width = size;
                if (rune == 0xFFFD)
                {
                    width = 1;
                    if (i + 2 < s.Length && s[i] == 0xEF && s[i + 1] == 0xBF && s[i + 2] == 0xBD)
                    {
                        width = 3;
                    }
                }

                for (int j = 0; j < width; j++)
                {
                    b.Append((byte)'\\');
                    b.Append((byte)'x');
                    b.Append((byte)"0123456789abcdef"[s[i + j] >> 4]);
                    b.Append((byte)"0123456789abcdef"[s[i + j] & 0xF]);
                }
            }
            else
            {
                if (rune is '"' or '\\')
                {
                    b.Append((byte)'\\');
                }

                b.Append(s.Slice(i, size));
            }

            i += size;
        }

        b.Append((byte)'"');
        return b.ToArray();
    }

    /// <summary>Reports whether <paramref name="s" /> has an ASCII digit at <paramref name="i" />.</summary>
    /// <param name="s">The bytes.</param>
    /// <param name="i">The index.</param>
    /// <returns>The flag.</returns>
    internal static bool IsDigit(ReadOnlySpan<byte> s, int i)
    {
        return i < s.Length && s[i] >= '0' && s[i] <= '9';
    }

    private static void AppendRfc3339(GoByteBuilder b, GoTime t, bool nanos)
    {
        ulong abs = t.LocationAbsolute(out _, out int offset);
        long year = GoTimeCalendar.Date(abs / GoTimeCalendar.SecondsPerDay, out long month, out long day);
        AppendInt(b, year, 4);
        b.Append((byte)'-');
        AppendInt(b, month, 2);
        b.Append((byte)'-');
        AppendInt(b, day, 2);
        b.Append((byte)'T');
        long hour = GoTimeCalendar.Clock(abs, out long min, out long sec);
        AppendInt(b, hour, 2);
        b.Append((byte)':');
        AppendInt(b, min, 2);
        b.Append((byte)':');
        AppendInt(b, sec, 2);
        if (nanos)
        {
            AppendNano(b, t.Nanosecond(), FracSecond(FracSecond9, 9, (byte)'.'));
        }

        if (offset == 0)
        {
            b.Append((byte)'Z');
            return;
        }

        long zone = offset / 60;
        if (zone < 0)
        {
            b.Append((byte)'-');
            zone = -zone;
        }
        else
        {
            b.Append((byte)'+');
        }

        AppendInt(b, zone / 60, 2);
        b.Append((byte)':');
        AppendInt(b, zone % 60, 2);
    }

    private static void AppendNumericZone(GoByteBuilder b, int std, int offset)
    {
        if (offset == 0 && std is ISO8601TZ or ISO8601ColonTZ or ISO8601SecondsTZ or ISO8601ShortTZ or ISO8601ColonSecondsTZ)
        {
            b.Append((byte)'Z');
            return;
        }

        long zone = offset / 60;
        long absoluteOffset = offset;
        if (zone < 0)
        {
            b.Append((byte)'-');
            zone = -zone;
            absoluteOffset = -absoluteOffset;
        }
        else
        {
            b.Append((byte)'+');
        }

        AppendInt(b, zone / 60, 2);
        if (std is ISO8601ColonTZ or NumColonTZ or ISO8601ColonSecondsTZ or NumColonSecondsTZ)
        {
            b.Append((byte)':');
        }

        if (std != NumShortTZ && std != ISO8601ShortTZ)
        {
            AppendInt(b, zone % 60, 2);
        }

        if (std is ISO8601SecondsTZ or NumSecondsTZ or NumColonSecondsTZ or ISO8601ColonSecondsTZ)
        {
            if (std is NumColonSecondsTZ or ISO8601ColonSecondsTZ)
            {
                b.Append((byte)':');
            }

            AppendInt(b, absoluteOffset % 60, 2);
        }
    }

    private static byte Separator(int std)
    {
        return (std >> SeparatorShift) == 0 ? (byte)'.' : (byte)',';
    }

    private static bool StartsAt(ReadOnlySpan<byte> layout, int index, ReadOnlySpan<byte> token)
    {
        return layout.Length >= index + token.Length && layout.Slice(index, token.Length).SequenceEqual(token);
    }

    private static bool StartsWithLowerCase(ReadOnlySpan<byte> s)
    {
        return !s.IsEmpty && s[0] >= 'a' && s[0] <= 'z';
    }

    private static int Chunk(int prefixLength, int std, int suffixStart, out int prefix, out int suffix)
    {
        prefix = prefixLength;
        suffix = suffixStart;
        return std;
    }
}

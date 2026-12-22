namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>time.Duration</c> methods and <c>time.ParseDuration</c> over <see cref="long" /> nanoseconds.
/// </summary>
internal static class GoDuration
{
    /// <summary>One nanosecond.</summary>
    internal const long Nanosecond = 1;

    /// <summary>One microsecond.</summary>
    internal const long Microsecond = 1000 * Nanosecond;

    /// <summary>One millisecond.</summary>
    internal const long Millisecond = 1000 * Microsecond;

    /// <summary>One second.</summary>
    internal const long Second = 1000 * Millisecond;

    /// <summary>One minute.</summary>
    internal const long Minute = 60 * Second;

    /// <summary>One hour.</summary>
    internal const long Hour = 60 * Minute;

    /// <summary>The smallest duration.</summary>
    internal const long MinDuration = long.MinValue;

    /// <summary>The largest duration.</summary>
    internal const long MaxDuration = long.MaxValue;

    /// <summary>Formats a duration as Go's <c>Duration.String</c> does, such as <c>72h3m0.5s</c>.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The ASCII bytes, except that microseconds use <c>U+00B5</c>.</returns>
    internal static byte[] String(long d)
    {
        Span<byte> buffer = stackalloc byte[32];
        int w = Format(buffer, d);
        return buffer[w..].ToArray();
    }

    /// <summary>Gets the nanoseconds.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The nanoseconds.</returns>
    internal static long Nanoseconds(long d) => d;

    /// <summary>Gets the whole microseconds, truncated toward zero.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The microseconds.</returns>
    internal static long Microseconds(long d) => d / 1000;

    /// <summary>Gets the whole milliseconds, truncated toward zero.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The milliseconds.</returns>
    internal static long Milliseconds(long d) => d / 1_000_000;

    /// <summary>Gets the seconds as a floating-point number, as Go computes it.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The seconds.</returns>
    internal static double Seconds(long d)
    {
        long sec = d / Second;
        long nsec = d % Second;
        return sec + (nsec / 1e9);
    }

    /// <summary>Gets the minutes as a floating-point number, as Go computes it.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The minutes.</returns>
    internal static double Minutes(long d)
    {
        long min = d / Minute;
        long nsec = d % Minute;
        return min + (nsec / (60 * 1e9));
    }

    /// <summary>Gets the hours as a floating-point number, as Go computes it.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The hours.</returns>
    internal static double Hours(long d)
    {
        long hour = d / Hour;
        long nsec = d % Hour;
        return hour + (nsec / (60 * 60 * 1e9));
    }

    /// <summary>Rounds toward zero to a multiple of <paramref name="m" />; returns <paramref name="d" /> when <paramref name="m" /> is not positive.</summary>
    /// <param name="d">The duration.</param>
    /// <param name="m">The multiple.</param>
    /// <returns>The duration.</returns>
    internal static long Truncate(long d, long m)
    {
        if (m <= 0)
        {
            return d;
        }

        return d - (d % m);
    }

    /// <summary>Rounds halfway values away from zero to a multiple of <paramref name="m" />, saturating, as Go does.</summary>
    /// <param name="d">The duration.</param>
    /// <param name="m">The multiple.</param>
    /// <returns>The duration.</returns>
    internal static long Round(long d, long m)
    {
        unchecked
        {
            if (m <= 0)
            {
                return d;
            }

            long r = d % m;
            if (d < 0)
            {
                r = -r;
                if (LessThanHalf(r, m))
                {
                    return d + r;
                }

                long down = d - m + r;
                return down < d ? down : MinDuration;
            }

            if (LessThanHalf(r, m))
            {
                return d - r;
            }

            long up = d + m - r;
            return up > d ? up : MaxDuration;
        }
    }

    /// <summary>Gets the absolute value; the minimum duration maps to the maximum.</summary>
    /// <param name="d">The duration.</param>
    /// <returns>The duration.</returns>
    internal static long Abs(long d)
    {
        return d >= 0 ? d : d == MinDuration ? MaxDuration : -d;
    }

    /// <summary>Parses a duration such as <c>1h15m30.5s</c>, as Go's <c>time.ParseDuration</c> does.</summary>
    /// <param name="value">The value bytes.</param>
    /// <param name="result">The duration; 0 on failure.</param>
    /// <param name="error">The Go error text, such as <c>time: invalid duration "x"</c>.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParse(ReadOnlySpan<byte> value, out long result, out byte[]? error)
    {
        result = 0;
        error = null;
        ReadOnlySpan<byte> s = value;
        ulong d = 0;
        bool negative = false;
        if (!s.IsEmpty && s[0] is (byte)'-' or (byte)'+')
        {
            negative = s[0] == '-';
            s = s[1..];
        }

        if (s.SequenceEqual("0"u8))
        {
            return true;
        }

        if (s.IsEmpty)
        {
            error = InvalidDuration(value);
            return false;
        }

        while (!s.IsEmpty)
        {
            ulong f = 0;
            double scale = 1;
            if (!(s[0] == '.' || (s[0] >= '0' && s[0] <= '9')))
            {
                error = InvalidDuration(value);
                return false;
            }

            int before = s.Length;
            if (!TryLeadingInt(ref s, out ulong v))
            {
                error = InvalidDuration(value);
                return false;
            }

            bool pre = before != s.Length;
            bool post = false;
            if (!s.IsEmpty && s[0] == '.')
            {
                s = s[1..];
                int fractionStart = s.Length;
                LeadingFraction(ref s, out f, out scale);
                post = fractionStart != s.Length;
            }

            if (!pre && !post)
            {
                error = InvalidDuration(value);
                return false;
            }

            int i = 0;
            while (i < s.Length && s[i] != '.' && (s[i] < '0' || s[i] > '9'))
            {
                i++;
            }

            if (i == 0)
            {
                error = [.. "time: missing unit in duration "u8, .. GoTimeFormatter.Quote(value)];
                return false;
            }

            ReadOnlySpan<byte> unitName = s[..i];
            s = s[i..];
            ulong unit = Unit(unitName);
            if (unit == 0)
            {
                error = [.. "time: unknown unit "u8, .. GoTimeFormatter.Quote(unitName), .. " in duration "u8, .. GoTimeFormatter.Quote(value)];
                return false;
            }

            if (v > (1UL << 63) / unit)
            {
                error = InvalidDuration(value);
                return false;
            }

            v *= unit;
            if (f > 0)
            {
                v += (ulong)(f * (unit / scale));
                if (v > 1UL << 63)
                {
                    error = InvalidDuration(value);
                    return false;
                }
            }

            d += v;
            if (d > 1UL << 63)
            {
                error = InvalidDuration(value);
                return false;
            }
        }

        if (negative)
        {
            result = unchecked(-(long)d);
            return true;
        }

        if (d > long.MaxValue)
        {
            error = InvalidDuration(value);
            return false;
        }

        result = (long)d;
        return true;
    }

    /// <summary>Reports whether <c>x + x &lt; y</c> as unsigned values, as Go's <c>lessThanHalf</c> does.</summary>
    /// <param name="x">The remainder.</param>
    /// <param name="y">The divisor.</param>
    /// <returns>The comparison.</returns>
    internal static bool LessThanHalf(long x, long y)
    {
        return unchecked((ulong)x + (ulong)x) < unchecked((ulong)y);
    }

    /// <summary>Writes a duration right-aligned into a 32-byte buffer, as Go's <c>Duration.format</c> does.</summary>
    /// <param name="buffer">A buffer of at least 32 bytes.</param>
    /// <param name="d">The duration.</param>
    /// <returns>The index of the first written byte.</returns>
    internal static int Format(Span<byte> buffer, long d)
    {
        int w = 32;
        ulong u = unchecked((ulong)d);
        bool negative = d < 0;
        if (negative)
        {
            u = unchecked(0 - u);
        }

        if (u < Second)
        {
            int precision;
            buffer[--w] = (byte)'s';
            w--;
            if (u == 0)
            {
                buffer[w] = (byte)'0';
                return w;
            }

            if (u < Microsecond)
            {
                precision = 0;
                buffer[w] = (byte)'n';
            }
            else if (u < Millisecond)
            {
                precision = 3;
                w--;
                buffer[w] = 0xC2;
                buffer[w + 1] = 0xB5;
            }
            else
            {
                precision = 6;
                buffer[w] = (byte)'m';
            }

            w = FormatFraction(buffer[..w], ref u, precision);
            w = FormatInteger(buffer[..w], u);
        }
        else
        {
            buffer[--w] = (byte)'s';
            w = FormatFraction(buffer[..w], ref u, 9);
            w = FormatInteger(buffer[..w], u % 60);
            u /= 60;
            if (u > 0)
            {
                buffer[--w] = (byte)'m';
                w = FormatInteger(buffer[..w], u % 60);
                u /= 60;
                if (u > 0)
                {
                    buffer[--w] = (byte)'h';
                    w = FormatInteger(buffer[..w], u);
                }
            }
        }

        if (negative)
        {
            buffer[--w] = (byte)'-';
        }

        return w;
    }

    private static int FormatFraction(Span<byte> buffer, ref ulong v, int precision)
    {
        int w = buffer.Length;
        bool print = false;
        for (int i = 0; i < precision; i++)
        {
            ulong digit = v % 10;
            print = print || digit != 0;
            if (print)
            {
                buffer[--w] = (byte)(digit + '0');
            }

            v /= 10;
        }

        if (print)
        {
            buffer[--w] = (byte)'.';
        }

        return w;
    }

    private static int FormatInteger(Span<byte> buffer, ulong v)
    {
        int w = buffer.Length;
        if (v == 0)
        {
            buffer[--w] = (byte)'0';
            return w;
        }

        while (v > 0)
        {
            buffer[--w] = (byte)((v % 10) + '0');
            v /= 10;
        }

        return w;
    }

    private static byte[] InvalidDuration(ReadOnlySpan<byte> value)
    {
        return [.. "time: invalid duration "u8, .. GoTimeFormatter.Quote(value)];
    }

    private static bool TryLeadingInt(ref ReadOnlySpan<byte> s, out ulong x)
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
                return false;
            }

            x = (x * 10) + c - '0';
            if (x > 1UL << 63)
            {
                x = 0;
                return false;
            }
        }

        s = s[i..];
        return true;
    }

    private static void LeadingFraction(ref ReadOnlySpan<byte> s, out ulong x, out double scale)
    {
        x = 0;
        scale = 1;
        int i = 0;
        bool overflow = false;
        for (; i < s.Length; i++)
        {
            byte c = s[i];
            if (c is < (byte)'0' or > (byte)'9')
            {
                break;
            }

            if (overflow)
            {
                continue;
            }

            if (x > (long.MaxValue / 10))
            {
                overflow = true;
                continue;
            }

            ulong y = (x * 10) + c - '0';
            if (y > 1UL << 63)
            {
                overflow = true;
                continue;
            }

            x = y;
            scale *= 10;
        }

        s = s[i..];
    }

    private static ulong Unit(ReadOnlySpan<byte> name)
    {
        if (name.SequenceEqual("ns"u8))
        {
            return (ulong)Nanosecond;
        }

        if (name.SequenceEqual("us"u8) || name.SequenceEqual("\u00B5s"u8) || name.SequenceEqual("\u03BCs"u8))
        {
            return (ulong)Microsecond;
        }

        if (name.SequenceEqual("ms"u8))
        {
            return (ulong)Millisecond;
        }

        if (name.SequenceEqual("s"u8))
        {
            return (ulong)Second;
        }

        if (name.SequenceEqual("m"u8))
        {
            return (ulong)Minute;
        }

        return name.SequenceEqual("h"u8) ? (ulong)Hour : 0;
    }
}

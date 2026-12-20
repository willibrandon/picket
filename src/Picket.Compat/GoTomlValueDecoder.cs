using Picket.Engine;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Converts go-toml v2 value nodes to values, as <c>decode.go</c> and the value half of <c>unmarshaler.go</c> do when
/// the target is an <c>interface{}</c>.
/// </summary>
internal static class GoTomlValueDecoder
{
    private static readonly int[] s_daysBefore = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    private static readonly int[] s_nanosecondPowers = [0, 100_000_000, 10_000_000, 1_000_000, 100_000, 10_000, 1_000, 100, 10, 1];

    /// <summary>Returns the number of days in a month, as go-toml's <c>daysIn</c> does.</summary>
    /// <param name="month">The month, 1 through 12.</param>
    /// <param name="year">The year.</param>
    /// <returns>The day count.</returns>
    internal static int DaysIn(int month, int year)
    {
        if (month == 2 && IsLeap(year))
        {
            return 29;
        }

        return s_daysBefore[month] - s_daysBefore[month - 1];
    }

    /// <summary>Converts a scalar node to its value, as go-toml's <c>handleValue</c> does for an interface target.</summary>
    /// <param name="node">A string, boolean, number, or date-time node.</param>
    /// <returns>The value.</returns>
    /// <exception cref="GoTomlException">The value is malformed.</exception>
    internal static object DecodeScalar(GoTomlNode node)
    {
        ReadOnlySpan<byte> data = node.Data;
        switch (node.Kind)
        {
            case GoTomlNodeKind.String:
                return Encoding.UTF8.GetString(data);
            case GoTomlNodeKind.Bool:
                return data[0] == 't';
            case GoTomlNodeKind.Integer:
                return ParseInteger(data);
            case GoTomlNodeKind.Float:
                return ParseFloat(data);
            case GoTomlNodeKind.LocalDate:
                return ParseLocalDate(data);
            case GoTomlNodeKind.LocalTime:
                {
                    GoTomlLocalTime time = ParseLocalTime(data, out int consumed);
                    if (consumed < data.Length)
                    {
                        throw GoTomlException.Parser("extra characters at the end of a local time");
                    }

                    return time;
                }

            case GoTomlNodeKind.LocalDateTime:
                {
                    GoTomlLocalDateTime dateTime = ParseLocalDateTime(data, out int consumed);
                    if (consumed < data.Length)
                    {
                        throw GoTomlException.Parser("extra characters at the end of a local date time");
                    }

                    return dateTime;
                }

            case GoTomlNodeKind.DateTime:
                return ParseDateTime(data);
            default:
                throw new InvalidOperationException($"go-toml handleValue does not take a {node.Kind} node.");
        }
    }

    private static bool IsLeap(int year)
    {
        return year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    }

    private static bool IsDigit(byte value)
    {
        return value is >= (byte)'0' and <= (byte)'9';
    }

    private static long ParseInteger(ReadOnlySpan<byte> data)
    {
        if (data.Length > 2 && data[0] == '0')
        {
            (int numberBase, string name) = data[1] switch
            {
                (byte)'x' => (16, "hexadecimal"),
                (byte)'b' => (2, "binary"),
                (byte)'o' => (8, "octal"),
                _ => throw new InvalidOperationException("go-toml panics: invalid base, should have been checked by scanIntOrFloat"),
            };
            byte[] digits = RemoveIntegerUnderscores(data[2..]);
            if (!GoStrconv.TryParseInt(digits, numberBase, 64, out long based, out GoNumError? basedError))
            {
                throw GoTomlException.Parser(string.Concat("couldn't parse ", name, " number: ", basedError!.Message));
            }

            return based;
        }

        byte[] cleaned = RemoveIntegerUnderscores(data);
        int start = cleaned[0] is (byte)'+' or (byte)'-' ? 1 : 0;
        if (cleaned.Length > start + 1 && cleaned[start] == '0')
        {
            throw GoTomlException.Parser("leading zero not allowed on decimal number");
        }

        if (!GoStrconv.TryParseInt(cleaned, 10, 64, out long value, out GoNumError? error))
        {
            throw GoTomlException.Parser(string.Concat("couldn't parse decimal number: ", error!.Message));
        }

        return value;
    }

    private static byte[] RemoveIntegerUnderscores(ReadOnlySpan<byte> data)
    {
        int start = data[0] is (byte)'+' or (byte)'-' ? 1 : 0;
        if (data.Length == start)
        {
            return data.ToArray();
        }

        if (data[start] == '_')
        {
            throw GoTomlException.Parser("number cannot start with underscore");
        }

        if (data[^1] == '_')
        {
            throw GoTomlException.Parser("number cannot end with underscore");
        }

        int underscore = data.IndexOf((byte)'_');
        if (underscore < 0)
        {
            return data.ToArray();
        }

        var cleaned = new List<byte>(data.Length);
        foreach (byte value in data[..underscore])
        {
            cleaned.Add(value);
        }

        bool before = false;
        for (int index = underscore + 1; index < data.Length; index++)
        {
            byte value = data[index];
            if (value == '_')
            {
                if (!before)
                {
                    throw GoTomlException.Parser("number must have at least one digit between underscores");
                }

                before = false;
            }
            else
            {
                before = true;
                cleaned.Add(value);
            }
        }

        return [.. cleaned];
    }

    private static double ParseFloat(ReadOnlySpan<byte> data)
    {
        if (data.Length == 4 && data[0] is (byte)'+' or (byte)'-' && data[1..].SequenceEqual("nan"u8))
        {
            return double.NaN;
        }

        byte[] cleaned = RemoveFloatUnderscores(data);
        if (cleaned[0] == '.')
        {
            throw GoTomlException.Parser("float cannot start with a dot");
        }

        if (cleaned[^1] == '.')
        {
            throw GoTomlException.Parser("float cannot end with a dot");
        }

        bool dotSeen = false;
        for (int index = 0; index < cleaned.Length; index++)
        {
            if (cleaned[index] != '.')
            {
                continue;
            }

            if (dotSeen)
            {
                throw GoTomlException.Parser("float can have at most one decimal point");
            }

            if (!IsDigit(cleaned[index - 1]))
            {
                throw GoTomlException.Parser("float decimal point must be preceded by a digit");
            }

            if (!IsDigit(cleaned[index + 1]))
            {
                throw GoTomlException.Parser("float decimal point must be followed by a digit");
            }

            dotSeen = true;
        }

        int start = cleaned[0] is (byte)'+' or (byte)'-' ? 1 : 0;
        if (cleaned[start] == '0' && cleaned.Length > start + 1 && IsDigit(cleaned[start + 1]))
        {
            throw GoTomlException.Parser("float integer part cannot have leading zeroes");
        }

        if (!GoStrconv.TryParseFloat(cleaned, 64, out double value, out GoNumError? error))
        {
            throw GoTomlException.Parser(string.Concat("unable to parse float: ", error!.Message));
        }

        return value;
    }

    private static byte[] RemoveFloatUnderscores(ReadOnlySpan<byte> data)
    {
        if (data[0] == '_')
        {
            throw GoTomlException.Parser("number cannot start with underscore");
        }

        if (data[^1] == '_')
        {
            throw GoTomlException.Parser("number cannot end with underscore");
        }

        if (data.IndexOf((byte)'_') < 0)
        {
            return data.ToArray();
        }

        bool before = false;
        var cleaned = new List<byte>(data.Length);
        for (int index = 0; index < data.Length; index++)
        {
            byte value = data[index];
            switch (value)
            {
                case (byte)'_':
                    if (!before)
                    {
                        throw GoTomlException.Parser("number must have at least one digit between underscores");
                    }

                    if (index < data.Length - 1 && data[index + 1] is (byte)'e' or (byte)'E')
                    {
                        throw GoTomlException.Parser("cannot have underscore before exponent");
                    }

                    before = false;
                    break;
                case (byte)'+' or (byte)'-':
                    cleaned.Add(value);
                    before = false;
                    break;
                case (byte)'e' or (byte)'E':
                    if (index < data.Length - 1 && data[index + 1] == '_')
                    {
                        throw GoTomlException.Parser("cannot have underscore after exponent");
                    }

                    cleaned.Add(value);
                    break;
                case (byte)'.':
                    if (index < data.Length - 1 && data[index + 1] == '_')
                    {
                        throw GoTomlException.Parser("cannot have underscore after decimal point");
                    }

                    if (index > 0 && data[index - 1] == '_')
                    {
                        throw GoTomlException.Parser("cannot have underscore before decimal point");
                    }

                    cleaned.Add(value);
                    break;
                default:
                    before = true;
                    cleaned.Add(value);
                    break;
            }
        }

        return [.. cleaned];
    }

    private static int ParseDecimalDigits(ReadOnlySpan<byte> data)
    {
        int value = 0;
        foreach (byte digit in data)
        {
            if (!IsDigit(digit))
            {
                throw GoTomlException.Parser("expected digit (0-9)");
            }

            value = (value * 10) + (digit - '0');
        }

        return value;
    }

    private static GoTomlLocalDate ParseLocalDate(ReadOnlySpan<byte> data)
    {
        if (data.Length != 10 || data[4] != '-' || data[7] != '-')
        {
            throw GoTomlException.Parser("dates are expected to have the format YYYY-MM-DD");
        }

        int year = ParseDecimalDigits(data[..4]);
        int month = ParseDecimalDigits(data[5..7]);
        int day = ParseDecimalDigits(data[8..10]);
        if (month is <= 0 or >= 13 || day <= 0 || day > DaysIn(month, year))
        {
            throw GoTomlException.Parser("impossible date");
        }

        return new GoTomlLocalDate(year, month, day);
    }

    private static GoTomlLocalTime ParseLocalTime(ReadOnlySpan<byte> data, out int consumed)
    {
        if (data.Length < 8)
        {
            throw GoTomlException.Parser("times are expected to have the format HH:MM:SS[.NNNNNN]");
        }

        int hour = ParseDecimalDigits(data[..2]);
        if (hour > 23)
        {
            throw GoTomlException.Parser("hour cannot be greater 23");
        }

        if (data[2] != ':')
        {
            throw GoTomlException.Parser("expecting colon between hours and minutes");
        }

        int minute = ParseDecimalDigits(data[3..5]);
        if (minute > 59)
        {
            throw GoTomlException.Parser("minutes cannot be greater 59");
        }

        if (data[5] != ':')
        {
            throw GoTomlException.Parser("expecting colon between minutes and seconds");
        }

        int second = ParseDecimalDigits(data[6..8]);
        if (second > 60)
        {
            throw GoTomlException.Parser("seconds cannot be greater 60");
        }

        consumed = 8;
        if (data.Length == 8 || data[8] != '.')
        {
            return new GoTomlLocalTime(hour, minute, second, 0, 0);
        }

        const int MaxFractionPrecision = 9;
        int fraction = 0;
        int precision = 0;
        int digits = 0;
        ReadOnlySpan<byte> rest = data[9..];
        for (int index = 0; index < rest.Length; index++)
        {
            byte value = rest[index];
            if (!IsDigit(value))
            {
                if (index == 0)
                {
                    throw GoTomlException.Parser("need at least one digit after fraction point");
                }

                break;
            }

            digits++;
            if (index >= MaxFractionPrecision)
            {
                continue;
            }

            fraction = (fraction * 10) + (value - '0');
            precision++;
        }

        if (precision == 0)
        {
            throw GoTomlException.Parser("nanoseconds need at least one digit");
        }

        consumed = 9 + digits;
        return new GoTomlLocalTime(hour, minute, second, fraction * s_nanosecondPowers[precision], precision);
    }

    private static GoTomlLocalDateTime ParseLocalDateTime(ReadOnlySpan<byte> data, out int consumed)
    {
        if (data.Length < 11)
        {
            throw GoTomlException.Parser("local datetimes are expected to have the format YYYY-MM-DDTHH:MM:SS[.NNNNNNNNN]");
        }

        GoTomlLocalDate date = ParseLocalDate(data[..10]);
        if (data[10] is not ((byte)'T' or (byte)' ' or (byte)'t'))
        {
            throw GoTomlException.Parser("datetime separator is expected to be T or a space");
        }

        GoTomlLocalTime time = ParseLocalTime(data[11..], out int timeLength);
        consumed = 11 + timeLength;
        return new GoTomlLocalDateTime(date, time);
    }

    private static GoTomlDateTime ParseDateTime(ReadOnlySpan<byte> data)
    {
        GoTomlLocalDateTime local = ParseLocalDateTime(data, out int consumed);
        ReadOnlySpan<byte> zone = data[consumed..];
        if (zone.IsEmpty)
        {
            throw new InvalidOperationException("go-toml panics: date time should have a timezone");
        }

        int offsetSeconds;
        if (zone[0] is (byte)'Z' or (byte)'z')
        {
            zone = zone[1..];
            offsetSeconds = 0;
        }
        else
        {
            const int DateTimeByteLength = 6;
            if (zone.Length != DateTimeByteLength)
            {
                throw GoTomlException.Parser("invalid date-time timezone");
            }

            int direction = zone[0] switch
            {
                (byte)'-' => -1,
                (byte)'+' => 1,
                _ => throw GoTomlException.Parser("invalid timezone offset character"),
            };
            if (zone[3] != ':')
            {
                throw GoTomlException.Parser("expected a : separator");
            }

            int hours = ParseDecimalDigits(zone[1..3]);
            if (hours > 23)
            {
                throw GoTomlException.Parser("invalid timezone offset hours");
            }

            int minutes = ParseDecimalDigits(zone[4..6]);
            if (minutes > 59)
            {
                throw GoTomlException.Parser("invalid timezone offset minutes");
            }

            offsetSeconds = direction * ((hours * 3600) + (minutes * 60));
            zone = zone[DateTimeByteLength..];
        }

        if (!zone.IsEmpty)
        {
            throw GoTomlException.Parser("extra bytes at the end of the timezone");
        }

        return GoTomlDateTime.Create(local.Date, local.Time, offsetSeconds);
    }
}

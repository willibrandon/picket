using System.Globalization;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// Conversions that follow Go 1.24's <c>strconv</c> package byte for byte: quoting, unquoting, integer, boolean,
/// and floating-point parsing with Go's error text, and floating-point formatting.
/// </summary>
/// <remarks>
/// Go strings are byte sequences, so every method works on bytes. Quoting decodes UTF-8 as Go does and writes
/// <c>\x</c> escapes for bytes that are not valid UTF-8.
/// </remarks>
internal static class GoStrconv
{
    private const string LowerHex = "0123456789abcdef";
    private const string UpperHex = "0123456789ABCDEF";
    private const string Digits36 = "0123456789abcdefghijklmnopqrstuvwxyz";

    private static readonly double[] s_exactPowersOfTen =
    [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15,
    ];

    /// <summary>Quotes a string with double quotes and Go escapes, as <c>strconv.Quote</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The quoted bytes.</returns>
    internal static byte[] Quote(ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(value.Length + 2);
        AppendQuote(builder, value, (byte)'"', asciiOnly: false, graphicOnly: false);
        return builder.ToArray();
    }

    /// <summary>Quotes a string, escaping every non-ASCII rune, as <c>strconv.QuoteToASCII</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The quoted bytes.</returns>
    internal static byte[] QuoteToAscii(ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(value.Length + 2);
        AppendQuote(builder, value, (byte)'"', asciiOnly: true, graphicOnly: false);
        return builder.ToArray();
    }

    /// <summary>Quotes a string, keeping graphic runes, as <c>strconv.QuoteToGraphic</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The quoted bytes.</returns>
    internal static byte[] QuoteToGraphic(ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(value.Length + 2);
        AppendQuote(builder, value, (byte)'"', asciiOnly: false, graphicOnly: true);
        return builder.ToArray();
    }

    /// <summary>Appends a quoted string with the given quote character and escaping mode.</summary>
    /// <param name="builder">The destination.</param>
    /// <param name="value">The string bytes.</param>
    /// <param name="quote">The quote character.</param>
    /// <param name="asciiOnly">Whether to escape non-ASCII runes.</param>
    /// <param name="graphicOnly">Whether to keep graphic but non-printable runes.</param>
    internal static void AppendQuote(GoByteBuilder builder, ReadOnlySpan<byte> value, byte quote, bool asciiOnly, bool graphicOnly)
    {
        builder.Append(quote);
        while (!value.IsEmpty)
        {
            int rune = value[0];
            int width = 1;
            if (rune >= GoUtf8.RuneSelf)
            {
                rune = GoUtf8.DecodeRune(value, out width);
            }

            if (width == 1 && rune == GoUtf8.RuneError)
            {
                builder.Append((byte)'\\');
                builder.Append((byte)'x');
                builder.Append((byte)LowerHex[value[0] >> 4]);
                builder.Append((byte)LowerHex[value[0] & 0xF]);
                value = value[1..];
                continue;
            }

            AppendEscapedRune(builder, rune, quote, asciiOnly, graphicOnly);
            value = value[width..];
        }

        builder.Append(quote);
    }

    /// <summary>Quotes a rune with single quotes, as <c>strconv.QuoteRune</c> does.</summary>
    /// <param name="rune">The rune; invalid runes are quoted as U+FFFD.</param>
    /// <returns>The quoted bytes.</returns>
    internal static byte[] QuoteRune(int rune)
    {
        return QuoteRune(rune, asciiOnly: false, graphicOnly: false);
    }

    /// <summary>Quotes a rune with single quotes and the given escaping mode.</summary>
    /// <param name="rune">The rune; invalid runes are quoted as U+FFFD.</param>
    /// <param name="asciiOnly">Whether to escape non-ASCII runes.</param>
    /// <param name="graphicOnly">Whether to keep graphic but non-printable runes.</param>
    /// <returns>The quoted bytes.</returns>
    internal static byte[] QuoteRune(int rune, bool asciiOnly, bool graphicOnly)
    {
        if (!GoUtf8.ValidRune(rune))
        {
            rune = GoUtf8.RuneError;
        }

        var builder = new GoByteBuilder(8);
        builder.Append((byte)'\'');
        AppendEscapedRune(builder, rune, (byte)'\'', asciiOnly, graphicOnly);
        builder.Append((byte)'\'');
        return builder.ToArray();
    }

    /// <summary>Reports whether a string can be written as a Go raw string literal, as <c>strconv.CanBackquote</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns><see langword="true" /> when backquoting needs no escapes.</returns>
    internal static bool CanBackquote(ReadOnlySpan<byte> value)
    {
        while (!value.IsEmpty)
        {
            int rune = GoUtf8.DecodeRune(value, out int width);
            value = value[width..];
            if (width > 1)
            {
                if (rune == 0xFEFF)
                {
                    return false;
                }

                continue;
            }

            if (rune == GoUtf8.RuneError)
            {
                return false;
            }

            if ((rune < ' ' && rune != '\t') || rune == '`' || rune == 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Reports whether a rune is printable as <c>strconv.IsPrint</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of <c>strconv.IsPrint</c>.</returns>
    internal static bool IsPrint(int rune)
    {
        return GoUnicode.IsStrconvPrint(rune);
    }

    /// <summary>Reports whether a rune is graphic as <c>strconv.IsGraphic</c> defines it.</summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The result of <c>strconv.IsGraphic</c>.</returns>
    internal static bool IsGraphic(int rune)
    {
        return GoUnicode.IsStrconvGraphic(rune);
    }

    /// <summary>
    /// Decodes the first character or escape of a quoted string's body, as <c>strconv.UnquoteChar</c> does.
    /// </summary>
    /// <param name="value">The remaining string body.</param>
    /// <param name="quote">The enclosing quote character.</param>
    /// <param name="rune">The decoded rune or byte value.</param>
    /// <param name="multibyte">Whether the value must be written as UTF-8 rather than one byte.</param>
    /// <param name="consumed">The number of input bytes consumed.</param>
    /// <returns><see langword="false" /> for a syntax error.</returns>
    internal static bool TryUnquoteChar(ReadOnlySpan<byte> value, byte quote, out int rune, out bool multibyte, out int consumed)
    {
        rune = 0;
        multibyte = false;
        consumed = 0;
        if (value.IsEmpty)
        {
            return false;
        }

        byte first = value[0];
        if (first == quote && (quote == '\'' || quote == '"'))
        {
            return false;
        }

        if (first >= GoUtf8.RuneSelf)
        {
            rune = GoUtf8.DecodeRune(value, out consumed);
            multibyte = true;
            return true;
        }

        if (first != '\\')
        {
            rune = first;
            consumed = 1;
            return true;
        }

        if (value.Length <= 1)
        {
            return false;
        }

        byte escape = value[1];
        int index = 2;
        switch (escape)
        {
            case (byte)'a':
                rune = 7;
                break;
            case (byte)'b':
                rune = 8;
                break;
            case (byte)'f':
                rune = 12;
                break;
            case (byte)'n':
                rune = 10;
                break;
            case (byte)'r':
                rune = 13;
                break;
            case (byte)'t':
                rune = 9;
                break;
            case (byte)'v':
                rune = 11;
                break;
            case (byte)'x':
            case (byte)'u':
            case (byte)'U':
                {
                    int length = escape switch
                    {
                        (byte)'x' => 2,
                        (byte)'u' => 4,
                        _ => 8,
                    };
                    if (value.Length - index < length)
                    {
                        return false;
                    }

                    int result = 0;
                    for (int offset = 0; offset < length; offset++)
                    {
                        int digit = HexValue(value[index + offset]);
                        if (digit < 0)
                        {
                            return false;
                        }

                        result = (result << 4) | digit;
                    }

                    index += length;
                    if (escape == 'x')
                    {
                        rune = result;
                        break;
                    }

                    if (!GoUtf8.ValidRune(result))
                    {
                        return false;
                    }

                    rune = result;
                    multibyte = true;
                    break;
                }

            case >= (byte)'0' and <= (byte)'7':
                {
                    int result = escape - '0';
                    if (value.Length - index < 2)
                    {
                        return false;
                    }

                    for (int offset = 0; offset < 2; offset++)
                    {
                        int digit = value[index + offset] - '0';
                        if (digit is < 0 or > 7)
                        {
                            return false;
                        }

                        result = (result << 3) | digit;
                    }

                    index += 2;
                    if (result > 255)
                    {
                        return false;
                    }

                    rune = result;
                    break;
                }

            case (byte)'\\':
                rune = '\\';
                break;
            case (byte)'\'':
            case (byte)'"':
                if (escape != quote)
                {
                    return false;
                }

                rune = escape;
                break;
            default:
                return false;
        }

        consumed = index;
        return true;
    }

    /// <summary>
    /// Interprets a Go double-quoted, single-quoted, or backquoted literal, as <c>strconv.Unquote</c> does.
    /// </summary>
    /// <param name="value">The literal, including its quotes.</param>
    /// <param name="result">The literal's value.</param>
    /// <returns><see langword="false" /> for a syntax error.</returns>
    internal static bool TryUnquote(ReadOnlySpan<byte> value, out byte[] result)
    {
        result = [];
        if (!TryUnquotePrefix(value, out result, out int consumed))
        {
            return false;
        }

        if (consumed != value.Length)
        {
            result = [];
            return false;
        }

        return true;
    }

    private static bool TryUnquotePrefix(ReadOnlySpan<byte> input, out byte[] result, out int consumed)
    {
        result = [];
        consumed = 0;
        if (input.Length < 2)
        {
            return false;
        }

        byte quote = input[0];
        int endInBody = input[1..].IndexOf(quote);
        if (endInBody < 0)
        {
            return false;
        }

        int end = endInBody + 2;
        switch (quote)
        {
            case (byte)'`':
                {
                    ReadOnlySpan<byte> body = input[1..(end - 1)];
                    if (body.IndexOf((byte)'\r') < 0)
                    {
                        result = body.ToArray();
                    }
                    else
                    {
                        var builder = new GoByteBuilder(body.Length);
                        foreach (byte value in body)
                        {
                            if (value != '\r')
                            {
                                builder.Append(value);
                            }
                        }

                        result = builder.ToArray();
                    }

                    consumed = end;
                    return true;
                }

            case (byte)'"':
            case (byte)'\'':
                {
                    ReadOnlySpan<byte> quoted = input[..end];
                    if (quoted.IndexOf((byte)'\\') < 0 && quoted.IndexOf((byte)'\n') < 0)
                    {
                        ReadOnlySpan<byte> body = input[1..(end - 1)];
                        bool valid;
                        if (quote == '"')
                        {
                            valid = GoUtf8.Valid(body);
                        }
                        else
                        {
                            int rune = GoUtf8.DecodeRune(body, out int size);
                            valid = 1 + size + 1 == end && (rune != GoUtf8.RuneError || size != 1);
                        }

                        if (valid)
                        {
                            result = body.ToArray();
                            consumed = end;
                            return true;
                        }
                    }

                    var output = new GoByteBuilder(end);
                    ReadOnlySpan<byte> rest = input[1..];
                    while (!rest.IsEmpty && rest[0] != quote)
                    {
                        if (rest[0] == '\n' || !TryUnquoteChar(rest, quote, out int rune, out bool multibyte, out int used))
                        {
                            return false;
                        }

                        rest = rest[used..];
                        if (rune < GoUtf8.RuneSelf || !multibyte)
                        {
                            output.Append((byte)rune);
                        }
                        else
                        {
                            output.AppendRune(rune);
                        }

                        if (quote == '\'')
                        {
                            break;
                        }
                    }

                    if (rest.IsEmpty || rest[0] != quote)
                    {
                        return false;
                    }

                    consumed = input.Length - rest.Length + 1;
                    result = output.ToArray();
                    return true;
                }

            default:
                return false;
        }
    }

    /// <summary>Parses a boolean as <c>strconv.ParseBool</c> does.</summary>
    /// <param name="value">The input bytes.</param>
    /// <param name="result">The value.</param>
    /// <param name="error">The Go error for unrecognized input.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParseBool(ReadOnlySpan<byte> value, out bool result, out GoNumError? error)
    {
        error = null;
        switch (System.Text.Encoding.ASCII.GetString(value))
        {
            case "1" or "t" or "T" or "true" or "TRUE" or "True":
                result = true;
                return true;
            case "0" or "f" or "F" or "false" or "FALSE" or "False":
                result = false;
                return true;
        }

        result = false;
        error = new GoNumError("ParseBool", value.ToArray(), GoNumError.SyntaxReason);
        return false;
    }

    /// <summary>Parses an unsigned integer as <c>strconv.ParseUint</c> does.</summary>
    /// <param name="value">The input bytes.</param>
    /// <param name="numberBase">The base, or 0 to read a prefix.</param>
    /// <param name="bitSize">The result size in bits, or 0 for 64.</param>
    /// <param name="result">The value; the maximum value on a range error.</param>
    /// <param name="error">The Go error.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParseUint(ReadOnlySpan<byte> value, int numberBase, int bitSize, out ulong result, out GoNumError? error)
    {
        return TryParseUintCore(value, numberBase, bitSize, "ParseUint", out result, out error);
    }

    /// <summary>Parses a signed integer as <c>strconv.ParseInt</c> does.</summary>
    /// <param name="value">The input bytes.</param>
    /// <param name="numberBase">The base, or 0 to read a prefix.</param>
    /// <param name="bitSize">The result size in bits, or 0 for 64.</param>
    /// <param name="result">The value; the clamped value on a range error.</param>
    /// <param name="error">The Go error.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParseInt(ReadOnlySpan<byte> value, int numberBase, int bitSize, out long result, out GoNumError? error)
    {
        return TryParseIntCore(value, numberBase, bitSize, "ParseInt", out result, out error);
    }

    /// <summary>Parses a decimal integer as <c>strconv.Atoi</c> does.</summary>
    /// <param name="value">The input bytes.</param>
    /// <param name="result">The value.</param>
    /// <param name="error">The Go error.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryAtoi(ReadOnlySpan<byte> value, out long result, out GoNumError? error)
    {
        error = null;
        if (value.Length is > 0 and < 19)
        {
            ReadOnlySpan<byte> digits = value;
            if (digits[0] is (byte)'-' or (byte)'+')
            {
                digits = digits[1..];
                if (digits.IsEmpty)
                {
                    result = 0;
                    error = new GoNumError("Atoi", value.ToArray(), GoNumError.SyntaxReason);
                    return false;
                }
            }

            long number = 0;
            foreach (byte digit in digits)
            {
                int value10 = digit - '0';
                if (value10 is < 0 or > 9)
                {
                    result = 0;
                    error = new GoNumError("Atoi", value.ToArray(), GoNumError.SyntaxReason);
                    return false;
                }

                number = (number * 10) + value10;
            }

            result = value[0] == '-' ? -number : number;
            return true;
        }

        return TryParseIntCore(value, 10, 0, "Atoi", out result, out error);
    }

    /// <summary>Parses a floating-point number as <c>strconv.ParseFloat</c> does.</summary>
    /// <param name="value">The input bytes.</param>
    /// <param name="bitSize">32 or 64.</param>
    /// <param name="result">The value; infinity on a range error.</param>
    /// <param name="error">The Go error.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryParseFloat(ReadOnlySpan<byte> value, int bitSize, out double result, out GoNumError? error)
    {
        error = null;
        if (TryParseSpecialFloat(value, out result, out int specialLength))
        {
            if (specialLength == value.Length)
            {
                if (bitSize == 32)
                {
                    result = (float)result;
                }

                return true;
            }

            result = 0;
            error = new GoNumError("ParseFloat", value.ToArray(), GoNumError.SyntaxReason);
            return false;
        }

        if (!TryReadFloat(value, out ulong mantissa, out int exponent, out bool negative, out bool truncated, out bool hex, out int length)
            || length != value.Length)
        {
            result = 0;
            error = new GoNumError("ParseFloat", value.ToArray(), GoNumError.SyntaxReason);
            return false;
        }

        bool range;
        if (hex)
        {
            result = ConvertHexFloat(mantissa, exponent, negative, truncated, bitSize == 32, out range);
        }
        else
        {
            // Go's fast paths round correctly, as .NET's parser does. Its slow path keeps only 800 digits, so when Go
            // falls back to it, parse the digits it keeps.
            string text = TakesSlowPath(mantissa, exponent, negative, truncated, bitSize == 32)
                ? BuildSlowPathFloatText(value)
                : BuildDecimalFloatText(value);
            if (bitSize == 32)
            {
                float single = float.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
                range = float.IsInfinity(single);
                result = single;
            }
            else
            {
                result = double.Parse(text, NumberStyles.Float, CultureInfo.InvariantCulture);
                range = double.IsInfinity(result);
            }
        }

        if (range)
        {
            error = new GoNumError("ParseFloat", value.ToArray(), GoNumError.RangeReason);
            return false;
        }

        return true;
    }

    /// <summary>Formats a signed integer in the given base, as <c>strconv.FormatInt</c> does.</summary>
    /// <param name="value">The value.</param>
    /// <param name="numberBase">The base, 2 through 36.</param>
    /// <returns>The digits, using lower case letters.</returns>
    internal static string FormatInt(long value, int numberBase = 10)
    {
        if (value < 0)
        {
            return string.Concat("-", FormatUint(unchecked((ulong)-value), numberBase));
        }

        return FormatUint((ulong)value, numberBase);
    }

    /// <summary>Formats an unsigned integer in the given base, as <c>strconv.FormatUint</c> does.</summary>
    /// <param name="value">The value.</param>
    /// <param name="numberBase">The base, 2 through 36.</param>
    /// <returns>The digits, using lower case letters.</returns>
    internal static string FormatUint(ulong value, int numberBase = 10)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(numberBase, 2);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(numberBase, 36);
        if (value == 0)
        {
            return "0";
        }

        Span<char> buffer = stackalloc char[64];
        int position = buffer.Length;
        ulong divisor = (ulong)numberBase;
        while (value > 0)
        {
            buffer[--position] = Digits36[(int)(value % divisor)];
            value /= divisor;
        }

        return new string(buffer[position..]);
    }

    /// <summary>Formats a floating-point number as <c>strconv.FormatFloat</c> does.</summary>
    /// <param name="value">The value; a 32-bit value is first rounded to <see cref="float" />.</param>
    /// <param name="format">One of <c>b</c>, <c>e</c>, <c>E</c>, <c>f</c>, <c>g</c>, <c>G</c>, <c>x</c>, <c>X</c>.</param>
    /// <param name="precision">The precision, or -1 for the shortest exact representation.</param>
    /// <param name="bitSize">32 or 64.</param>
    /// <returns>The formatted ASCII text.</returns>
    internal static string FormatFloat(double value, char format, int precision, int bitSize)
    {
        int mantissaBits;
        int exponentBits;
        int bias;
        ulong bits;
        if (bitSize == 32)
        {
            bits = BitConverter.SingleToUInt32Bits((float)value);
            mantissaBits = 23;
            exponentBits = 8;
            bias = -127;
        }
        else
        {
            bits = BitConverter.DoubleToUInt64Bits(value);
            mantissaBits = 52;
            exponentBits = 11;
            bias = -1023;
        }

        bool negative = (bits >> (exponentBits + mantissaBits)) != 0;
        int exponent = (int)(bits >> mantissaBits) & ((1 << exponentBits) - 1);
        ulong mantissa = bits & ((1UL << mantissaBits) - 1);
        if (exponent == (1 << exponentBits) - 1)
        {
            return mantissa != 0 ? "NaN" : negative ? "-Inf" : "+Inf";
        }

        if (exponent == 0)
        {
            exponent++;
        }
        else
        {
            mantissa |= 1UL << mantissaBits;
        }

        exponent += bias;
        var builder = new System.Text.StringBuilder(32);
        if (format == 'b')
        {
            if (negative)
            {
                builder.Append('-');
            }

            builder.Append(mantissa.ToString(CultureInfo.InvariantCulture));
            builder.Append('p');
            int binaryExponent = exponent - mantissaBits;
            if (binaryExponent >= 0)
            {
                builder.Append('+');
            }

            builder.Append(binaryExponent.ToString(CultureInfo.InvariantCulture));
            return builder.ToString();
        }

        if (format is 'x' or 'X')
        {
            return FormatHexFloat(precision, format, negative, mantissa, exponent, mantissaBits);
        }

        GoDecimal digits = GoDecimal.FromBinary(mantissa, exponent - mantissaBits);
        bool shortest = precision < 0;
        if (shortest)
        {
            RoundShortest(digits, mantissa, exponent, mantissaBits, bias);
            precision = format switch
            {
                'e' or 'E' => Math.Max(digits.Count - 1, 0),
                'f' => Math.Max(digits.Count - digits.Point, 0),
                'g' or 'G' => digits.Count,
                _ => precision,
            };
        }
        else
        {
            switch (format)
            {
                case 'e' or 'E':
                    digits.Round(precision + 1);
                    break;
                case 'f':
                    digits.Round(digits.Point + precision);
                    break;
                case 'g' or 'G':
                    if (precision == 0)
                    {
                        precision = 1;
                    }

                    digits.Round(precision);
                    break;
            }
        }

        FormatDigits(builder, shortest, negative, digits, precision, format);
        return builder.ToString();
    }

    private static void FormatDigits(System.Text.StringBuilder builder, bool shortest, bool negative, GoDecimal digits, int precision, char format)
    {
        switch (format)
        {
            case 'e' or 'E':
                FormatExponent(builder, negative, digits, precision, format);
                return;
            case 'f':
                FormatFixed(builder, negative, digits, precision);
                return;
            case 'g' or 'G':
                {
                    int exponentPrecision = precision;
                    if (exponentPrecision > digits.Count && digits.Count >= digits.Point)
                    {
                        exponentPrecision = digits.Count;
                    }

                    if (shortest)
                    {
                        exponentPrecision = 6;
                    }

                    int exponent = digits.Point - 1;
                    if (exponent < -4 || exponent >= exponentPrecision)
                    {
                        if (precision > digits.Count)
                        {
                            precision = digits.Count;
                        }

                        FormatExponent(builder, negative, digits, precision - 1, format == 'g' ? 'e' : 'E');
                        return;
                    }

                    if (precision > digits.Point)
                    {
                        precision = digits.Count;
                    }

                    FormatFixed(builder, negative, digits, Math.Max(precision - digits.Point, 0));
                    return;
                }

            default:
                builder.Append('%');
                builder.Append(format);
                return;
        }
    }

    private static void FormatExponent(System.Text.StringBuilder builder, bool negative, GoDecimal digits, int precision, char format)
    {
        if (negative)
        {
            builder.Append('-');
        }

        ReadOnlySpan<byte> values = digits.Digits;
        builder.Append(values.Length != 0 ? (char)values[0] : '0');
        if (precision > 0)
        {
            builder.Append('.');
            int index = 1;
            int limit = Math.Min(values.Length, precision + 1);
            for (; index < limit; index++)
            {
                builder.Append((char)values[index]);
            }

            for (; index <= precision; index++)
            {
                builder.Append('0');
            }
        }

        builder.Append(format);
        int exponent = values.Length == 0 ? 0 : digits.Point - 1;
        builder.Append(exponent < 0 ? '-' : '+');
        exponent = Math.Abs(exponent);
        if (exponent < 10)
        {
            builder.Append('0');
            builder.Append((char)('0' + exponent));
        }
        else if (exponent < 100)
        {
            builder.Append((char)('0' + (exponent / 10)));
            builder.Append((char)('0' + (exponent % 10)));
        }
        else
        {
            builder.Append((char)('0' + (exponent / 100)));
            builder.Append((char)('0' + (exponent / 10 % 10)));
            builder.Append((char)('0' + (exponent % 10)));
        }
    }

    private static void FormatFixed(System.Text.StringBuilder builder, bool negative, GoDecimal digits, int precision)
    {
        if (negative)
        {
            builder.Append('-');
        }

        ReadOnlySpan<byte> values = digits.Digits;
        if (digits.Point > 0)
        {
            int count = Math.Min(values.Length, digits.Point);
            for (int index = 0; index < count; index++)
            {
                builder.Append((char)values[index]);
            }

            for (; count < digits.Point; count++)
            {
                builder.Append('0');
            }
        }
        else
        {
            builder.Append('0');
        }

        if (precision > 0)
        {
            builder.Append('.');
            for (int index = 0; index < precision; index++)
            {
                int position = digits.Point + index;
                builder.Append(position >= 0 && position < values.Length ? (char)values[position] : '0');
            }
        }
    }

    /// <summary>
    /// Rounds the exact decimal value of a binary float to the shortest digits that parse back to the same float,
    /// as Go's <c>roundShortest</c> does.
    /// </summary>
    /// <param name="digits">The exact decimal value of <c>mantissa * 2^(exponent - mantissaBits)</c>.</param>
    /// <param name="mantissa">The mantissa, including the implicit top bit of a normal value.</param>
    /// <param name="exponent">The unbiased binary exponent.</param>
    /// <param name="mantissaBits">The number of stored mantissa bits: 52 or 23.</param>
    /// <param name="bias">The exponent bias: -1023 or -127.</param>
    internal static void RoundShortest(GoDecimal digits, ulong mantissa, int exponent, int mantissaBits, int bias)
    {
        if (mantissa == 0)
        {
            return;
        }

        int minimumExponent = bias + 1;
        if (exponent > minimumExponent && 332L * (digits.Point - digits.Count) >= 100L * (exponent - mantissaBits))
        {
            return;
        }

        GoDecimal upper = GoDecimal.FromBinary((mantissa * 2) + 1, exponent - mantissaBits - 1);
        ulong lowMantissa;
        int lowExponent;
        if (mantissa > 1UL << mantissaBits || exponent == minimumExponent)
        {
            lowMantissa = mantissa - 1;
            lowExponent = exponent;
        }
        else
        {
            lowMantissa = (mantissa * 2) - 1;
            lowExponent = exponent - 1;
        }

        GoDecimal lower = GoDecimal.FromBinary((lowMantissa * 2) + 1, lowExponent - mantissaBits - 1);
        bool inclusive = mantissa % 2 == 0;
        int upperDelta = 0;
        for (int upperIndex = 0; ; upperIndex++)
        {
            int middleIndex = upperIndex - upper.Point + digits.Point;
            if (middleIndex >= digits.Count)
            {
                break;
            }

            int lowerIndex = upperIndex - upper.Point + lower.Point;
            byte low = lowerIndex >= 0 && lowerIndex < lower.Count ? lower.Digits[lowerIndex] : (byte)'0';
            byte middle = middleIndex >= 0 ? digits.Digits[middleIndex] : (byte)'0';
            byte high = upperIndex < upper.Count ? upper.Digits[upperIndex] : (byte)'0';
            bool okDown = low != middle || (inclusive && lowerIndex + 1 == lower.Count);
            if (upperDelta == 0 && middle + 1 < high)
            {
                upperDelta = 2;
            }
            else if (upperDelta == 0 && middle != high)
            {
                upperDelta = 1;
            }
            else if (upperDelta == 1 && (middle != '9' || high != '0'))
            {
                upperDelta = 2;
            }

            bool okUp = upperDelta > 0 && (inclusive || upperDelta > 1 || upperIndex + 1 < upper.Count);
            if (okDown && okUp)
            {
                digits.Round(middleIndex + 1);
                return;
            }

            if (okDown)
            {
                digits.RoundDown(middleIndex + 1);
                return;
            }

            if (okUp)
            {
                digits.RoundUp(middleIndex + 1);
                return;
            }
        }
    }

    private static string FormatHexFloat(int precision, char format, bool negative, ulong mantissa, int exponent, int mantissaBits)
    {
        if (mantissa == 0)
        {
            exponent = 0;
        }

        mantissa <<= 60 - mantissaBits;
        while (mantissa != 0 && (mantissa & (1UL << 60)) == 0)
        {
            mantissa <<= 1;
            exponent--;
        }

        if (precision >= 0 && precision < 15)
        {
            int shift = precision * 4;
            ulong extra = (mantissa << shift) & ((1UL << 60) - 1);
            mantissa >>= 60 - shift;
            if ((extra | (mantissa & 1)) > 1UL << 59)
            {
                mantissa++;
            }

            mantissa <<= 60 - shift;
            if ((mantissa & (1UL << 61)) != 0)
            {
                mantissa >>= 1;
                exponent++;
            }
        }

        string hex = format == 'X' ? UpperHex : LowerHex;
        var builder = new System.Text.StringBuilder(32);
        if (negative)
        {
            builder.Append('-');
        }

        builder.Append('0');
        builder.Append(format);
        builder.Append((char)('0' + (int)((mantissa >> 60) & 1)));
        mantissa <<= 4;
        if (precision < 0 && mantissa != 0)
        {
            builder.Append('.');
            while (mantissa != 0)
            {
                builder.Append(hex[(int)((mantissa >> 60) & 15)]);
                mantissa <<= 4;
            }
        }
        else if (precision > 0)
        {
            builder.Append('.');
            for (int index = 0; index < precision; index++)
            {
                builder.Append(hex[(int)((mantissa >> 60) & 15)]);
                mantissa <<= 4;
            }
        }

        builder.Append(format == 'X' ? 'P' : 'p');
        builder.Append(exponent < 0 ? '-' : '+');
        exponent = Math.Abs(exponent);
        if (exponent < 100)
        {
            builder.Append((char)('0' + (exponent / 10)));
            builder.Append((char)('0' + (exponent % 10)));
        }
        else if (exponent < 1000)
        {
            builder.Append((char)('0' + (exponent / 100)));
            builder.Append((char)('0' + (exponent / 10 % 10)));
            builder.Append((char)('0' + (exponent % 10)));
        }
        else
        {
            builder.Append((char)('0' + (exponent / 1000)));
            builder.Append((char)('0' + (exponent / 100 % 10)));
            builder.Append((char)('0' + (exponent / 10 % 10)));
            builder.Append((char)('0' + (exponent % 10)));
        }

        return builder.ToString();
    }

    private static void AppendEscapedRune(GoByteBuilder builder, int rune, byte quote, bool asciiOnly, bool graphicOnly)
    {
        if (rune == quote || rune == '\\')
        {
            builder.Append((byte)'\\');
            builder.AppendRune(rune);
            return;
        }

        if (asciiOnly)
        {
            if (rune < GoUtf8.RuneSelf && IsPrint(rune))
            {
                builder.Append((byte)rune);
                return;
            }
        }
        else if (IsPrint(rune) || (graphicOnly && IsGraphic(rune)))
        {
            builder.AppendRune(rune);
            return;
        }

        switch (rune)
        {
            case 7:
                builder.AppendAscii("\\a");
                return;
            case 8:
                builder.AppendAscii("\\b");
                return;
            case 12:
                builder.AppendAscii("\\f");
                return;
            case 10:
                builder.AppendAscii("\\n");
                return;
            case 13:
                builder.AppendAscii("\\r");
                return;
            case 9:
                builder.AppendAscii("\\t");
                return;
            case 11:
                builder.AppendAscii("\\v");
                return;
        }

        if (rune < ' ' || rune == 0x7F)
        {
            builder.AppendAscii("\\x");
            builder.Append((byte)LowerHex[(rune >> 4) & 0xF]);
            builder.Append((byte)LowerHex[rune & 0xF]);
            return;
        }

        if (!GoUtf8.ValidRune(rune))
        {
            rune = 0xFFFD;
        }

        if (rune < 0x10000)
        {
            builder.AppendAscii("\\u");
            for (int shift = 12; shift >= 0; shift -= 4)
            {
                builder.Append((byte)LowerHex[(rune >> shift) & 0xF]);
            }

            return;
        }

        builder.AppendAscii("\\U");
        for (int shift = 28; shift >= 0; shift -= 4)
        {
            builder.Append((byte)LowerHex[(rune >> shift) & 0xF]);
        }
    }

    private static int HexValue(byte value)
    {
        return value switch
        {
            >= (byte)'0' and <= (byte)'9' => value - '0',
            >= (byte)'a' and <= (byte)'f' => value - 'a' + 10,
            >= (byte)'A' and <= (byte)'F' => value - 'A' + 10,
            _ => -1,
        };
    }

    private static byte Lower(byte value)
    {
        return (byte)(value | ('x' - 'X'));
    }

    private static bool TryParseUintCore(ReadOnlySpan<byte> value, int numberBase, int bitSize, string function, out ulong result, out GoNumError? error)
    {
        result = 0;
        error = null;
        if (value.IsEmpty)
        {
            error = new GoNumError(function, [], GoNumError.SyntaxReason);
            return false;
        }

        bool base0 = numberBase == 0;
        ReadOnlySpan<byte> original = value;
        if (numberBase is >= 2 and <= 36)
        {
        }
        else if (numberBase == 0)
        {
            numberBase = 10;
            if (value[0] == '0')
            {
                if (value.Length >= 3 && Lower(value[1]) == 'b')
                {
                    numberBase = 2;
                    value = value[2..];
                }
                else if (value.Length >= 3 && Lower(value[1]) == 'o')
                {
                    numberBase = 8;
                    value = value[2..];
                }
                else if (value.Length >= 3 && Lower(value[1]) == 'x')
                {
                    numberBase = 16;
                    value = value[2..];
                }
                else
                {
                    numberBase = 8;
                    value = value[1..];
                }
            }
        }
        else
        {
            error = new GoNumError(function, original.ToArray(), "invalid base " + numberBase.ToString(CultureInfo.InvariantCulture));
            return false;
        }

        if (bitSize == 0)
        {
            bitSize = 64;
        }
        else if (bitSize is < 0 or > 64)
        {
            error = new GoNumError(function, original.ToArray(), "invalid bit size " + bitSize.ToString(CultureInfo.InvariantCulture));
            return false;
        }

        ulong cutoff = (ulong.MaxValue / (ulong)numberBase) + 1;
        ulong maximum = bitSize == 64 ? ulong.MaxValue : (1UL << bitSize) - 1;
        bool underscores = false;
        ulong number = 0;
        foreach (byte character in value)
        {
            int digit;
            if (character == '_' && base0)
            {
                underscores = true;
                continue;
            }

            if (character is >= (byte)'0' and <= (byte)'9')
            {
                digit = character - '0';
            }
            else if (Lower(character) is >= (byte)'a' and <= (byte)'z')
            {
                digit = Lower(character) - 'a' + 10;
            }
            else
            {
                error = new GoNumError(function, original.ToArray(), GoNumError.SyntaxReason);
                return false;
            }

            if (digit >= numberBase)
            {
                error = new GoNumError(function, original.ToArray(), GoNumError.SyntaxReason);
                return false;
            }

            if (number >= cutoff)
            {
                result = maximum;
                error = new GoNumError(function, original.ToArray(), GoNumError.RangeReason);
                return false;
            }

            number *= (ulong)numberBase;
            ulong next = number + (ulong)digit;
            if (next < number || next > maximum)
            {
                result = maximum;
                error = new GoNumError(function, original.ToArray(), GoNumError.RangeReason);
                return false;
            }

            number = next;
        }

        if (underscores && !UnderscoreOk(original))
        {
            error = new GoNumError(function, original.ToArray(), GoNumError.SyntaxReason);
            return false;
        }

        result = number;
        return true;
    }

    private static bool TryParseIntCore(ReadOnlySpan<byte> value, int numberBase, int bitSize, string function, out long result, out GoNumError? error)
    {
        result = 0;
        error = null;
        if (value.IsEmpty)
        {
            error = new GoNumError(function, [], GoNumError.SyntaxReason);
            return false;
        }

        ReadOnlySpan<byte> original = value;
        bool negative = false;
        if (value[0] == '+')
        {
            value = value[1..];
        }
        else if (value[0] == '-')
        {
            negative = true;
            value = value[1..];
        }

        bool parsed = TryParseUintCore(value, numberBase, bitSize, function, out ulong magnitude, out GoNumError? unsignedError);
        if (!parsed && unsignedError is not null && !unsignedError.IsRange)
        {
            error = unsignedError with { Input = original.ToArray() };
            return false;
        }

        if (bitSize == 0)
        {
            bitSize = 64;
        }

        ulong cutoff = 1UL << (bitSize - 1);
        if (!negative && magnitude >= cutoff)
        {
            result = (long)(cutoff - 1);
            error = new GoNumError(function, original.ToArray(), GoNumError.RangeReason);
            return false;
        }

        if (negative && magnitude > cutoff)
        {
            result = unchecked(-(long)cutoff);
            error = new GoNumError(function, original.ToArray(), GoNumError.RangeReason);
            return false;
        }

        result = negative ? unchecked(-(long)magnitude) : (long)magnitude;
        return true;
    }

    private static bool UnderscoreOk(ReadOnlySpan<byte> value)
    {
        char saw = '^';
        int index = 0;
        if (value.Length >= 1 && value[0] is (byte)'-' or (byte)'+')
        {
            value = value[1..];
        }

        bool hex = false;
        if (value.Length >= 2 && value[0] == '0' && Lower(value[1]) is (byte)'b' or (byte)'o' or (byte)'x')
        {
            index = 2;
            saw = '0';
            hex = Lower(value[1]) == 'x';
        }

        for (; index < value.Length; index++)
        {
            byte character = value[index];
            if (character is >= (byte)'0' and <= (byte)'9' || (hex && Lower(character) is >= (byte)'a' and <= (byte)'f'))
            {
                saw = '0';
                continue;
            }

            if (character == '_')
            {
                if (saw != '0')
                {
                    return false;
                }

                saw = '_';
                continue;
            }

            if (saw == '_')
            {
                return false;
            }

            saw = '!';
        }

        return saw != '_';
    }

    private static int CommonPrefixLengthIgnoreCase(ReadOnlySpan<byte> value, string prefix)
    {
        int length = Math.Min(prefix.Length, value.Length);
        for (int index = 0; index < length; index++)
        {
            byte character = value[index];
            if (character is >= (byte)'A' and <= (byte)'Z')
            {
                character += 'a' - 'A';
            }

            if (character != prefix[index])
            {
                return index;
            }
        }

        return length;
    }

    private static bool TryParseSpecialFloat(ReadOnlySpan<byte> value, out double result, out int length)
    {
        result = 0;
        length = 0;
        if (value.IsEmpty)
        {
            return false;
        }

        int sign = 1;
        int signLength = 0;
        switch (value[0])
        {
            case (byte)'+':
            case (byte)'-':
                {
                    if (value[0] == '-')
                    {
                        sign = -1;
                    }

                    signLength = 1;
                    value = value[1..];
                    int count = CommonPrefixLengthIgnoreCase(value, "infinity");
                    if (count is > 3 and < 8)
                    {
                        count = 3;
                    }

                    if (count is 3 or 8)
                    {
                        result = sign > 0 ? double.PositiveInfinity : double.NegativeInfinity;
                        length = signLength + count;
                        return true;
                    }

                    return false;
                }

            case (byte)'i':
            case (byte)'I':
                {
                    int count = CommonPrefixLengthIgnoreCase(value, "infinity");
                    if (count is > 3 and < 8)
                    {
                        count = 3;
                    }

                    if (count is 3 or 8)
                    {
                        result = double.PositiveInfinity;
                        length = count;
                        return true;
                    }

                    return false;
                }

            case (byte)'n':
            case (byte)'N':
                if (CommonPrefixLengthIgnoreCase(value, "nan") == 3)
                {
                    // Go's math.NaN has payload 1.
                    result = BitConverter.UInt64BitsToDouble(0x7FF8000000000001);
                    length = 3;
                    return true;
                }

                return false;
            default:
                return false;
        }
    }

    private static bool TryReadFloat(
        ReadOnlySpan<byte> value,
        out ulong mantissa,
        out int exponent,
        out bool negative,
        out bool truncated,
        out bool hex,
        out int length)
    {
        mantissa = 0;
        exponent = 0;
        negative = false;
        truncated = false;
        hex = false;
        length = 0;
        bool underscores = false;
        int index = 0;
        if (index >= value.Length)
        {
            return false;
        }

        if (value[index] == '+')
        {
            index++;
        }
        else if (value[index] == '-')
        {
            negative = true;
            index++;
        }

        ulong numberBase = 10;
        int maximumMantissaDigits = 19;
        byte exponentCharacter = (byte)'e';
        if (index + 2 < value.Length && value[index] == '0' && Lower(value[index + 1]) == 'x')
        {
            numberBase = 16;
            maximumMantissaDigits = 16;
            index += 2;
            exponentCharacter = (byte)'p';
            hex = true;
        }

        bool sawDot = false;
        bool sawDigits = false;
        int digitCount = 0;
        int mantissaDigits = 0;
        int decimalPoint = 0;
        for (; index < value.Length; index++)
        {
            byte character = value[index];
            if (character == '_')
            {
                underscores = true;
                continue;
            }

            if (character == '.')
            {
                if (sawDot)
                {
                    break;
                }

                sawDot = true;
                decimalPoint = digitCount;
                continue;
            }

            if (character is >= (byte)'0' and <= (byte)'9')
            {
                sawDigits = true;
                if (character == '0' && digitCount == 0)
                {
                    decimalPoint--;
                    continue;
                }

                digitCount++;
                if (mantissaDigits < maximumMantissaDigits)
                {
                    mantissa = (mantissa * numberBase) + (ulong)(character - '0');
                    mantissaDigits++;
                }
                else if (character != '0')
                {
                    truncated = true;
                }

                continue;
            }

            if (numberBase == 16 && Lower(character) is >= (byte)'a' and <= (byte)'f')
            {
                sawDigits = true;
                digitCount++;
                if (mantissaDigits < maximumMantissaDigits)
                {
                    mantissa = (mantissa * 16) + (ulong)(Lower(character) - 'a' + 10);
                    mantissaDigits++;
                }
                else
                {
                    truncated = true;
                }

                continue;
            }

            break;
        }

        if (!sawDigits)
        {
            length = index;
            return false;
        }

        if (!sawDot)
        {
            decimalPoint = digitCount;
        }

        if (numberBase == 16)
        {
            decimalPoint *= 4;
            mantissaDigits *= 4;
        }

        if (index < value.Length && Lower(value[index]) == exponentCharacter)
        {
            index++;
            if (index >= value.Length)
            {
                length = index;
                return false;
            }

            int exponentSign = 1;
            if (value[index] == '+')
            {
                index++;
            }
            else if (value[index] == '-')
            {
                index++;
                exponentSign = -1;
            }

            if (index >= value.Length || value[index] < '0' || value[index] > '9')
            {
                length = index;
                return false;
            }

            int exponentValue = 0;
            for (; index < value.Length && (value[index] is >= (byte)'0' and <= (byte)'9' || value[index] == '_'); index++)
            {
                if (value[index] == '_')
                {
                    underscores = true;
                    continue;
                }

                if (exponentValue < 10000)
                {
                    exponentValue = (exponentValue * 10) + (value[index] - '0');
                }
            }

            decimalPoint += exponentValue * exponentSign;
        }
        else if (numberBase == 16)
        {
            length = index;
            return false;
        }

        if (mantissa != 0)
        {
            exponent = decimalPoint - mantissaDigits;
        }

        length = index;
        if (underscores && !UnderscoreOk(value[..index]))
        {
            return false;
        }

        return true;
    }

    private static bool TakesSlowPath(ulong mantissa, int exponent, bool negative, bool truncated, bool single)
    {
        // Mirrors atof64 and atof32: exact float arithmetic for short mantissas, then Eisel-Lemire, which must give
        // the same value for a truncated mantissa and the next one up.
        if (!truncated && IsExactlyConvertible(mantissa, exponent, single))
        {
            return false;
        }

        if (single)
        {
            if (!GoEiselLemire.TryConvert32(mantissa, exponent, negative, out float low))
            {
                return true;
            }

            return truncated
                && (!GoEiselLemire.TryConvert32(mantissa + 1, exponent, negative, out float high) || low != high);
        }

        if (!GoEiselLemire.TryConvert64(mantissa, exponent, negative, out double lowDouble))
        {
            return true;
        }

        return truncated
            && (!GoEiselLemire.TryConvert64(mantissa + 1, exponent, negative, out double highDouble) || lowDouble != highDouble);
    }

    private static bool IsExactlyConvertible(ulong mantissa, int exponent, bool single)
    {
        // atof64exact and atof32exact: the mantissa and the power of ten are both exact in the float type.
        int mantissaBits = single ? 23 : 52;
        int exactPowers = single ? 10 : 22;
        double limit = single ? 1e7 : 1e15;
        if (mantissa >> mantissaBits != 0)
        {
            return false;
        }

        if (exponent == 0 || (exponent < 0 && exponent >= -exactPowers))
        {
            return true;
        }

        if (exponent <= 0 || exponent > exactPowers + (single ? 7 : 15))
        {
            return false;
        }

        double value = mantissa;
        if (exponent > exactPowers)
        {
            value *= s_exactPowersOfTen[exponent - exactPowers];
        }

        return single ? (float)value <= (float)limit : value <= limit;
    }

    private static string BuildSlowPathFloatText(ReadOnlySpan<byte> value)
    {
        // Go's slow path (strconv.decimal.set) keeps the first 800 significant digits, notes whether a dropped digit
        // was nonzero, and places the decimal point by the kept digits only, which moves it when more than 800
        // significant digits precede it. A trailing 1 stands for the dropped nonzero digits.
        const int MaximumDigits = 800;
        var builder = new StringBuilder(MaximumDigits + 16);
        int index = 0;
        if (value[index] is (byte)'+' or (byte)'-')
        {
            if (value[index] == '-')
            {
                builder.Append('-');
            }

            index++;
        }

        builder.Append("0.");
        int count = 0;
        int decimalPoint = 0;
        bool sawDot = false;
        bool truncated = false;
        for (; index < value.Length; index++)
        {
            byte character = value[index];
            if (character == '_')
            {
                continue;
            }

            if (character == '.')
            {
                sawDot = true;
                decimalPoint = count;
                continue;
            }

            if (character is not (>= (byte)'0' and <= (byte)'9'))
            {
                break;
            }

            if (character == '0' && count == 0)
            {
                decimalPoint--;
            }
            else if (count < MaximumDigits)
            {
                builder.Append((char)character);
                count++;
            }
            else if (character != '0')
            {
                truncated = true;
            }
        }

        if (!sawDot)
        {
            decimalPoint = count;
        }

        if (index < value.Length)
        {
            index++;
            int sign = 1;
            if (value[index] is (byte)'+' or (byte)'-')
            {
                sign = value[index] == '-' ? -1 : 1;
                index++;
            }

            int exponent = 0;
            for (; index < value.Length; index++)
            {
                if (value[index] != '_' && exponent < 10000)
                {
                    exponent = (exponent * 10) + (value[index] - '0');
                }
            }

            decimalPoint += sign * exponent;
        }

        if (count == 0)
        {
            builder.Append('0');
        }

        if (truncated)
        {
            builder.Append('1');
        }

        builder.Append('e');
        builder.Append(decimalPoint.ToString(CultureInfo.InvariantCulture));
        return builder.ToString();
    }

    private static string BuildDecimalFloatText(ReadOnlySpan<byte> value)
    {
        // Go caps each exponent at five digits while reading; pass the same exponent so overflow matches.
        var builder = new System.Text.StringBuilder(value.Length);
        int index = 0;
        for (; index < value.Length; index++)
        {
            byte character = value[index];
            if (character == '_')
            {
                continue;
            }

            if (character is (byte)'e' or (byte)'E')
            {
                break;
            }

            builder.Append((char)character);
        }

        if (index >= value.Length)
        {
            return builder.ToString();
        }

        index++;
        int sign = 1;
        if (value[index] == '+')
        {
            index++;
        }
        else if (value[index] == '-')
        {
            sign = -1;
            index++;
        }

        int exponent = 0;
        for (; index < value.Length; index++)
        {
            if (value[index] == '_')
            {
                continue;
            }

            if (exponent < 10000)
            {
                exponent = (exponent * 10) + (value[index] - '0');
            }
        }

        builder.Append('e');
        builder.Append((sign * exponent).ToString(CultureInfo.InvariantCulture));
        return builder.ToString();
    }

    private static double ConvertHexFloat(ulong mantissa, int exponent, bool negative, bool truncated, bool single, out bool range)
    {
        int mantissaBits = single ? 23 : 52;
        int exponentBits = single ? 8 : 11;
        int bias = single ? -127 : -1023;
        int maximumExponent = (1 << exponentBits) + bias - 2;
        int minimumExponent = bias + 1;
        exponent += mantissaBits;
        while (mantissa != 0 && (mantissa >> (mantissaBits + 2)) == 0)
        {
            mantissa <<= 1;
            exponent--;
        }

        if (truncated)
        {
            mantissa |= 1;
        }

        while ((mantissa >> (1 + mantissaBits + 2)) != 0)
        {
            mantissa = (mantissa >> 1) | (mantissa & 1);
            exponent++;
        }

        while (mantissa > 1 && exponent < minimumExponent - 2)
        {
            mantissa = (mantissa >> 1) | (mantissa & 1);
            exponent++;
        }

        ulong round = mantissa & 3;
        mantissa >>= 2;
        round |= mantissa & 1;
        exponent += 2;
        if (round == 3)
        {
            mantissa++;
            if (mantissa == 1UL << (1 + mantissaBits))
            {
                mantissa >>= 1;
                exponent++;
            }
        }

        if ((mantissa >> mantissaBits) == 0)
        {
            exponent = bias;
        }

        range = false;
        if (exponent > maximumExponent)
        {
            mantissa = 1UL << mantissaBits;
            exponent = maximumExponent + 1;
            range = true;
        }

        ulong bits = mantissa & ((1UL << mantissaBits) - 1);
        bits |= (ulong)((exponent - bias) & ((1 << exponentBits) - 1)) << mantissaBits;
        if (negative)
        {
            bits |= 1UL << mantissaBits << exponentBits;
        }

        return single ? BitConverter.UInt32BitsToSingle((uint)bits) : BitConverter.UInt64BitsToDouble(bits);
    }
}

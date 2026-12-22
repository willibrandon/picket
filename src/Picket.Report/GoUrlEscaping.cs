using Picket.Engine;
using System.Diagnostics.CodeAnalysis;

namespace Picket.Report;

/// <summary>
/// Percent-escaping and unescaping that follow Go 1.24's <c>net/url</c> byte for byte, including its
/// <c>EscapeError</c> and <c>InvalidHostError</c> text.
/// </summary>
internal static class GoUrlEscaping
{
    private const string UpperHex = "0123456789ABCDEF";

    /// <summary>Reports whether a byte must be escaped in the given component.</summary>
    /// <param name="value">The byte.</param>
    /// <param name="mode">The URL component.</param>
    /// <returns><see langword="true" /> when the byte is written as <c>%XX</c>.</returns>
    internal static bool ShouldEscape(byte value, GoUrlEncodingMode mode)
    {
        if (IsAsciiLetterOrDigit(value))
        {
            return false;
        }

        if (mode is GoUrlEncodingMode.Host or GoUrlEncodingMode.Zone)
        {
            switch (value)
            {
                case (byte)'!' or (byte)'$' or (byte)'&' or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*'
                    or (byte)'+' or (byte)',' or (byte)';' or (byte)'=' or (byte)':' or (byte)'[' or (byte)']'
                    or (byte)'<' or (byte)'>' or (byte)'"':
                    return false;
            }
        }

        switch (value)
        {
            case (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~':
                return false;
            case (byte)'$' or (byte)'&' or (byte)'+' or (byte)',' or (byte)'/' or (byte)':' or (byte)';' or (byte)'='
                or (byte)'?' or (byte)'@':
                switch (mode)
                {
                    case GoUrlEncodingMode.Path:
                        return value == '?';
                    case GoUrlEncodingMode.PathSegment:
                        return value is (byte)'/' or (byte)';' or (byte)',' or (byte)'?';
                    case GoUrlEncodingMode.UserPassword:
                        return value is (byte)'@' or (byte)'/' or (byte)'?' or (byte)':';
                    case GoUrlEncodingMode.QueryComponent:
                        return true;
                    case GoUrlEncodingMode.Fragment:
                        return false;
                }

                break;
        }

        if (mode == GoUrlEncodingMode.Fragment && value is (byte)'!' or (byte)'(' or (byte)')' or (byte)'*')
        {
            return false;
        }

        return true;
    }

    /// <summary>Escapes a string for a URL component, as Go's unexported <c>escape</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <param name="mode">The URL component.</param>
    /// <returns>The escaped bytes.</returns>
    internal static byte[] Escape(ReadOnlySpan<byte> value, GoUrlEncodingMode mode)
    {
        var builder = new GoByteBuilder(value.Length + 8);
        foreach (byte character in value)
        {
            if (character == ' ' && mode == GoUrlEncodingMode.QueryComponent)
            {
                builder.Append((byte)'+');
            }
            else if (ShouldEscape(character, mode))
            {
                builder.Append((byte)'%');
                builder.Append((byte)UpperHex[character >> 4]);
                builder.Append((byte)UpperHex[character & 15]);
            }
            else
            {
                builder.Append(character);
            }
        }

        return builder.ToArray();
    }

    /// <summary>Unescapes a URL component, as Go's unexported <c>unescape</c> does.</summary>
    /// <param name="value">The escaped bytes.</param>
    /// <param name="mode">The URL component.</param>
    /// <param name="result">The unescaped bytes, or empty on failure.</param>
    /// <param name="error">The Go error text on failure.</param>
    /// <returns><see langword="true" /> when the input is a valid escaping.</returns>
    internal static bool TryUnescape(
        ReadOnlySpan<byte> value,
        GoUrlEncodingMode mode,
        out byte[] result,
        [NotNullWhen(false)] out byte[]? error)
    {
        result = [];
        int escapes = 0;
        bool hasPlus = false;
        for (int index = 0; index < value.Length;)
        {
            switch (value[index])
            {
                case (byte)'%':
                    escapes++;
                    if (index + 2 >= value.Length || !IsHex(value[index + 1]) || !IsHex(value[index + 2]))
                    {
                        ReadOnlySpan<byte> invalid = value[index..];
                        error = EscapeError(invalid.Length > 3 ? invalid[..3] : invalid);
                        return false;
                    }

                    ReadOnlySpan<byte> escape = value.Slice(index, 3);
                    if (mode == GoUrlEncodingMode.Host && Unhex(value[index + 1]) < 8 && !escape.SequenceEqual("%25"u8))
                    {
                        error = EscapeError(escape);
                        return false;
                    }

                    if (mode == GoUrlEncodingMode.Zone)
                    {
                        byte decoded = (byte)((Unhex(value[index + 1]) << 4) | Unhex(value[index + 2]));
                        if (!escape.SequenceEqual("%25"u8) && decoded != ' ' && ShouldEscape(decoded, GoUrlEncodingMode.Host))
                        {
                            error = EscapeError(escape);
                            return false;
                        }
                    }

                    index += 3;
                    break;
                case (byte)'+':
                    hasPlus = mode == GoUrlEncodingMode.QueryComponent;
                    index++;
                    break;
                default:
                    if (mode is GoUrlEncodingMode.Host or GoUrlEncodingMode.Zone
                        && value[index] < 0x80
                        && ShouldEscape(value[index], mode))
                    {
                        error = InvalidHostError(value.Slice(index, 1));
                        return false;
                    }

                    index++;
                    break;
            }
        }

        error = null;
        if (escapes == 0 && !hasPlus)
        {
            result = value.ToArray();
            return true;
        }

        var builder = new GoByteBuilder(value.Length);
        for (int index = 0; index < value.Length; index++)
        {
            byte character = value[index];
            if (character == '%')
            {
                builder.Append((byte)((Unhex(value[index + 1]) << 4) | Unhex(value[index + 2])));
                index += 2;
            }
            else if (character == '+' && mode == GoUrlEncodingMode.QueryComponent)
            {
                builder.Append((byte)' ');
            }
            else
            {
                builder.Append(character);
            }
        }

        result = builder.ToArray();
        return true;
    }

    /// <summary>
    /// Reports whether a raw path or fragment is a valid escaping that needs no further escaping, as Go's
    /// unexported <c>validEncoded</c> does.
    /// </summary>
    /// <param name="value">The raw bytes.</param>
    /// <param name="mode">The URL component.</param>
    /// <returns><see langword="true" /> when every byte may appear as written.</returns>
    internal static bool IsValidEncoded(ReadOnlySpan<byte> value, GoUrlEncodingMode mode)
    {
        foreach (byte character in value)
        {
            switch (character)
            {
                case (byte)'!' or (byte)'$' or (byte)'&' or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*'
                    or (byte)'+' or (byte)',' or (byte)';' or (byte)'=' or (byte)':' or (byte)'@'
                    or (byte)'[' or (byte)']' or (byte)'%':
                    break;
                default:
                    if (ShouldEscape(character, mode))
                    {
                        return false;
                    }

                    break;
            }
        }

        return true;
    }

    private static byte[] EscapeError(ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(value.Length + 24);
        builder.Append("invalid URL escape "u8);
        builder.Append(GoStrconv.Quote(value));
        return builder.ToArray();
    }

    private static byte[] InvalidHostError(ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(32);
        builder.Append("invalid character "u8);
        builder.Append(GoStrconv.Quote(value));
        builder.Append(" in host name"u8);
        return builder.ToArray();
    }

    private static bool IsAsciiLetterOrDigit(byte value)
    {
        return value is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9';
    }

    private static bool IsHex(byte value)
    {
        return value is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'f' or >= (byte)'A' and <= (byte)'F';
    }

    private static int Unhex(byte value)
    {
        return value switch
        {
            >= (byte)'0' and <= (byte)'9' => value - '0',
            >= (byte)'a' and <= (byte)'f' => value - 'a' + 10,
            >= (byte)'A' and <= (byte)'F' => value - 'A' + 10,
            _ => 0,
        };
    }
}

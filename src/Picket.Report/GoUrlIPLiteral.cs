using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Validates the bracketed host of a URL the way Go 1.24's <c>net/url</c> does: the unescaped text must parse with
/// <c>netip.ParseAddr</c> and must not be an IPv4 address.
/// </summary>
internal static class GoUrlIPLiteral
{
    /// <summary>Checks an unescaped IP-literal, without its brackets.</summary>
    /// <param name="hostname">The unescaped address and optional <c>%zone</c>.</param>
    /// <returns>
    /// <see langword="null" /> when the address is valid; otherwise Go's error text, such as
    /// <c>invalid host: ParseAddr("x"): unable to parse IP</c> or <c>invalid IP-literal</c>.
    /// </returns>
    internal static byte[]? Validate(ReadOnlySpan<byte> hostname)
    {
        byte[]? error = null;
        bool isIPv4 = false;
        int index = 0;
        for (; index < hostname.Length; index++)
        {
            byte character = hostname[index];
            if (character == '.')
            {
                error = ParseIPv4Fields(hostname, 0, hostname.Length);
                isIPv4 = true;
                break;
            }

            if (character == ':')
            {
                error = ParseIPv6(hostname);
                break;
            }

            if (character == '%')
            {
                error = AddressError(hostname, "missing IPv6 address", []);
                break;
            }
        }

        if (index == hostname.Length)
        {
            error = AddressError(hostname, "unable to parse IP", []);
        }

        if (error is not null)
        {
            var builder = new GoByteBuilder(error.Length + 14);
            builder.Append("invalid host: "u8);
            builder.Append(error);
            return builder.ToArray();
        }

        return isIPv4 ? "invalid IP-literal"u8.ToArray() : null;
    }

    private static byte[]? ParseIPv4Fields(ReadOnlySpan<byte> input, int start, int end)
    {
        ReadOnlySpan<byte> text = input[start..end];
        int value = 0;
        int field = 0;
        int digits = 0;
        for (int index = 0; index < text.Length; index++)
        {
            byte character = text[index];
            if (character is >= (byte)'0' and <= (byte)'9')
            {
                if (digits == 1 && value == 0)
                {
                    return AddressError(input, "IPv4 field has octet with leading zero", []);
                }

                value = (value * 10) + character - '0';
                digits++;
                if (value > 255)
                {
                    return AddressError(input, "IPv4 field has value >255", []);
                }
            }
            else if (character == '.')
            {
                if (index == 0 || index == text.Length - 1 || text[index - 1] == '.')
                {
                    return AddressError(input, "IPv4 field must have at least one digit", text[index..]);
                }

                if (field == 3)
                {
                    return AddressError(input, "IPv4 address too long", []);
                }

                field++;
                value = 0;
                digits = 0;
            }
            else
            {
                return AddressError(input, "unexpected character", text[index..]);
            }
        }

        return field < 3 ? AddressError(input, "IPv4 address too short", []) : null;
    }

    private static byte[]? ParseIPv6(ReadOnlySpan<byte> input)
    {
        ReadOnlySpan<byte> text = input;
        int zoneIndex = text.IndexOf((byte)'%');
        int zoneLength = 0;
        if (zoneIndex >= 0)
        {
            zoneLength = text.Length - zoneIndex - 1;
            text = text[..zoneIndex];
            if (zoneLength == 0)
            {
                return AddressError(input, "zone must be a non-empty string", []);
            }
        }

        int ellipsis = -1;
        if (text.Length >= 2 && text[0] == ':' && text[1] == ':')
        {
            ellipsis = 0;
            text = text[2..];
            if (text.IsEmpty)
            {
                return null;
            }
        }

        int position = 0;
        while (position < 16)
        {
            int offset = 0;
            uint accumulator = 0;
            for (; offset < text.Length; offset++)
            {
                byte character = text[offset];
                if (character is >= (byte)'0' and <= (byte)'9')
                {
                    accumulator = (accumulator << 4) + (uint)(character - '0');
                }
                else if (character is >= (byte)'a' and <= (byte)'f')
                {
                    accumulator = (accumulator << 4) + (uint)(character - 'a' + 10);
                }
                else if (character is >= (byte)'A' and <= (byte)'F')
                {
                    accumulator = (accumulator << 4) + (uint)(character - 'A' + 10);
                }
                else
                {
                    break;
                }

                if (offset > 3)
                {
                    return AddressError(input, "each group must have 4 or less digits", text);
                }

                if (accumulator > ushort.MaxValue)
                {
                    return AddressError(input, "IPv6 field has value >=2^16", text);
                }
            }

            if (offset == 0)
            {
                return AddressError(input, "each colon-separated field must have at least one digit", text);
            }

            if (offset < text.Length && text[offset] == '.')
            {
                if (ellipsis < 0 && position != 12)
                {
                    return AddressError(input, "embedded IPv4 address must replace the final 2 fields of the address", text);
                }

                if (position + 4 > 16)
                {
                    return AddressError(input, "too many hex fields to fit an embedded IPv4 at the end of the address", text);
                }

                int end = input.Length;
                if (zoneLength > 0)
                {
                    end -= zoneLength + 1;
                }

                byte[]? error = ParseIPv4Fields(input, end - text.Length, end);
                if (error is not null)
                {
                    return error;
                }

                text = [];
                position += 4;
                break;
            }

            position += 2;
            text = text[offset..];
            if (text.IsEmpty)
            {
                break;
            }

            if (text[0] != ':')
            {
                return AddressError(input, "unexpected character, want colon", text);
            }

            if (text.Length == 1)
            {
                return AddressError(input, "colon must be followed by more characters", text);
            }

            text = text[1..];
            if (text[0] == ':')
            {
                if (ellipsis >= 0)
                {
                    return AddressError(input, "multiple :: in address", text);
                }

                ellipsis = position;
                text = text[1..];
                if (text.IsEmpty)
                {
                    break;
                }
            }
        }

        if (!text.IsEmpty)
        {
            return AddressError(input, "trailing garbage after address", text);
        }

        if (position < 16)
        {
            if (ellipsis < 0)
            {
                return AddressError(input, "address string too short", []);
            }
        }
        else if (ellipsis >= 0)
        {
            return AddressError(input, "the :: must expand to at least one field of zeros", []);
        }

        return null;
    }

    private static byte[] AddressError(ReadOnlySpan<byte> input, string message, ReadOnlySpan<byte> at)
    {
        var builder = new GoByteBuilder(input.Length + message.Length + 24);
        builder.Append("ParseAddr("u8);
        builder.Append(GoStrconv.Quote(input));
        builder.Append("): "u8);
        builder.AppendAscii(message);
        if (!at.IsEmpty)
        {
            builder.Append(" (at "u8);
            builder.Append(GoStrconv.Quote(at));
            builder.Append((byte)')');
        }

        return builder.ToArray();
    }
}

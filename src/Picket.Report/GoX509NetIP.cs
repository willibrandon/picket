using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Go's <c>netip.ParseAddr</c> and <c>net.ParseIP</c>, with <c>netip</c>'s error text.
/// </summary>
internal static class GoX509NetIP
{
    /// <summary>Parses an IP address as Go's <c>net.ParseIP</c> does.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The 16-byte form, or <see langword="null" /> when Go returns <c>nil</c> (including zoned addresses).</returns>
    internal static byte[]? ParseIP(ReadOnlySpan<byte> text)
    {
        if (ParseAddr(text, out byte[] address, out _, out bool hasZone) is not null || hasZone)
        {
            return null;
        }

        return address;
    }

    /// <summary>Returns Go's <c>net.IP.To4</c> form for SAN encoding: 4 bytes for IPv4 and IPv4-mapped addresses.</summary>
    /// <param name="address">The 16-byte address.</param>
    /// <returns>The bytes Go writes.</returns>
    internal static byte[] To4OrSelf(byte[] address)
    {
        ReadOnlySpan<byte> span = address;
        if (span[..10].IndexOfAnyExcept((byte)0) < 0 && span[10] == 0xff && span[11] == 0xff)
        {
            return span[12..].ToArray();
        }

        return address;
    }

    /// <summary>Parses an address as Go's <c>netip.ParseAddr</c> does.</summary>
    /// <param name="text">The text.</param>
    /// <param name="address">The 16-byte (IPv4-mapped for IPv4) address.</param>
    /// <param name="is4">Whether the address is IPv4.</param>
    /// <param name="hasZone">Whether the address has an IPv6 zone.</param>
    /// <returns>The error text, or <see langword="null" /> on success.</returns>
    internal static byte[]? ParseAddr(ReadOnlySpan<byte> text, out byte[] address, out bool is4, out bool hasZone)
    {
        address = new byte[16];
        is4 = false;
        hasZone = false;
        foreach (byte value in text)
        {
            switch (value)
            {
                case (byte)'.':
                    is4 = true;
                    address[10] = 0xff;
                    address[11] = 0xff;
                    return ParseIPv4Fields(text, 0, text.Length, address.AsSpan(12, 4));
                case (byte)':':
                    return ParseIPv6(text, address, out hasZone);
                case (byte)'%':
                    return Error(text, "missing IPv6 address", default);
            }
        }

        return Error(text, "unable to parse IP", default);
    }

    private static byte[]? ParseIPv4Fields(ReadOnlySpan<byte> input, int start, int end, Span<byte> fields)
    {
        int value = 0;
        int position = 0;
        int digits = 0;
        ReadOnlySpan<byte> s = input[start..end];
        for (int i = 0; i < s.Length; i++)
        {
            byte c = s[i];
            if (c is >= (byte)'0' and <= (byte)'9')
            {
                if (digits == 1 && value == 0)
                {
                    return Error(input, "IPv4 field has octet with leading zero", default);
                }

                value = (value * 10) + (c - '0');
                digits++;
                if (value > 255)
                {
                    return Error(input, "IPv4 field has value >255", default);
                }
            }
            else if (c == (byte)'.')
            {
                if (i == 0 || i == s.Length - 1 || s[i - 1] == (byte)'.')
                {
                    return Error(input, "IPv4 field must have at least one digit", s[i..]);
                }

                if (position == 3)
                {
                    return Error(input, "IPv4 address too long", default);
                }

                fields[position++] = (byte)value;
                value = 0;
                digits = 0;
            }
            else
            {
                return Error(input, "unexpected character", s[i..]);
            }
        }

        if (position < 3)
        {
            return Error(input, "IPv4 address too short", default);
        }

        fields[3] = (byte)value;
        return null;
    }

    private static byte[]? ParseIPv6(ReadOnlySpan<byte> input, byte[] ip, out bool hasZone)
    {
        hasZone = false;
        ReadOnlySpan<byte> s = input;
        int zoneLength = 0;
        int percent = s.IndexOf((byte)'%');
        if (percent >= 0)
        {
            zoneLength = s.Length - percent - 1;
            s = s[..percent];
            if (zoneLength == 0)
            {
                return Error(input, "zone must be a non-empty string", default);
            }

            hasZone = true;
        }

        int ellipsis = -1;
        if (s.Length >= 2 && s[0] == (byte)':' && s[1] == (byte)':')
        {
            ellipsis = 0;
            s = s[2..];
            if (s.IsEmpty)
            {
                return null;
            }
        }

        int index = 0;
        while (index < 16)
        {
            int offset = 0;
            uint accumulator = 0;
            for (; offset < s.Length; offset++)
            {
                byte c = s[offset];
                int digit = c switch
                {
                    >= (byte)'0' and <= (byte)'9' => c - '0',
                    >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
                    >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
                    _ => -1,
                };
                if (digit < 0)
                {
                    break;
                }

                accumulator = (accumulator << 4) + (uint)digit;
                if (offset > 3)
                {
                    return Error(input, "each group must have 4 or less digits", s);
                }

                if (accumulator > ushort.MaxValue)
                {
                    return Error(input, "IPv6 field has value >=2^16", s);
                }
            }

            if (offset == 0)
            {
                return Error(input, "each colon-separated field must have at least one digit", s);
            }

            if (offset < s.Length && s[offset] == (byte)'.')
            {
                if (ellipsis < 0 && index != 12)
                {
                    return Error(input, "embedded IPv4 address must replace the final 2 fields of the address", s);
                }

                if (index + 4 > 16)
                {
                    return Error(input, "too many hex fields to fit an embedded IPv4 at the end of the address", s);
                }

                int end = input.Length - (zoneLength > 0 ? zoneLength + 1 : 0);
                byte[]? error = ParseIPv4Fields(input, end - s.Length, end, ip.AsSpan(index, 4));
                if (error is not null)
                {
                    return error;
                }

                s = default;
                index += 4;
                break;
            }

            ip[index] = (byte)(accumulator >> 8);
            ip[index + 1] = (byte)accumulator;
            index += 2;
            s = s[offset..];
            if (s.IsEmpty)
            {
                break;
            }

            if (s[0] != (byte)':')
            {
                return Error(input, "unexpected character, want colon", s);
            }

            if (s.Length == 1)
            {
                return Error(input, "colon must be followed by more characters", s);
            }

            s = s[1..];
            if (s[0] == (byte)':')
            {
                if (ellipsis >= 0)
                {
                    return Error(input, "multiple :: in address", s);
                }

                ellipsis = index;
                s = s[1..];
                if (s.IsEmpty)
                {
                    break;
                }
            }
        }

        if (!s.IsEmpty)
        {
            return Error(input, "trailing garbage after address", s);
        }

        if (index < 16)
        {
            if (ellipsis < 0)
            {
                return Error(input, "address string too short", default);
            }

            int shift = 16 - index;
            for (int j = index - 1; j >= ellipsis; j--)
            {
                ip[j + shift] = ip[j];
            }

            ip.AsSpan(ellipsis, shift).Clear();
        }
        else if (ellipsis >= 0)
        {
            return Error(input, "the :: must expand to at least one field of zeros", default);
        }

        return null;
    }

    private static byte[] Error(ReadOnlySpan<byte> input, string message, ReadOnlySpan<byte> at)
    {
        var builder = new GoByteBuilder(input.Length + message.Length + at.Length + 24);
        builder.AppendAscii("ParseAddr(");
        builder.Append(GoStrconv.Quote(input));
        builder.AppendAscii("): ");
        builder.AppendAscii(message);
        if (!at.IsEmpty)
        {
            builder.AppendAscii(" (at ");
            builder.Append(GoStrconv.Quote(at));
            builder.Append((byte)')');
        }

        return builder.ToArray();
    }
}

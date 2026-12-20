using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>base32.StdEncoding</c>: padded RFC 4648 encoding, and decoding that drops <c>\r</c> and <c>\n</c>
/// first and fails with Go's <c>CorruptInputError</c> text and the bytes decoded before the error.
/// </summary>
/// <remarks>
/// Go removes line breaks before decoding, so an error offset counts bytes of the input without them.
/// </remarks>
internal static class GoBase32
{
    private const byte Padding = (byte)'=';
    private const byte Invalid = 0xff;

    private static readonly byte[] s_decodeMap = CreateDecodeMap();

    private static ReadOnlySpan<byte> Alphabet => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"u8;

    /// <summary>Encodes bytes, as <c>StdEncoding.EncodeToString</c> does.</summary>
    /// <param name="source">The bytes to encode.</param>
    /// <returns>The padded encoding.</returns>
    internal static byte[] EncodeToString(ReadOnlySpan<byte> source)
    {
        byte[] destination = new byte[(source.Length + 4) / 5 * 8];
        ReadOnlySpan<byte> alphabet = Alphabet;
        int destinationIndex = 0;
        for (int sourceIndex = 0; sourceIndex < source.Length; sourceIndex += 5)
        {
            int count = Math.Min(5, source.Length - sourceIndex);
            ulong block = 0;
            for (int index = 0; index < 5; index++)
            {
                block = (block << 8) | (index < count ? source[sourceIndex + index] : 0UL);
            }

            int symbols = count == 5 ? 8 : (count * 8 / 5) + 1;
            for (int index = 0; index < 8; index++)
            {
                destination[destinationIndex + index] = index < symbols
                    ? alphabet[(int)((block >> (35 - (5 * index))) & 0x1f)]
                    : Padding;
            }

            destinationIndex += 8;
        }

        return destination;
    }

    /// <summary>Decodes a string, as <c>StdEncoding.DecodeString</c> does.</summary>
    /// <param name="source">The encoded bytes.</param>
    /// <param name="data">The decoded bytes; on failure, the bytes decoded before the error.</param>
    /// <param name="error">On failure, Go's error text, such as <c>illegal base32 data at input byte 8</c>.</param>
    /// <returns><see langword="true" /> when the input is valid.</returns>
    internal static bool TryDecodeString(ReadOnlySpan<byte> source, out byte[] data, [NotNullWhen(false)] out byte[]? error)
    {
        byte[] stripped = new byte[source.Length];
        int length = 0;
        foreach (byte character in source)
        {
            if (character is not ((byte)'\r' or (byte)'\n'))
            {
                stripped[length++] = character;
            }
        }

        byte[] destination = new byte[(length + 7) / 8 * 5];
        long corruptAt = Decode(destination, stripped.AsSpan(0, length), out int written);
        data = destination.AsSpan(0, written).ToArray();
        if (corruptAt < 0)
        {
            error = null;
            return true;
        }

        error = System.Text.Encoding.ASCII.GetBytes(
            "illegal base32 data at input byte " + corruptAt.ToString(CultureInfo.InvariantCulture));
        return false;
    }

    private static long Decode(Span<byte> destination, ReadOnlySpan<byte> source, out int written)
    {
        written = 0;
        int destinationIndex = 0;
        int originalLength = source.Length;
        bool end = false;
        Span<byte> quantum = stackalloc byte[8];
        while (!source.IsEmpty && !end)
        {
            quantum.Clear();
            int length = 8;
            for (int index = 0; index < 8;)
            {
                if (source.IsEmpty)
                {
                    return originalLength - index;
                }

                byte input = source[0];
                source = source[1..];
                if (input == Padding && index >= 2 && source.Length < 8)
                {
                    if (source.Length + index < 7)
                    {
                        return originalLength;
                    }

                    for (int padding = 0; padding < 7 - index; padding++)
                    {
                        if (source.Length > padding && source[padding] != Padding)
                        {
                            return originalLength - source.Length + padding - 1;
                        }
                    }

                    length = index;
                    end = true;
                    if (length is 1 or 3 or 6)
                    {
                        return originalLength - source.Length - 1;
                    }

                    break;
                }

                quantum[index] = s_decodeMap[input];
                if (quantum[index] == Invalid)
                {
                    return originalLength - source.Length - 1;
                }

                index++;
            }

            Span<byte> output = destination[destinationIndex..];
            switch (length)
            {
                case 8:
                    output[4] = (byte)((quantum[6] << 5) | quantum[7]);
                    goto case 7;
                case 7:
                    output[3] = (byte)((quantum[4] << 7) | (quantum[5] << 2) | (quantum[6] >> 3));
                    goto case 5;
                case 5:
                    output[2] = (byte)((quantum[3] << 4) | (quantum[4] >> 1));
                    goto case 4;
                case 4:
                    output[1] = (byte)((quantum[1] << 6) | (quantum[2] << 1) | (quantum[3] >> 4));
                    goto case 2;
                case 2:
                    output[0] = (byte)((quantum[0] << 3) | (quantum[1] >> 2));
                    break;
            }

            written += length switch
            {
                8 => 5,
                7 => 4,
                5 => 3,
                4 => 2,
                _ => 1,
            };
            destinationIndex += 5;
        }

        return -1;
    }

    private static byte[] CreateDecodeMap()
    {
        byte[] map = new byte[256];
        map.AsSpan().Fill(Invalid);
        ReadOnlySpan<byte> alphabet = Alphabet;
        for (int index = 0; index < alphabet.Length; index++)
        {
            map[alphabet[index]] = (byte)index;
        }

        return map;
    }
}

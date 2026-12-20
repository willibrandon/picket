using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>base64.StdEncoding</c>: padded standard-alphabet encoding, and decoding that ignores <c>\r</c> and
/// <c>\n</c> and fails with Go's <c>CorruptInputError</c> text and the bytes decoded before the error.
/// </summary>
internal static class GoBase64
{
    private const byte Padding = (byte)'=';
    private const byte Invalid = 0xff;

    private static readonly byte[] s_decodeMap = CreateDecodeMap();

    private static ReadOnlySpan<byte> Alphabet => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"u8;

    /// <summary>Encodes bytes, as <c>StdEncoding.EncodeToString</c> does.</summary>
    /// <param name="source">The bytes to encode.</param>
    /// <returns>The padded encoding.</returns>
    internal static byte[] EncodeToString(ReadOnlySpan<byte> source)
    {
        byte[] destination = new byte[(source.Length + 2) / 3 * 4];
        ReadOnlySpan<byte> alphabet = Alphabet;
        int sourceIndex = 0;
        int destinationIndex = 0;
        int whole = source.Length / 3 * 3;
        while (sourceIndex < whole)
        {
            int value = (source[sourceIndex] << 16) | (source[sourceIndex + 1] << 8) | source[sourceIndex + 2];
            destination[destinationIndex] = alphabet[(value >> 18) & 0x3f];
            destination[destinationIndex + 1] = alphabet[(value >> 12) & 0x3f];
            destination[destinationIndex + 2] = alphabet[(value >> 6) & 0x3f];
            destination[destinationIndex + 3] = alphabet[value & 0x3f];
            sourceIndex += 3;
            destinationIndex += 4;
        }

        int remaining = source.Length - sourceIndex;
        if (remaining == 0)
        {
            return destination;
        }

        int last = source[sourceIndex] << 16;
        if (remaining == 2)
        {
            last |= source[sourceIndex + 1] << 8;
        }

        destination[destinationIndex] = alphabet[(last >> 18) & 0x3f];
        destination[destinationIndex + 1] = alphabet[(last >> 12) & 0x3f];
        destination[destinationIndex + 2] = remaining == 2 ? alphabet[(last >> 6) & 0x3f] : Padding;
        destination[destinationIndex + 3] = Padding;
        return destination;
    }

    /// <summary>Decodes a string, as <c>StdEncoding.DecodeString</c> does.</summary>
    /// <param name="source">The encoded bytes.</param>
    /// <param name="data">The decoded bytes; on failure, the bytes decoded before the error.</param>
    /// <param name="error">On failure, Go's error text, such as <c>illegal base64 data at input byte 4</c>.</param>
    /// <returns><see langword="true" /> when the input is valid.</returns>
    internal static bool TryDecodeString(ReadOnlySpan<byte> source, out byte[] data, [NotNullWhen(false)] out byte[]? error)
    {
        byte[] destination = new byte[source.Length / 4 * 3];
        int written = 0;
        int sourceIndex = 0;
        long corruptAt = -1;
        while (sourceIndex < source.Length && corruptAt < 0)
        {
            written += DecodeQuantum(destination.AsSpan(written), source, ref sourceIndex, out corruptAt);
        }

        data = destination.AsSpan(0, written).ToArray();
        if (corruptAt < 0)
        {
            error = null;
            return true;
        }

        error = System.Text.Encoding.ASCII.GetBytes(
            "illegal base64 data at input byte " + corruptAt.ToString(CultureInfo.InvariantCulture));
        return false;
    }

    private static int DecodeQuantum(Span<byte> destination, ReadOnlySpan<byte> source, ref int sourceIndex, out long corruptAt)
    {
        corruptAt = -1;
        Span<byte> quantum = stackalloc byte[4];
        quantum.Clear();
        int length = 4;
        for (int index = 0; index < 4; index++)
        {
            if (sourceIndex == source.Length)
            {
                if (index != 0)
                {
                    corruptAt = sourceIndex - index;
                }

                return 0;
            }

            byte input = source[sourceIndex++];
            byte value = s_decodeMap[input];
            if (value != Invalid)
            {
                quantum[index] = value;
                continue;
            }

            if (input is (byte)'\n' or (byte)'\r')
            {
                index--;
                continue;
            }

            if (input != Padding || index < 2)
            {
                corruptAt = sourceIndex - 1;
                return 0;
            }

            if (index == 2)
            {
                SkipNewlines(source, ref sourceIndex);
                if (sourceIndex == source.Length)
                {
                    corruptAt = source.Length;
                    return 0;
                }

                if (source[sourceIndex] != Padding)
                {
                    corruptAt = sourceIndex - 1;
                    return 0;
                }

                sourceIndex++;
            }

            SkipNewlines(source, ref sourceIndex);
            if (sourceIndex < source.Length)
            {
                corruptAt = sourceIndex;
            }

            length = index;
            break;
        }

        int bits = (quantum[0] << 18) | (quantum[1] << 12) | (quantum[2] << 6) | quantum[3];
        destination[0] = (byte)(bits >> 16);
        if (length >= 3)
        {
            destination[1] = (byte)(bits >> 8);
        }

        if (length == 4)
        {
            destination[2] = (byte)bits;
        }

        return length - 1;
    }

    private static void SkipNewlines(ReadOnlySpan<byte> source, ref int sourceIndex)
    {
        while (sourceIndex < source.Length && source[sourceIndex] is (byte)'\n' or (byte)'\r')
        {
            sourceIndex++;
        }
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

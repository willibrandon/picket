namespace Picket.Report;

/// <summary>
/// Go's <c>encoding/base64</c> standard encoding (with padding), decoded the way <c>Encoding.Decode</c> does it:
/// <c>\r</c> and <c>\n</c> are skipped, unused trailing bits are ignored, and an error reports the offset of the
/// first offending input byte as <c>illegal base64 data at input byte N</c>.
/// </summary>
internal static class SprigCryptoBase64
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private const byte Invalid = 0xff;
    private static readonly byte[] s_decodeMap = BuildDecodeMap();

    /// <summary>Encodes bytes with Go's <c>base64.StdEncoding.EncodeToString</c>.</summary>
    /// <param name="source">The bytes.</param>
    /// <returns>The ASCII encoding.</returns>
    internal static byte[] Encode(ReadOnlySpan<byte> source)
    {
        return SprigCryptoText.Ascii(Convert.ToBase64String(source));
    }

    /// <summary>
    /// Decodes like Go's <c>base64.StdEncoding.DecodeString</c>, which returns a slice of length
    /// <paramref name="written" /> whose capacity is <c>len(source) / 4 * 3</c>.
    /// </summary>
    /// <param name="source">The encoded bytes.</param>
    /// <param name="buffer">The decoded bytes, sized to Go's capacity.</param>
    /// <param name="written">The number of decoded bytes, Go's slice length.</param>
    /// <param name="errorOffset">The offset Go's <c>CorruptInputError</c> reports, or -1 on success.</param>
    /// <returns>Whether decoding succeeded.</returns>
    internal static bool TryDecode(ReadOnlySpan<byte> source, out byte[] buffer, out int written, out long errorOffset)
    {
        buffer = new byte[source.Length / 4 * 3];
        written = 0;
        errorOffset = -1;
        int si = 0;
        while (si < source.Length)
        {
            if (!DecodeQuantum(buffer.AsSpan(written), source, ref si, out int produced, out errorOffset))
            {
                written += produced;
                return false;
            }

            written += produced;
        }

        return true;
    }

    /// <summary>Formats Go's <c>CorruptInputError</c> text.</summary>
    /// <param name="offset">The offset.</param>
    /// <returns>The error text.</returns>
    internal static string FormatError(long offset)
    {
        return "illegal base64 data at input byte " + SprigCryptoText.Decimal(offset);
    }

    private static bool DecodeQuantum(Span<byte> destination, ReadOnlySpan<byte> source, ref int si, out int produced, out long errorOffset)
    {
        Span<byte> quantum = stackalloc byte[4];
        quantum.Clear();
        int length = 4;
        produced = 0;
        errorOffset = -1;
        bool trailingGarbage = false;
        for (int j = 0; j < 4; j++)
        {
            if (source.Length == si)
            {
                if (j == 0)
                {
                    return true;
                }

                errorOffset = si - j;
                return false;
            }

            byte input = source[si];
            si++;
            byte value = s_decodeMap[input];
            if (value != Invalid)
            {
                quantum[j] = value;
                continue;
            }

            if (input is (byte)'\n' or (byte)'\r')
            {
                j--;
                continue;
            }

            if (input != (byte)'=')
            {
                errorOffset = si - 1;
                return false;
            }

            switch (j)
            {
                case 0:
                case 1:
                    errorOffset = si - 1;
                    return false;
                case 2:
                    while (si < source.Length && source[si] is (byte)'\n' or (byte)'\r')
                    {
                        si++;
                    }

                    if (si == source.Length)
                    {
                        errorOffset = source.Length;
                        return false;
                    }

                    if (source[si] != (byte)'=')
                    {
                        errorOffset = si - 1;
                        return false;
                    }

                    si++;
                    break;
            }

            while (si < source.Length && source[si] is (byte)'\n' or (byte)'\r')
            {
                si++;
            }

            if (si < source.Length)
            {
                trailingGarbage = true;
                errorOffset = si;
            }

            length = j;
            break;
        }

        uint packed = (uint)quantum[0] << 18 | (uint)quantum[1] << 12 | (uint)quantum[2] << 6 | quantum[3];
        if (length == 4)
        {
            destination[2] = (byte)packed;
        }

        if (length >= 3)
        {
            destination[1] = (byte)(packed >> 8);
        }

        if (length >= 2)
        {
            destination[0] = (byte)(packed >> 16);
        }

        produced = length - 1;
        return !trailingGarbage;
    }

    private static byte[] BuildDecodeMap()
    {
        var map = new byte[256];
        Array.Fill(map, Invalid);
        for (int i = 0; i < Alphabet.Length; i++)
        {
            map[Alphabet[i]] = (byte)i;
        }

        return map;
    }
}

using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Go's <c>encoding/pem</c> <c>Decode</c> and <c>Encode</c>, byte for byte.
/// </summary>
/// <remarks>
/// <c>Decode</c> finds the first <c>-----END </c> line, takes the last <c>-----BEGIN </c> line before it, skips
/// <c>Key: Value</c> header lines, and requires the end line to repeat the type; when a candidate fails any check it
/// moves on to the next <c>-----END </c> line. Spaces and tabs in the body are dropped before base64 decoding.
/// </remarks>
internal static class GoPem
{
    private static readonly byte[] s_beginMarker = SprigCryptoText.Ascii("-----BEGIN ");
    private static readonly byte[] s_endMarker = SprigCryptoText.Ascii("\n-----END ");
    private static readonly byte[] s_dashes = SprigCryptoText.Ascii("-----");

    /// <summary>Decodes the first PEM block, as Go's <c>pem.Decode</c> does.</summary>
    /// <param name="data">The input.</param>
    /// <returns>The block, or <see langword="null" /> when Go finds none.</returns>
    internal static GoPemBlock? Decode(ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> rest = data;
        int endTrailerIndex = 0;
        while (true)
        {
            if (endTrailerIndex < 0 || endTrailerIndex > rest.Length)
            {
                return null;
            }

            rest = rest[endTrailerIndex..];
            int endIndex = rest.IndexOf(s_endMarker);
            if (endIndex < 0)
            {
                return null;
            }

            endTrailerIndex = endIndex + s_endMarker.Length;
            int beginIndex = rest[..endIndex].LastIndexOf(s_beginMarker);
            if (beginIndex < 0 || (beginIndex > 0 && rest[beginIndex - 1] != (byte)'\n'))
            {
                continue;
            }

            int skipped = beginIndex + s_beginMarker.Length;
            rest = rest[skipped..];
            endIndex -= skipped;
            endTrailerIndex -= skipped;

            ReadOnlySpan<byte> typeLine = GetLine(rest, out int consumed);
            rest = rest[consumed..];
            endIndex -= consumed;
            endTrailerIndex -= consumed;
            if (!typeLine.EndsWith(s_dashes))
            {
                continue;
            }

            typeLine = typeLine[..^s_dashes.Length];
            bool hasHeaders = false;
            while (true)
            {
                if (rest.IsEmpty)
                {
                    return null;
                }

                ReadOnlySpan<byte> line = GetLine(rest, out int lineConsumed);
                if (line.IndexOf((byte)':') < 0)
                {
                    break;
                }

                hasHeaders = true;
                rest = rest[lineConsumed..];
                endIndex -= lineConsumed;
                endTrailerIndex -= lineConsumed;
            }

            if (hasHeaders && endIndex < 0)
            {
                continue;
            }

            ReadOnlySpan<byte> endTrailer = rest[endTrailerIndex..];
            int endTrailerLength = typeLine.Length + s_dashes.Length;
            if (endTrailer.Length < endTrailerLength)
            {
                continue;
            }

            ReadOnlySpan<byte> restOfEndLine = endTrailer[endTrailerLength..];
            endTrailer = endTrailer[..endTrailerLength];
            if (!endTrailer.StartsWith(typeLine) || !endTrailer.EndsWith(s_dashes))
            {
                continue;
            }

            if (!GetLine(restOfEndLine, out _).IsEmpty)
            {
                continue;
            }

            byte[] bytes = [];
            if (endIndex > 0)
            {
                byte[] base64Data = RemoveSpacesAndTabs(rest[..endIndex]);
                if (!SprigCryptoBase64.TryDecode(base64Data, out byte[] buffer, out int written, out _))
                {
                    continue;
                }

                bytes = buffer.AsSpan(0, written).ToArray();
            }

            return new GoPemBlock(typeLine.ToArray(), bytes);
        }
    }

    /// <summary>Encodes a block without headers, as Go's <c>pem.Encode</c> does.</summary>
    /// <param name="type">The block type.</param>
    /// <param name="bytes">The contents.</param>
    /// <returns>The PEM text.</returns>
    internal static byte[] Encode(string type, ReadOnlySpan<byte> bytes)
    {
        string encoded = Convert.ToBase64String(bytes);
        var builder = new GoByteBuilder(encoded.Length + (encoded.Length / 64) + (2 * type.Length) + 40);
        builder.AppendAscii("-----BEGIN ");
        builder.AppendAscii(type);
        builder.AppendAscii("-----\n");
        for (int i = 0; i < encoded.Length; i += 64)
        {
            builder.AppendAscii(encoded.Substring(i, Math.Min(64, encoded.Length - i)));
            builder.Append((byte)'\n');
        }

        builder.AppendAscii("-----END ");
        builder.AppendAscii(type);
        builder.AppendAscii("-----\n");
        return builder.ToArray();
    }

    private static ReadOnlySpan<byte> GetLine(ReadOnlySpan<byte> data, out int consumed)
    {
        int i = data.IndexOf((byte)'\n');
        if (i < 0)
        {
            i = data.Length;
            consumed = i;
        }
        else
        {
            consumed = i + 1;
            if (i > 0 && data[i - 1] == (byte)'\r')
            {
                i--;
            }
        }

        return data[..i].TrimEnd(" \t"u8);
    }

    private static byte[] RemoveSpacesAndTabs(ReadOnlySpan<byte> data)
    {
        var result = new byte[data.Length];
        int n = 0;
        foreach (byte value in data)
        {
            if (value is (byte)' ' or (byte)'\t')
            {
                continue;
            }

            result[n++] = value;
        }

        return result.AsSpan(0, n).ToArray();
    }
}

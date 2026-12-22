namespace Picket.Engine;

/// <summary>
/// Decodes base64 as Go's <c>base64.StdEncoding.Decode</c> does when <c>encoding/json</c> fills a <c>[]byte</c>.
/// </summary>
/// <remarks>
/// Go uses the standard alphabet with required <c>=</c> padding, ignores carriage returns and line feeds anywhere,
/// accepts nonzero trailing bits, and reports the first bad input byte as a <c>CorruptInputError</c>.
/// </remarks>
internal static class GoJsonBase64
{
    /// <summary>
    /// Decodes standard base64.
    /// </summary>
    /// <param name="source">The base64 text.</param>
    /// <param name="decoded">The decoded bytes, or empty on failure.</param>
    /// <param name="error">The error Go returns.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryDecode(ReadOnlySpan<byte> source, out byte[] decoded, out GoJsonError? error)
    {
        var builder = new GoByteBuilder((source.Length / 4 * 3) + 1);
        int index = 0;
        while (index < source.Length)
        {
            if (!TryDecodeQuantum(source, ref index, builder, out int corruptOffset))
            {
                decoded = [];
                error = new GoJsonError(
                    GoJsonErrorKind.InvalidBase64,
                    string.Concat("illegal base64 data at input byte ", GoStrconv.FormatInt(corruptOffset)),
                    0);
                return false;
            }
        }

        decoded = builder.ToArray();
        error = null;
        return true;
    }

    private static bool TryDecodeQuantum(ReadOnlySpan<byte> source, ref int index, GoByteBuilder destination, out int corruptOffset)
    {
        Span<int> digits = stackalloc int[4];
        int length = 4;
        for (int digit = 0; digit < 4; digit++)
        {
            if (index == source.Length)
            {
                // Only line breaks were left, or the input ended inside a quantum without padding.
                corruptOffset = digit == 0 ? 0 : index - digit;
                return digit == 0;
            }

            byte value = source[index++];
            int decoded = DecodeDigit(value);
            if (decoded >= 0)
            {
                digits[digit] = decoded;
                continue;
            }

            if (value is (byte)'\n' or (byte)'\r')
            {
                digit--;
                continue;
            }

            if (value != '=' || digit < 2)
            {
                corruptOffset = index - 1;
                return false;
            }

            if (digit == 2)
            {
                // A second '=' must follow, ignoring line breaks.
                SkipLineBreaks(source, ref index);
                if (index == source.Length)
                {
                    corruptOffset = source.Length;
                    return false;
                }

                if (source[index] != '=')
                {
                    corruptOffset = index - 1;
                    return false;
                }

                index++;
            }

            SkipLineBreaks(source, ref index);
            if (index < source.Length)
            {
                corruptOffset = index;
                return false;
            }

            length = digit;
            break;
        }

        int bits = (digits[0] << 18) | (digits[1] << 12) | (digits[2] << 6) | digits[3];
        destination.Append((byte)(bits >> 16));
        if (length >= 3)
        {
            destination.Append((byte)(bits >> 8));
        }

        if (length == 4)
        {
            destination.Append((byte)bits);
        }

        corruptOffset = 0;
        return true;
    }

    private static void SkipLineBreaks(ReadOnlySpan<byte> source, ref int index)
    {
        while (index < source.Length && source[index] is (byte)'\n' or (byte)'\r')
        {
            index++;
        }
    }

    private static int DecodeDigit(byte value)
    {
        return value switch
        {
            >= (byte)'A' and <= (byte)'Z' => value - 'A',
            >= (byte)'a' and <= (byte)'z' => value - 'a' + 26,
            >= (byte)'0' and <= (byte)'9' => value - '0' + 52,
            (byte)'+' => 62,
            (byte)'/' => 63,
            _ => -1,
        };
    }
}

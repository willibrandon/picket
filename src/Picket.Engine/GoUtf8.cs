namespace Picket.Engine;

/// <summary>
/// UTF-8 helpers that follow Go's <c>unicode/utf8</c> package.
/// </summary>
/// <remarks>
/// Go decodes each byte that does not start a valid sequence as <c>RuneError</c> with width 1, where .NET's
/// decoders may consume a longer invalid subsequence. Go-compatible text code needs Go's widths.
/// </remarks>
internal static class GoUtf8
{
    /// <summary>The replacement rune Go returns for invalid UTF-8.</summary>
    internal const int RuneError = 0xFFFD;

    /// <summary>Runes below this value are a single byte.</summary>
    internal const int RuneSelf = 0x80;

    /// <summary>The maximum valid Unicode code point.</summary>
    internal const int MaxRune = 0x10FFFF;

    /// <summary>The maximum number of bytes in a UTF-8 encoded rune.</summary>
    internal const int UtfMax = 4;

    /// <summary>
    /// Decodes the first rune in <paramref name="source" /> as Go's <c>utf8.DecodeRune</c> does.
    /// </summary>
    /// <param name="source">The bytes to decode.</param>
    /// <param name="size">The number of bytes consumed: 0 for empty input, 1 for an invalid byte.</param>
    /// <returns>The decoded rune or <see cref="RuneError" />.</returns>
    internal static int DecodeRune(ReadOnlySpan<byte> source, out int size)
    {
        if (source.IsEmpty)
        {
            size = 0;
            return RuneError;
        }

        byte first = source[0];
        if (first < RuneSelf)
        {
            size = 1;
            return first;
        }

        int length;
        byte low = 0x80;
        byte high = 0xBF;
        switch (first)
        {
            case >= 0xC2 and <= 0xDF:
                length = 2;
                break;
            case 0xE0:
                length = 3;
                low = 0xA0;
                break;
            case >= 0xE1 and <= 0xEC:
            case 0xEE:
            case 0xEF:
                length = 3;
                break;
            case 0xED:
                length = 3;
                high = 0x9F;
                break;
            case 0xF0:
                length = 4;
                low = 0x90;
                break;
            case >= 0xF1 and <= 0xF3:
                length = 4;
                break;
            case 0xF4:
                length = 4;
                high = 0x8F;
                break;
            default:
                size = 1;
                return RuneError;
        }

        if (source.Length < length)
        {
            size = 1;
            return RuneError;
        }

        byte second = source[1];
        if (second < low || second > high)
        {
            size = 1;
            return RuneError;
        }

        if (length == 2)
        {
            size = 2;
            return ((first & 0x1F) << 6) | (second & 0x3F);
        }

        byte third = source[2];
        if (third < 0x80 || third > 0xBF)
        {
            size = 1;
            return RuneError;
        }

        if (length == 3)
        {
            size = 3;
            return ((first & 0x0F) << 12) | ((second & 0x3F) << 6) | (third & 0x3F);
        }

        byte fourth = source[3];
        if (fourth < 0x80 || fourth > 0xBF)
        {
            size = 1;
            return RuneError;
        }

        size = 4;
        return ((first & 0x07) << 18) | ((second & 0x3F) << 12) | ((third & 0x3F) << 6) | (fourth & 0x3F);
    }

    /// <summary>
    /// Decodes the last rune in <paramref name="source" /> as Go's <c>utf8.DecodeLastRune</c> does.
    /// </summary>
    /// <param name="source">The bytes to decode.</param>
    /// <param name="size">The number of bytes the rune occupies at the end of the input.</param>
    /// <returns>The decoded rune or <see cref="RuneError" />.</returns>
    internal static int DecodeLastRune(ReadOnlySpan<byte> source, out int size)
    {
        int end = source.Length;
        if (end == 0)
        {
            size = 0;
            return RuneError;
        }

        int start = end - 1;
        if (source[start] < RuneSelf)
        {
            size = 1;
            return source[start];
        }

        int limit = Math.Max(end - UtfMax, 0);
        for (start--; start >= limit; start--)
        {
            if (IsRuneStart(source[start]))
            {
                break;
            }
        }

        if (start < 0)
        {
            start = 0;
        }

        int rune = DecodeRune(source[start..end], out size);
        if (start + size != end)
        {
            size = 1;
            return RuneError;
        }

        return rune;
    }

    /// <summary>
    /// Reports whether a byte could be the first byte of an encoded rune.
    /// </summary>
    /// <param name="value">The byte.</param>
    /// <returns><see langword="true" /> unless the byte is a continuation byte.</returns>
    internal static bool IsRuneStart(byte value)
    {
        return (value & 0xC0) != 0x80;
    }

    /// <summary>
    /// Reports whether a rune can be encoded in UTF-8.
    /// </summary>
    /// <param name="rune">The rune.</param>
    /// <returns><see langword="false" /> for negative values, surrogates, and values above <see cref="MaxRune" />.</returns>
    internal static bool ValidRune(int rune)
    {
        return (rune >= 0 && rune < 0xD800) || (rune > 0xDFFF && rune <= MaxRune);
    }

    /// <summary>
    /// Returns the number of bytes needed to encode a rune, or -1 when it is not a valid rune.
    /// </summary>
    /// <param name="rune">The rune.</param>
    /// <returns>The encoded length or -1.</returns>
    internal static int RuneLen(int rune)
    {
        return rune switch
        {
            < 0 => -1,
            < 0x80 => 1,
            < 0x800 => 2,
            >= 0xD800 and <= 0xDFFF => -1,
            < 0x10000 => 3,
            <= MaxRune => 4,
            _ => -1,
        };
    }

    /// <summary>
    /// Encodes a rune as Go's <c>utf8.EncodeRune</c> does; an invalid rune encodes as <see cref="RuneError" />.
    /// </summary>
    /// <param name="destination">A buffer of at least <see cref="UtfMax" /> bytes.</param>
    /// <param name="rune">The rune.</param>
    /// <returns>The number of bytes written.</returns>
    internal static int EncodeRune(Span<byte> destination, int rune)
    {
        if ((uint)rune < 0x80)
        {
            destination[0] = (byte)rune;
            return 1;
        }

        if ((uint)rune < 0x800)
        {
            destination[0] = (byte)(0xC0 | (rune >> 6));
            destination[1] = (byte)(0x80 | (rune & 0x3F));
            return 2;
        }

        if (!ValidRune(rune))
        {
            rune = RuneError;
        }

        if (rune < 0x10000)
        {
            destination[0] = (byte)(0xE0 | (rune >> 12));
            destination[1] = (byte)(0x80 | ((rune >> 6) & 0x3F));
            destination[2] = (byte)(0x80 | (rune & 0x3F));
            return 3;
        }

        destination[0] = (byte)(0xF0 | (rune >> 18));
        destination[1] = (byte)(0x80 | ((rune >> 12) & 0x3F));
        destination[2] = (byte)(0x80 | ((rune >> 6) & 0x3F));
        destination[3] = (byte)(0x80 | (rune & 0x3F));
        return 4;
    }

    /// <summary>
    /// Reports whether the bytes are entirely valid UTF-8.
    /// </summary>
    /// <param name="source">The bytes.</param>
    /// <returns><see langword="true" /> when every rune decodes.</returns>
    internal static bool Valid(ReadOnlySpan<byte> source)
    {
        while (!source.IsEmpty)
        {
            if (source[0] < RuneSelf)
            {
                source = source[1..];
                continue;
            }

            int rune = DecodeRune(source, out int size);
            if (rune == RuneError && size == 1)
            {
                return false;
            }

            source = source[size..];
        }

        return true;
    }

    /// <summary>
    /// Counts runes as Go's <c>utf8.RuneCount</c> does; each invalid byte counts as one rune.
    /// </summary>
    /// <param name="source">The bytes.</param>
    /// <returns>The rune count.</returns>
    internal static int RuneCount(ReadOnlySpan<byte> source)
    {
        int count = 0;
        while (!source.IsEmpty)
        {
            _ = DecodeRune(source, out int size);
            source = source[size..];
            count++;
        }

        return count;
    }

    /// <summary>
    /// Reports whether the bytes begin with a full encoding of a rune, as Go's <c>utf8.FullRune</c> does.
    /// </summary>
    /// <param name="source">The bytes.</param>
    /// <returns><see langword="true" /> when no more bytes could change the first rune's decoding.</returns>
    internal static bool FullRune(ReadOnlySpan<byte> source)
    {
        if (source.IsEmpty)
        {
            return false;
        }

        byte first = source[0];
        int needed = first switch
        {
            >= 0xC2 and <= 0xDF => 2,
            >= 0xE0 and <= 0xEF => 3,
            >= 0xF0 and <= 0xF4 => 4,
            _ => 1,
        };
        if (source.Length >= needed)
        {
            // ASCII, invalid, or long enough to decode either way.
            return true;
        }

        (byte low, byte high) = first switch
        {
            0xE0 => ((byte)0xA0, (byte)0xBF),
            0xED => ((byte)0x80, (byte)0x9F),
            0xF0 => ((byte)0x90, (byte)0xBF),
            0xF4 => ((byte)0x80, (byte)0x8F),
            _ => ((byte)0x80, (byte)0xBF),
        };
        if (source.Length > 1 && (source[1] < low || source[1] > high))
        {
            return true;
        }

        return source.Length > 2 && (source[2] < 0x80 || source[2] > 0xBF);
    }
}

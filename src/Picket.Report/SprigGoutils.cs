using Picket.Engine;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// String functions from <c>github.com/Masterminds/goutils</c> v1.1.1 that Sprig v3.3.0 calls.
/// </summary>
/// <remarks>
/// goutils mixes byte and rune semantics. <see cref="Abbreviate" />, <see cref="AbbreviateFull" />,
/// <see cref="Wrap" />, and <see cref="WrapCustom" /> slice bytes and keep them as written.
/// <see cref="Initials" /> and <see cref="DeleteWhiteSpace" /> read each byte as the code point of the same value,
/// so bytes 0x85 and 0xA0 count as white space and other non-ASCII bytes are written back as two-byte UTF-8.
/// <see cref="Uncapitalize" /> and <see cref="SwapCase" /> convert to runes, writing <c>U+FFFD</c> for invalid bytes.
/// </remarks>
internal static class SprigGoutils
{
    private const string MinimumWidthError = "stringutils illegal argument: Minimum abbreviation width is 4";
    private const string MinimumOffsetWidthError = "stringutils illegal argument: Minimum abbreviation width with offset is 7";
    private const int HighSurrogateStart = 0xD800;
    private const int PrivateHighSurrogateStart = 0xDB80;
    private const int LowSurrogateStart = 0xDC00;
    private const int LowSurrogateEnd = 0xDFFF;

    /// <summary>
    /// Abbreviates a string with an ellipsis as goutils' <c>Abbreviate</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="maxWidth">The maximum result length in bytes, at least 4.</param>
    /// <param name="error">The goutils error text, or <see langword="null" />.</param>
    /// <returns>The abbreviated string; empty on error.</returns>
    internal static byte[] Abbreviate(ReadOnlySpan<byte> value, long maxWidth, out string? error)
    {
        return AbbreviateFull(value, 0, maxWidth, out error);
    }

    /// <summary>
    /// Abbreviates a string around a left offset as goutils' <c>AbbreviateFull</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="offset">The left edge, in bytes.</param>
    /// <param name="maxWidth">The maximum result length in bytes, at least 4, or 7 with an offset.</param>
    /// <param name="error">The goutils error text, or <see langword="null" />.</param>
    /// <returns>The abbreviated string; empty on error.</returns>
    internal static byte[] AbbreviateFull(ReadOnlySpan<byte> value, long offset, long maxWidth, out string? error)
    {
        error = null;
        if (value.IsEmpty)
        {
            return [];
        }

        if (maxWidth < 4)
        {
            error = MinimumWidthError;
            return [];
        }

        long length = value.Length;
        if (length <= maxWidth)
        {
            return value.ToArray();
        }

        if (offset > length)
        {
            offset = length;
        }

        if (length - offset < maxWidth - 3)
        {
            offset = length - (maxWidth - 3);
        }

        if (offset <= 4)
        {
            return [.. value[..(int)(maxWidth - 3)], .. "..."u8];
        }

        if (maxWidth < 7)
        {
            error = MinimumOffsetWidthError;
            return [];
        }

        if (offset + maxWidth - 3 < length)
        {
            byte[] rest = Abbreviate(value[(int)offset..], maxWidth - 3, out _);
            return [.. "..."u8, .. rest];
        }

        return [.. "..."u8, .. value[(int)(length - (maxWidth - 3))..]];
    }

    /// <summary>
    /// Removes white space bytes as goutils' <c>DeleteWhiteSpace</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>
    /// The input when it has no white space; otherwise the remaining bytes, each written as the code point of the
    /// same value.
    /// </returns>
    internal static byte[] DeleteWhiteSpace(ReadOnlySpan<byte> value)
    {
        GoByteBuilder builder = new(value.Length);
        int kept = 0;
        foreach (byte item in value)
        {
            if (!GoUnicode.IsSpace(item))
            {
                builder.AppendRune(item);
                kept++;
            }
        }

        return kept == value.Length ? value.ToArray() : builder.ToArray();
    }

    /// <summary>
    /// Returns the first byte of each white-space separated word as goutils' <c>Initials</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The initials, each written as the code point of the byte's value.</returns>
    internal static byte[] Initials(ReadOnlySpan<byte> value)
    {
        GoByteBuilder builder = new(16);
        bool lastWasGap = true;
        foreach (byte item in value)
        {
            if (GoUnicode.IsSpace(item))
            {
                lastWasGap = true;
            }
            else if (lastWasGap)
            {
                builder.AppendRune(item);
                lastWasGap = false;
            }
        }

        return builder.ToArray();
    }

    /// <summary>
    /// Lower-cases the first rune of each white-space separated word as goutils' <c>Uncapitalize</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The uncapitalized string.</returns>
    internal static byte[] Uncapitalize(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        int[] runes = GoStrings.ToRunes(value);
        bool next = true;
        for (int index = 0; index < runes.Length; index++)
        {
            int rune = runes[index];
            if (GoUnicode.IsSpace(rune))
            {
                next = true;
            }
            else if (next)
            {
                runes[index] = GoUnicode.ToLower(rune);
                next = false;
            }
        }

        return GoStrings.FromRunes(runes);
    }

    /// <summary>
    /// Swaps letter case as goutils' <c>SwapCase</c> does: upper and title case become lower case, and lower case
    /// becomes title case at the start of a word and upper case elsewhere.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The swapped string.</returns>
    internal static byte[] SwapCase(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        int[] runes = GoStrings.ToRunes(value);
        bool whitespace = true;
        for (int index = 0; index < runes.Length; index++)
        {
            int rune = runes[index];
            if (GoUnicode.IsUpper(rune) || GoUnicode.IsTitle(rune))
            {
                runes[index] = GoUnicode.ToLower(rune);
                whitespace = false;
            }
            else if (GoUnicode.IsLower(rune))
            {
                if (whitespace)
                {
                    runes[index] = GoUnicode.ToTitle(rune);
                    whitespace = false;
                }
                else
                {
                    runes[index] = GoUnicode.ToUpper(rune);
                }
            }
            else
            {
                whitespace = GoUnicode.IsSpace(rune);
            }
        }

        return GoStrings.FromRunes(runes);
    }

    /// <summary>
    /// Wraps a line at spaces as goutils' <c>Wrap</c> does, leaving long words intact.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="wrapLength">The column to wrap at, in bytes; values below 1 mean 1.</param>
    /// <returns>The wrapped string.</returns>
    internal static byte[] Wrap(ReadOnlySpan<byte> value, long wrapLength)
    {
        return WrapCustom(value, wrapLength, [], wrapLongWords: false);
    }

    /// <summary>
    /// Wraps a line at spaces as goutils' <c>WrapCustom</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="wrapLength">The column to wrap at, in bytes; values below 1 mean 1.</param>
    /// <param name="newLine">The line separator; empty means <c>\n</c>.</param>
    /// <param name="wrapLongWords">Whether to break words longer than the line.</param>
    /// <returns>The wrapped string.</returns>
    internal static byte[] WrapCustom(ReadOnlySpan<byte> value, long wrapLength, ReadOnlySpan<byte> newLine, bool wrapLongWords)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        if (newLine.IsEmpty)
        {
            newLine = "\n"u8;
        }

        if (wrapLength < 1)
        {
            wrapLength = 1;
        }

        int length = value.Length;
        int offset = 0;
        GoByteBuilder builder = new(length + 16);
        while (length - offset > wrapLength)
        {
            if (value[offset] == ' ')
            {
                offset++;
                continue;
            }

            int width = (int)wrapLength;
            int space = value[offset..(width + offset + 1)].LastIndexOf((byte)' ') + offset;
            if (space >= offset)
            {
                builder.Append(value[offset..space]);
                builder.Append(newLine);
                offset = space + 1;
            }
            else if (wrapLongWords)
            {
                builder.Append(value[offset..(width + offset)]);
                builder.Append(newLine);
                offset += width;
            }
            else
            {
                int end = width + offset;
                int index = value[end..].IndexOf((byte)' ');
                if (index == -1)
                {
                    builder.Append(value[offset..]);
                    offset = length;
                }
                else
                {
                    space = index + end;
                    builder.Append(value[offset..space]);
                    builder.Append(newLine);
                    offset = space + 1;
                }
            }
        }

        builder.Append(value[offset..]);
        return builder.ToArray();
    }

    /// <summary>
    /// Creates a random string of ASCII letters and digits as goutils' <c>CryptoRandomAlphaNumeric</c> does.
    /// </summary>
    /// <param name="count">The length.</param>
    /// <param name="error">The goutils error text for a negative count, or <see langword="null" />.</param>
    /// <returns>The random string; empty on error.</returns>
    internal static byte[] CryptoRandomAlphaNumeric(long count, out string? error)
    {
        return CryptoRandom(count, 0, 0, letters: true, numbers: true, out error);
    }

    /// <summary>
    /// Creates a random string of ASCII letters as goutils' <c>CryptoRandomAlphabetic</c> does.
    /// </summary>
    /// <param name="count">The length.</param>
    /// <param name="error">The goutils error text for a negative count, or <see langword="null" />.</param>
    /// <returns>The random string; empty on error.</returns>
    internal static byte[] CryptoRandomAlphabetic(long count, out string? error)
    {
        return CryptoRandom(count, 0, 0, letters: true, numbers: false, out error);
    }

    /// <summary>
    /// Creates a random string of printable ASCII (0x20 through 0x7E) as goutils' <c>CryptoRandomAscii</c> does.
    /// </summary>
    /// <param name="count">The length.</param>
    /// <param name="error">The goutils error text for a negative count, or <see langword="null" />.</param>
    /// <returns>The random string; empty on error.</returns>
    internal static byte[] CryptoRandomAscii(long count, out string? error)
    {
        return CryptoRandom(count, 32, 127, letters: false, numbers: false, out error);
    }

    /// <summary>
    /// Creates a random string of ASCII digits as goutils' <c>CryptoRandomNumeric</c> does.
    /// </summary>
    /// <param name="count">The length.</param>
    /// <param name="error">The goutils error text for a negative count, or <see langword="null" />.</param>
    /// <returns>The random string; empty on error.</returns>
    internal static byte[] CryptoRandomNumeric(long count, out string? error)
    {
        return CryptoRandom(count, 0, 0, letters: false, numbers: true, out error);
    }

    /// <summary>
    /// Creates a random string from a code point range as goutils' <c>CryptoRandom</c> does without a character
    /// list, drawing each candidate uniformly from a cryptographic source and keeping letters or digits as requested.
    /// </summary>
    /// <param name="count">The length in runes.</param>
    /// <param name="start">The first code point, or 0 with <paramref name="end" /> 0 for the default range.</param>
    /// <param name="end">The code point after the last one.</param>
    /// <param name="letters">Whether letters are kept.</param>
    /// <param name="numbers">Whether digits are kept.</param>
    /// <param name="error">The goutils error text, or <see langword="null" />.</param>
    /// <returns>The random string; empty on error.</returns>
    /// <exception cref="SprigGoPanicException">The rune buffer is larger than Go's runtime can allocate.</exception>
    internal static byte[] CryptoRandom(long count, int start, int end, bool letters, bool numbers, out string? error)
    {
        error = null;
        if (count == 0)
        {
            return [];
        }

        if (count < 0)
        {
            error = string.Concat(
                "randomstringutils illegal argument: Requested random string length ",
                GoStrconv.FormatInt(count),
                " is less than 0.");
            return [];
        }

        if (start == 0 && end == 0)
        {
            if (!letters && !numbers)
            {
                end = int.MaxValue;
            }
            else
            {
                end = 'z' + 1;
                start = ' ';
            }
        }
        else if (end <= start)
        {
            error = string.Concat(
                "randomstringutils illegal argument: Parameter end (",
                GoStrconv.FormatInt(end),
                ") must be greater than start (",
                GoStrconv.FormatInt(start),
                ")");
            return [];
        }

        if (count > GoStrings.GoMaxAlloc / sizeof(int))
        {
            throw SprigGoPanicException.MakeSliceLengthOutOfRange();
        }

        if (count > Array.MaxLength / GoUtf8.UtfMax)
        {
            throw new OutOfMemoryException("The Go rune buffer is larger than a .NET array can hold.");
        }

        int[] buffer = new int[count];
        int gap = end - start;
        int remaining = (int)count;
        while (remaining != 0)
        {
            remaining--;
            int rune = RandomNumberGenerator.GetInt32(gap) + start;
            if (!((letters && GoUnicode.IsLetter(rune)) || (numbers && GoUnicode.IsDigit(rune)) || (!letters && !numbers)))
            {
                remaining++;
                continue;
            }

            if (rune is >= LowSurrogateStart and <= LowSurrogateEnd)
            {
                if (remaining == 0)
                {
                    remaining++;
                }
                else
                {
                    buffer[remaining] = rune;
                    remaining--;
                    buffer[remaining] = HighSurrogateStart + RandomNumberGenerator.GetInt32(128);
                }
            }
            else if (rune is >= HighSurrogateStart and < PrivateHighSurrogateStart)
            {
                if (remaining == 0)
                {
                    remaining++;
                }
                else
                {
                    buffer[remaining] = LowSurrogateStart + RandomNumberGenerator.GetInt32(128);
                    remaining--;
                    buffer[remaining] = rune;
                }
            }
            else if (rune is >= PrivateHighSurrogateStart and < LowSurrogateStart)
            {
                remaining++;
            }
            else
            {
                buffer[remaining] = rune;
            }
        }

        return GoStrings.FromRunes(buffer);
    }
}

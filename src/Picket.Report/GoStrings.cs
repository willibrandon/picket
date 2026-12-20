using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Functions from Go 1.24's <c>strings</c> package that Sprig template functions map to or call.
/// </summary>
/// <remarks>
/// Go strings are byte sequences that need not be valid UTF-8. Functions that decode runes treat each byte that
/// does not start a valid sequence as <c>U+FFFD</c> with width 1, as Go's <c>range</c> loop does. Functions built on
/// <c>strings.Map</c> (<see cref="ToUpper" />, <see cref="ToLower" />, <see cref="Title" />) write <c>U+FFFD</c>
/// for those bytes; the others keep the bytes as written.
/// </remarks>
internal static class GoStrings
{
    /// <summary>The largest allocation Go's runtime accepts on 64-bit platforms (<c>runtime.maxAlloc</c>).</summary>
    internal const long GoMaxAlloc = 1L << 48;

    /// <summary>
    /// Maps every rune as Go's <c>strings.Map</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="mapping">The mapping, called once per rune in order; a negative result drops the rune.</param>
    /// <returns>The mapped string.</returns>
    internal static byte[] Map(ReadOnlySpan<byte> value, Func<int, int> mapping)
    {
        GoByteBuilder? builder = null;
        int index = 0;
        while (index < value.Length)
        {
            int rune = DecodeRune(value[index..], out int width);
            int mapped = mapping(rune);
            if (builder is null)
            {
                bool invalid = rune == GoUtf8.RuneError && width == 1;
                if (mapped == rune && !invalid)
                {
                    index += width;
                    continue;
                }

                builder = new GoByteBuilder(value.Length + GoUtf8.UtfMax);
                builder.Append(value[..index]);
            }

            if (mapped >= 0)
            {
                if (mapped < GoUtf8.RuneSelf)
                {
                    builder.Append((byte)mapped);
                }
                else
                {
                    builder.AppendRune(mapped);
                }
            }

            index += width;
        }

        return builder is null ? value.ToArray() : builder.ToArray();
    }

    /// <summary>Maps all letters to upper case as Go's <c>strings.ToUpper</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The upper case string.</returns>
    internal static byte[] ToUpper(ReadOnlySpan<byte> value)
    {
        return Map(value, GoUnicode.ToUpper);
    }

    /// <summary>Maps all letters to lower case as Go's <c>strings.ToLower</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The lower case string.</returns>
    internal static byte[] ToLower(ReadOnlySpan<byte> value)
    {
        return Map(value, GoUnicode.ToLower);
    }

    /// <summary>
    /// Maps letters that begin words to title case as Go's deprecated <c>strings.Title</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The title-cased string.</returns>
    internal static byte[] Title(ReadOnlySpan<byte> value)
    {
        int previous = ' ';
        return Map(
            value,
            rune =>
            {
                bool separator = IsTitleSeparator(previous);
                previous = rune;
                return separator ? GoUnicode.ToTitle(rune) : rune;
            });
    }

    /// <summary>Removes leading and trailing white space as Go's <c>strings.TrimSpace</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The trimmed string.</returns>
    internal static byte[] TrimSpace(ReadOnlySpan<byte> value)
    {
        int start = 0;
        while (start < value.Length)
        {
            int rune = DecodeRune(value[start..], out int width);
            if (!GoUnicode.IsSpace(rune))
            {
                break;
            }

            start += width;
        }

        int end = value.Length;
        while (end > start)
        {
            int rune = DecodeLastRune(value[start..end], out int width);
            if (!GoUnicode.IsSpace(rune))
            {
                break;
            }

            end -= width;
        }

        return value[start..end].ToArray();
    }

    /// <summary>
    /// Removes leading and trailing runes contained in <paramref name="cutset" /> as Go's <c>strings.Trim</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="cutset">The runes to remove.</param>
    /// <returns>The trimmed string.</returns>
    internal static byte[] Trim(ReadOnlySpan<byte> value, ReadOnlySpan<byte> cutset)
    {
        if (value.IsEmpty || cutset.IsEmpty)
        {
            return value.ToArray();
        }

        if (!IsAscii(cutset))
        {
            int unicodeEnd = value.Length;
            while (unicodeEnd > 0)
            {
                int rune = DecodeLastRune(value[..unicodeEnd], out int width);
                if (!ContainsRune(cutset, rune))
                {
                    break;
                }

                unicodeEnd -= width;
            }

            int unicodeStart = 0;
            while (unicodeStart < unicodeEnd)
            {
                int rune = DecodeRune(value[unicodeStart..unicodeEnd], out int width);
                if (!ContainsRune(cutset, rune))
                {
                    break;
                }

                unicodeStart += width;
            }

            return value[unicodeStart..unicodeEnd].ToArray();
        }

        int end = value.Length;
        while (end > 0 && cutset.Contains(value[end - 1]))
        {
            end--;
        }

        int start = 0;
        while (start < end && cutset.Contains(value[start]))
        {
            start++;
        }

        return value[start..end].ToArray();
    }

    /// <summary>Removes a leading prefix as Go's <c>strings.TrimPrefix</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <param name="prefix">The prefix.</param>
    /// <returns>The string without the prefix.</returns>
    internal static byte[] TrimPrefix(ReadOnlySpan<byte> value, ReadOnlySpan<byte> prefix)
    {
        return value.StartsWith(prefix) ? value[prefix.Length..].ToArray() : value.ToArray();
    }

    /// <summary>Removes a trailing suffix as Go's <c>strings.TrimSuffix</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <param name="suffix">The suffix.</param>
    /// <returns>The string without the suffix.</returns>
    internal static byte[] TrimSuffix(ReadOnlySpan<byte> value, ReadOnlySpan<byte> suffix)
    {
        return value.EndsWith(suffix) ? value[..^suffix.Length].ToArray() : value.ToArray();
    }

    /// <summary>
    /// Repeats a string as Go's <c>strings.Repeat</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="count">The repeat count.</param>
    /// <returns>The repeated string.</returns>
    /// <exception cref="SprigGoPanicException">
    /// The count is negative, the result length overflows a Go <c>int</c>, or the result is larger than Go's
    /// runtime can allocate.
    /// </exception>
    /// <exception cref="OutOfMemoryException">
    /// The result fits Go's allocation limit but not a .NET array.
    /// </exception>
    internal static byte[] Repeat(ReadOnlySpan<byte> value, long count)
    {
        if (count == 0)
        {
            return [];
        }

        if (count == 1)
        {
            return value.ToArray();
        }

        if (count < 0)
        {
            throw new SprigGoPanicException("strings: negative Repeat count");
        }

        if (value.IsEmpty)
        {
            return [];
        }

        UInt128 total = (UInt128)(ulong)value.Length * (ulong)count;
        if (total > long.MaxValue)
        {
            throw new SprigGoPanicException("strings: Repeat output length overflow");
        }

        long length = (long)total;
        byte[] result = AllocateGoBytes(length);
        Span<byte> destination = result;
        value.CopyTo(destination);
        int filled = value.Length;
        while (filled < result.Length)
        {
            int chunk = Math.Min(filled, result.Length - filled);
            destination[..chunk].CopyTo(destination[filled..]);
            filled += chunk;
        }

        return result;
    }

    /// <summary>
    /// Replaces the first <paramref name="limit" /> non-overlapping instances of <paramref name="oldValue" /> as
    /// Go's <c>strings.Replace</c> does; an empty <paramref name="oldValue" /> matches before and after each rune.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="oldValue">The text to replace.</param>
    /// <param name="newValue">The replacement.</param>
    /// <param name="limit">The maximum number of replacements, or a negative value for no limit.</param>
    /// <returns>The replaced string.</returns>
    internal static byte[] Replace(ReadOnlySpan<byte> value, ReadOnlySpan<byte> oldValue, ReadOnlySpan<byte> newValue, long limit)
    {
        if (limit == 0 || oldValue.SequenceEqual(newValue))
        {
            return value.ToArray();
        }

        long matches = Count(value, oldValue);
        if (matches == 0)
        {
            return value.ToArray();
        }

        if (limit < 0 || matches < limit)
        {
            limit = matches;
        }

        GoByteBuilder builder = new(value.Length + 16);
        int start = 0;
        for (long replacement = 0; replacement < limit; replacement++)
        {
            int end = start;
            if (oldValue.IsEmpty)
            {
                if (replacement > 0)
                {
                    _ = DecodeRune(value[start..], out int width);
                    end += width;
                }
            }
            else
            {
                end += value[start..].IndexOf(oldValue);
            }

            builder.Append(value[start..end]);
            builder.Append(newValue);
            start = end + oldValue.Length;
        }

        builder.Append(value[start..]);
        return builder.ToArray();
    }

    /// <summary>Reports whether <paramref name="substring" /> is within <paramref name="value" />.</summary>
    /// <param name="value">The string.</param>
    /// <param name="substring">The text to find.</param>
    /// <returns>The result of Go's <c>strings.Contains</c>.</returns>
    internal static bool Contains(ReadOnlySpan<byte> value, ReadOnlySpan<byte> substring)
    {
        return value.IndexOf(substring) >= 0;
    }

    /// <summary>Reports whether <paramref name="value" /> begins with <paramref name="prefix" />.</summary>
    /// <param name="value">The string.</param>
    /// <param name="prefix">The prefix.</param>
    /// <returns>The result of Go's <c>strings.HasPrefix</c>.</returns>
    internal static bool HasPrefix(ReadOnlySpan<byte> value, ReadOnlySpan<byte> prefix)
    {
        return value.StartsWith(prefix);
    }

    /// <summary>Reports whether <paramref name="value" /> ends with <paramref name="suffix" />.</summary>
    /// <param name="value">The string.</param>
    /// <param name="suffix">The suffix.</param>
    /// <returns>The result of Go's <c>strings.HasSuffix</c>.</returns>
    internal static bool HasSuffix(ReadOnlySpan<byte> value, ReadOnlySpan<byte> suffix)
    {
        return value.EndsWith(suffix);
    }

    /// <summary>
    /// Counts non-overlapping instances of <paramref name="substring" /> as Go's <c>strings.Count</c> does; an
    /// empty substring counts one more than the number of runes.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="substring">The text to count.</param>
    /// <returns>The count.</returns>
    internal static long Count(ReadOnlySpan<byte> value, ReadOnlySpan<byte> substring)
    {
        if (substring.IsEmpty)
        {
            return GoUtf8.RuneCount(value) + 1L;
        }

        long count = 0;
        while (true)
        {
            int index = value.IndexOf(substring);
            if (index < 0)
            {
                return count;
            }

            count++;
            value = value[(index + substring.Length)..];
        }
    }

    /// <summary>
    /// Reports whether a rune is within <paramref name="value" /> as Go's <c>strings.ContainsRune</c> does;
    /// <c>U+FFFD</c> also matches any invalid UTF-8 byte.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="rune">The rune.</param>
    /// <returns><see langword="true" /> when the rune is present.</returns>
    internal static bool ContainsRune(ReadOnlySpan<byte> value, int rune)
    {
        if (rune is >= 0 and < GoUtf8.RuneSelf)
        {
            return value.Contains((byte)rune);
        }

        if (rune == GoUtf8.RuneError)
        {
            while (!value.IsEmpty)
            {
                if (DecodeRune(value, out int width) == GoUtf8.RuneError)
                {
                    return true;
                }

                value = value[width..];
            }

            return false;
        }

        if (!GoUtf8.ValidRune(rune))
        {
            return false;
        }

        Span<byte> encoded = stackalloc byte[GoUtf8.UtfMax];
        int length = GoUtf8.EncodeRune(encoded, rune);
        return value.IndexOf(encoded[..length]) >= 0;
    }

    /// <summary>Splits a string around each instance of a separator as Go's <c>strings.Split</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <param name="separator">The separator; an empty separator splits after each rune.</param>
    /// <returns>The parts.</returns>
    internal static byte[][] Split(ReadOnlySpan<byte> value, ReadOnlySpan<byte> separator)
    {
        return SplitN(value, separator, -1);
    }

    /// <summary>
    /// Splits a string into at most <paramref name="limit" /> parts as Go's <c>strings.SplitN</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="separator">The separator; an empty separator splits after each rune.</param>
    /// <param name="limit">The maximum number of parts, or a negative value for all parts.</param>
    /// <returns>
    /// The parts. Go returns a nil slice when <paramref name="limit" /> is zero; this returns an empty array.
    /// </returns>
    internal static byte[][] SplitN(ReadOnlySpan<byte> value, ReadOnlySpan<byte> separator, long limit)
    {
        if (limit == 0)
        {
            return [];
        }

        if (separator.IsEmpty)
        {
            long runes = GoUtf8.RuneCount(value);
            if (limit < 0 || limit > runes)
            {
                limit = runes;
            }

            byte[][] runeParts = new byte[limit][];
            for (long part = 0; part < limit - 1; part++)
            {
                _ = DecodeRune(value, out int width);
                runeParts[part] = value[..width].ToArray();
                value = value[width..];
            }

            if (limit > 0)
            {
                runeParts[limit - 1] = value.ToArray();
            }

            return runeParts;
        }

        if (limit < 0)
        {
            limit = Count(value, separator) + 1;
        }

        if (limit > value.Length + 1L)
        {
            limit = value.Length + 1L;
        }

        List<byte[]> parts = new((int)Math.Min(limit, 64));
        while (parts.Count < limit - 1)
        {
            int index = value.IndexOf(separator);
            if (index < 0)
            {
                break;
            }

            parts.Add(value[..index].ToArray());
            value = value[(index + separator.Length)..];
        }

        parts.Add(value.ToArray());
        return [.. parts];
    }

    /// <summary>
    /// Splits a string around runs of Unicode white space as Go's <c>strings.Fields</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The fields; empty when the string is empty or all white space.</returns>
    internal static byte[][] Fields(ReadOnlySpan<byte> value)
    {
        List<byte[]> fields = [];
        int start = -1;
        int index = 0;
        while (index < value.Length)
        {
            int rune = DecodeRune(value[index..], out int width);
            if (GoUnicode.IsSpace(rune))
            {
                if (start >= 0)
                {
                    fields.Add(value[start..index].ToArray());
                    start = -1;
                }
            }
            else if (start < 0)
            {
                start = index;
            }

            index += width;
        }

        if (start >= 0)
        {
            fields.Add(value[start..].ToArray());
        }

        return [.. fields];
    }

    /// <summary>Concatenates strings with a separator as Go's <c>strings.Join</c> does.</summary>
    /// <param name="elements">The strings.</param>
    /// <param name="separator">The separator.</param>
    /// <returns>The joined string.</returns>
    internal static byte[] Join(IReadOnlyList<byte[]> elements, ReadOnlySpan<byte> separator)
    {
        ArgumentNullException.ThrowIfNull(elements);
        if (elements.Count == 0)
        {
            return [];
        }

        GoByteBuilder builder = new(64);
        builder.Append(elements[0]);
        for (int index = 1; index < elements.Count; index++)
        {
            builder.Append(separator);
            builder.Append(elements[index]);
        }

        return builder.ToArray();
    }

    /// <summary>
    /// Allocates a byte array of a Go-computed length, raising Go's panic when Go's runtime would refuse it.
    /// </summary>
    /// <param name="length">The length.</param>
    /// <returns>The array.</returns>
    /// <exception cref="SprigGoPanicException">The length is larger than Go's runtime can allocate.</exception>
    /// <exception cref="OutOfMemoryException">The length fits Go's limit but not a .NET array.</exception>
    internal static byte[] AllocateGoBytes(long length)
    {
        if (length > GoMaxAlloc)
        {
            throw SprigGoPanicException.MakeSliceLengthOutOfRange();
        }

        if (length > Array.MaxLength)
        {
            throw new OutOfMemoryException("The Go string is larger than a .NET array can hold.");
        }

        return new byte[length];
    }

    /// <summary>Decodes a rune with an ASCII fast path.</summary>
    /// <param name="value">The bytes.</param>
    /// <param name="width">The rune width; 1 for an invalid byte.</param>
    /// <returns>The rune, or <c>U+FFFD</c>.</returns>
    internal static int DecodeRune(ReadOnlySpan<byte> value, out int width)
    {
        if (!value.IsEmpty && value[0] < GoUtf8.RuneSelf)
        {
            width = 1;
            return value[0];
        }

        return GoUtf8.DecodeRune(value, out width);
    }

    /// <summary>Decodes the last rune with an ASCII fast path.</summary>
    /// <param name="value">The bytes.</param>
    /// <param name="width">The rune width; 1 for an invalid byte.</param>
    /// <returns>The rune, or <c>U+FFFD</c>.</returns>
    internal static int DecodeLastRune(ReadOnlySpan<byte> value, out int width)
    {
        if (!value.IsEmpty && value[^1] < GoUtf8.RuneSelf)
        {
            width = 1;
            return value[^1];
        }

        return GoUtf8.DecodeLastRune(value, out width);
    }

    /// <summary>Decodes a string into runes as Go's <c>[]rune(s)</c> conversion does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The runes; each invalid byte becomes <c>U+FFFD</c>.</returns>
    internal static int[] ToRunes(ReadOnlySpan<byte> value)
    {
        int[] runes = new int[GoUtf8.RuneCount(value)];
        int count = 0;
        while (!value.IsEmpty)
        {
            runes[count++] = DecodeRune(value, out int width);
            value = value[width..];
        }

        return runes;
    }

    /// <summary>Encodes runes as Go's <c>string([]rune)</c> conversion does.</summary>
    /// <param name="runes">The runes; invalid runes become <c>U+FFFD</c>.</param>
    /// <returns>The string.</returns>
    internal static byte[] FromRunes(ReadOnlySpan<int> runes)
    {
        GoByteBuilder builder = new(runes.Length + 16);
        foreach (int rune in runes)
        {
            builder.AppendRune(rune);
        }

        return builder.ToArray();
    }

    private static bool IsAscii(ReadOnlySpan<byte> value)
    {
        foreach (byte item in value)
        {
            if (item >= GoUtf8.RuneSelf)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsTitleSeparator(int rune)
    {
        if (rune <= 0x7F)
        {
            return rune switch
            {
                >= '0' and <= '9' => false,
                >= 'a' and <= 'z' => false,
                >= 'A' and <= 'Z' => false,
                '_' => false,
                _ => true,
            };
        }

        if (GoUnicode.IsLetter(rune) || GoUnicode.IsDigit(rune))
        {
            return false;
        }

        return GoUnicode.IsSpace(rune);
    }
}

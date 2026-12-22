using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// String functions from <c>github.com/huandu/xstrings</c> v1.5.0 that Sprig v3.3.0 maps to <c>shuffle</c>,
/// <c>snakecase</c>, <c>camelcase</c>, and <c>kebabcase</c>.
/// </summary>
/// <remarks>
/// xstrings decodes runes and writes them back, so invalid UTF-8 usually becomes <c>U+FFFD</c>. The snake and kebab
/// converters copy alphabetic, numeric, and other words as written, so invalid bytes inside those words survive.
/// </remarks>
internal static class SprigXstrings
{
    private const int MinCjkCharacter = 0x3400;

    private const int InvalidWord = 0;
    private const int NumberWord = 1;
    private const int UpperCaseWord = 2;
    private const int AlphabetWord = 3;
    private const int ConnectorWord = 4;
    private const int PunctWord = 5;
    private const int OtherWord = 6;

    /// <summary>
    /// Randomizes the order of the runes in a string as xstrings' <c>Shuffle</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The shuffled runes; invalid bytes become <c>U+FFFD</c>.</returns>
    internal static byte[] Shuffle(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        int[] runes = GoStrings.ToRunes(value);
        for (int index = runes.Length - 1; index > 0; index--)
        {
            int other = Random.Shared.Next(index + 1);
            (runes[index], runes[other]) = (runes[other], runes[index]);
        }

        return GoStrings.FromRunes(runes);
    }

    /// <summary>
    /// Converts words separated by spaces, underscores, and hyphens to upper camel case as xstrings'
    /// <c>ToPascalCase</c> (Sprig's <c>camelcase</c>) does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] ToPascalCase(ReadOnlySpan<byte> value)
    {
        return ToCamelCase(value, upperFirst: true);
    }

    /// <summary>Converts a string to snake case as xstrings' <c>ToSnakeCase</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] ToSnakeCase(ReadOnlySpan<byte> value)
    {
        return CamelCaseToLowerCase(value, (byte)'_');
    }

    /// <summary>Converts a string to kebab case as xstrings' <c>ToKebabCase</c> does.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] ToKebabCase(ReadOnlySpan<byte> value)
    {
        return CamelCaseToLowerCase(value, (byte)'-');
    }

    /// <summary>
    /// Converts words to camel case as xstrings' <c>toCamelCase</c> does.
    /// </summary>
    /// <param name="value">The string.</param>
    /// <param name="upperFirst">Whether the first letter is upper case (<c>ToPascalCase</c>).</param>
    /// <returns>The converted string.</returns>
    internal static byte[] ToCamelCase(ReadOnlySpan<byte> value, bool upperFirst)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        GoByteBuilder builder = new(value.Length + 8);
        bool firstRuneUpper = false;
        int current = 0;
        int size = 0;

        // Leading connectors are copied to the output.
        while (!value.IsEmpty)
        {
            current = GoStrings.DecodeRune(value, out size);
            value = value[size..];
            if (!IsConnector(current))
            {
                firstRuneUpper = GoUnicode.IsUpper(current);
                current = upperFirst ? GoUnicode.ToUpper(current) : GoUnicode.ToLower(current);
                break;
            }

            builder.AppendRune(current);
        }

        if (value.IsEmpty)
        {
            if (size != 0)
            {
                builder.AppendRune(current);
            }

            return builder.ToArray();
        }

        while (!value.IsEmpty)
        {
            int previous = current;
            current = GoStrings.DecodeRune(value, out size);
            value = value[size..];
            if (IsConnector(current) && IsConnector(previous))
            {
                builder.AppendRune(previous);
                continue;
            }

            if (IsConnector(previous))
            {
                firstRuneUpper = GoUnicode.IsUpper(current);
                current = GoUnicode.ToUpper(current);
            }
            else
            {
                if (firstRuneUpper)
                {
                    if (GoUnicode.IsUpper(current))
                    {
                        current = GoUnicode.ToLower(current);
                    }
                    else
                    {
                        firstRuneUpper = false;
                    }
                }

                builder.AppendRune(previous);
            }
        }

        if (firstRuneUpper && !upperFirst)
        {
            current = GoUnicode.ToLower(current);
        }

        builder.AppendRune(current);
        return builder.ToArray();
    }

    private static byte[] CamelCaseToLowerCase(ReadOnlySpan<byte> value, byte connector)
    {
        if (value.IsEmpty)
        {
            return [];
        }

        GoByteBuilder builder = new(value.Length + 8);
        int type = NextWord(value, out ReadOnlySpan<byte> word, out ReadOnlySpan<byte> remaining);
        while (!remaining.IsEmpty)
        {
            if (type != ConnectorWord)
            {
                ToLower(builder, type, word, connector);
            }

            int previousType = type;
            ReadOnlySpan<byte> last = word;
            type = NextWord(remaining, out word, out remaining);
            switch (previousType)
            {
                case NumberWord:
                    while (type is AlphabetWord or NumberWord)
                    {
                        ToLower(builder, type, word, connector);
                        type = NextWord(remaining, out word, out remaining);
                    }

                    if (type is not InvalidWord and not PunctWord and not ConnectorWord)
                    {
                        builder.Append(connector);
                    }

                    break;

                case ConnectorWord:
                    ToLower(builder, previousType, last, connector);
                    break;

                case PunctWord:
                    break;

                default:
                    if (type != NumberWord)
                    {
                        if (type is not ConnectorWord and not PunctWord)
                        {
                            builder.Append(connector);
                        }

                        break;
                    }

                    if (remaining.IsEmpty)
                    {
                        break;
                    }

                    ReadOnlySpan<byte> number = word;
                    type = NextWord(remaining, out word, out remaining);

                    // A number followed by a non-letter belongs to the previous word ("Bld4Floor" becomes bld4_floor).
                    if (type != AlphabetWord)
                    {
                        ToLower(builder, NumberWord, number, connector);
                        if (type is not ConnectorWord and not PunctWord)
                        {
                            builder.Append(connector);
                        }

                        break;
                    }

                    // Lower case letters after a number start a new word with the number ("HTTP2xx" becomes http_2xx).
                    builder.Append(connector);
                    ToLower(builder, NumberWord, number, connector);
                    while (type is AlphabetWord or NumberWord)
                    {
                        ToLower(builder, type, word, connector);
                        type = NextWord(remaining, out word, out remaining);
                    }

                    if (type is not InvalidWord and not ConnectorWord and not PunctWord)
                    {
                        builder.Append(connector);
                    }

                    break;
            }
        }

        ToLower(builder, type, word, connector);
        return builder.ToArray();
    }

    private static int NextWord(ReadOnlySpan<byte> value, out ReadOnlySpan<byte> word, out ReadOnlySpan<byte> remaining)
    {
        word = default;
        remaining = default;
        if (value.IsEmpty)
        {
            return InvalidWord;
        }

        int offset = 0;
        remaining = value;
        int rune = NextValidRune(remaining, GoUtf8.RuneError, out int size);
        offset += size;
        if (rune == GoUtf8.RuneError)
        {
            word = value[..offset];
            remaining = value[offset..];
            return InvalidWord;
        }

        int type;
        if (IsConnector(rune))
        {
            type = ConnectorWord;
            remaining = remaining[size..];
            while (!remaining.IsEmpty)
            {
                rune = NextValidRune(remaining, rune, out size);
                if (!IsConnector(rune))
                {
                    break;
                }

                offset += size;
                remaining = remaining[size..];
            }
        }
        else if (GoUnicode.IsPunct(rune))
        {
            type = PunctWord;
            remaining = remaining[size..];
            while (!remaining.IsEmpty)
            {
                rune = NextValidRune(remaining, rune, out size);
                if (!GoUnicode.IsPunct(rune))
                {
                    break;
                }

                offset += size;
                remaining = remaining[size..];
            }
        }
        else if (GoUnicode.IsUpper(rune))
        {
            type = UpperCaseWord;
            remaining = remaining[size..];
            if (!remaining.IsEmpty)
            {
                rune = NextValidRune(remaining, rune, out size);
                if (GoUnicode.IsUpper(rune))
                {
                    int previousSize = size;
                    offset += size;
                    remaining = remaining[size..];
                    while (!remaining.IsEmpty)
                    {
                        rune = NextValidRune(remaining, rune, out size);
                        if (!GoUnicode.IsUpper(rune))
                        {
                            break;
                        }

                        previousSize = size;
                        offset += size;
                        remaining = remaining[size..];
                    }

                    // "HTTPStatus" splits into "HTTP" and "Status", so the last upper case rune starts the next word.
                    if (!remaining.IsEmpty && IsAlphabet(rune))
                    {
                        offset -= previousSize;
                        remaining = value[offset..];
                    }
                }
                else if (IsAlphabet(rune))
                {
                    offset += size;
                    remaining = remaining[size..];
                    ConsumeLowerAlphabet(ref remaining, ref offset, rune);
                }
            }
        }
        else if (IsAlphabet(rune))
        {
            type = AlphabetWord;
            remaining = remaining[size..];
            ConsumeLowerAlphabet(ref remaining, ref offset, rune);
        }
        else if (GoUnicode.IsNumber(rune))
        {
            type = NumberWord;
            remaining = remaining[size..];
            while (!remaining.IsEmpty)
            {
                rune = NextValidRune(remaining, rune, out size);
                if (!GoUnicode.IsNumber(rune))
                {
                    break;
                }

                offset += size;
                remaining = remaining[size..];
            }
        }
        else
        {
            type = OtherWord;
            remaining = remaining[size..];
            while (!remaining.IsEmpty)
            {
                rune = NextValidRune(remaining, rune, out size);
                if (size == 0 || IsConnector(rune) || IsAlphabet(rune) || GoUnicode.IsNumber(rune) || GoUnicode.IsPunct(rune))
                {
                    break;
                }

                offset += size;
                remaining = remaining[size..];
            }
        }

        word = value[..offset];
        return type;
    }

    private static void ConsumeLowerAlphabet(ref ReadOnlySpan<byte> remaining, ref int offset, int rune)
    {
        while (!remaining.IsEmpty)
        {
            rune = NextValidRune(remaining, rune, out int size);
            if (!IsAlphabet(rune) || GoUnicode.IsUpper(rune))
            {
                break;
            }

            offset += size;
            remaining = remaining[size..];
        }
    }

    private static int NextValidRune(ReadOnlySpan<byte> value, int previous, out int size)
    {
        size = 0;
        while (!value.IsEmpty)
        {
            int rune = GoStrings.DecodeRune(value, out int width);
            size += width;
            if (rune != GoUtf8.RuneError)
            {
                return rune;
            }

            value = value[width..];
        }

        return previous;
    }

    private static void ToLower(GoByteBuilder builder, int type, ReadOnlySpan<byte> word, byte connector)
    {
        if (type is not UpperCaseWord and not ConnectorWord)
        {
            builder.Append(word);
            return;
        }

        while (!word.IsEmpty)
        {
            int rune = GoStrings.DecodeRune(word, out int size);
            word = word[size..];
            if (IsConnector(rune))
            {
                builder.Append(connector);
            }
            else if (GoUnicode.IsUpper(rune))
            {
                builder.AppendRune(GoUnicode.ToLower(rune));
            }
            else
            {
                builder.AppendRune(rune);
            }
        }
    }

    private static bool IsConnector(int rune)
    {
        return rune == '-' || rune == '_' || GoUnicode.IsSpace(rune);
    }

    private static bool IsAlphabet(int rune)
    {
        if (!GoUnicode.IsLetter(rune))
        {
            return false;
        }

        return rune switch
        {
            < MinCjkCharacter => true,
            >= 0x4E00 and <= 0x9FCC => false,
            >= 0x3400 and <= 0x4D85 => false,
            >= 0x20000 and <= 0x2B81D => false,
            _ => true,
        };
    }
}

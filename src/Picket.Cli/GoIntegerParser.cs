namespace Picket;

/// <summary>
/// Parses integer flag values as Gitleaks' flag library does.
/// </summary>
/// <remarks>
/// pflag reads integer flags with Go's <c>strconv.ParseInt(value, 0, 64)</c> and unsigned flags with
/// <c>strconv.ParseUint(value, 0, 64)</c>. Base 0 accepts a sign (signed only), the <c>0x</c>, <c>0o</c>, <c>0b</c>,
/// and leading-zero octal prefixes, and underscores between digits.
/// </remarks>
internal static class GoIntegerParser
{
    internal static bool TryParseInt64(string value, out long result)
    {
        result = 0;
        ReadOnlySpan<char> text = value;
        bool negative = false;
        if (!text.IsEmpty && (text[0] == '+' || text[0] == '-'))
        {
            negative = text[0] == '-';
            text = text[1..];
        }

        if (!TryParseMagnitude(text, out ulong magnitude))
        {
            return false;
        }

        if (negative)
        {
            if (magnitude > (ulong)long.MaxValue + 1)
            {
                return false;
            }

            result = magnitude == (ulong)long.MaxValue + 1 ? long.MinValue : -(long)magnitude;
            return true;
        }

        if (magnitude > long.MaxValue)
        {
            return false;
        }

        result = (long)magnitude;
        return true;
    }

    internal static bool TryParseUInt64(string value, out ulong result)
    {
        return TryParseMagnitude(value, out result);
    }

    private static bool TryParseMagnitude(ReadOnlySpan<char> text, out ulong result)
    {
        result = 0;
        if (text.IsEmpty || text[0] == '+' || text[0] == '-' || !IsUnderscoreUseValid(text))
        {
            return false;
        }

        int numberBase = 10;
        if (text[0] == '0' && text.Length > 1)
        {
            switch (char.ToLowerInvariant(text[1]))
            {
                case 'x':
                    numberBase = 16;
                    text = text[2..];
                    break;
                case 'o':
                    numberBase = 8;
                    text = text[2..];
                    break;
                case 'b':
                    numberBase = 2;
                    text = text[2..];
                    break;
                default:
                    numberBase = 8;
                    text = text[1..];
                    break;
            }
        }

        bool sawDigit = false;
        foreach (char character in text)
        {
            if (character == '_')
            {
                continue;
            }

            int digit = character switch
            {
                >= '0' and <= '9' => character - '0',
                >= 'a' and <= 'z' => character - 'a' + 10,
                >= 'A' and <= 'Z' => character - 'A' + 10,
                _ => int.MaxValue,
            };
            if (digit >= numberBase)
            {
                return false;
            }

            sawDigit = true;
            if (result > (ulong.MaxValue - (ulong)digit) / (ulong)numberBase)
            {
                return false;
            }

            result = (result * (ulong)numberBase) + (ulong)digit;
        }

        // A bare base prefix such as "0x" has no digits; a lone "0" was consumed as the octal prefix.
        return sawDigit || numberBase == 8;
    }

    /// <summary>
    /// Reproduces Go's <c>underscoreOK</c>: underscores may only separate digits or follow a base prefix.
    /// </summary>
    private static bool IsUnderscoreUseValid(ReadOnlySpan<char> text)
    {
        char saw = '^';
        int index = 0;
        bool hex = false;
        if (text.Length >= 2 && text[0] == '0' && char.ToLowerInvariant(text[1]) is 'b' or 'o' or 'x')
        {
            index = 2;
            saw = '0';
            hex = char.ToLowerInvariant(text[1]) == 'x';
        }

        for (; index < text.Length; index++)
        {
            char character = text[index];
            if (char.IsAsciiDigit(character) || (hex && char.IsAsciiHexDigit(character)))
            {
                saw = '0';
                continue;
            }

            if (character == '_')
            {
                if (saw != '0')
                {
                    return false;
                }

                saw = '_';
                continue;
            }

            if (saw == '_')
            {
                return false;
            }

            saw = '!';
        }

        return saw != '_';
    }
}

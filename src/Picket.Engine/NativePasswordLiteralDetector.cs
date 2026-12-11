using System.Text;

namespace Picket.Engine;

/// <summary>
/// Finds password literals assigned in code and configuration.
/// </summary>
/// <remarks>
/// <para>
/// Keys end with <c>password</c>, <c>passwd</c>, or <c>passphrase</c>, or with a separate <c>pwd</c>, <c>pass</c>, or
/// <c>pw</c> word. Recognized value shapes are assignments of quoted literals, a literal passed as the first argument to
/// an assigned call in code, unquoted values in configuration files, XML element content, .NET <c>appSettings</c>-style
/// <c>key</c>/<c>value</c> attribute pairs, quoted key/value argument pairs such as PHP <c>define</c>, C <c>#define</c>
/// directives, and SQL <c>PASSWORD 'value'</c> clauses.
/// </para>
/// <para>
/// Calls to decode and decrypt helpers are left to <see cref="NativeObfuscatedCredentialDetector" />, and calls that
/// look a value up by name, such as <c>GetSetting("...")</c>, are not reported. A key written inside a string literal
/// is not followed by a value when the next quote closes that literal.
/// </para>
/// <para>
/// Other unquoted values in code are expressions and are never reported. Values must pass
/// <see cref="NativeCredentialValueFilter" />, which rejects references, templates, placeholders, protected values, and
/// prose. Short human-chosen passwords are reported; randomness is not required.
/// </para>
/// </remarks>
internal static class NativePasswordLiteralDetector
{
    private const int MaxAttributeGap = 16;
    private const int MaxValueLength = 256;
    private const int MinValueLength = 5;
    private static readonly string[] s_tags = ["structured:assignment", "password-literal"];

    internal static List<NativeDetectorMatch> Find(
        ReadOnlySpan<byte> input,
        string fileName,
        Func<bool>? isCancellationRequested)
    {
        var matches = new List<NativeDetectorMatch>();
        NativeAssignmentSyntax syntax = NativeAssignmentSyntaxClassifier.Classify(fileName);
        int offset = 0;
        while (offset < input.Length)
        {
            byte current = input[offset];
            if (!NativeCredentialSyntax.IsKeyStart(current))
            {
                offset = NativeCredentialSyntax.IsAsciiDigit(current)
                    ? NativeCredentialSyntax.SkipIdentifierContinuation(input, offset)
                    : offset + 1;
                continue;
            }

            if (isCancellationRequested is not null && isCancellationRequested())
            {
                return matches;
            }

            int keyStart = offset;
            int keyEnd = NativeCredentialSyntax.ReadKeyEnd(input, offset);
            offset = keyEnd;
            if (keyEnd - keyStart > NativeCredentialSyntax.MaxKeyLength
                || NativeCredentialSyntax.IsExpansionParameter(input, keyStart)
                || !NativeCredentialSyntax.IsPasswordKey(input[keyStart..keyEnd])
                || !TryReadValue(input, keyStart, keyEnd, syntax, out int valueStart, out int valueEnd)
                || NativeCredentialSyntax.IsKeyEcho(input[keyStart..keyEnd], input[valueStart..valueEnd]))
            {
                continue;
            }

            matches.Add(new NativeDetectorMatch(
                keyStart,
                valueEnd,
                valueStart,
                valueEnd,
                Encoding.UTF8.GetString(input[keyStart..valueEnd]),
                Encoding.UTF8.GetString(input[valueStart..valueEnd]),
                s_tags));
            offset = valueEnd;
        }

        return matches;
    }

    private static bool TryReadValue(
        ReadOnlySpan<byte> input,
        int keyStart,
        int keyEnd,
        NativeAssignmentSyntax syntax,
        out int valueStart,
        out int valueEnd)
    {
        valueStart = 0;
        valueEnd = 0;
        byte before = keyStart > 0 ? input[keyStart - 1] : (byte)0;
        byte after = keyEnd < input.Length ? input[keyEnd] : (byte)0;
        if (before == (byte)'<' && after == (byte)'>')
        {
            return TryReadElementContent(input, keyStart, keyEnd, out valueStart, out valueEnd);
        }

        if (after is (byte)'"' or (byte)'\''
            && TryFindOpeningQuote(input, keyStart, after, out int openingQuote)
            && (TryReadAttributePairValue(input, openingQuote, keyEnd, out valueStart, out valueEnd)
                || TryReadArgumentPairValue(input, openingQuote, keyEnd, out valueStart, out valueEnd)))
        {
            return true;
        }

        if ((syntax == NativeAssignmentSyntax.Sql || NativeCredentialSyntax.LineStartsWith(input, keyStart, "#define"u8))
            && after is (byte)' ' or (byte)'\t'
            && TryReadQuotedValue(input, NativeCredentialSyntax.SkipHorizontalWhitespace(input, keyEnd), out valueStart, out valueEnd))
        {
            return true;
        }

        if (!NativeCredentialSyntax.TryReadAssignmentOperator(input, keyEnd, syntax, out int valueOffset))
        {
            return false;
        }

        if (TryReadQuotedValue(input, valueOffset, out valueStart, out valueEnd))
        {
            return !NativeCredentialSyntax.CrossesEnclosingLiteral(input, valueOffset, valueStart, valueEnd);
        }

        if (syntax == NativeAssignmentSyntax.Code)
        {
            return TryReadCallArgumentValue(input, valueOffset, out valueStart, out valueEnd);
        }

        if (syntax != NativeAssignmentSyntax.Configuration
            || valueOffset >= input.Length
            || input[valueOffset] is (byte)'"' or (byte)'\'' or (byte)'`'
            || !NativeCredentialSyntax.TryReadUnquotedValue(input, valueOffset, MaxValueLength, out valueEnd))
        {
            return false;
        }

        valueStart = valueOffset;
        return NativeCredentialValueFilter.IsCandidate(
            input[valueStart..valueEnd],
            MinValueLength,
            interpolated: false,
            unquoted: true);
    }

    private static bool TryReadCallArgumentValue(
        ReadOnlySpan<byte> input,
        int valueOffset,
        out int valueStart,
        out int valueEnd)
    {
        // A literal passed as the first argument to the assigned call, such as Crypto.ShiftStringOut("..."), is the
        // password in another form. Decode and decrypt helpers belong to the obfuscated-credential detector, and
        // lookups such as GetSetting("...") or getenv("...") receive a name rather than a value.
        valueStart = 0;
        valueEnd = 0;
        int offset = NativeCredentialSyntax.SkipKeyword(input, valueOffset, "new"u8);
        offset = NativeCredentialSyntax.SkipKeyword(input, offset, "await"u8);
        if (!NativeCredentialSyntax.TryReadCallee(input, offset, out int nameStart, out int nameEnd, out int argumentsStart))
        {
            return false;
        }

        ReadOnlySpan<byte> name = input[nameStart..nameEnd];
        if (NativeCredentialSyntax.IsDecodeHelperName(name) || NativeCredentialSyntax.IsLookupName(name))
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, argumentsStart);
        if (!TryReadQuotedValue(input, offset, out valueStart, out valueEnd))
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, valueEnd + 1);
        return offset < input.Length && input[offset] is (byte)',' or (byte)')';
    }

    private static bool TryReadQuotedValue(ReadOnlySpan<byte> input, int offset, out int valueStart, out int valueEnd)
    {
        return NativeCredentialSyntax.TryReadQuotedLiteral(
                input,
                offset,
                MaxValueLength,
                out valueStart,
                out valueEnd,
                out bool interpolated)
            && NativeCredentialSyntax.IsLiteralTerminated(input, valueEnd + 1)
            && NativeCredentialValueFilter.IsCandidate(
                input[valueStart..valueEnd],
                MinValueLength,
                interpolated,
                unquoted: false);
    }

    private static bool TryReadElementContent(
        ReadOnlySpan<byte> input,
        int keyStart,
        int keyEnd,
        out int valueStart,
        out int valueEnd)
    {
        valueStart = 0;
        valueEnd = 0;
        int contentStart = keyEnd + 1;
        int limit = Math.Min(input.Length, contentStart + MaxValueLength + 1);
        int contentEnd = contentStart;
        while (contentEnd < limit && input[contentEnd] is not ((byte)'<' or (byte)'\r' or (byte)'\n'))
        {
            contentEnd++;
        }

        ReadOnlySpan<byte> key = input[keyStart..keyEnd];
        int closingNameStart = contentEnd + 2;
        if (contentEnd >= input.Length
            || input[contentEnd] != (byte)'<'
            || closingNameStart + key.Length >= input.Length
            || input[contentEnd + 1] != (byte)'/'
            || !input.Slice(closingNameStart, key.Length).SequenceEqual(key)
            || input[closingNameStart + key.Length] != (byte)'>')
        {
            return false;
        }

        while (contentStart < contentEnd && input[contentStart] is (byte)' ' or (byte)'\t')
        {
            contentStart++;
        }

        while (contentEnd > contentStart && input[contentEnd - 1] is (byte)' ' or (byte)'\t')
        {
            contentEnd--;
        }

        valueStart = contentStart;
        valueEnd = contentEnd;
        return NativeCredentialValueFilter.IsCandidate(
            input[valueStart..valueEnd],
            MinValueLength,
            interpolated: false,
            unquoted: true);
    }

    private static bool TryFindOpeningQuote(ReadOnlySpan<byte> input, int keyStart, byte quote, out int openingQuote)
    {
        // Quoted keys can carry configuration paths and parameter prefixes, such as "Smtp:Password" or "@Password".
        int limit = Math.Max(0, keyStart - NativeCredentialSyntax.MaxKeyLength);
        for (int i = keyStart - 1; i >= limit; i--)
        {
            byte current = input[i];
            if (current == quote)
            {
                openingQuote = i;
                return true;
            }

            if (!(NativeCredentialSyntax.IsKeyStart(current)
                || NativeCredentialSyntax.IsAsciiDigit(current)
                || current is (byte)'.' or (byte)':' or (byte)'-' or (byte)'@' or (byte)'$'))
            {
                break;
            }
        }

        openingQuote = 0;
        return false;
    }

    private static bool TryReadAttributePairValue(
        ReadOnlySpan<byte> input,
        int openingQuote,
        int closingQuote,
        out int valueStart,
        out int valueEnd)
    {
        // <add key="SmtpPassword" value="..." /> and <setting name="DbPassword" value="..." />.
        valueStart = 0;
        valueEnd = 0;
        int offset = openingQuote - 1;
        while (offset >= 0 && input[offset] is (byte)' ' or (byte)'\t')
        {
            offset--;
        }

        if (offset < 0 || input[offset] != (byte)'=')
        {
            return false;
        }

        offset--;
        while (offset >= 0 && input[offset] is (byte)' ' or (byte)'\t')
        {
            offset--;
        }

        int nameEnd = offset + 1;
        int nameStart = nameEnd;
        while (nameStart > 0 && NativeCredentialSyntax.IsAsciiLetter(input[nameStart - 1]))
        {
            nameStart--;
        }

        ReadOnlySpan<byte> attributeName = input[nameStart..nameEnd];
        if (!NativeCredentialSyntax.EqualsAsciiIgnoreCase(attributeName, "key"u8)
            && !NativeCredentialSyntax.EqualsAsciiIgnoreCase(attributeName, "name"u8))
        {
            return false;
        }

        offset = closingQuote + 1;
        int gapLimit = Math.Min(input.Length, offset + MaxAttributeGap);
        int gapStart = offset;
        while (offset < gapLimit && input[offset] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
        {
            offset++;
        }

        ReadOnlySpan<byte> valueAttribute = "value"u8;
        if (offset == gapStart
            || offset + valueAttribute.Length >= input.Length
            || !NativeCredentialSyntax.EqualsAsciiIgnoreCase(input.Slice(offset, valueAttribute.Length), valueAttribute))
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, offset + valueAttribute.Length);
        if (offset >= input.Length || input[offset] != (byte)'=')
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, offset + 1);
        return offset < input.Length
            && input[offset] is (byte)'"' or (byte)'\''
            && TryReadQuotedValue(input, offset, out valueStart, out valueEnd);
    }

    private static bool TryReadArgumentPairValue(
        ReadOnlySpan<byte> input,
        int openingQuote,
        int closingQuote,
        out int valueStart,
        out int valueEnd)
    {
        // define('DB_PASSWORD', '...'), { "Password", "..." }, and AddWithValue("@Password", "...").
        valueStart = 0;
        valueEnd = 0;
        int offset = openingQuote - 1;
        while (offset >= 0 && input[offset] is (byte)' ' or (byte)'\t')
        {
            offset--;
        }

        if (offset < 0 || input[offset] is not ((byte)'(' or (byte)'{' or (byte)'['))
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, closingQuote + 1);
        if (offset >= input.Length || input[offset] != (byte)',')
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, offset + 1);
        if (!TryReadQuotedValue(input, offset, out valueStart, out valueEnd))
        {
            return false;
        }

        offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, valueEnd + 1);
        return offset < input.Length && input[offset] is (byte)')' or (byte)'}' or (byte)']';
    }
}

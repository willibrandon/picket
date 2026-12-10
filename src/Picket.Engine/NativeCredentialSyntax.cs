namespace Picket.Engine;

/// <summary>
/// Provides bounded byte-level parsing shared by credential assignment detectors.
/// </summary>
/// <remarks>
/// The helpers recognize assignment shapes rather than parsing a programming language. Every lookahead is bounded and
/// no helper allocates, so detectors stay linear in the scanned input.
/// </remarks>
internal static class NativeCredentialSyntax
{
    /// <summary>
    /// The longest assignment key considered by credential detectors.
    /// </summary>
    internal const int MaxKeyLength = 128;

    private const int MaxAccessorListLength = 48;
    private const int MaxKeyTerminatorLength = 4;
    private const int MaxPaddingLength = 64;
    private const int MaxTypeAnnotationLength = 64;

    private static readonly byte[][] s_passwordKeySuffixes =
    [
        "password"u8.ToArray(),
        "passwd"u8.ToArray(),
        "passphrase"u8.ToArray(),
    ];

    private static readonly byte[][] s_passwordKeySegments =
    [
        "pwd"u8.ToArray(),
        "pass"u8.ToArray(),
        "pw"u8.ToArray(),
    ];

    // Words before a password suffix that describe a password rather than hold one, such as InvalidPassword,
    // fake-password, ShowPassword, or EncryptedPassword.
    private static readonly byte[][] s_passwordKeyQualifierExclusions =
    [
        "allow"u8.ToArray(),
        "bad"u8.ToArray(),
        "cipher"u8.ToArray(),
        "digest"u8.ToArray(),
        "disable"u8.ToArray(),
        "dummy"u8.ToArray(),
        "empty"u8.ToArray(),
        "enable"u8.ToArray(),
        "enc"u8.ToArray(),
        "encoded"u8.ToArray(),
        "encrypted"u8.ToArray(),
        "example"u8.ToArray(),
        "expired"u8.ToArray(),
        "fake"u8.ToArray(),
        "forgot"u8.ToArray(),
        "has"u8.ToArray(),
        "hash"u8.ToArray(),
        "hashed"u8.ToArray(),
        "hide"u8.ToArray(),
        "incorrect"u8.ToArray(),
        "invalid"u8.ToArray(),
        "is"u8.ToArray(),
        "mask"u8.ToArray(),
        "masked"u8.ToArray(),
        "missing"u8.ToArray(),
        "mock"u8.ToArray(),
        "placeholder"u8.ToArray(),
        "require"u8.ToArray(),
        "required"u8.ToArray(),
        "salted"u8.ToArray(),
        "sample"u8.ToArray(),
        "show"u8.ToArray(),
        "toggle"u8.ToArray(),
        "use"u8.ToArray(),
        "wrong"u8.ToArray(),
    ];

    private static readonly byte[][] s_credentialKeySuffixes =
    [
        "secret"u8.ToArray(),
        "token"u8.ToArray(),
        "credential"u8.ToArray(),
        "credentials"u8.ToArray(),
        "connectionstring"u8.ToArray(),
        "apikey"u8.ToArray(),
        "accesskey"u8.ToArray(),
        "secretkey"u8.ToArray(),
        "privatekey"u8.ToArray(),
        "signingkey"u8.ToArray(),
        "encryptionkey"u8.ToArray(),
    ];

    /// <summary>
    /// Returns whether a byte can start an assignment key.
    /// </summary>
    /// <param name="value">The byte to test.</param>
    /// <returns><see langword="true" /> for ASCII letters and underscores.</returns>
    internal static bool IsKeyStart(byte value)
    {
        return IsAsciiLetter(value) || value == (byte)'_';
    }

    /// <summary>
    /// Returns the exclusive end of an assignment key or identifier run.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the run.</param>
    /// <returns>The offset after the run.</returns>
    /// <remarks>
    /// Keys can contain dots and hyphens so member access such as <c>client.Password</c> and configuration keys such
    /// as <c>smtp-password</c> are read as one key.
    /// </remarks>
    internal static int ReadKeyEnd(ReadOnlySpan<byte> input, int offset)
    {
        while (offset < input.Length
            && (IsKeyStart(input[offset]) || IsAsciiDigit(input[offset]) || input[offset] is (byte)'-' or (byte)'.'))
        {
            offset++;
        }

        return offset;
    }

    /// <summary>
    /// Returns the exclusive end of a run that starts with a digit and cannot be a key.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the run.</param>
    /// <returns>The offset after the run.</returns>
    internal static int SkipIdentifierContinuation(ReadOnlySpan<byte> input, int offset)
    {
        while (offset < input.Length && (IsKeyStart(input[offset]) || IsAsciiDigit(input[offset])))
        {
            offset++;
        }

        return offset;
    }

    /// <summary>
    /// Returns whether a key names a password.
    /// </summary>
    /// <param name="key">The assignment key.</param>
    /// <returns>
    /// <see langword="true" /> when the key ends with <c>password</c>, <c>passwd</c>, or <c>passphrase</c>, or ends with
    /// a separate <c>pwd</c>, <c>pass</c>, or <c>pw</c> word, and the preceding word does not describe the password,
    /// as in <c>InvalidPassword</c> or <c>ShowPassword</c>.
    /// </returns>
    internal static bool IsPasswordKey(ReadOnlySpan<byte> key)
    {
        foreach (byte[] suffix in s_passwordKeySuffixes)
        {
            int suffixStart = FindNormalizedSuffix(key, suffix);
            if (suffixStart >= 0)
            {
                return !HasExcludedQualifier(key[..suffixStart]);
            }
        }

        foreach (byte[] segment in s_passwordKeySegments)
        {
            if (EndsWithSegment(key, segment))
            {
                return !HasExcludedQualifier(key[..^segment.Length]);
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a key names a password, secret, token, key, or other credential.
    /// </summary>
    /// <param name="key">The assignment key.</param>
    /// <returns><see langword="true" /> when the key names a credential.</returns>
    internal static bool IsCredentialKey(ReadOnlySpan<byte> key)
    {
        if (IsPasswordKey(key))
        {
            return true;
        }

        foreach (byte[] suffix in s_credentialKeySuffixes)
        {
            if (FindNormalizedSuffix(key, suffix) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a value repeats its key, ignoring case and separators.
    /// </summary>
    /// <param name="key">The assignment key.</param>
    /// <param name="value">The assigned value.</param>
    /// <returns><see langword="true" /> for self-describing values such as <c>NtlmPassword = "ntlm_password"</c>.</returns>
    internal static bool IsKeyEcho(ReadOnlySpan<byte> key, ReadOnlySpan<byte> value)
    {
        int separator = key.LastIndexOf((byte)'.');
        ReadOnlySpan<byte> name = key[(separator + 1)..];
        int nameIndex = 0;
        int valueIndex = 0;
        while (true)
        {
            while (nameIndex < name.Length && name[nameIndex] is (byte)'_' or (byte)'-')
            {
                nameIndex++;
            }

            while (valueIndex < value.Length && value[valueIndex] is (byte)'_' or (byte)'-' or (byte)' ')
            {
                valueIndex++;
            }

            if (nameIndex == name.Length || valueIndex == value.Length)
            {
                return nameIndex == name.Length && valueIndex == value.Length;
            }

            if (ToLowerAscii(name[nameIndex]) != ToLowerAscii(value[valueIndex]))
            {
                return false;
            }

            nameIndex++;
            valueIndex++;
        }
    }

    /// <summary>
    /// Returns whether a key is the parameter name of a <c>${name}</c> or <c>${name:-default}</c> expansion.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="keyStart">The first byte of the key.</param>
    /// <returns><see langword="true" /> when the key follows <c>${</c>.</returns>
    internal static bool IsExpansionParameter(ReadOnlySpan<byte> input, int keyStart)
    {
        return keyStart >= 2 && input[keyStart - 1] == (byte)'{' && input[keyStart - 2] == (byte)'$';
    }

    /// <summary>
    /// Reads the assignment operator after a key and returns where its value starts.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="keyEnd">The exclusive end of the key.</param>
    /// <param name="syntax">The source file's assignment syntax.</param>
    /// <param name="valueOffset">The first byte of the assigned value.</param>
    /// <returns><see langword="true" /> when an assignment operator follows the key.</returns>
    /// <remarks>
    /// Accepted operators are <c>=</c>, <c>:</c>, <c>:=</c>, and <c>=&gt;</c>. Comparisons are rejected. In code,
    /// C# auto-property accessors and type annotations such as <c>password: str =</c>, <c>As String =</c>, and Go's
    /// <c>password string =</c> are skipped.
    /// </remarks>
    internal static bool TryReadAssignmentOperator(
        ReadOnlySpan<byte> input,
        int keyEnd,
        NativeAssignmentSyntax syntax,
        out int valueOffset)
    {
        valueOffset = 0;
        int offset = keyEnd;
        int terminatorLimit = Math.Min(input.Length, keyEnd + MaxKeyTerminatorLength);
        while (offset < terminatorLimit && input[offset] is (byte)'"' or (byte)'\'' or (byte)'`' or (byte)']')
        {
            offset++;
        }

        offset = SkipHorizontalWhitespace(input, offset);
        if (offset >= input.Length)
        {
            return false;
        }

        bool code = syntax == NativeAssignmentSyntax.Code;
        if (code && input[offset] == (byte)'{')
        {
            if (!TrySkipAccessorList(input, offset, out offset))
            {
                return false;
            }

            offset = SkipHorizontalWhitespace(input, offset);
            if (offset >= input.Length)
            {
                return false;
            }
        }

        byte current = input[offset];
        byte next = offset + 1 < input.Length ? input[offset + 1] : (byte)0;
        if (current == (byte)'=')
        {
            if (next is (byte)'=' or (byte)'~')
            {
                return false;
            }

            offset += next == (byte)'>' ? 2 : 1;
        }
        else if (current == (byte)':')
        {
            if (next == (byte)':')
            {
                return false;
            }

            if (next == (byte)'=')
            {
                offset += 2;
            }
            else if (code && TrySkipTypeAnnotation(input, offset + 1, out int annotatedValueOffset))
            {
                valueOffset = annotatedValueOffset;
                return true;
            }
            else
            {
                offset++;
            }
        }
        else if (code && IsAsciiLetter(current))
        {
            return TrySkipWordTypeAnnotation(input, offset, out valueOffset);
        }
        else
        {
            return false;
        }

        valueOffset = SkipHorizontalWhitespace(input, offset);
        return true;
    }

    /// <summary>
    /// Reads a single-line quoted string literal.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the literal, including any string prefix.</param>
    /// <param name="maxLength">The longest accepted literal content.</param>
    /// <param name="valueStart">The first byte of the literal content.</param>
    /// <param name="valueEnd">The exclusive end of the literal content.</param>
    /// <param name="interpolated">A value indicating whether the literal uses an interpolation prefix.</param>
    /// <returns><see langword="true" /> when a closed literal was read.</returns>
    /// <remarks>
    /// String prefixes such as C# <c>@</c> and <c>$</c>, Python <c>r</c>, <c>b</c>, <c>u</c>, and <c>f</c>, and SQL
    /// <c>N</c> are accepted. Triple-quoted literals, doubled-quote escapes, and adjacent literals are rejected because
    /// their content cannot be bounded on one line.
    /// </remarks>
    internal static bool TryReadQuotedLiteral(
        ReadOnlySpan<byte> input,
        int offset,
        int maxLength,
        out int valueStart,
        out int valueEnd,
        out bool interpolated)
    {
        valueStart = 0;
        valueEnd = 0;
        interpolated = false;
        int quoteOffset = offset;
        for (int prefixLength = 0;
            prefixLength < 2 && quoteOffset < input.Length && IsStringPrefix(input[quoteOffset]);
            prefixLength++)
        {
            interpolated |= input[quoteOffset] is (byte)'$' or (byte)'f' or (byte)'F';
            quoteOffset++;
        }

        if (quoteOffset >= input.Length || input[quoteOffset] is not ((byte)'"' or (byte)'\'' or (byte)'`'))
        {
            return false;
        }

        byte quote = input[quoteOffset];
        if (quoteOffset + 2 < input.Length && input[quoteOffset + 1] == quote && input[quoteOffset + 2] == quote)
        {
            return false;
        }

        int contentStart = quoteOffset + 1;
        int limit = Math.Min(input.Length, contentStart + maxLength + 1);
        for (int i = contentStart; i < limit; i++)
        {
            byte value = input[i];
            if (value is (byte)'\r' or (byte)'\n')
            {
                return false;
            }

            if (value == quote && !IsEscaped(input, contentStart, i))
            {
                if (i + 1 < input.Length && input[i + 1] == quote)
                {
                    return false;
                }

                valueStart = contentStart;
                valueEnd = i;
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a quoted literal ends the assigned expression.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The offset after the closing quote.</param>
    /// <returns>
    /// <see langword="false" /> when the literal is an operand of concatenation, formatting, comparison, indexing, or a
    /// conditional expression.
    /// </returns>
    internal static bool IsLiteralTerminated(ReadOnlySpan<byte> input, int offset)
    {
        offset = SkipHorizontalWhitespace(input, offset);
        return offset >= input.Length
            || input[offset] is not ((byte)'+' or (byte)'%' or (byte)'*' or (byte)'|' or (byte)'&' or (byte)'?'
                or (byte)'[' or (byte)'=' or (byte)'^' or (byte)'~' or (byte)'"' or (byte)'\'' or (byte)'`');
    }

    /// <summary>
    /// Reads an unquoted configuration value that runs to whitespace, a delimiter, or an escaped line break.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the value.</param>
    /// <param name="maxLength">The longest accepted value.</param>
    /// <param name="valueEnd">The exclusive end of the value.</param>
    /// <returns>
    /// <see langword="true" /> when a value was read and only a delimiter, comment, or line end follows it.
    /// </returns>
    internal static bool TryReadUnquotedValue(ReadOnlySpan<byte> input, int offset, int maxLength, out int valueEnd)
    {
        int limit = Math.Min(input.Length, offset + maxLength + 1);
        int end = offset;
        while (end < limit && !IsUnquotedTerminator(input[end]) && !IsEscapedLineBreak(input, end))
        {
            end++;
        }

        valueEnd = end;
        if (end == offset || end - offset > maxLength)
        {
            return false;
        }

        int rest = SkipHorizontalWhitespace(input, end);
        if (rest >= input.Length)
        {
            return true;
        }

        byte next = input[rest];
        return next is (byte)'\r' or (byte)'\n' or (byte)';' or (byte)'"' or (byte)'\'' or (byte)'<' or (byte)'#'
            || next == (byte)'/' && rest + 1 < input.Length && input[rest + 1] == (byte)'/'
            || IsEscapedLineBreak(input, rest);
    }

    /// <summary>
    /// Skips spaces and tabs.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte to inspect.</param>
    /// <returns>The first offset that is not horizontal whitespace, bounded by the padding limit.</returns>
    internal static int SkipHorizontalWhitespace(ReadOnlySpan<byte> input, int offset)
    {
        int limit = Math.Min(input.Length, offset + MaxPaddingLength);
        while (offset < limit && input[offset] is (byte)' ' or (byte)'\t')
        {
            offset++;
        }

        return offset;
    }

    /// <summary>
    /// Returns whether the line containing an offset starts with the given directive before the offset.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">An offset inside the line.</param>
    /// <param name="directive">The lowercase directive, such as <c>#define</c>.</param>
    /// <returns><see langword="true" /> when only whitespace precedes the directive on the line.</returns>
    internal static bool LineStartsWith(ReadOnlySpan<byte> input, int offset, ReadOnlySpan<byte> directive)
    {
        int lineStart = offset;
        int limit = Math.Max(0, offset - MaxKeyLength);
        while (lineStart > limit && input[lineStart - 1] is not ((byte)'\r' or (byte)'\n'))
        {
            lineStart--;
        }

        while (lineStart < offset && input[lineStart] is (byte)' ' or (byte)'\t')
        {
            lineStart++;
        }

        return offset - lineStart >= directive.Length
            && EqualsAsciiIgnoreCase(input.Slice(lineStart, directive.Length), directive);
    }

    /// <summary>
    /// Compares ASCII text without regard to case.
    /// </summary>
    /// <param name="left">The input text.</param>
    /// <param name="lowercase">The lowercase text to compare with.</param>
    /// <returns><see langword="true" /> when the values are equal ignoring ASCII case.</returns>
    internal static bool EqualsAsciiIgnoreCase(ReadOnlySpan<byte> left, ReadOnlySpan<byte> lowercase)
    {
        if (left.Length != lowercase.Length)
        {
            return false;
        }

        for (int i = 0; i < left.Length; i++)
        {
            if (ToLowerAscii(left[i]) != lowercase[i])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Converts an ASCII uppercase letter to lowercase.
    /// </summary>
    /// <param name="value">The byte to convert.</param>
    /// <returns>The lowercase byte, or the original byte when it is not an uppercase letter.</returns>
    internal static byte ToLowerAscii(byte value)
    {
        return IsAsciiUpper(value) ? (byte)(value + ((byte)'a' - (byte)'A')) : value;
    }

    /// <summary>
    /// Returns whether a byte is an ASCII letter.
    /// </summary>
    /// <param name="value">The byte to test.</param>
    /// <returns><see langword="true" /> for <c>A-Z</c> and <c>a-z</c>.</returns>
    internal static bool IsAsciiLetter(byte value)
    {
        return IsAsciiUpper(value) || IsAsciiLower(value);
    }

    /// <summary>
    /// Returns whether a byte is an ASCII uppercase letter.
    /// </summary>
    /// <param name="value">The byte to test.</param>
    /// <returns><see langword="true" /> for <c>A-Z</c>.</returns>
    internal static bool IsAsciiUpper(byte value)
    {
        return value is >= (byte)'A' and <= (byte)'Z';
    }

    /// <summary>
    /// Returns whether a byte is an ASCII lowercase letter.
    /// </summary>
    /// <param name="value">The byte to test.</param>
    /// <returns><see langword="true" /> for <c>a-z</c>.</returns>
    internal static bool IsAsciiLower(byte value)
    {
        return value is >= (byte)'a' and <= (byte)'z';
    }

    /// <summary>
    /// Returns whether a byte is an ASCII digit.
    /// </summary>
    /// <param name="value">The byte to test.</param>
    /// <returns><see langword="true" /> for <c>0-9</c>.</returns>
    internal static bool IsAsciiDigit(byte value)
    {
        return value is >= (byte)'0' and <= (byte)'9';
    }

    private static int FindNormalizedSuffix(ReadOnlySpan<byte> key, ReadOnlySpan<byte> suffix)
    {
        int keyIndex = key.Length - 1;
        for (int suffixIndex = suffix.Length - 1; suffixIndex >= 0; suffixIndex--)
        {
            while (keyIndex >= 0 && key[keyIndex] is (byte)'_' or (byte)'-')
            {
                keyIndex--;
            }

            if (keyIndex < 0 || ToLowerAscii(key[keyIndex]) != suffix[suffixIndex])
            {
                return -1;
            }

            keyIndex--;
        }

        return keyIndex + 1;
    }

    private static bool HasExcludedQualifier(ReadOnlySpan<byte> prefix)
    {
        int end = prefix.Length;
        while (end > 0 && prefix[end - 1] is (byte)'_' or (byte)'-' or (byte)'.')
        {
            end--;
        }

        int start = end;
        if (start > 0 && IsAsciiUpper(prefix[start - 1]))
        {
            while (start > 0 && IsAsciiUpper(prefix[start - 1]))
            {
                start--;
            }
        }
        else
        {
            while (start > 0 && IsAsciiLower(prefix[start - 1]))
            {
                start--;
            }

            if (start > 0 && IsAsciiUpper(prefix[start - 1]))
            {
                start--;
            }
        }

        ReadOnlySpan<byte> qualifier = prefix[start..end];
        foreach (byte[] exclusion in s_passwordKeyQualifierExclusions)
        {
            if (EqualsAsciiIgnoreCase(qualifier, exclusion))
            {
                return true;
            }
        }

        return false;
    }

    private static bool EndsWithSegment(ReadOnlySpan<byte> key, ReadOnlySpan<byte> segment)
    {
        if (key.Length < segment.Length || !EqualsAsciiIgnoreCase(key[^segment.Length..], segment))
        {
            return false;
        }

        if (key.Length == segment.Length)
        {
            return true;
        }

        byte previous = key[^(segment.Length + 1)];
        return previous is (byte)'_' or (byte)'-' or (byte)'.'
            || IsAsciiUpper(key[^segment.Length]) && (IsAsciiLower(previous) || IsAsciiDigit(previous));
    }

    private static bool TrySkipAccessorList(ReadOnlySpan<byte> input, int offset, out int afterAccessorList)
    {
        afterAccessorList = 0;
        int limit = Math.Min(input.Length, offset + MaxAccessorListLength);
        for (int i = offset + 1; i < limit; i++)
        {
            byte value = input[i];
            if (value == (byte)'}')
            {
                ReadOnlySpan<byte> accessors = input[(offset + 1)..i];
                afterAccessorList = i + 1;
                return accessors.IndexOf("get"u8) >= 0
                    || accessors.IndexOf("set"u8) >= 0
                    || accessors.IndexOf("init"u8) >= 0;
            }

            if (!(IsAsciiLetter(value) || value is (byte)';' or (byte)' ' or (byte)'\t'))
            {
                return false;
            }
        }

        return false;
    }

    private static bool TrySkipTypeAnnotation(ReadOnlySpan<byte> input, int offset, out int valueOffset)
    {
        valueOffset = 0;
        offset = SkipHorizontalWhitespace(input, offset);
        int limit = Math.Min(input.Length, offset + MaxTypeAnnotationLength);
        bool hasLetter = false;
        int typeStart = offset;
        while (offset < limit && IsTypeCharacter(input[offset]))
        {
            hasLetter |= IsAsciiLetter(input[offset]);
            offset++;
        }

        if (!hasLetter
            || offset == typeStart
            || offset >= input.Length
            || input[offset] != (byte)'='
            || offset + 1 < input.Length && input[offset + 1] is (byte)'=' or (byte)'>' or (byte)'~')
        {
            return false;
        }

        valueOffset = SkipHorizontalWhitespace(input, offset + 1);
        return true;
    }

    private static bool TrySkipWordTypeAnnotation(ReadOnlySpan<byte> input, int offset, out int valueOffset)
    {
        // VB "As Type =" or a single Go type token, as in "password string =".
        valueOffset = 0;
        int wordEnd = ReadTypeToken(input, offset);
        if (wordEnd - offset == 2
            && EqualsAsciiIgnoreCase(input[offset..wordEnd], "as"u8)
            && wordEnd < input.Length
            && input[wordEnd] is (byte)' ' or (byte)'\t')
        {
            int typeStart = SkipHorizontalWhitespace(input, wordEnd);
            wordEnd = ReadTypeToken(input, typeStart);
            if (wordEnd == typeStart)
            {
                return false;
            }
        }

        offset = SkipHorizontalWhitespace(input, wordEnd);
        if (offset >= input.Length
            || input[offset] != (byte)'='
            || offset + 1 < input.Length && input[offset + 1] is (byte)'=' or (byte)'>' or (byte)'~')
        {
            return false;
        }

        valueOffset = SkipHorizontalWhitespace(input, offset + 1);
        return true;
    }

    private static int ReadTypeToken(ReadOnlySpan<byte> input, int offset)
    {
        int limit = Math.Min(input.Length, offset + MaxTypeAnnotationLength);
        while (offset < limit
            && (IsKeyStart(input[offset])
                || IsAsciiDigit(input[offset])
                || input[offset] is (byte)'.' or (byte)'[' or (byte)']' or (byte)'*' or (byte)'?'))
        {
            offset++;
        }

        return offset;
    }

    private static bool IsTypeCharacter(byte value)
    {
        return IsKeyStart(value)
            || IsAsciiDigit(value)
            || value is (byte)'.' or (byte)'<' or (byte)'>' or (byte)'[' or (byte)']' or (byte)'?' or (byte)'&'
                or (byte)'*' or (byte)',' or (byte)'|' or (byte)' ' or (byte)'\t';
    }

    private static bool IsStringPrefix(byte value)
    {
        return value is (byte)'@' or (byte)'$' or (byte)'r' or (byte)'R' or (byte)'b' or (byte)'B'
            or (byte)'u' or (byte)'U' or (byte)'f' or (byte)'F' or (byte)'N';
    }

    private static bool IsUnquotedTerminator(byte value)
    {
        return value is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or (byte)';' or (byte)'"' or (byte)'\''
            or (byte)'`' or (byte)'<';
    }

    private static bool IsEscapedLineBreak(ReadOnlySpan<byte> input, int offset)
    {
        // Configuration embedded in string literals ends lines with "\n" escapes.
        return input[offset] == (byte)'\\' && offset + 1 < input.Length && input[offset + 1] is (byte)'n' or (byte)'r';
    }

    private static bool IsEscaped(ReadOnlySpan<byte> input, int start, int offset)
    {
        int slashCount = 0;
        for (int i = offset - 1; i >= start && input[i] == (byte)'\\'; i--)
        {
            slashCount++;
        }

        return (slashCount & 1) != 0;
    }
}

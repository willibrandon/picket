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
    private const int MaxCalleeLength = 128;
    private const int MaxGenericArgumentLength = 32;
    private const int MaxKeyTerminatorLength = 4;
    private const int MaxLineLookbehind = 1024;
    private const int MaxPaddingLength = 64;
    private const int MaxTypeAnnotationLength = 64;

    private static readonly byte[][] s_decodeHelperNames =
    [
        "decode"u8.ToArray(),
        "decrypt"u8.ToArray(),
        "deobfuscate"u8.ToArray(),
        "unobfuscate"u8.ToArray(),
        "unprotect"u8.ToArray(),
        "unscramble"u8.ToArray(),
        "descramble"u8.ToArray(),
        "frombase64"u8.ToArray(),
        "atob"u8.ToArray(),
        "unhex"u8.ToArray(),
    ];

    // Calls that convert a literal between strings and bytes without changing what it holds, such as
    // Encoding.UTF8.GetBytes("...") inside a decrypt call.
    private static readonly byte[][] s_conversionNames =
    [
        "bytearray"u8.ToArray(),
        "bytes"u8.ToArray(),
        "encode"u8.ToArray(),
        "from"u8.ToArray(),
        "getbytes"u8.ToArray(),
        "getstring"u8.ToArray(),
        "str"u8.ToArray(),
        "string"u8.ToArray(),
        "toarray"u8.ToArray(),
        "tobytes"u8.ToArray(),
        "tochararray"u8.ToArray(),
    ];

    // Calls whose literal argument names where a value comes from, such as GetSetting("..."), getenv("..."),
    // ReadAllText("..."), Prompt("..."), or a localization lookup such as T("...").
    private static readonly byte[][] s_lookupNamePrefixes =
    [
        "ask"u8.ToArray(),
        "fetch"u8.ToArray(),
        "find"u8.ToArray(),
        "get"u8.ToArray(),
        "input"u8.ToArray(),
        "load"u8.ToArray(),
        "lookup"u8.ToArray(),
        "prompt"u8.ToArray(),
        "query"u8.ToArray(),
        "read"u8.ToArray(),
        "request"u8.ToArray(),
        "require"u8.ToArray(),
        "resolve"u8.ToArray(),
        "retrieve"u8.ToArray(),
    ];

    private static readonly byte[][] s_lookupNames =
    [
        "_"u8.ToArray(),
        "env"u8.ToArray(),
        "environ"u8.ToArray(),
        "gettext"u8.ToArray(),
        "i18n"u8.ToArray(),
        "l"u8.ToArray(),
        "localize"u8.ToArray(),
        "nameof"u8.ToArray(),
        "t"u8.ToArray(),
        "tr"u8.ToArray(),
        "translate"u8.ToArray(),
    ];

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
        if (!TryFindOpeningQuote(input, offset, out int quoteOffset, out interpolated))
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
    /// Finds the opening quote of a string literal, after a string prefix such as C# <c>@</c> or <c>$</c>, Python
    /// <c>r</c>, <c>b</c>, or <c>f</c>, or SQL <c>N</c>.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the literal, including any string prefix.</param>
    /// <param name="quoteOffset">The opening quote.</param>
    /// <param name="interpolated">A value indicating whether the prefix makes the literal interpolated.</param>
    /// <returns><see langword="true" /> when a quote, a backtick, or up to two prefix characters and a quote start at
    /// <paramref name="offset" />.</returns>
    internal static bool TryFindOpeningQuote(ReadOnlySpan<byte> input, int offset, out int quoteOffset, out bool interpolated)
    {
        interpolated = false;
        quoteOffset = offset;
        for (int prefixLength = 0;
            prefixLength < 2 && quoteOffset < input.Length && IsStringPrefix(input[quoteOffset]);
            prefixLength++)
        {
            interpolated |= input[quoteOffset] is (byte)'$' or (byte)'f' or (byte)'F';
            quoteOffset++;
        }

        return quoteOffset < input.Length && input[quoteOffset] is (byte)'"' or (byte)'\'' or (byte)'`';
    }

    /// <summary>
    /// Reads an unquoted configuration value that runs to whitespace, a delimiter, an escaped line break, or a comma
    /// that starts another <c>key=</c> pair.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the value.</param>
    /// <param name="maxLength">The longest accepted value.</param>
    /// <param name="valueEnd">The exclusive end of the value.</param>
    /// <returns>
    /// <see langword="true" /> when a value was read and only a delimiter, comment, another <c>key=</c> pair, the end
    /// of a flow collection, or line end follows it.
    /// </returns>
    /// <remarks>See <see cref="ReadUnquotedValueEnd" /> for where the value ends.</remarks>
    internal static bool TryReadUnquotedValue(ReadOnlySpan<byte> input, int offset, int maxLength, out int valueEnd)
    {
        int end = ReadUnquotedValueEnd(input, offset, maxLength);
        valueEnd = end;
        if (end == offset || end - offset > maxLength)
        {
            return false;
        }

        if (end < input.Length && input[end] is (byte)',' or (byte)']' or (byte)'}')
        {
            return true;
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
    /// Finds where an unquoted configuration value ends.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the value.</param>
    /// <param name="maxLength">The longest value to read; the returned end is at most one byte past it.</param>
    /// <returns>The exclusive end of the value.</returns>
    /// <remarks>
    /// <para>
    /// The value ends at whitespace, a semicolon, a quote, a backtick, <c>&lt;</c>, or an escaped <c>\n</c> or
    /// <c>\r</c>. A comma ends it only when another <c>key=</c> pair follows, as in <c>db=0,password=...,host=...</c>,
    /// so a comma or a bracket inside a <c>.env</c> or <c>.ini</c> value is part of the value.
    /// </para>
    /// <para>
    /// Inside a YAML-style flow collection, where a <c>{</c> or <c>[</c> earlier on the line outside quotes is still
    /// open, as in <c>{user: app, password: ...}</c>, any comma or closing bracket ends the value, as YAML's flow
    /// indicators do.
    /// </para>
    /// <para>
    /// Every credential detector that reads unquoted configuration values uses this, so two rules that read the same
    /// assignment report the same secret and the duplicate check keeps one of them.
    /// </para>
    /// </remarks>
    internal static int ReadUnquotedValueEnd(ReadOnlySpan<byte> input, int offset, int maxLength)
    {
        bool inFlowCollection = IsInFlowCollection(input, offset);
        int limit = Math.Min(input.Length, offset + maxLength + 1);
        int end = offset;
        while (end < limit
            && !IsUnquotedTerminator(input[end])
            && !IsEscapedLineBreak(input, end)
            && !(inFlowCollection
                ? input[end] is (byte)',' or (byte)']' or (byte)'}'
                : StartsKeyValuePair(input, end)))
        {
            end++;
        }

        return end;
    }

    private static bool IsInFlowCollection(ReadOnlySpan<byte> input, int offset)
    {
        int lineStart = offset;
        int limit = Math.Max(0, offset - MaxLineLookbehind);
        while (lineStart > limit && input[lineStart - 1] is not ((byte)'\r' or (byte)'\n'))
        {
            lineStart--;
        }

        if (lineStart > 0 && input[lineStart - 1] is not ((byte)'\r' or (byte)'\n'))
        {
            return false;
        }

        int depth = 0;
        byte quote = 0;
        for (int i = lineStart; i < offset; i++)
        {
            byte current = input[i];
            if (quote != 0)
            {
                if (current == (byte)'\\')
                {
                    i++;
                }
                else if (current == quote)
                {
                    quote = 0;
                }
            }
            else if (current is (byte)'"' or (byte)'\'')
            {
                quote = current;
            }
            else if (current is (byte)'{' or (byte)'[')
            {
                depth++;
            }
            else if (current is (byte)'}' or (byte)']' && depth > 0)
            {
                depth--;
            }
        }

        // Flow indicators inside a quoted scalar are text, so a value inside quotes is not in a flow collection.
        return quote == 0 && depth > 0;
    }

    private static bool StartsKeyValuePair(ReadOnlySpan<byte> input, int offset)
    {
        // A comma followed by another key and '=' separates pairs in a list such as db=0,password=...,host=...
        if (input[offset] != (byte)',')
        {
            return false;
        }

        int keyStart = SkipHorizontalWhitespace(input, offset + 1);
        int keyEnd = keyStart;
        while (keyEnd < input.Length
            && keyEnd - keyStart <= MaxKeyLength
            && (IsAsciiLetter(input[keyEnd])
                || IsAsciiDigit(input[keyEnd])
                || input[keyEnd] is (byte)'_' or (byte)'.' or (byte)'-'))
        {
            keyEnd++;
        }

        int operatorOffset = SkipHorizontalWhitespace(input, keyEnd);
        return keyEnd > keyStart
            && IsAsciiLetter(input[keyStart])
            && operatorOffset < input.Length
            && input[operatorOffset] == (byte)'=';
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
    /// Skips a keyword, such as <c>new</c> or <c>await</c>, and the whitespace after it.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte to inspect.</param>
    /// <param name="keyword">The lowercase keyword.</param>
    /// <returns>The offset after the keyword and its whitespace, or <paramref name="offset" /> when it is absent.</returns>
    internal static int SkipKeyword(ReadOnlySpan<byte> input, int offset, ReadOnlySpan<byte> keyword)
    {
        int end = offset + keyword.Length;
        return end < input.Length
            && input.Slice(offset, keyword.Length).SequenceEqual(keyword)
            && input[end] is (byte)' ' or (byte)'\t'
                ? SkipHorizontalWhitespace(input, end)
                : offset;
    }

    /// <summary>
    /// Reads a called method name, such as <c>Obfuscator.Decode(</c> or <c>Base64.getDecoder().decode(</c>.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The first byte of the callee.</param>
    /// <param name="nameStart">The first byte of the invoked method name, excluding its receiver.</param>
    /// <param name="nameEnd">The exclusive end of the invoked method name.</param>
    /// <param name="argumentsStart">The offset after the opening parenthesis.</param>
    /// <returns><see langword="true" /> when a member-access chain ending in a call was read.</returns>
    /// <remarks>
    /// Receivers can use <c>.</c> and <c>::</c>, generic arguments such as <c>Get&lt;string&gt;</c>, and empty calls
    /// inside the chain.
    /// </remarks>
    internal static bool TryReadCallee(
        ReadOnlySpan<byte> input,
        int offset,
        out int nameStart,
        out int nameEnd,
        out int argumentsStart)
    {
        nameStart = 0;
        nameEnd = 0;
        argumentsStart = 0;
        int limit = Math.Min(input.Length, offset + MaxCalleeLength);
        while (offset < limit && IsKeyStart(input[offset]))
        {
            int segmentStart = offset;
            while (offset < limit && (IsKeyStart(input[offset]) || IsAsciiDigit(input[offset])))
            {
                offset++;
            }

            int segmentEnd = offset;
            if (offset < limit && input[offset] == (byte)'<')
            {
                int genericEnd = input.Slice(offset, Math.Min(MaxGenericArgumentLength, limit - offset)).IndexOf((byte)'>');
                if (genericEnd < 0)
                {
                    return false;
                }

                offset += genericEnd + 1;
            }

            if (offset >= limit)
            {
                return false;
            }

            if (input[offset] == (byte)'(')
            {
                // Empty calls inside a member chain, such as Base64.getDecoder().decode(...).
                if (offset + 2 < input.Length && input[offset + 1] == (byte)')' && input[offset + 2] == (byte)'.')
                {
                    offset += 3;
                    continue;
                }

                nameStart = segmentStart;
                nameEnd = segmentEnd;
                argumentsStart = offset + 1;
                return true;
            }

            if (input[offset] == (byte)'.')
            {
                offset++;
            }
            else if (input[offset] == (byte)':' && offset + 1 < input.Length && input[offset + 1] == (byte)':')
            {
                offset += 2;
            }
            else
            {
                return false;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a method name decodes, decrypts, or deobfuscates its argument.
    /// </summary>
    /// <param name="name">The invoked method name.</param>
    /// <returns>
    /// <see langword="true" /> when the name contains <c>decode</c>, <c>decrypt</c>, <c>deobfuscate</c>,
    /// <c>unobfuscate</c>, <c>unprotect</c>, <c>unscramble</c>, <c>descramble</c>, <c>frombase64</c>, <c>atob</c>, or
    /// <c>unhex</c>.
    /// </returns>
    internal static bool IsDecodeHelperName(ReadOnlySpan<byte> name)
    {
        foreach (byte[] helperName in s_decodeHelperNames)
        {
            if (ContainsAsciiIgnoreCase(name, helperName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a method name converts its argument between strings and bytes.
    /// </summary>
    /// <param name="name">The invoked method name.</param>
    /// <returns><see langword="true" /> for conversions such as <c>GetBytes</c>, <c>Buffer.from</c>, or <c>bytes</c>.</returns>
    internal static bool IsConversionName(ReadOnlySpan<byte> name)
    {
        foreach (byte[] conversionName in s_conversionNames)
        {
            if (EqualsAsciiIgnoreCase(name, conversionName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns whether a method name looks a value up by the name passed to it.
    /// </summary>
    /// <param name="name">The invoked method name.</param>
    /// <returns>
    /// <see langword="true" /> for configuration, environment, file, prompt, and localization lookups such as
    /// <c>GetSetting</c>, <c>getenv</c>, <c>ReadAllText</c>, <c>Prompt</c>, or <c>T</c>.
    /// </returns>
    internal static bool IsLookupName(ReadOnlySpan<byte> name)
    {
        foreach (byte[] lookupName in s_lookupNames)
        {
            if (EqualsAsciiIgnoreCase(name, lookupName))
            {
                return true;
            }
        }

        foreach (byte[] prefix in s_lookupNamePrefixes)
        {
            if (name.Length >= prefix.Length && EqualsAsciiIgnoreCase(name[..prefix.Length], prefix))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns the quote of a string literal that is still open at an offset.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="offset">The offset to inspect.</param>
    /// <returns>
    /// The opening quote byte, or <c>0</c> when no literal is open or the line start lies beyond the lookbehind bound.
    /// </returns>
    /// <remarks>
    /// Literal state is read from the start of the line. Backslash escapes are skipped, and doubled quotes close and
    /// reopen a literal, which leaves the state unchanged. This lets detectors recognize a key written inside a
    /// literal, such as <c>"Password=" &amp; value</c> or <c>print("Password:", value)</c>, where the next quote
    /// closes that literal instead of opening a value.
    /// </remarks>
    internal static byte GetEnclosingQuote(ReadOnlySpan<byte> input, int offset)
    {
        int lineStart = offset;
        int limit = Math.Max(0, offset - MaxLineLookbehind);
        while (lineStart > limit && input[lineStart - 1] is not ((byte)'\r' or (byte)'\n'))
        {
            lineStart--;
        }

        if (lineStart > 0 && input[lineStart - 1] is not ((byte)'\r' or (byte)'\n'))
        {
            return 0;
        }

        byte quote = 0;
        for (int i = lineStart; i < offset; i++)
        {
            byte current = input[i];
            if (quote == 0)
            {
                if (current is (byte)'"' or (byte)'\'' or (byte)'`')
                {
                    quote = current;
                }
            }
            else if (current == (byte)'\\')
            {
                i++;
            }
            else if (current == quote)
            {
                quote = 0;
            }
        }

        return quote;
    }

    /// <summary>
    /// Returns whether a value read after an assignment operator crosses the string literal that encloses the key.
    /// </summary>
    /// <param name="input">The scanned input.</param>
    /// <param name="valueOffset">The offset after the assignment operator and before any value quote.</param>
    /// <param name="valueStart">The value start, after its opening quote when it is quoted.</param>
    /// <param name="valueEnd">The exclusive value end.</param>
    /// <returns>
    /// <see langword="true" /> when the value opens with the enclosing quote or contains it, so it is code between
    /// two literals rather than a value.
    /// </returns>
    /// <remarks>
    /// A key written inside a literal, as in <c>"Password=" &amp; txtPwd.Text</c> or
    /// <c>print("Password:", user["pw"])</c>, is followed by the quote that closes that literal, not by a value. A
    /// nested value in the other quote style, as in <c>"...;Password='Xk9#mQ2p';"</c>, stays inside the enclosing
    /// literal; one that contains its quote, as in <c>"...;Password='" + pwd + "';"</c>, spans code between two
    /// literals.
    /// </remarks>
    internal static bool CrossesEnclosingLiteral(ReadOnlySpan<byte> input, int valueOffset, int valueStart, int valueEnd)
    {
        byte enclosingQuote = GetEnclosingQuote(input, valueOffset);
        return enclosingQuote != 0
            && ((valueStart > 0 && input[valueStart - 1] == enclosingQuote)
                || input[valueStart..valueEnd].IndexOf(enclosingQuote) >= 0);
    }

    /// <summary>
    /// Returns whether a value starts with an identifier followed by a member access.
    /// </summary>
    /// <param name="value">The unquoted value.</param>
    /// <returns>
    /// <see langword="true" /> when an identifier is followed by <c>.</c>, <c>?.</c>, <c>!.</c>, <c>-&gt;</c>, or
    /// <c>::</c> and another identifier, as in <c>chkSameUID_PWD.Checked</c> or <c>user?.Password</c>.
    /// </returns>
    /// <remarks>
    /// An identifier segment starts with a letter or underscore, so a dot followed by a digit, as in <c>Xk9.4mQ2p</c>,
    /// is not member access.
    /// </remarks>
    internal static bool StartsWithMemberAccess(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty || !IsKeyStart(value[0]))
        {
            return false;
        }

        ReadOnlySpan<byte> remainder = value[SkipIdentifierContinuation(value, 1)..];
        int operatorLength;
        if (remainder.StartsWith("."u8))
        {
            operatorLength = 1;
        }
        else if (remainder.StartsWith("?."u8)
            || remainder.StartsWith("!."u8)
            || remainder.StartsWith("->"u8)
            || remainder.StartsWith("::"u8))
        {
            operatorLength = 2;
        }
        else
        {
            return false;
        }

        return remainder.Length > operatorLength && IsKeyStart(remainder[operatorLength]);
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

    private static bool ContainsAsciiIgnoreCase(ReadOnlySpan<byte> value, ReadOnlySpan<byte> lowercase)
    {
        for (int i = 0; i <= value.Length - lowercase.Length; i++)
        {
            if (EqualsAsciiIgnoreCase(value.Slice(i, lowercase.Length), lowercase))
            {
                return true;
            }
        }

        return false;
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
        // A type annotation such as "password: str =" or "password: Dict[str, str] =". A comma or closing bracket
        // outside the annotation's own brackets ends the parameter, as in "password: str, charset = ...", so an "="
        // after it belongs to a later parameter.
        valueOffset = 0;
        offset = SkipHorizontalWhitespace(input, offset);
        int limit = Math.Min(input.Length, offset + MaxTypeAnnotationLength);
        bool hasLetter = false;
        int typeStart = offset;
        int depth = 0;
        while (offset < limit && IsTypeCharacter(input[offset]))
        {
            byte value = input[offset];
            if (value is (byte)'<' or (byte)'[')
            {
                depth++;
            }
            else if (value is (byte)'>' or (byte)']')
            {
                if (depth == 0)
                {
                    return false;
                }

                depth--;
            }
            else if (value == (byte)',' && depth == 0)
            {
                return false;
            }

            hasLetter |= IsAsciiLetter(value);
            offset++;
        }

        if (!hasLetter
            || depth != 0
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

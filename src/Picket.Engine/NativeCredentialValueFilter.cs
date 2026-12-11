namespace Picket.Engine;

/// <summary>
/// Decides whether a literal assigned to a credential key can be a credential.
/// </summary>
/// <remarks>
/// The filter rejects variable and parameter references, templates and format strings, masked and placeholder values,
/// password hashes and ciphertext envelopes, paths and URLs, environment-variable and configuration-key names, and
/// natural-language words or labels. Values must be printable ASCII.
/// </remarks>
internal static class NativeCredentialValueFilter
{
    private const int MaxValueLength = 512;

    private static readonly byte[][] s_templateMarkers =
    [
        "${"u8.ToArray(),
        "{{"u8.ToArray(),
        "}}"u8.ToArray(),
        "#{"u8.ToArray(),
        "%{"u8.ToArray(),
        "$("u8.ToArray(),
        "%("u8.ToArray(),
        "<%"u8.ToArray(),
        "%>"u8.ToArray(),
        "{0}"u8.ToArray(),
        "{1}"u8.ToArray(),
        "{}"u8.ToArray(),
        "%s"u8.ToArray(),
        "%d"u8.ToArray(),
    ];

    // Markers that make a value a placeholder wherever they appear.
    private static readonly byte[][] s_placeholderMarkers =
    [
        "changeme"u8.ToArray(),
        "change_me"u8.ToArray(),
        "change-me"u8.ToArray(),
        "changeit"u8.ToArray(),
        "placeholder"u8.ToArray(),
        "redacted"u8.ToArray(),
        "replace"u8.ToArray(),
        "xxxx"u8.ToArray(),
        "****"u8.ToArray(),
        "anonymous"u8.ToArray(),
        "hunter2"u8.ToArray(),
    ];

    // Words that make a value a placeholder only when every letter in it spells placeholder words, as in
    // "your_password_here", "MySecretPassword!", or "ExamplePass1". "TopSecret#2025" also contains "secret", but "top"
    // is not a placeholder word, so the value remains a candidate.
    private static readonly byte[][] s_placeholderWords =
    [
        "default"u8.ToArray(),
        "demo"u8.ToArray(),
        "dummy"u8.ToArray(),
        "example"u8.ToArray(),
        "fake"u8.ToArray(),
        "here"u8.ToArray(),
        "pass"u8.ToArray(),
        "passphrase"u8.ToArray(),
        "passwd"u8.ToArray(),
        "password"u8.ToArray(),
        "passwort"u8.ToArray(),
        "sample"u8.ToArray(),
        "secret"u8.ToArray(),
        "test"u8.ToArray(),
        "your"u8.ToArray(),
    ];

    // Words that can accompany a placeholder word without making the value look generated.
    private static readonly byte[][] s_placeholderFillerWords =
    [
        "account"u8.ToArray(),
        "actual"u8.ToArray(),
        "admin"u8.ToArray(),
        "api"u8.ToArray(),
        "app"u8.ToArray(),
        "application"u8.ToArray(),
        "be"u8.ToArray(),
        "database"u8.ToArray(),
        "db"u8.ToArray(),
        "enter"u8.ToArray(),
        "for"u8.ToArray(),
        "ftp"u8.ToArray(),
        "goes"u8.ToArray(),
        "insert"u8.ToArray(),
        "key"u8.ToArray(),
        "login"u8.ToArray(),
        "mail"u8.ToArray(),
        "my"u8.ToArray(),
        "new"u8.ToArray(),
        "own"u8.ToArray(),
        "put"u8.ToArray(),
        "pw"u8.ToArray(),
        "pwd"u8.ToArray(),
        "real"u8.ToArray(),
        "root"u8.ToArray(),
        "service"u8.ToArray(),
        "smtp"u8.ToArray(),
        "some"u8.ToArray(),
        "sql"u8.ToArray(),
        "strong"u8.ToArray(),
        "super"u8.ToArray(),
        "the"u8.ToArray(),
        "to"u8.ToArray(),
        "user"u8.ToArray(),
        "value"u8.ToArray(),
        "with"u8.ToArray(),
    ];

    private static readonly byte[][] s_sampleWords =
    [
        "password"u8.ToArray(),
        "passwd"u8.ToArray(),
        "pass"u8.ToArray(),
        "pwd"u8.ToArray(),
        "secret"u8.ToArray(),
        "test"u8.ToArray(),
    ];

    private static readonly byte[][] s_protectedValuePrefixes =
    [
        "enc("u8.ToArray(),
        "enc["u8.ToArray(),
        "{cipher}"u8.ToArray(),
        "vault:v"u8.ToArray(),
        "!vault"u8.ToArray(),
        "u2fsdgvkx1"u8.ToArray(),
        "aqaaancmnd8bfderjhoawe/cl+sba"u8.ToArray(),
        "pbkdf2"u8.ToArray(),
        "bcrypt$"u8.ToArray(),
        "sha1$"u8.ToArray(),
        "md5$"u8.ToArray(),
        "scrypt$"u8.ToArray(),
        "argon2"u8.ToArray(),
        "scram-sha-"u8.ToArray(),
    ];

    /// <summary>
    /// Returns whether a literal can be a credential value.
    /// </summary>
    /// <param name="value">The literal content.</param>
    /// <param name="minimumLength">The shortest accepted value.</param>
    /// <param name="interpolated">A value indicating whether the literal uses string interpolation.</param>
    /// <param name="unquoted">
    /// A value indicating whether the value was unquoted configuration text, which also rejects YAML tags, anchors,
    /// block scalars, structures, and command substitutions.
    /// </param>
    /// <returns><see langword="true" /> when the value remains a credential candidate.</returns>
    internal static bool IsCandidate(ReadOnlySpan<byte> value, int minimumLength, bool interpolated, bool unquoted)
    {
        if (value.Length < minimumLength || value.Length > MaxValueLength)
        {
            return false;
        }

        foreach (byte current in value)
        {
            if (current is < 0x20 or > 0x7e)
            {
                return false;
            }
        }

        if (interpolated && value.IndexOf((byte)'{') >= 0
            || unquoted && IsUnquotedStructure(value))
        {
            return false;
        }

        return !IsCodeFragment(value)
            && !IsReference(value)
            && !ContainsAny(value, s_templateMarkers, ignoreCase: false)
            && !IsEnclosed(value)
            && !IsMasked(value)
            && !ContainsAny(value, s_placeholderMarkers, ignoreCase: true)
            && !IsPlaceholderPhrase(value)
            && !IsSampleWord(value)
            && !IsProtectedValue(value)
            && !IsPathOrUrl(value)
            && !IsEnvironmentVariableName(value)
            && !IsQualifiedName(value)
            && !IsProse(value);
    }

    private static bool IsUnquotedStructure(ReadOnlySpan<byte> value)
    {
        // YAML tags, anchors, aliases, and block scalars; flow structures; expressions such as request.form[...]; and
        // key lists such as "password=,pwd=", where a separator follows the operator and no value was assigned.
        // ODBC quotes a value with special characters in braces, as in Pwd={Xk9#mQ2p}, so a single braced value is
        // not a structure.
        if (value[0] is (byte)'&' or (byte)'*' or (byte)'!' or (byte)'|' or (byte)'>' or (byte)'='
            or (byte)'~' or (byte)'@' or (byte)':' or (byte)'\\' or (byte)',')
        {
            return true;
        }

        return value[0] == (byte)'{' && value[^1] == (byte)'}'
            ? value[1..^1].IndexOfAny("()[]{}"u8) >= 0
            : value.IndexOfAny("([{"u8) >= 0;
    }

    private static bool IsCodeFragment(ReadOnlySpan<byte> value)
    {
        // Pieces of concatenated or called expressions read between the quotes of two different literals, such as
        // "+new Buffer(", " + user + ", " & txtPwd.Text & ", or "' + pwd + '". An operator at either end next to
        // whitespace marks an operand boundary; requiring the whitespace keeps generated values that start or end
        // with '+' or '.'.
        if (value.IndexOfAny(" \t"u8) < 0)
        {
            return false;
        }

        ReadOnlySpan<byte> trimmed = value.Trim(" \t"u8);
        return trimmed.IsEmpty
            || trimmed[0] == (byte)'+'
            || trimmed[^1] is (byte)'(' or (byte)'+'
            || StartsWithOperatorToken(trimmed)
            || EndsWithOperatorToken(trimmed);
    }

    private static bool StartsWithOperatorToken(ReadOnlySpan<byte> value)
    {
        int length = 0;
        while (length < value.Length && length < 2 && IsOperatorByte(value[length]))
        {
            length++;
        }

        return length != 0 && length < value.Length && value[length] is (byte)' ' or (byte)'\t';
    }

    private static bool EndsWithOperatorToken(ReadOnlySpan<byte> value)
    {
        int length = 0;
        while (length < value.Length && length < 2 && IsOperatorByte(value[^(length + 1)]))
        {
            length++;
        }

        return length != 0 && length < value.Length && value[^(length + 1)] is (byte)' ' or (byte)'\t';
    }

    private static bool IsOperatorByte(byte value)
    {
        return value is (byte)'+' or (byte)'&' or (byte)'.' or (byte)'|' or (byte)'"' or (byte)'\'' or (byte)',';
    }

    private static bool IsReference(ReadOnlySpan<byte> value)
    {
        byte first = value[0];
        if (first == (byte)'$')
        {
            // Variables such as $PASSWORD, ${...}, and $(...); hash formats such as $2a$... contain another '$'.
            return value.Length == 1
                || NativeCredentialSyntax.IsKeyStart(value[1])
                || value[1] is (byte)'{' or (byte)'('
                || value[1..].IndexOf((byte)'$') >= 0;
        }

        if (first == (byte)'%')
        {
            return value[^1] == (byte)'%';
        }

        if (first is (byte)'@' or (byte)':')
        {
            for (int i = 1; i < value.Length; i++)
            {
                if (!(NativeCredentialSyntax.IsKeyStart(value[i]) || NativeCredentialSyntax.IsAsciiDigit(value[i])))
                {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    private static bool IsEnclosed(ReadOnlySpan<byte> value)
    {
        // Placeholders such as <password>, [password], and {password}. ODBC quotes values with special characters in
        // braces, as in Pwd={Xk9#mQ2p}, so other braced values remain candidates; an unclosed brace is a fragment.
        if (value[0] == (byte)'{')
        {
            return value.Length < 2
                || value[^1] != (byte)'}'
                || IsPlaceholderName(value[1..^1])
                || value[1..^1].IndexOfAny("{}"u8) >= 0;
        }

        return value[0] == (byte)'<' && value[^1] == (byte)'>'
            || value[0] == (byte)'[' && value[^1] == (byte)']';
    }

    private static bool IsPlaceholderName(ReadOnlySpan<byte> value)
    {
        // A name or member path, optionally followed by an index, call, or other expression text, as in {DbPassword},
        // {config.Password}, or {settings["pw"]}.
        if (value.IsEmpty || !NativeCredentialSyntax.IsKeyStart(value[0]))
        {
            return false;
        }

        foreach (byte current in value)
        {
            if (current is (byte)'[' or (byte)'(' or (byte)' ' or (byte)'\t')
            {
                return true;
            }

            if (!(NativeCredentialSyntax.IsKeyStart(current)
                || NativeCredentialSyntax.IsAsciiDigit(current)
                || current is (byte)'.' or (byte)':' or (byte)'-'))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsMasked(ReadOnlySpan<byte> value)
    {
        bool allSame = true;
        bool allMaskCharacters = true;
        for (int i = 0; i < value.Length; i++)
        {
            allSame &= value[i] == value[0];
            allMaskCharacters &= value[i] is (byte)'*' or (byte)'x' or (byte)'X' or (byte)'.' or (byte)'#'
                or (byte)'?' or (byte)'-' or (byte)'_';
        }

        return allSame || allMaskCharacters;
    }

    private static bool IsPlaceholderPhrase(ReadOnlySpan<byte> value)
    {
        // Every run of letters must spell placeholder or filler words, and at least one placeholder word must appear.
        // Digits and punctuation between and after the words are ignored.
        bool hasPlaceholderWord = false;
        int offset = 0;
        while (offset < value.Length)
        {
            if (!NativeCredentialSyntax.IsAsciiLetter(value[offset]))
            {
                offset++;
                continue;
            }

            int runStart = offset;
            while (offset < value.Length && NativeCredentialSyntax.IsAsciiLetter(value[offset]))
            {
                offset++;
            }

            if (!TrySegmentPlaceholderWords(value[runStart..offset], out bool runHasPlaceholderWord))
            {
                return false;
            }

            hasPlaceholderWord |= runHasPlaceholderWord;
        }

        return hasPlaceholderWord;
    }

    private static bool TrySegmentPlaceholderWords(ReadOnlySpan<byte> run, out bool hasPlaceholderWord)
    {
        // reachable[i] is 0 when run[..i] cannot be split into words, 1 when it splits into filler words only, and 2
        // when a split includes a placeholder word.
        hasPlaceholderWord = false;
        if (run.Length > MaxValueLength)
        {
            return false;
        }

        Span<byte> reachable = stackalloc byte[run.Length + 1];
        reachable.Clear();
        reachable[0] = 1;
        for (int start = 0; start < run.Length; start++)
        {
            if (reachable[start] == 0)
            {
                continue;
            }

            MarkWordEnds(run, start, s_placeholderWords, 2, reachable);
            MarkWordEnds(run, start, s_placeholderFillerWords, reachable[start], reachable);
        }

        hasPlaceholderWord = reachable[run.Length] == 2;
        return reachable[run.Length] != 0;
    }

    private static void MarkWordEnds(
        ReadOnlySpan<byte> run,
        int start,
        byte[][] words,
        byte state,
        Span<byte> reachable)
    {
        foreach (byte[] word in words)
        {
            int end = start + word.Length;
            if (end <= run.Length
                && reachable[end] < state
                && NativeCredentialSyntax.EqualsAsciiIgnoreCase(run[start..end], word))
            {
                reachable[end] = state;
            }
        }
    }

    private static bool IsSampleWord(ReadOnlySpan<byte> value)
    {
        // Sample values such as "Pa$$w0rd1", "pass123", or "Test@2024": a sample word, including leetspeak
        // spellings, optionally followed by digits or punctuation.
        foreach (byte[] word in s_sampleWords)
        {
            int matched = MatchLeetPrefix(value, word);
            if (matched == 0)
            {
                continue;
            }

            bool lettersFollow = false;
            foreach (byte current in value[matched..])
            {
                lettersFollow |= NativeCredentialSyntax.IsAsciiLetter(current);
            }

            if (!lettersFollow)
            {
                return true;
            }
        }

        return false;
    }

    private static int MatchLeetPrefix(ReadOnlySpan<byte> value, ReadOnlySpan<byte> word)
    {
        if (value.Length < word.Length)
        {
            return 0;
        }

        for (int i = 0; i < word.Length; i++)
        {
            byte current = NativeCredentialSyntax.ToLowerAscii(value[i]) switch
            {
                (byte)'@' or (byte)'4' => (byte)'a',
                (byte)'$' or (byte)'5' => (byte)'s',
                (byte)'0' => (byte)'o',
                (byte)'3' => (byte)'e',
                (byte)'7' => (byte)'t',
                byte other => other,
            };
            if (current != word[i])
            {
                return 0;
            }
        }

        return word.Length;
    }

    private static bool IsProtectedValue(ReadOnlySpan<byte> value)
    {
        foreach (byte[] prefix in s_protectedValuePrefixes)
        {
            if (value.Length >= prefix.Length
                && NativeCredentialSyntax.EqualsAsciiIgnoreCase(value[..prefix.Length], prefix))
            {
                return true;
            }
        }

        // MySQL native password hashes: '*' followed by 40 hexadecimal digits.
        if (value.Length == 41 && value[0] == (byte)'*')
        {
            foreach (byte current in value[1..])
            {
                if (!char.IsAsciiHexDigit((char)current))
                {
                    return false;
                }
            }

            return true;
        }

        return false;
    }

    private static bool IsPathOrUrl(ReadOnlySpan<byte> value)
    {
        return value[0] == (byte)'/'
            || value.StartsWith("~/"u8)
            || value.StartsWith("./"u8)
            || value.StartsWith("../"u8)
            || value.StartsWith("\\\\"u8)
            || value.Length > 2
                && NativeCredentialSyntax.IsAsciiLetter(value[0])
                && value[1] == (byte)':'
                && value[2] is (byte)'\\' or (byte)'/'
            || value.IndexOf("://"u8) >= 0;
    }

    private static bool IsEnvironmentVariableName(ReadOnlySpan<byte> value)
    {
        // Names such as DB_PASSWORD document where a value comes from rather than the value itself.
        if (!NativeCredentialSyntax.IsAsciiUpper(value[0]))
        {
            return false;
        }

        bool hasSeparator = false;
        for (int i = 1; i < value.Length; i++)
        {
            byte current = value[i];
            if (current == (byte)'_')
            {
                if (value[i - 1] == (byte)'_' || i == value.Length - 1)
                {
                    return false;
                }

                hasSeparator = true;
            }
            else if (!(NativeCredentialSyntax.IsAsciiUpper(current) || NativeCredentialSyntax.IsAsciiDigit(current)))
            {
                return false;
            }
        }

        return hasSeparator;
    }

    private static bool IsQualifiedName(ReadOnlySpan<byte> value)
    {
        // Configuration paths and host names such as "spring.datasource.password", "Secrets:Db", or "db.internal".
        bool segmentStart = true;
        bool hasSeparator = false;
        foreach (byte current in value)
        {
            if (current is (byte)'.' or (byte)':')
            {
                if (segmentStart)
                {
                    return false;
                }

                hasSeparator = true;
                segmentStart = true;
            }
            else if (segmentStart)
            {
                if (!NativeCredentialSyntax.IsAsciiLetter(current))
                {
                    return false;
                }

                segmentStart = false;
            }
            else if (!(NativeCredentialSyntax.IsKeyStart(current)
                || NativeCredentialSyntax.IsAsciiDigit(current)
                || current == (byte)'-'))
            {
                return false;
            }
        }

        return hasSeparator && !segmentStart;
    }

    private static bool IsProse(ReadOnlySpan<byte> value)
    {
        // Words, labels, and identifiers ("Passwort", "Mot de passe", "txtPassword", "should-pass") are not
        // credentials. A value is prose when every token separated by spaces, hyphens, or underscores is a word or a
        // number and at least one is a word, or when it has three or more tokens and at least half are words.
        int tokenCount = 0;
        int wordCount = 0;
        bool allWordsOrNumbers = true;
        int start = 0;
        for (int i = 0; i <= value.Length; i++)
        {
            if (i < value.Length && value[i] is not ((byte)' ' or (byte)'-' or (byte)'_'))
            {
                continue;
            }

            ReadOnlySpan<byte> token = value[start..i].Trim("\"'(),.!?:;"u8);
            start = i + 1;
            if (token.IsEmpty)
            {
                continue;
            }

            tokenCount++;
            if (IsWord(token))
            {
                wordCount++;
            }
            else if (!IsNumber(token))
            {
                allWordsOrNumbers = false;
            }
        }

        return wordCount != 0 && (allWordsOrNumbers || tokenCount >= 3 && wordCount * 2 >= tokenCount);
    }

    private static bool IsWord(ReadOnlySpan<byte> token)
    {
        bool allUpper = true;
        foreach (byte current in token)
        {
            if (!NativeCredentialSyntax.IsAsciiLetter(current))
            {
                return false;
            }

            allUpper &= NativeCredentialSyntax.IsAsciiUpper(current);
        }

        if (allUpper)
        {
            return true;
        }

        // Lowercase, Capitalized, camelCase, and PascalCase words: every capital starts a lowercase run.
        for (int i = 0; i < token.Length; i++)
        {
            if (NativeCredentialSyntax.IsAsciiUpper(token[i])
                && (i + 1 >= token.Length
                    || !NativeCredentialSyntax.IsAsciiLower(token[i + 1])
                    || i > 0 && !NativeCredentialSyntax.IsAsciiLower(token[i - 1])))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsNumber(ReadOnlySpan<byte> token)
    {
        foreach (byte current in token)
        {
            if (!NativeCredentialSyntax.IsAsciiDigit(current))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsAny(ReadOnlySpan<byte> value, byte[][] markers, bool ignoreCase)
    {
        foreach (byte[] marker in markers)
        {
            if (value.Length < marker.Length)
            {
                continue;
            }

            if (!ignoreCase)
            {
                if (value.IndexOf(marker) >= 0)
                {
                    return true;
                }

                continue;
            }

            for (int i = 0; i <= value.Length - marker.Length; i++)
            {
                if (NativeCredentialSyntax.EqualsAsciiIgnoreCase(value.Slice(i, marker.Length), marker))
                {
                    return true;
                }
            }
        }

        return false;
    }
}

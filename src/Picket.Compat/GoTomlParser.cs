using Picket.Engine;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Parses TOML exactly as go-toml v2.2.3 does when Gitleaks' viper 1.19 calls <c>toml.Unmarshal</c> into a
/// <c>map[string]interface{}</c>, including the text of every error go-toml returns.
/// </summary>
/// <remarks>
/// <para>
/// The parser follows go-toml's <c>unstable.Parser</c>: it reads one top-level expression at a time and leaves the
/// newline after an expression to the next read, so the decoder rejects a duplicate key or a bad value before the
/// parser reports a syntax error that follows it. go-toml accepts some input the TOML specification rejects, such as
/// <c>\e</c> escapes, and rejects some the specification accepts; this parser reproduces both.
/// </para>
/// <para>
/// See <c>github.com/pelletier/go-toml/v2@v2.2.3/unstable/parser.go</c> and <c>unstable/scanner.go</c>.
/// </para>
/// </remarks>
internal sealed class GoTomlParser
{
    private readonly byte[] _data;
    private int _left;
    private bool _first = true;

    /// <summary>Creates a parser over a document.</summary>
    /// <param name="data">The document bytes.</param>
    internal GoTomlParser(byte[] data)
    {
        _data = data;
    }

    /// <summary>
    /// Decodes a TOML document as <c>toml.Unmarshal(data, &amp;map[string]interface{})</c> does.
    /// </summary>
    /// <param name="toml">The document bytes.</param>
    /// <param name="document">The root table when the document is accepted.</param>
    /// <param name="error">The text of go-toml's error, such as <c>toml: expected character ]</c>, when it is not.</param>
    /// <returns><see langword="true" /> when go-toml accepts the document.</returns>
    internal static bool TryParse(ReadOnlySpan<byte> toml, [NotNullWhen(true)] out GoTomlTable? document, [NotNullWhen(false)] out string? error)
    {
        var builder = new GoTomlDocumentBuilder(new GoTomlParser(toml.ToArray()));
        try
        {
            document = builder.Build();
            error = null;
            return true;
        }
        catch (GoTomlException exception)
        {
            document = null;
            error = exception.Message;
            return false;
        }
    }

    /// <summary>
    /// Reads the next top-level expression, skipping blank lines and comments, as <c>Parser.NextExpression</c> does.
    /// </summary>
    /// <returns>A key-value pair, table header, or array table header; <see langword="null" /> at the end.</returns>
    /// <exception cref="GoTomlException">The document is malformed.</exception>
    internal GoTomlNode? NextExpression()
    {
        while (true)
        {
            if (_left >= _data.Length)
            {
                return null;
            }

            if (!_first)
            {
                _left = ParseNewline(_left);
            }

            if (_left >= _data.Length)
            {
                return null;
            }

            GoTomlNode? expression = ParseExpression(_left, out _left);
            _first = false;
            if (expression is not null)
            {
                return expression;
            }
        }
    }

    /// <summary>Returns whether a byte is a control character TOML does not allow unescaped.</summary>
    /// <param name="value">The byte.</param>
    /// <returns><see langword="true" /> for U+0000-U+0008, U+000B, U+000C, U+000E-U+001F, and U+007F.</returns>
    internal static bool IsInvalidAscii(byte value)
    {
        return value is <= 0x08 or 0x0B or 0x0C or (>= 0x0E and <= 0x1F) or 0x7F;
    }

    /// <summary>
    /// Returns the size of the valid TOML character at the start of the bytes, or 0, as go-toml's
    /// <c>characters.Utf8ValidNext</c> does.
    /// </summary>
    /// <param name="bytes">The bytes, at least one.</param>
    /// <returns>The character size, or 0 for an invalid byte or control character.</returns>
    internal static int Utf8ValidNext(ReadOnlySpan<byte> bytes)
    {
        byte first = bytes[0];
        if (first < GoUtf8.RuneSelf)
        {
            return IsInvalidAscii(first) ? 0 : 1;
        }

        int rune = GoUtf8.DecodeRune(bytes, out int size);
        return rune == GoUtf8.RuneError && size == 1 ? 0 : size;
    }

    /// <summary>Formats a byte as Go's <c>%#U</c> verb does, such as <c>U+0071 'q'</c>.</summary>
    /// <param name="value">The byte, used as a rune.</param>
    /// <returns>The formatted text.</returns>
    internal static string FormatUnicode(int value)
    {
        string code = string.Create(CultureInfo.InvariantCulture, $"U+{value:X4}");
        if (!GoStrconv.IsPrint(value))
        {
            return code;
        }

        return string.Concat(code, " '", char.ConvertFromUtf32(value), "'");
    }

    private static bool IsDigit(byte value)
    {
        return value is >= (byte)'0' and <= (byte)'9';
    }

    private static bool IsUnquotedKeyChar(byte value)
    {
        return value is (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'a' and <= (byte)'z') or (>= (byte)'0' and <= (byte)'9') or (byte)'-' or (byte)'_';
    }

    private static bool IsValidHexRune(byte value)
    {
        return value is (>= (byte)'a' and <= (byte)'f') or (>= (byte)'A' and <= (byte)'F') or (>= (byte)'0' and <= (byte)'9') or (byte)'_';
    }

    private static bool IsValidOctalRune(byte value)
    {
        return value is (>= (byte)'0' and <= (byte)'7') or (byte)'_';
    }

    private static bool IsValidBinaryRune(byte value)
    {
        return value is (byte)'0' or (byte)'1' or (byte)'_';
    }

    private static bool IsValidTomlText(ReadOnlySpan<byte> text)
    {
        while (!text.IsEmpty)
        {
            int size = Utf8ValidNext(text);
            if (size == 0)
            {
                return false;
            }

            text = text[size..];
        }

        return true;
    }

    private static int HexToRune(ReadOnlySpan<byte> bytes, int length)
    {
        if (bytes.Length < length)
        {
            throw GoTomlException.Parser(string.Create(
                CultureInfo.InvariantCulture,
                $"unicode point needs {length} character, not {bytes.Length}"));
        }

        uint rune = 0;
        foreach (byte value in bytes[..length])
        {
            uint digit = value switch
            {
                >= (byte)'0' and <= (byte)'9' => (uint)(value - '0'),
                >= (byte)'a' and <= (byte)'f' => (uint)(value - 'a' + 10),
                >= (byte)'A' and <= (byte)'F' => (uint)(value - 'A' + 10),
                _ => throw GoTomlException.Parser("non-hex character"),
            };
            rune = (rune * 16) + digit;
        }

        if (rune > GoUtf8.MaxRune || rune is >= 0xD800 and < 0xE000)
        {
            throw GoTomlException.Parser("escape sequence is invalid Unicode code point");
        }

        return (int)rune;
    }

    private static void AppendRune(List<byte> builder, int rune)
    {
        Span<byte> buffer = stackalloc byte[GoUtf8.UtfMax];
        int length = GoUtf8.EncodeRune(buffer, rune);
        foreach (byte value in buffer[..length])
        {
            builder.Add(value);
        }
    }

    private static string FormatChar(byte value)
    {
        return ((char)value).ToString();
    }

    private bool Follows(int position, string pattern)
    {
        if (_data.Length - position < pattern.Length)
        {
            return false;
        }

        for (int index = 0; index < pattern.Length; index++)
        {
            if (_data[position + index] != pattern[index])
            {
                return false;
            }
        }

        return true;
    }

    private byte[] Slice(int start, int end)
    {
        return _data.AsSpan(start, end - start).ToArray();
    }

    private int SkipWhitespace(int position)
    {
        while (position < _data.Length && _data[position] is (byte)' ' or (byte)'\t')
        {
            position++;
        }

        return position;
    }

    private int ParseNewline(int position)
    {
        if (_data[position] == '\n')
        {
            return position + 1;
        }

        if (_data[position] == '\r')
        {
            if (_data.Length - position < 2)
            {
                throw GoTomlException.Parser("windows new line expected");
            }

            if (_data[position + 1] != '\n')
            {
                throw GoTomlException.Parser("windows new line should be \\r\\n");
            }

            return position + 2;
        }

        throw GoTomlException.Parser(string.Concat("expected newline but got ", FormatUnicode(_data[position])));
    }

    private int ScanComment(int start)
    {
        int index = start + 1;
        while (index < _data.Length)
        {
            byte value = _data[index];
            if (value == '\n')
            {
                return index;
            }

            if (value == '\r')
            {
                if (index + 1 < _data.Length && _data[index + 1] == '\n')
                {
                    return index + 1;
                }

                throw GoTomlException.Parser("invalid character in comment");
            }

            int size = Utf8ValidNext(_data.AsSpan(index));
            if (size == 0)
            {
                throw GoTomlException.Parser("invalid character in comment");
            }

            index += size;
        }

        return _data.Length;
    }

    private GoTomlNode? ParseExpression(int position, out int rest)
    {
        position = SkipWhitespace(position);
        if (position == _data.Length)
        {
            rest = position;
            return null;
        }

        byte value = _data[position];
        if (value == '#')
        {
            rest = ScanComment(position);
            return null;
        }

        if (value is (byte)'\n' or (byte)'\r')
        {
            rest = position;
            return null;
        }

        GoTomlNode expression = value == '['
            ? ParseTable(position, out position)
            : ParseKeyValue(position, out position);
        position = SkipWhitespace(position);
        if (position < _data.Length && _data[position] == '#')
        {
            position = ScanComment(position);
        }

        rest = position;
        return expression;
    }

    private GoTomlNode ParseTable(int position, out int rest)
    {
        bool arrayTable = _data.Length - position > 1 && _data[position + 1] == '[';
        var node = new GoTomlNode(arrayTable ? GoTomlNodeKind.ArrayTable : GoTomlNodeKind.Table, []);
        position = SkipWhitespace(position + (arrayTable ? 2 : 1));
        position = ParseKey(position, node.Key);
        position = SkipWhitespace(position);
        position = Expect((byte)']', position);
        if (arrayTable)
        {
            position = Expect((byte)']', position);
        }

        rest = position;
        return node;
    }

    private GoTomlNode ParseKeyValue(int position, out int rest)
    {
        var node = new GoTomlNode(GoTomlNodeKind.KeyValue, []);
        position = ParseKey(position, node.Key);
        position = SkipWhitespace(position);
        if (position == _data.Length)
        {
            throw GoTomlException.Parser("expected = after a key, but the document ends there");
        }

        position = Expect((byte)'=', position);
        position = SkipWhitespace(position);
        node.Value = ParseValue(position, out rest);
        return node;
    }

    private GoTomlNode ParseValue(int position, out int rest)
    {
        GitleaksConfigStackGuard.Enter();
        if (position == _data.Length)
        {
            throw GoTomlException.Parser("expected value, not eof");
        }

        switch (_data[position])
        {
            case (byte)'"':
                {
                    byte[] value = Follows(position, "\"\"\"")
                        ? ParseMultilineBasicString(position, out rest)
                        : ParseBasicString(position, out rest);
                    return new GoTomlNode(GoTomlNodeKind.String, value);
                }

            case (byte)'\'':
                {
                    byte[] value = Follows(position, "'''")
                        ? ParseMultilineLiteralString(position, out rest)
                        : ParseLiteralString(position, out rest);
                    return new GoTomlNode(GoTomlNodeKind.String, value);
                }

            case (byte)'t':
                if (!Follows(position, "true"))
                {
                    throw GoTomlException.Parser("expected 'true'");
                }

                rest = position + 4;
                return new GoTomlNode(GoTomlNodeKind.Bool, Slice(position, rest));

            case (byte)'f':
                if (!Follows(position, "false"))
                {
                    throw GoTomlException.Parser("expected 'false'");
                }

                rest = position + 5;
                return new GoTomlNode(GoTomlNodeKind.Bool, Slice(position, rest));

            case (byte)'[':
                return ParseArray(position, out rest);

            case (byte)'{':
                return ParseInlineTable(position, out rest);

            default:
                return ParseIntOrFloatOrDateTime(position, out rest);
        }
    }

    private GoTomlNode ParseInlineTable(int position, out int rest)
    {
        var node = new GoTomlNode(GoTomlNodeKind.InlineTable, []);
        bool first = true;
        position++;
        while (position < _data.Length)
        {
            position = SkipWhitespace(position);
            if (position == _data.Length)
            {
                throw GoTomlException.Parser("inline table is incomplete");
            }

            if (_data[position] == '}')
            {
                break;
            }

            if (!first)
            {
                position = Expect((byte)',', position);
                position = SkipWhitespace(position);
            }

            node.AddChild(ParseKeyValue(position, out position));
            first = false;
        }

        rest = Expect((byte)'}', position);
        return node;
    }

    private GoTomlNode ParseArray(int position, out int rest)
    {
        var node = new GoTomlNode(GoTomlNodeKind.Array, []);
        bool first = true;
        position++;
        while (position < _data.Length)
        {
            position = SkipWhitespaceCommentNewline(position);
            if (position == _data.Length)
            {
                throw GoTomlException.Parser("array is incomplete");
            }

            if (_data[position] == ']')
            {
                break;
            }

            if (_data[position] == ',')
            {
                if (first)
                {
                    throw GoTomlException.Parser("array cannot start with comma");
                }

                position = SkipWhitespaceCommentNewline(position + 1);
            }
            else if (!first)
            {
                throw GoTomlException.Parser("array elements must be separated by commas");
            }

            if (position < _data.Length && _data[position] == ']')
            {
                break;
            }

            node.AddChild(ParseValue(position, out position));
            position = SkipWhitespaceCommentNewline(position);
            first = false;
        }

        rest = Expect((byte)']', position);
        return node;
    }

    private int SkipWhitespaceCommentNewline(int position)
    {
        while (position < _data.Length)
        {
            position = SkipWhitespace(position);
            if (position < _data.Length && _data[position] == '#')
            {
                position = ScanComment(position);
            }

            if (position == _data.Length)
            {
                break;
            }

            if (_data[position] is (byte)'\n' or (byte)'\r')
            {
                position = ParseNewline(position);
            }
            else
            {
                break;
            }
        }

        return position;
    }

    private int ParseKey(int position, List<GoTomlNode> parts)
    {
        parts.Add(ParseSimpleKey(position, out position));
        while (true)
        {
            position = SkipWhitespace(position);
            if (position < _data.Length && _data[position] == '.')
            {
                position = SkipWhitespace(position + 1);
                parts.Add(ParseSimpleKey(position, out position));
            }
            else
            {
                return position;
            }
        }
    }

    private GoTomlNode ParseSimpleKey(int position, out int rest)
    {
        if (position == _data.Length)
        {
            throw GoTomlException.Parser("expected key but found none");
        }

        byte value = _data[position];
        byte[] key;
        if (value == '\'')
        {
            key = ParseLiteralString(position, out rest);
        }
        else if (value == '"')
        {
            key = ParseBasicString(position, out rest);
        }
        else if (IsUnquotedKeyChar(value))
        {
            rest = position;
            while (rest < _data.Length && IsUnquotedKeyChar(_data[rest]))
            {
                rest++;
            }

            key = Slice(position, rest);
        }
        else
        {
            throw GoTomlException.Parser(string.Concat("invalid character at start of key: ", FormatChar(value)));
        }

        return new GoTomlNode(GoTomlNodeKind.Key, key);
    }

    private byte[] ParseLiteralString(int start, out int rest)
    {
        int index = start + 1;
        while (index < _data.Length)
        {
            byte value = _data[index];
            if (value == '\'')
            {
                rest = index + 1;
                return Slice(start + 1, index);
            }

            if (value is (byte)'\n' or (byte)'\r')
            {
                throw GoTomlException.Parser("literal strings cannot have new lines");
            }

            int size = Utf8ValidNext(_data.AsSpan(index));
            if (size == 0)
            {
                throw GoTomlException.Parser("invalid character");
            }

            index += size;
        }

        throw GoTomlException.Parser("unterminated literal string");
    }

    private byte[] ParseMultilineLiteralString(int start, out int rest)
    {
        int end = ScanMultilineLiteralString(start);
        int index = start + 3;
        if (_data[index] == '\n')
        {
            index++;
        }
        else if (_data[index] == '\r' && _data[index + 1] == '\n')
        {
            index += 2;
        }

        rest = end;
        return Slice(index, end - 3);
    }

    private int ScanMultilineLiteralString(int start)
    {
        int index = start + 3;
        while (index < _data.Length)
        {
            byte value = _data[index];
            if (value == '\'')
            {
                if (Follows(index, "'''"))
                {
                    index += 3;
                    if (index >= _data.Length || _data[index] != '\'')
                    {
                        return index;
                    }

                    index++;
                    if (index >= _data.Length || _data[index] != '\'')
                    {
                        return index;
                    }

                    index++;
                    if (index < _data.Length && _data[index] == '\'')
                    {
                        throw GoTomlException.Parser("''' not allowed in multiline literal string");
                    }

                    return index;
                }
            }
            else if (value == '\r')
            {
                if (_data.Length - index < 2 || _data[index + 1] != '\n')
                {
                    throw GoTomlException.Parser("need a \\n after \\r");
                }

                index += 2;
                continue;
            }

            int size = Utf8ValidNext(_data.AsSpan(index));
            if (size == 0)
            {
                throw GoTomlException.Parser("invalid character");
            }

            index += size;
        }

        throw GoTomlException.Parser("multiline literal string not terminated by '''");
    }

    private byte[] ParseBasicString(int start, out int rest)
    {
        bool escaped = false;
        int end = -1;
        for (int index = start + 1; index < _data.Length; index++)
        {
            byte value = _data[index];
            if (value == '"')
            {
                end = index + 1;
                break;
            }

            if (value is (byte)'\n' or (byte)'\r')
            {
                throw GoTomlException.Parser("basic strings cannot have new lines");
            }

            if (value == '\\')
            {
                if (_data.Length - index < 2)
                {
                    throw GoTomlException.Parser("need a character after \\");
                }

                escaped = true;
                index++;
            }
        }

        if (end < 0)
        {
            throw GoTomlException.Parser("basic string not terminated by \"");
        }

        rest = end;
        ReadOnlySpan<byte> token = _data.AsSpan(start, end - start);
        if (!escaped)
        {
            ReadOnlySpan<byte> text = token[1..^1];
            if (!IsValidTomlText(text))
            {
                throw GoTomlException.Parser("invalid UTF-8");
            }

            return text.ToArray();
        }

        var builder = new List<byte>(token.Length);
        int position = 1;
        while (position < token.Length - 1)
        {
            byte value = token[position];
            if (value == '\\')
            {
                position++;
                value = token[position];
                switch (value)
                {
                    case (byte)'u':
                        AppendRune(builder, HexToRune(token[(position + 1)..^1], 4));
                        position += 4;
                        break;
                    case (byte)'U':
                        AppendRune(builder, HexToRune(token[(position + 1)..^1], 8));
                        position += 8;
                        break;
                    default:
                        builder.Add(UnescapeSimple(value));
                        break;
                }

                position++;
                continue;
            }

            int size = Utf8ValidNext(token[position..]);
            if (size == 0)
            {
                throw GoTomlException.Parser(string.Concat("invalid character ", FormatUnicode(value)));
            }

            for (int offset = 0; offset < size; offset++)
            {
                builder.Add(token[position + offset]);
            }

            position += size;
        }

        return [.. builder];
    }

    private byte[] ParseMultilineBasicString(int start, out int rest)
    {
        (int end, bool escaped) = ScanMultilineBasicString(start);
        rest = end;
        ReadOnlySpan<byte> token = _data.AsSpan(start, end - start);
        int position = 3;
        if (token[position] == '\n')
        {
            position++;
        }
        else if (token[position] == '\r' && token[position + 1] == '\n')
        {
            position += 2;
        }

        int contentEnd = token.Length - 3;
        if (!escaped)
        {
            ReadOnlySpan<byte> text = token[position..contentEnd];
            if (!IsValidTomlText(text))
            {
                throw GoTomlException.Parser("invalid UTF-8");
            }

            return text.ToArray();
        }

        var builder = new List<byte>(token.Length);
        while (position < contentEnd)
        {
            byte value = token[position];
            if (value != '\\')
            {
                int size = Utf8ValidNext(token[position..]);
                if (size == 0)
                {
                    throw GoTomlException.Parser(string.Concat("invalid character ", FormatUnicode(value)));
                }

                for (int offset = 0; offset < size; offset++)
                {
                    builder.Add(token[position + offset]);
                }

                position += size;
                continue;
            }

            bool lineEnding = false;
            int distance = 1;
            for (; distance < contentEnd - position; distance++)
            {
                byte next = token[position + distance];
                if (next is (byte)' ' or (byte)'\t')
                {
                    continue;
                }

                if (next == '\r' && token[position + distance + 1] == '\n')
                {
                    continue;
                }

                lineEnding = next == '\n';
                break;
            }

            if (lineEnding)
            {
                position += distance;
                for (; position < contentEnd; position++)
                {
                    if (token[position] is not ((byte)'\n' or (byte)'\r' or (byte)' ' or (byte)'\t'))
                    {
                        position--;
                        break;
                    }
                }

                position++;
                continue;
            }

            position++;
            value = token[position];
            switch (value)
            {
                case (byte)'u':
                    AppendRune(builder, HexToRune(AtMost(token[(position + 1)..], 4), 4));
                    position += 4;
                    break;
                case (byte)'U':
                    AppendRune(builder, HexToRune(AtMost(token[(position + 1)..], 8), 8));
                    position += 8;
                    break;
                default:
                    builder.Add(UnescapeSimple(value));
                    break;
            }

            position++;
        }

        return [.. builder];
    }

    private static ReadOnlySpan<byte> AtMost(ReadOnlySpan<byte> bytes, int count)
    {
        return count >= bytes.Length ? bytes : bytes[..count];
    }

    private static byte UnescapeSimple(byte value)
    {
        return value switch
        {
            (byte)'"' or (byte)'\\' => value,
            (byte)'b' => (byte)'\b',
            (byte)'f' => (byte)'\f',
            (byte)'n' => (byte)'\n',
            (byte)'r' => (byte)'\r',
            (byte)'t' => (byte)'\t',
            (byte)'e' => 0x1B,
            _ => throw GoTomlException.Parser(string.Concat("invalid escaped character ", FormatUnicode(value))),
        };
    }

    private (int End, bool Escaped) ScanMultilineBasicString(int start)
    {
        bool escaped = false;
        for (int index = start + 3; index < _data.Length; index++)
        {
            switch (_data[index])
            {
                case (byte)'"':
                    if (Follows(index, "\"\"\""))
                    {
                        index += 3;
                        if (index >= _data.Length || _data[index] != '"')
                        {
                            return (index, escaped);
                        }

                        index++;
                        if (index >= _data.Length || _data[index] != '"')
                        {
                            return (index, escaped);
                        }

                        index++;
                        if (index < _data.Length && _data[index] == '"')
                        {
                            throw GoTomlException.Parser("\"\"\" not allowed in multiline basic string");
                        }

                        return (index, escaped);
                    }

                    break;

                case (byte)'\\':
                    if (_data.Length - index < 2)
                    {
                        throw GoTomlException.Parser("need a character after \\");
                    }

                    escaped = true;
                    index++;
                    break;

                case (byte)'\r':
                    if (_data.Length - index < 2 || _data[index + 1] != '\n')
                    {
                        throw GoTomlException.Parser("need a \\n after \\r");
                    }

                    index++;
                    break;
            }
        }

        throw GoTomlException.Parser("multiline basic string not terminated by \"\"\"");
    }

    private GoTomlNode ParseIntOrFloatOrDateTime(int position, out int rest)
    {
        switch (_data[position])
        {
            case (byte)'i':
                if (!Follows(position, "inf"))
                {
                    throw GoTomlException.Parser("expected 'inf'");
                }

                rest = position + 3;
                return new GoTomlNode(GoTomlNodeKind.Float, Slice(position, rest));

            case (byte)'n':
                if (!Follows(position, "nan"))
                {
                    throw GoTomlException.Parser("expected 'nan'");
                }

                rest = position + 3;
                return new GoTomlNode(GoTomlNodeKind.Float, Slice(position, rest));

            case (byte)'+' or (byte)'-':
                return ScanIntOrFloat(position, out rest);
        }

        int remaining = _data.Length - position;
        if (remaining < 3)
        {
            return ScanIntOrFloat(position, out rest);
        }

        int count = Math.Min(5, remaining);
        for (int index = 0; index < count; index++)
        {
            byte value = _data[position + index];
            if (IsDigit(value))
            {
                continue;
            }

            if ((index == 2 && value == ':') || (index == 4 && value == '-'))
            {
                return ScanDateTime(position, out rest);
            }

            break;
        }

        return ScanIntOrFloat(position, out rest);
    }

    private GoTomlNode ScanDateTime(int position, out int rest)
    {
        const int MinOffsetOfTimeZone = 8;
        bool hasDate = false;
        bool hasTime = false;
        bool hasTimeZone = false;
        bool seenSpace = false;
        int length = _data.Length - position;
        int index = 0;
        for (; index < length; index++)
        {
            byte value = _data[position + index];
            if (IsDigit(value))
            {
                continue;
            }

            if (value == '-')
            {
                hasDate = true;
                if (index >= MinOffsetOfTimeZone)
                {
                    hasTimeZone = true;
                }

                continue;
            }

            if (value is (byte)'T' or (byte)'t' or (byte)':' or (byte)'.')
            {
                hasTime = true;
                continue;
            }

            if (value is (byte)'+' or (byte)'Z' or (byte)'z')
            {
                hasTimeZone = true;
                continue;
            }

            if (value == ' ' && !seenSpace && index + 1 < length && IsDigit(_data[position + index + 1]))
            {
                index += 2;
                if (index >= length)
                {
                    index--;
                }

                seenSpace = true;
                hasTime = true;
                continue;
            }

            break;
        }

        GoTomlNodeKind kind = hasTime
            ? hasDate ? hasTimeZone ? GoTomlNodeKind.DateTime : GoTomlNodeKind.LocalDateTime : GoTomlNodeKind.LocalTime
            : GoTomlNodeKind.LocalDate;
        rest = position + index;
        return new GoTomlNode(kind, Slice(position, rest));
    }

    private GoTomlNode ScanIntOrFloat(int position, out int rest)
    {
        int length = _data.Length - position;
        int index = 0;
        if (length > 2 && _data[position] == '0' && _data[position + 1] is not ((byte)'.' or (byte)'e' or (byte)'E'))
        {
            Func<byte, bool>? isValid = _data[position + 1] switch
            {
                (byte)'x' => IsValidHexRune,
                (byte)'o' => IsValidOctalRune,
                (byte)'b' => IsValidBinaryRune,
                _ => null,
            };
            if (isValid is null)
            {
                index++;
            }
            else
            {
                index += 2;
                while (index < length && isValid(_data[position + index]))
                {
                    index++;
                }
            }

            rest = position + index;
            return new GoTomlNode(GoTomlNodeKind.Integer, Slice(position, rest));
        }

        bool isFloat = false;
        for (; index < length; index++)
        {
            byte value = _data[position + index];
            if (IsDigit(value) || value is (byte)'+' or (byte)'-' or (byte)'_')
            {
                continue;
            }

            if (value is (byte)'.' or (byte)'e' or (byte)'E')
            {
                isFloat = true;
                continue;
            }

            if (value is (byte)'i' or (byte)'n')
            {
                if (Follows(position + index, value == 'i' ? "inf" : "nan"))
                {
                    rest = position + index + 3;
                    return new GoTomlNode(GoTomlNodeKind.Float, Slice(position, rest));
                }

                throw GoTomlException.Parser(string.Concat(
                    "unexpected character '",
                    FormatChar(value),
                    "' while scanning for a number"));
            }

            break;
        }

        if (index == 0)
        {
            throw GoTomlException.Parser("incomplete number");
        }

        rest = position + index;
        return new GoTomlNode(isFloat ? GoTomlNodeKind.Float : GoTomlNodeKind.Integer, Slice(position, rest));
    }

    private int Expect(byte expected, int position)
    {
        if (position == _data.Length)
        {
            throw GoTomlException.Parser(string.Concat("expected character ", FormatChar(expected), " but the document ended here"));
        }

        if (_data[position] != expected)
        {
            throw GoTomlException.Parser(string.Concat("expected character ", FormatChar(expected)));
        }

        return position + 1;
    }

    /// <summary>Decodes a key part's bytes, which go-toml has already validated as UTF-8.</summary>
    /// <param name="node">The key part.</param>
    /// <returns>The key text.</returns>
    internal static string KeyText(GoTomlNode node)
    {
        return Encoding.UTF8.GetString(node.Data);
    }
}

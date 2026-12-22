using System.Buffers.Text;

namespace Picket.Engine;

/// <summary>
/// Encodes <see cref="GoJsonNode" /> trees as Go's <c>encoding/json</c> does: <c>json.Marshal</c>,
/// <c>json.MarshalIndent</c>, and <c>json.Encoder.Encode</c>, plus the <c>Compact</c> and <c>Indent</c> helpers.
/// </summary>
/// <remarks>
/// Go stops at the first value it cannot encode and returns no output. Floats use the shortest representation,
/// switching to exponent form below 1e-6 or from 1e21 up; strings coerce invalid UTF-8 to <c>\ufffd</c> and always
/// escape U+2028 and U+2029; <c>&lt;</c>, <c>&gt;</c>, and <c>&amp;</c> are escaped unless HTML escaping is off.
/// </remarks>
internal static class GoJsonEncoder
{
    private const string Hex = "0123456789abcdef";

    /// <summary>
    /// Encodes a value as <c>json.Marshal</c> does, with HTML escaping.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="json">The encoding, or empty on failure.</param>
    /// <param name="error">The error Go returns.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryMarshal(GoJsonNode value, out byte[] json, out GoJsonError? error)
    {
        var builder = new GoByteBuilder();
        error = AppendValue(builder, value, escapeHtml: true);
        json = error is null ? builder.ToArray() : [];
        return error is null;
    }

    /// <summary>
    /// Encodes a value as <c>json.MarshalIndent(v, prefix, indent)</c> does.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="prefix">The prefix of each new line.</param>
    /// <param name="indent">The text repeated once per nesting level.</param>
    /// <param name="json">The encoding, or empty on failure.</param>
    /// <param name="error">The error Go returns.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryMarshalIndent(GoJsonNode value, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> indent, out byte[] json, out GoJsonError? error)
    {
        var compact = new GoByteBuilder();
        error = AppendValue(compact, value, escapeHtml: true);
        var builder = new GoByteBuilder(compact.Length * 2);
        if (error is null)
        {
            TryAppendIndent(builder, compact.AsSpan(), prefix, indent, out error);
        }

        json = error is null ? builder.ToArray() : [];
        return error is null;
    }

    /// <summary>
    /// Encodes a value as a <c>json.Encoder</c> does, including the newline it writes after each value.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="escapeHtml">The <c>SetEscapeHTML</c> setting; Go's default is <see langword="true" />.</param>
    /// <param name="prefix">The <c>SetIndent</c> prefix; empty by default.</param>
    /// <param name="indent">The <c>SetIndent</c> indent; empty by default. Indenting applies when either is set.</param>
    /// <param name="json">The bytes written, or empty on failure.</param>
    /// <param name="error">The error Go returns.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryEncode(
        GoJsonNode value,
        bool escapeHtml,
        ReadOnlySpan<byte> prefix,
        ReadOnlySpan<byte> indent,
        out byte[] json,
        out GoJsonError? error)
    {
        var builder = new GoByteBuilder();
        error = AppendValue(builder, value, escapeHtml);
        if (error is null)
        {
            builder.Append((byte)'\n');
            if (!prefix.IsEmpty || !indent.IsEmpty)
            {
                var indented = new GoByteBuilder(builder.Length * 2);
                if (TryAppendIndent(indented, builder.AsSpan(), prefix, indent, out error))
                {
                    builder = indented;
                }
            }
        }

        json = error is null ? builder.ToArray() : [];
        return error is null;
    }

    /// <summary>
    /// Appends JSON with insignificant white space removed, as Go's <c>appendCompact</c> does.
    /// </summary>
    /// <param name="destination">The destination; left unchanged on failure.</param>
    /// <param name="source">The JSON.</param>
    /// <param name="escapeHtml">Whether to escape <c>&lt;</c>, <c>&gt;</c>, <c>&amp;</c>, U+2028, and U+2029.</param>
    /// <param name="error">The syntax error.</param>
    /// <returns><see langword="true" /> when the source is valid JSON.</returns>
    internal static bool TryAppendCompact(GoByteBuilder destination, ReadOnlySpan<byte> source, bool escapeHtml, out GoJsonError? error)
    {
        int originalLength = destination.Length;
        var scanner = new GoJsonScanner();
        int start = 0;
        for (int index = 0; index < source.Length; index++)
        {
            byte value = source[index];
            if (escapeHtml && value is (byte)'<' or (byte)'>' or (byte)'&')
            {
                if (start < index)
                {
                    destination.Append(source[start..index]);
                }

                AppendUnicodeEscape(destination, value);
                start = index + 1;
            }

            if (escapeHtml && value == 0xE2 && index + 2 < source.Length && source[index + 1] == 0x80 && (source[index + 2] & ~1) == 0xA8)
            {
                if (start < index)
                {
                    destination.Append(source[start..index]);
                }

                AppendLineSeparatorEscape(destination, source[index + 2]);
                start = index + 3;
            }

            GoJsonScanOp op = scanner.Step(value);
            if (op >= GoJsonScanOp.SkipSpace)
            {
                if (op == GoJsonScanOp.Error)
                {
                    break;
                }

                if (start < index)
                {
                    destination.Append(source[start..index]);
                }

                start = index + 1;
            }
        }

        if (scanner.Eof() == GoJsonScanOp.Error)
        {
            destination.Truncate(originalLength);
            error = scanner.Error;
            return false;
        }

        if (start < source.Length)
        {
            destination.Append(source[start..]);
        }

        error = null;
        return true;
    }

    /// <summary>
    /// Appends an indented form of JSON, as Go's <c>json.Indent</c> does: empty arrays and objects stay <c>[]</c> and
    /// <c>{}</c>, leading white space is dropped, and trailing white space is kept.
    /// </summary>
    /// <param name="destination">The destination; left unchanged on failure.</param>
    /// <param name="source">The JSON.</param>
    /// <param name="prefix">The prefix of each new line.</param>
    /// <param name="indent">The text repeated once per nesting level.</param>
    /// <param name="error">The syntax error.</param>
    /// <returns><see langword="true" /> when the source is valid JSON.</returns>
    internal static bool TryAppendIndent(GoByteBuilder destination, ReadOnlySpan<byte> source, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> indent, out GoJsonError? error)
    {
        int originalLength = destination.Length;
        var scanner = new GoJsonScanner();
        bool needIndent = false;
        int depth = 0;
        foreach (byte value in source)
        {
            scanner.Bytes++;
            GoJsonScanOp op = scanner.Step(value);
            if (op == GoJsonScanOp.SkipSpace)
            {
                continue;
            }

            if (op == GoJsonScanOp.Error)
            {
                break;
            }

            if (needIndent && op != GoJsonScanOp.EndObject && op != GoJsonScanOp.EndArray)
            {
                needIndent = false;
                depth++;
                AppendNewline(destination, prefix, indent, depth);
            }

            if (op == GoJsonScanOp.Continue)
            {
                destination.Append(value);
                continue;
            }

            switch (value)
            {
                case (byte)'{' or (byte)'[':
                    // Delay the indent so that empty objects and arrays stay {} and [].
                    needIndent = true;
                    destination.Append(value);
                    break;
                case (byte)',':
                    destination.Append(value);
                    AppendNewline(destination, prefix, indent, depth);
                    break;
                case (byte)':':
                    destination.Append(value);
                    destination.Append((byte)' ');
                    break;
                case (byte)'}' or (byte)']':
                    if (needIndent)
                    {
                        needIndent = false;
                    }
                    else
                    {
                        depth--;
                        AppendNewline(destination, prefix, indent, depth);
                    }

                    destination.Append(value);
                    break;
                default:
                    destination.Append(value);
                    break;
            }
        }

        if (scanner.Eof() == GoJsonScanOp.Error)
        {
            destination.Truncate(originalLength);
            error = scanner.Error;
            return false;
        }

        error = null;
        return true;
    }

    /// <summary>
    /// Appends a quoted JSON string as Go's <c>appendString</c> does.
    /// </summary>
    /// <param name="destination">The destination.</param>
    /// <param name="value">The string bytes, which need not be valid UTF-8.</param>
    /// <param name="escapeHtml">Whether to escape <c>&lt;</c>, <c>&gt;</c>, and <c>&amp;</c>.</param>
    internal static void AppendString(GoByteBuilder destination, ReadOnlySpan<byte> value, bool escapeHtml)
    {
        destination.Append((byte)'"');
        int start = 0;
        int index = 0;
        while (index < value.Length)
        {
            byte current = value[index];
            if (current < GoUtf8.RuneSelf)
            {
                if (current >= 0x20 && current != '"' && current != '\\' && (!escapeHtml || current is not ((byte)'<' or (byte)'>' or (byte)'&')))
                {
                    index++;
                    continue;
                }

                destination.Append(value[start..index]);
                switch (current)
                {
                    case (byte)'\\' or (byte)'"':
                        destination.Append((byte)'\\');
                        destination.Append(current);
                        break;
                    case (byte)'\b':
                        destination.AppendAscii("\\b");
                        break;
                    case (byte)'\f':
                        destination.AppendAscii("\\f");
                        break;
                    case (byte)'\n':
                        destination.AppendAscii("\\n");
                        break;
                    case (byte)'\r':
                        destination.AppendAscii("\\r");
                        break;
                    case (byte)'\t':
                        destination.AppendAscii("\\t");
                        break;
                    default:
                        AppendUnicodeEscape(destination, current);
                        break;
                }

                index++;
                start = index;
                continue;
            }

            int rune = GoUtf8.DecodeRune(value[index..], out int size);
            if (rune == GoUtf8.RuneError && size == 1)
            {
                destination.Append(value[start..index]);
                destination.AppendAscii("\\ufffd");
                index++;
                start = index;
                continue;
            }

            if (rune is 0x2028 or 0x2029)
            {
                destination.Append(value[start..index]);
                AppendLineSeparatorEscape(destination, (byte)rune);
                index += size;
                start = index;
                continue;
            }

            index += size;
        }

        destination.Append(value[start..]);
        destination.Append((byte)'"');
    }

    /// <summary>
    /// Appends a float as Go's encoder does, or returns the error Go reports for NaN and infinities.
    /// </summary>
    /// <param name="destination">The destination.</param>
    /// <param name="value">The value; a 32-bit value must already be a <see cref="float" />.</param>
    /// <param name="bitSize">32 or 64.</param>
    /// <returns>The error, or <see langword="null" />.</returns>
    internal static GoJsonError? AppendFloat(GoByteBuilder destination, double value, int bitSize)
    {
        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            return new GoJsonError(
                GoJsonErrorKind.UnsupportedValue,
                string.Concat("json: unsupported value: ", GoStrconv.FormatFloat(value, 'g', -1, bitSize)),
                0);
        }

        // Like ES6 number formatting: exponent form for very small and very large magnitudes, compared at the
        // value's own precision.
        double magnitude = Math.Abs(value);
        char format = 'f';
        if (magnitude != 0)
        {
            bool exponent = bitSize == 32
                ? (float)magnitude < 1e-6f || (float)magnitude >= 1e21f
                : magnitude < 1e-6 || magnitude >= 1e21;
            if (exponent)
            {
                format = 'e';
            }
        }

        string text = GoStrconv.FormatFloat(value, format, -1, bitSize);
        int length = text.Length;
        if (format == 'e' && length >= 4 && text[length - 4] == 'e' && text[length - 3] == '-' && text[length - 2] == '0')
        {
            // Go writes e-07 as e-7.
            text = string.Concat(text.AsSpan(0, length - 2), text.AsSpan(length - 1));
        }

        destination.AppendAscii(text);
        return null;
    }

    private static GoJsonError? AppendValue(GoByteBuilder destination, GoJsonNode root, bool escapeHtml)
    {
        // Go encodes recursively; an explicit stack keeps deep trees off the call stack.
        var nodes = new List<GoJsonNode> { root };
        var positions = new List<int> { -1 };
        while (nodes.Count > 0)
        {
            int top = nodes.Count - 1;
            GoJsonNode node = nodes[top];
            int position = positions[top];
            if (position < 0)
            {
                if (node.Kind is GoJsonKind.Array or GoJsonKind.Object && !node.IsNil)
                {
                    destination.Append(node.Kind == GoJsonKind.Array ? (byte)'[' : (byte)'{');
                    positions[top] = 0;
                    continue;
                }

                GoJsonError? error = AppendScalar(destination, node, escapeHtml);
                if (error is not null)
                {
                    return error;
                }

                nodes.RemoveAt(top);
                positions.RemoveAt(top);
                continue;
            }

            int count = node.Kind == GoJsonKind.Array ? node.Elements!.Count : node.Members!.Count;
            if (position == count)
            {
                destination.Append(node.Kind == GoJsonKind.Array ? (byte)']' : (byte)'}');
                nodes.RemoveAt(top);
                positions.RemoveAt(top);
                continue;
            }

            if (position > 0)
            {
                destination.Append((byte)',');
            }

            positions[top] = position + 1;
            GoJsonNode child;
            if (node.Kind == GoJsonKind.Array)
            {
                child = node.Elements![position];
            }
            else
            {
                GoJsonMember member = node.Members![position];
                AppendString(destination, member.Key, escapeHtml);
                destination.Append((byte)':');
                child = member.Value;
            }

            nodes.Add(child);
            positions.Add(-1);
        }

        return null;
    }

    private static GoJsonError? AppendScalar(GoByteBuilder destination, GoJsonNode node, bool escapeHtml)
    {
        switch (node.Kind)
        {
            case GoJsonKind.Bool:
                destination.AppendAscii(node.BoolValue ? "true" : "false");
                return null;
            case GoJsonKind.Int64:
                destination.AppendAscii(GoStrconv.FormatInt(node.Int64Value));
                return null;
            case GoJsonKind.UInt64:
                destination.AppendAscii(GoStrconv.FormatUint(node.UInt64Value));
                return null;
            case GoJsonKind.Float32:
                return AppendFloat(destination, node.FloatValue, 32);
            case GoJsonKind.Float64:
                return AppendFloat(destination, node.FloatValue, 64);
            case GoJsonKind.String:
                AppendString(destination, node.Data, escapeHtml);
                return null;
            case GoJsonKind.Bytes when node.Data is { } bytes:
                AppendBase64(destination, bytes);
                return null;
            case GoJsonKind.MarshalJson:
                return AppendMarshalJson(destination, node, escapeHtml);
            case GoJsonKind.Unsupported:
                return new GoJsonError(GoJsonErrorKind.UnsupportedType, string.Concat("json: unsupported type: ", node.TypeName), 0);
            case GoJsonKind.UnsupportedValue:
                return new GoJsonError(GoJsonErrorKind.UnsupportedValue, string.Concat("json: unsupported value: ", node.TypeName), 0);
            default:
                destination.AppendAscii("null");
                return null;
        }
    }

    private static GoJsonError? AppendMarshalJson(GoByteBuilder destination, GoJsonNode node, bool escapeHtml)
    {
        string? message = node.MarshalError;
        if (message is null && !TryAppendCompact(destination, node.Data, escapeHtml, out GoJsonError? syntax))
        {
            message = syntax!.Message;
        }

        return message is null
            ? null
            : new GoJsonError(
                GoJsonErrorKind.Marshaler,
                string.Concat("json: error calling MarshalJSON for type ", node.TypeName, ": ", message),
                0);
    }

    private static void AppendBase64(GoByteBuilder destination, byte[] value)
    {
        destination.Append((byte)'"');
        var encoded = new byte[Base64.GetMaxEncodedToUtf8Length(value.Length)];
        Base64.EncodeToUtf8(value, encoded, out _, out int written);
        destination.Append(encoded.AsSpan(0, written));
        destination.Append((byte)'"');
    }

    private static void AppendUnicodeEscape(GoByteBuilder destination, byte value)
    {
        destination.AppendAscii("\\u00");
        destination.Append((byte)Hex[value >> 4]);
        destination.Append((byte)Hex[value & 0xF]);
    }

    private static void AppendLineSeparatorEscape(GoByteBuilder destination, byte lastByte)
    {
        destination.AppendAscii("\\u202");
        destination.Append((byte)Hex[lastByte & 0xF]);
    }

    private static void AppendNewline(GoByteBuilder destination, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> indent, int depth)
    {
        destination.Append((byte)'\n');
        destination.Append(prefix);
        for (int level = 0; level < depth; level++)
        {
            destination.Append(indent);
        }
    }
}

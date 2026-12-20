using System.Text;

namespace Picket.Engine;

/// <summary>
/// Decodes JSON as Go's <c>json.Unmarshal(data, &amp;v)</c> does when <c>v</c> is an <c>interface{}</c>.
/// </summary>
/// <remarks>
/// Go first validates the whole document, so a syntax error leaves <c>v</c> nil. A number too large for a
/// <c>float64</c> is not fatal: Go stores nil in its place, finishes decoding, and returns the first such error, so
/// the decoded value is still useful (Sprig's <c>fromJson</c> returns it). Strings coerce invalid UTF-8 and unpaired
/// surrogate escapes to U+FFFD, and a later duplicate object key replaces an earlier one.
/// </remarks>
internal static class GoJsonDecoder
{
    /// <summary>
    /// Reports whether the bytes are one valid JSON value, as <c>json.Valid</c> does.
    /// </summary>
    /// <param name="data">The document.</param>
    /// <returns><see langword="true" /> when the document is valid.</returns>
    internal static bool Valid(ReadOnlySpan<byte> data)
    {
        return GoJsonScanner.Valid(data);
    }

    /// <summary>
    /// Decodes a document into a Go <c>interface{}</c> value.
    /// </summary>
    /// <param name="data">The document.</param>
    /// <param name="value">
    /// The value Go stores, even on failure: <see cref="GoJsonNode.Null" /> after a syntax error, or the tree with nil
    /// in place of each number that did not fit a <c>float64</c>.
    /// </param>
    /// <param name="error">The error Go returns.</param>
    /// <returns><see langword="true" /> when Go returns no error.</returns>
    internal static bool TryUnmarshal(ReadOnlySpan<byte> data, out GoJsonNode value, out GoJsonError? error)
    {
        error = GoJsonScanner.CheckValid(data);
        if (error is not null)
        {
            value = GoJsonNode.Null;
            return false;
        }

        var reader = new GoJsonReader(data);
        value = ReadTree(ref reader, ref error);
        return error is null;
    }

    /// <summary>
    /// Unquotes a JSON string literal that <see cref="GoJsonScanner" /> accepted, as Go's <c>unquoteBytes</c> does.
    /// </summary>
    /// <param name="literal">The literal, including its quotes.</param>
    /// <returns>The string bytes, always valid UTF-8.</returns>
    internal static byte[] Unquote(ReadOnlySpan<byte> literal)
    {
        ReadOnlySpan<byte> source = literal[1..^1];
        int read = 0;
        while (read < source.Length)
        {
            byte value = source[read];
            if (value is (byte)'\\' or (byte)'"' or < (byte)' ')
            {
                break;
            }

            if (value < GoUtf8.RuneSelf)
            {
                read++;
                continue;
            }

            int rune = GoUtf8.DecodeRune(source[read..], out int size);
            if (rune == GoUtf8.RuneError && size == 1)
            {
                break;
            }

            read += size;
        }

        if (read == source.Length)
        {
            return source.ToArray();
        }

        var builder = new GoByteBuilder(source.Length + (2 * GoUtf8.UtfMax));
        builder.Append(source[..read]);
        while (read < source.Length)
        {
            byte value = source[read];
            if (value == '\\')
            {
                read++;
                byte escape = source[read];
                if (escape != 'u')
                {
                    builder.Append(escape switch
                    {
                        (byte)'b' => (byte)'\b',
                        (byte)'f' => (byte)'\f',
                        (byte)'n' => (byte)'\n',
                        (byte)'r' => (byte)'\r',
                        (byte)'t' => (byte)'\t',
                        _ => escape,
                    });
                    read++;
                    continue;
                }

                read--;
                int rune = ReadHexEscape(source[read..]);
                read += 6;
                if (rune is >= 0xD800 and < 0xE000)
                {
                    int low = ReadHexEscape(source[read..]);
                    if (rune < 0xDC00 && low is >= 0xDC00 and < 0xE000)
                    {
                        read += 6;
                        builder.AppendRune((((rune - 0xD800) << 10) | (low - 0xDC00)) + 0x10000);
                        continue;
                    }

                    rune = GoUtf8.RuneError;
                }

                builder.AppendRune(rune);
            }
            else if (value < GoUtf8.RuneSelf)
            {
                builder.Append(value);
                read++;
            }
            else
            {
                int rune = GoUtf8.DecodeRune(source[read..], out int size);
                read += size;
                builder.AppendRune(rune);
            }
        }

        return builder.ToArray();
    }

    private static int ReadHexEscape(ReadOnlySpan<byte> source)
    {
        if (source.Length < 6 || source[0] != '\\' || source[1] != 'u')
        {
            return -1;
        }

        int rune = 0;
        foreach (byte value in source[2..6])
        {
            int digit = value switch
            {
                >= (byte)'0' and <= (byte)'9' => value - '0',
                >= (byte)'a' and <= (byte)'f' => value - 'a' + 10,
                >= (byte)'A' and <= (byte)'F' => value - 'A' + 10,
                _ => -1,
            };
            if (digit < 0)
            {
                return -1;
            }

            rune = (rune * 16) + digit;
        }

        return rune;
    }

    private static GoJsonNode ReadTree(ref GoJsonReader reader, ref GoJsonError? error)
    {
        // Each open container is a List<GoJsonNode> or a List<GoJsonMember>; objects keep their pending key.
        var containers = new List<object>();
        var keys = new List<byte[]>();
        while (true)
        {
            reader.SkipSpace();
            GoJsonNode completed;
            switch (reader.Current)
            {
                case (byte)'[':
                    reader.Advance();
                    reader.SkipSpace();
                    if (reader.Current != ']')
                    {
                        containers.Add(new List<GoJsonNode>());
                        continue;
                    }

                    reader.Advance();
                    completed = GoJsonNode.FromArray(Array.Empty<GoJsonNode>());
                    break;
                case (byte)'{':
                    reader.Advance();
                    reader.SkipSpace();
                    if (reader.Current != '}')
                    {
                        containers.Add(new List<GoJsonMember>());
                        keys.Add(reader.ReadKey());
                        continue;
                    }

                    reader.Advance();
                    completed = GoJsonNode.FromObject(Array.Empty<GoJsonMember>());
                    break;
                default:
                    completed = ReadLiteral(ref reader, ref error);
                    break;
            }

            while (true)
            {
                if (containers.Count == 0)
                {
                    return completed;
                }

                object container = containers[^1];
                if (container is List<GoJsonNode> elements)
                {
                    elements.Add(completed);
                }
                else
                {
                    ((List<GoJsonMember>)container).Add(new GoJsonMember(keys[^1], completed));
                }

                reader.SkipSpace();
                byte separator = reader.Current;
                reader.Advance();
                if (separator == ',')
                {
                    if (container is List<GoJsonMember>)
                    {
                        keys[^1] = reader.ReadKey();
                    }

                    break;
                }

                containers.RemoveAt(containers.Count - 1);
                if (container is List<GoJsonNode> finished)
                {
                    completed = GoJsonNode.FromArray(finished);
                }
                else
                {
                    keys.RemoveAt(keys.Count - 1);
                    completed = GoJsonNode.FromObject(ToMap((List<GoJsonMember>)container));
                }
            }
        }
    }

    private static GoJsonNode ReadLiteral(ref GoJsonReader reader, ref GoJsonError? error)
    {
        ReadOnlySpan<byte> literal = reader.ReadLiteral();
        switch (literal[0])
        {
            case (byte)'n':
                return GoJsonNode.Null;
            case (byte)'t':
                return GoJsonNode.True;
            case (byte)'f':
                return GoJsonNode.False;
            case (byte)'"':
                return GoJsonNode.FromString(Unquote(literal));
        }

        if (GoStrconv.TryParseFloat(literal, 64, out double number, out _))
        {
            return GoJsonNode.FromFloat64(number);
        }

        // Go reports the offset one past the byte after the number.
        error ??= new GoJsonError(
            GoJsonErrorKind.UnmarshalType,
            string.Concat("json: cannot unmarshal number ", Encoding.ASCII.GetString(literal), " into Go value of type float64"),
            reader.Position + 1);
        return GoJsonNode.Null;
    }

    private static GoJsonMember[] ToMap(List<GoJsonMember> members)
    {
        // A Go map keeps the last value stored for each key and encodes in key order.
        var order = new int[members.Count];
        for (int index = 0; index < order.Length; index++)
        {
            order[index] = index;
        }

        Array.Sort(order, (left, right) =>
        {
            int comparison = members[left].Key.AsSpan().SequenceCompareTo(members[right].Key);
            return comparison != 0 ? comparison : left.CompareTo(right);
        });

        var map = new List<GoJsonMember>(order.Length);
        for (int index = 0; index < order.Length; index++)
        {
            GoJsonMember member = members[order[index]];
            if (index + 1 < order.Length && members[order[index + 1]].Key.AsSpan().SequenceEqual(member.Key))
            {
                continue;
            }

            map.Add(member);
        }

        return [.. map];
    }
}

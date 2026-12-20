using System.Numerics;

namespace Picket.Report;

/// <summary>
/// Go's <c>encoding/asn1.Unmarshal</c> for the field types in <see cref="GoX509Asn1Kind" />, with Go's parsing
/// rules and error text.
/// </summary>
/// <remarks>
/// As in Go, a struct may be followed by extra elements inside its SEQUENCE, an optional field that does not match
/// leaves its zero value and the same bytes for the next field, and an explicit tag's own length is not checked
/// against the element it wraps.
/// </remarks>
internal static class GoX509Asn1
{
    private const int ClassUniversal = 0;
    private const int ClassContextSpecific = 2;

    /// <summary>Unmarshals DER into a Go value, as <c>asn1.Unmarshal(b, &amp;v)</c> does.</summary>
    /// <param name="data">The DER bytes.</param>
    /// <param name="field">The Go type.</param>
    /// <param name="value">The filled value.</param>
    /// <param name="rest">The number of bytes after the value (Go's <c>len(rest)</c>).</param>
    /// <returns>The Go error text, or <see langword="null" /> on success.</returns>
    internal static string? Unmarshal(ReadOnlySpan<byte> data, GoX509Asn1Field field, out GoX509Asn1Value value, out int rest)
    {
        value = new GoX509Asn1Value(field);
        rest = 0;
        string? error = ParseField(value, data, 0, out int offset);
        if (error is not null)
        {
            return error;
        }

        rest = data.Length - offset;
        return null;
    }

    /// <summary>Formats Go's <c>asn1.SyntaxError</c> text.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The error text.</returns>
    internal static string Syntax(string message)
    {
        return "asn1: syntax error: " + message;
    }

    /// <summary>Formats Go's <c>asn1.StructuralError</c> text.</summary>
    /// <param name="message">The message.</param>
    /// <returns>The error text.</returns>
    internal static string Structural(string message)
    {
        return "asn1: structure error: " + message;
    }

    private static string? ParseField(GoX509Asn1Value value, ReadOnlySpan<byte> bytes, int initialOffset, out int offset)
    {
        GoX509Asn1Field field = value.Field;
        offset = initialOffset;
        if (offset == bytes.Length)
        {
            return field.Optional ? null : Syntax("sequence truncated");
        }

        string? error = ParseTagAndLength(bytes, offset, out GoX509Asn1TagAndLength t, out offset);
        if (error is not null)
        {
            return error;
        }

        if (field.Explicit)
        {
            if (offset == bytes.Length)
            {
                return Structural("explicit tag has no child");
            }

            if (t.Class == ClassContextSpecific && t.Tag == field.Tag && (t.Length == 0 || t.IsCompound))
            {
                if (field.Kind != GoX509Asn1Kind.RawValue)
                {
                    if (t.Length > 0)
                    {
                        error = ParseTagAndLength(bytes, offset, out t, out offset);
                        if (error is not null)
                        {
                            return error;
                        }
                    }
                    else
                    {
                        return Structural("zero length explicit tag was not an asn1.Flag");
                    }
                }
            }
            else
            {
                if (field.Optional)
                {
                    offset = initialOffset;
                    return null;
                }

                return Structural("explicitly tagged member didn't match");
            }
        }

        UniversalType(field.Kind, out bool matchAny, out int universalTag, out bool compound);
        bool matchAnyClassAndTag = matchAny;
        int expectedClass = ClassUniversal;
        int expectedTag = universalTag;
        if (!field.Explicit && field.Tag is int implicitTag)
        {
            expectedClass = ClassContextSpecific;
            expectedTag = implicitTag;
            matchAnyClassAndTag = false;
        }

        if ((!matchAnyClassAndTag && (t.Class != expectedClass || t.Tag != expectedTag)) || (!matchAny && t.IsCompound != compound))
        {
            if (field.Optional)
            {
                offset = initialOffset;
                return null;
            }

            return Structural(string.Concat(
                "tags don't match (",
                SprigCryptoText.Decimal(expectedTag),
                " vs ",
                t.Format(),
                ") ",
                field.FormatParameters(),
                " ",
                field.TypeName,
                " @",
                SprigCryptoText.Decimal(offset)));
        }

        if (InvalidLength(offset, t.Length, bytes.Length))
        {
            return Syntax("data truncated");
        }

        ReadOnlySpan<byte> inner = bytes.Slice(offset, t.Length);
        offset += t.Length;
        switch (field.Kind)
        {
            case GoX509Asn1Kind.RawValue:
                value.RawClass = t.Class;
                value.RawTag = t.Tag;
                value.Bytes = inner.ToArray();
                value.RawFullBytes = bytes[initialOffset..offset].ToArray();
                return null;
            case GoX509Asn1Kind.ObjectIdentifier:
                error = ParseObjectIdentifier(inner, out int[] oid);
                value.ObjectIdentifier = oid;
                return error;
            case GoX509Asn1Kind.BitString:
                return ParseBitString(inner, value);
            case GoX509Asn1Kind.BigInt:
                error = CheckInteger(inner);
                if (error is null)
                {
                    value.BigInt = new BigInteger(inner, isUnsigned: false, isBigEndian: true);
                }

                return error;
            case GoX509Asn1Kind.Int:
                error = ParseInt64(inner, out long parsed);
                if (error is null)
                {
                    value.Int = parsed;
                }

                return error;
            case GoX509Asn1Kind.OctetString:
                value.Bytes = inner.ToArray();
                return null;
            case GoX509Asn1Kind.Struct:
                int innerOffset = 0;
                foreach (GoX509Asn1Value child in value.Fields)
                {
                    error = ParseField(child, inner, innerOffset, out innerOffset);
                    if (error is not null)
                    {
                        return error;
                    }
                }

                return null;
            default:
                return ParseSequenceOf(inner, value);
        }
    }

    private static string? ParseSequenceOf(ReadOnlySpan<byte> bytes, GoX509Asn1Value value)
    {
        GoX509Asn1Field element = value.Field.Element!;
        int count = 0;
        for (int offset = 0; offset < bytes.Length;)
        {
            string? error = ParseTagAndLength(bytes, offset, out GoX509Asn1TagAndLength t, out offset);
            if (error is not null)
            {
                return error;
            }

            int tag = t.Tag switch
            {
                22 or 27 or 20 or 12 or 18 or 30 => 19,
                24 or 23 => 23,
                _ => t.Tag,
            };
            if (t.Class != ClassUniversal || !t.IsCompound || tag != 16)
            {
                return Structural("sequence tag mismatch");
            }

            if (InvalidLength(offset, t.Length, bytes.Length))
            {
                return Syntax("truncated sequence");
            }

            offset += t.Length;
            count++;
        }

        var elements = new List<GoX509Asn1Value>(count);
        int position = 0;
        for (int i = 0; i < count; i++)
        {
            var item = new GoX509Asn1Value(element);
            elements.Add(item);
            string? error = ParseField(item, bytes, position, out position);
            if (error is not null)
            {
                return error;
            }
        }

        value.Elements = elements;
        return null;
    }

    private static void UniversalType(GoX509Asn1Kind kind, out bool matchAny, out int tag, out bool compound)
    {
        matchAny = false;
        compound = false;
        switch (kind)
        {
            case GoX509Asn1Kind.RawValue:
                matchAny = true;
                tag = -1;
                break;
            case GoX509Asn1Kind.ObjectIdentifier:
                tag = 6;
                break;
            case GoX509Asn1Kind.BitString:
                tag = 3;
                break;
            case GoX509Asn1Kind.OctetString:
                tag = 4;
                break;
            case GoX509Asn1Kind.Struct:
            case GoX509Asn1Kind.StructSlice:
                tag = 16;
                compound = true;
                break;
            default:
                tag = 2;
                break;
        }
    }

    private static bool InvalidLength(int offset, int length, int sliceLength)
    {
        long end = (long)offset + length;
        return end > sliceLength;
    }

    private static string? ParseTagAndLength(ReadOnlySpan<byte> bytes, int initialOffset, out GoX509Asn1TagAndLength result, out int offset)
    {
        result = default;
        offset = initialOffset;
        if (offset >= bytes.Length)
        {
            return "asn1: internal error in parseGoX509Asn1TagAndLength";
        }

        byte b = bytes[offset++];
        int tagClass = b >> 6;
        bool isCompound = (b & 0x20) == 0x20;
        int tag = b & 0x1f;
        if (tag == 0x1f)
        {
            string? error = ParseBase128Int(bytes, offset, out tag, out offset);
            if (error is not null)
            {
                return error;
            }

            if (tag < 0x1f)
            {
                return Syntax("non-minimal tag");
            }
        }

        if (offset >= bytes.Length)
        {
            return Syntax("truncated tag or length");
        }

        b = bytes[offset++];
        int length;
        if ((b & 0x80) == 0)
        {
            length = b & 0x7f;
        }
        else
        {
            int numBytes = b & 0x7f;
            if (numBytes == 0)
            {
                return Syntax("indefinite length found (not DER)");
            }

            length = 0;
            for (int i = 0; i < numBytes; i++)
            {
                if (offset >= bytes.Length)
                {
                    return Syntax("truncated tag or length");
                }

                b = bytes[offset++];
                if (length >= 1 << 23)
                {
                    return Structural("length too large");
                }

                length <<= 8;
                length |= b;
                if (length == 0)
                {
                    return Structural("superfluous leading zeros in length");
                }
            }

            if (length < 0x80)
            {
                return Structural("non-minimal length");
            }
        }

        result = new GoX509Asn1TagAndLength(tagClass, tag, length, isCompound);
        return null;
    }

    private static string? ParseBase128Int(ReadOnlySpan<byte> bytes, int initialOffset, out int value, out int offset)
    {
        value = 0;
        offset = initialOffset;
        long result = 0;
        for (int shifted = 0; offset < bytes.Length; shifted++)
        {
            if (shifted == 5)
            {
                return Structural("base 128 integer too large");
            }

            result <<= 7;
            byte b = bytes[offset];
            if (shifted == 0 && b == 0x80)
            {
                return Syntax("integer is not minimally encoded");
            }

            result |= (long)(b & 0x7f);
            offset++;
            if ((b & 0x80) == 0)
            {
                value = (int)result;
                return result > int.MaxValue ? Structural("base 128 integer too large") : null;
            }
        }

        return Syntax("truncated base 128 integer");
    }

    private static string? ParseObjectIdentifier(ReadOnlySpan<byte> bytes, out int[] oid)
    {
        oid = [];
        if (bytes.IsEmpty)
        {
            return Syntax("zero length OBJECT IDENTIFIER");
        }

        var components = new int[bytes.Length + 1];
        string? error = ParseBase128Int(bytes, 0, out int first, out int offset);
        if (error is not null)
        {
            return error;
        }

        if (first < 80)
        {
            components[0] = first / 40;
            components[1] = first % 40;
        }
        else
        {
            components[0] = 2;
            components[1] = first - 80;
        }

        int count = 2;
        while (offset < bytes.Length)
        {
            error = ParseBase128Int(bytes, offset, out int component, out offset);
            if (error is not null)
            {
                return error;
            }

            components[count++] = component;
        }

        oid = components.AsSpan(0, count).ToArray();
        return null;
    }

    private static string? ParseBitString(ReadOnlySpan<byte> bytes, GoX509Asn1Value value)
    {
        if (bytes.IsEmpty)
        {
            return Syntax("zero length BIT STRING");
        }

        int paddingBits = bytes[0];
        if (paddingBits > 7
            || (bytes.Length == 1 && paddingBits > 0)
            || (bytes[^1] & ((1 << paddingBits) - 1)) != 0)
        {
            return Syntax("invalid padding bits in BIT STRING");
        }

        value.BitLength = ((bytes.Length - 1) * 8) - paddingBits;
        value.Bytes = bytes[1..].ToArray();
        return null;
    }

    private static string? CheckInteger(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return Structural("empty integer");
        }

        if (bytes.Length == 1)
        {
            return null;
        }

        if ((bytes[0] == 0x00 && (bytes[1] & 0x80) == 0) || (bytes[0] == 0xff && (bytes[1] & 0x80) == 0x80))
        {
            return Structural("integer not minimally-encoded");
        }

        return null;
    }

    private static string? ParseInt64(ReadOnlySpan<byte> bytes, out long value)
    {
        value = 0;
        string? error = CheckInteger(bytes);
        if (error is not null)
        {
            return error;
        }

        if (bytes.Length > 8)
        {
            return Structural("integer too large");
        }

        foreach (byte b in bytes)
        {
            value = (value << 8) | b;
        }

        int shift = 64 - (bytes.Length * 8);
        if (shift < 64)
        {
            value = (value << shift) >> shift;
        }

        return null;
    }
}

using System.Numerics;

namespace Picket.Report;

/// <summary>
/// A reader over DER bytes with the semantics of <c>golang.org/x/crypto/cryptobyte.String</c>, which Go's
/// <c>crypto/x509</c> certificate parser uses: each read reports success and advances past what it consumed.
/// </summary>
/// <remarks>
/// Tags are single identifier octets (low-tag-number form only), lengths must be minimal DER definite lengths of at
/// most four octets, and integers must be minimally encoded, exactly as cryptobyte enforces.
/// </remarks>
internal ref struct GoX509ByteString
{
    private ReadOnlySpan<byte> _data;

    /// <summary>Creates a reader.</summary>
    /// <param name="data">The bytes.</param>
    internal GoX509ByteString(ReadOnlySpan<byte> data)
    {
        _data = data;
    }

    /// <summary>Gets the unread bytes.</summary>
    internal readonly ReadOnlySpan<byte> Span => _data;

    /// <summary>Gets whether all bytes were read.</summary>
    internal readonly bool IsEmpty => _data.IsEmpty;

    /// <summary>Reads an element's contents and its tag (<c>ReadAnyASN1</c>).</summary>
    /// <param name="content">The contents.</param>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAnyAsn1(out GoX509ByteString content, out byte tag)
    {
        return Read(out content, out tag, skipHeader: true);
    }

    /// <summary>Reads a whole element, header included, and its tag (<c>ReadAnyASN1Element</c>).</summary>
    /// <param name="element">The element bytes.</param>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAnyAsn1Element(out GoX509ByteString element, out byte tag)
    {
        return Read(out element, out tag, skipHeader: false);
    }

    /// <summary>Reads the contents of an element with the given tag (<c>ReadASN1</c>).</summary>
    /// <param name="content">The contents.</param>
    /// <param name="tag">The expected identifier octet.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1(out GoX509ByteString content, byte tag)
    {
        return ReadAnyAsn1(out content, out byte actual) && actual == tag;
    }

    /// <summary>Reads a whole element with the given tag (<c>ReadASN1Element</c>).</summary>
    /// <param name="element">The element bytes.</param>
    /// <param name="tag">The expected identifier octet.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1Element(out GoX509ByteString element, byte tag)
    {
        return ReadAnyAsn1Element(out element, out byte actual) && actual == tag;
    }

    /// <summary>Returns whether the next element starts with the given identifier octet (<c>PeekASN1Tag</c>).</summary>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether it matches.</returns>
    internal readonly bool PeekAsn1Tag(byte tag)
    {
        return !_data.IsEmpty && _data[0] == tag;
    }

    /// <summary>Skips an element with the given tag if one is next (<c>SkipOptionalASN1</c>).</summary>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether the operation succeeded.</returns>
    internal bool SkipOptionalAsn1(byte tag)
    {
        if (!PeekAsn1Tag(tag))
        {
            return true;
        }

        return ReadAsn1(out _, tag);
    }

    /// <summary>Reads an element's contents if the next element has the given tag (<c>ReadOptionalASN1</c>).</summary>
    /// <param name="content">The contents, or empty when absent.</param>
    /// <param name="present">Whether the element was present.</param>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether the operation succeeded.</returns>
    internal bool ReadOptionalAsn1(out GoX509ByteString content, out bool present, byte tag)
    {
        present = PeekAsn1Tag(tag);
        if (!present)
        {
            content = default;
            return true;
        }

        return ReadAsn1(out content, tag);
    }

    /// <summary>Reads an INTEGER of any size (<c>ReadASN1Integer</c> into a <c>*big.Int</c>).</summary>
    /// <param name="value">The value.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1BigInteger(out BigInteger value)
    {
        value = default;
        if (!ReadAsn1(out GoX509ByteString content, GoX509Der.IntegerTag) || !IsMinimalInteger(content._data))
        {
            return false;
        }

        value = new BigInteger(content._data, isUnsigned: false, isBigEndian: true);
        return true;
    }

    /// <summary>Reads an INTEGER that fits in 64 bits (<c>ReadASN1Integer</c> into an <c>*int</c>).</summary>
    /// <param name="value">The value.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1Int64(out long value)
    {
        return ReadAsn1Int64WithTag(out value, GoX509Der.IntegerTag);
    }

    /// <summary>Reads a 64-bit INTEGER with an implicit tag (<c>ReadASN1Int64WithTag</c>).</summary>
    /// <param name="value">The value.</param>
    /// <param name="tag">The identifier octet.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1Int64WithTag(out long value, byte tag)
    {
        value = 0;
        if (!ReadAsn1(out GoX509ByteString content, tag) || !IsMinimalInteger(content._data) || content._data.Length > 8)
        {
            return false;
        }

        value = SignExtend(content._data);
        return true;
    }

    /// <summary>
    /// Reads an optional explicitly tagged INTEGER, defaulting when absent (<c>ReadOptionalASN1Integer</c>).
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="tag">The explicit identifier octet.</param>
    /// <param name="defaultValue">The value when absent.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadOptionalAsn1Int64(out long value, byte tag, long defaultValue)
    {
        value = defaultValue;
        if (!ReadOptionalAsn1(out GoX509ByteString inner, out bool present, tag))
        {
            return false;
        }

        if (!present)
        {
            return true;
        }

        return inner.ReadAsn1Int64(out value) && inner.IsEmpty;
    }

    /// <summary>Reads a DER BOOLEAN (<c>ReadASN1Boolean</c>).</summary>
    /// <param name="value">The value.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1Boolean(out bool value)
    {
        value = false;
        if (!ReadAsn1(out GoX509ByteString content, GoX509Der.BooleanTag) || content._data.Length != 1)
        {
            return false;
        }

        switch (content._data[0])
        {
            case 0x00:
                return true;
            case 0xff:
                value = true;
                return true;
            default:
                return false;
        }
    }

    /// <summary>Reads a BIT STRING (<c>ReadASN1BitString</c>).</summary>
    /// <param name="bytes">The packed bits.</param>
    /// <param name="bitLength">The number of valid bits.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1BitString(out ReadOnlySpan<byte> bytes, out int bitLength)
    {
        bytes = default;
        bitLength = 0;
        if (!ReadAsn1(out GoX509ByteString content, GoX509Der.BitStringTag) || content._data.IsEmpty)
        {
            return false;
        }

        int paddingBits = content._data[0];
        ReadOnlySpan<byte> rest = content._data[1..];
        if (paddingBits > 7
            || (rest.IsEmpty && paddingBits != 0)
            || (!rest.IsEmpty && (rest[^1] & ((1 << paddingBits) - 1)) != 0))
        {
            return false;
        }

        bytes = rest;
        bitLength = (rest.Length * 8) - paddingBits;
        return true;
    }

    /// <summary>Reads an OBJECT IDENTIFIER whose components fit in 31 bits (<c>ReadASN1ObjectIdentifier</c>).</summary>
    /// <param name="oid">The components.</param>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1ObjectIdentifier(out int[] oid)
    {
        oid = [];
        if (!ReadAsn1(out GoX509ByteString content, GoX509Der.ObjectIdentifierTag) || content._data.IsEmpty)
        {
            return false;
        }

        ReadOnlySpan<byte> bytes = content._data;
        var components = new int[bytes.Length + 1];
        if (!ReadBase128(ref bytes, out int first))
        {
            return false;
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
        while (!bytes.IsEmpty)
        {
            if (!ReadBase128(ref bytes, out int component))
            {
                return false;
            }

            components[count++] = component;
        }

        oid = components.AsSpan(0, count).ToArray();
        return true;
    }

    /// <summary>Reads a UTCTime that cryptobyte accepts (<c>ReadASN1UTCTime</c>).</summary>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1UtcTime()
    {
        return ReadAsn1(out GoX509ByteString content, GoX509Der.UtcTimeTag) && GoX509Time.IsValidUtcTime(content._data);
    }

    /// <summary>Reads a GeneralizedTime that cryptobyte accepts (<c>ReadASN1GeneralizedTime</c>).</summary>
    /// <returns>Whether the read succeeded.</returns>
    internal bool ReadAsn1GeneralizedTime()
    {
        return ReadAsn1(out GoX509ByteString content, GoX509Der.GeneralizedTimeTag) && GoX509Time.IsValidGeneralizedTime(content._data);
    }

    /// <summary>Returns whether integer contents are a minimal two's-complement encoding.</summary>
    /// <param name="bytes">The contents.</param>
    /// <returns>Whether the encoding is valid.</returns>
    internal static bool IsMinimalInteger(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            return false;
        }

        if (bytes.Length == 1)
        {
            return true;
        }

        return !((bytes[0] == 0x00 && (bytes[1] & 0x80) == 0) || (bytes[0] == 0xff && (bytes[1] & 0x80) == 0x80));
    }

    private static long SignExtend(ReadOnlySpan<byte> bytes)
    {
        long value = 0;
        foreach (byte b in bytes)
        {
            value = (value << 8) | b;
        }

        int shift = 64 - (bytes.Length * 8);
        return shift >= 64 ? 0 : (value << shift) >> shift;
    }

    private static bool ReadBase128(ref ReadOnlySpan<byte> bytes, out int value)
    {
        value = 0;
        int result = 0;
        for (int i = 0; !bytes.IsEmpty; i++)
        {
            if (i == 5 || result >= 1 << (31 - 7))
            {
                return false;
            }

            result <<= 7;
            byte b = bytes[0];
            bytes = bytes[1..];
            if (i == 0 && b == 0x80)
            {
                return false;
            }

            result |= b & 0x7f;
            if ((b & 0x80) == 0)
            {
                value = result;
                return true;
            }
        }

        return false;
    }

    private bool Read(out GoX509ByteString output, out byte tag, bool skipHeader)
    {
        // The output may alias this reader (Go's input.ReadASN1(&input, tag)), so it is written only after the
        // reader has advanced.
        tag = 0;
        if (!TryReadHeader(_data, out byte identifier, out int headerLength, out int length))
        {
            output = default;
            return false;
        }

        ReadOnlySpan<byte> element = _data[..length];
        _data = _data[length..];
        tag = identifier;
        output = new GoX509ByteString(skipHeader ? element[headerLength..] : element);
        return true;
    }

    private static bool TryReadHeader(ReadOnlySpan<byte> data, out byte identifier, out int headerLength, out int length)
    {
        identifier = 0;
        headerLength = 0;
        length = 0;
        if (data.Length < 2)
        {
            return false;
        }

        identifier = data[0];
        byte lengthByte = data[1];
        if ((identifier & 0x1f) == 0x1f)
        {
            return false;
        }

        long total;
        if ((lengthByte & 0x80) == 0)
        {
            headerLength = 2;
            total = lengthByte + 2;
        }
        else
        {
            int lengthLength = lengthByte & 0x7f;
            if (lengthLength == 0 || lengthLength > 4 || data.Length < 2 + lengthLength)
            {
                return false;
            }

            uint value = 0;
            for (int i = 0; i < lengthLength; i++)
            {
                value = (value << 8) | data[2 + i];
            }

            if (value < 128 || (value >> ((lengthLength - 1) * 8)) == 0)
            {
                return false;
            }

            headerLength = 2 + lengthLength;
            total = headerLength + (long)value;
        }

        if (total > data.Length)
        {
            return false;
        }

        length = (int)total;
        return true;
    }
}

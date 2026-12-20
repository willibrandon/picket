using System.Globalization;
using System.Numerics;

namespace Picket.Report;

/// <summary>
/// DER encoders that produce the bytes Go's <c>encoding/asn1.Marshal</c> produces for the values x509 marshals.
/// </summary>
internal static class GoX509Der
{
    /// <summary>The universal tag for BOOLEAN.</summary>
    internal const byte BooleanTag = 0x01;

    /// <summary>The universal tag for INTEGER.</summary>
    internal const byte IntegerTag = 0x02;

    /// <summary>The universal tag for BIT STRING.</summary>
    internal const byte BitStringTag = 0x03;

    /// <summary>The universal tag for OCTET STRING.</summary>
    internal const byte OctetStringTag = 0x04;

    /// <summary>The universal tag for NULL.</summary>
    internal const byte NullTag = 0x05;

    /// <summary>The universal tag for OBJECT IDENTIFIER.</summary>
    internal const byte ObjectIdentifierTag = 0x06;

    /// <summary>The universal tag for UTF8String.</summary>
    internal const byte Utf8StringTag = 0x0c;

    /// <summary>The universal tag for PrintableString.</summary>
    internal const byte PrintableStringTag = 0x13;

    /// <summary>The universal tag for UTCTime.</summary>
    internal const byte UtcTimeTag = 0x17;

    /// <summary>The universal tag for GeneralizedTime.</summary>
    internal const byte GeneralizedTimeTag = 0x18;

    /// <summary>The constructed universal tag for SEQUENCE.</summary>
    internal const byte SequenceTag = 0x30;

    /// <summary>The constructed universal tag for SET.</summary>
    internal const byte SetTag = 0x31;

    /// <summary>Encodes a tag, length, and contents.</summary>
    /// <param name="tag">The single identifier octet.</param>
    /// <param name="content">The contents.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Tlv(byte tag, ReadOnlySpan<byte> content)
    {
        int lengthBytes = content.Length < 0x80 ? 0 : (BitOperations.Log2((uint)content.Length) / 8) + 1;
        var result = new byte[2 + lengthBytes + content.Length];
        result[0] = tag;
        if (lengthBytes == 0)
        {
            result[1] = (byte)content.Length;
        }
        else
        {
            result[1] = (byte)(0x80 | lengthBytes);
            for (int i = 0; i < lengthBytes; i++)
            {
                result[2 + i] = (byte)(content.Length >> (8 * (lengthBytes - 1 - i)));
            }
        }

        content.CopyTo(result.AsSpan(2 + lengthBytes));
        return result;
    }

    /// <summary>Encodes a SEQUENCE of already-encoded elements.</summary>
    /// <param name="elements">The encoded elements.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Sequence(params ReadOnlySpan<byte[]> elements)
    {
        return Tlv(SequenceTag, Concat(elements));
    }

    /// <summary>Concatenates encoded elements.</summary>
    /// <param name="elements">The elements.</param>
    /// <returns>The concatenation.</returns>
    internal static byte[] Concat(params ReadOnlySpan<byte[]> elements)
    {
        int length = 0;
        foreach (byte[] element in elements)
        {
            length += element.Length;
        }

        var result = new byte[length];
        int offset = 0;
        foreach (byte[] element in elements)
        {
            element.CopyTo(result, offset);
            offset += element.Length;
        }

        return result;
    }

    /// <summary>Encodes an INTEGER in minimal two's complement.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Integer(BigInteger value)
    {
        return Tlv(IntegerTag, value.ToByteArray(isUnsigned: false, isBigEndian: true));
    }

    /// <summary>Encodes an INTEGER in minimal two's complement.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Integer(long value)
    {
        return Integer(new BigInteger(value));
    }

    /// <summary>Encodes a BOOLEAN as Go does (<c>0xff</c> for true).</summary>
    /// <param name="value">The value.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Boolean(bool value)
    {
        return [BooleanTag, 0x01, value ? (byte)0xff : (byte)0x00];
    }

    /// <summary>Encodes a NULL.</summary>
    /// <returns>The encoding.</returns>
    internal static byte[] Null()
    {
        return [NullTag, 0x00];
    }

    /// <summary>Encodes an OCTET STRING.</summary>
    /// <param name="value">The contents.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] OctetString(ReadOnlySpan<byte> value)
    {
        return Tlv(OctetStringTag, value);
    }

    /// <summary>Encodes a BIT STRING as Go's <c>asn1.BitString</c> marshals.</summary>
    /// <param name="bytes">The packed bits.</param>
    /// <param name="bitLength">The number of valid bits.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] BitString(ReadOnlySpan<byte> bytes, int bitLength)
    {
        var content = new byte[bytes.Length + 1];
        content[0] = (byte)((8 - (bitLength % 8)) % 8);
        bytes.CopyTo(content.AsSpan(1));
        return Tlv(BitStringTag, content);
    }

    /// <summary>Encodes an OBJECT IDENTIFIER.</summary>
    /// <param name="oid">The components.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] ObjectIdentifier(ReadOnlySpan<int> oid)
    {
        var content = new List<byte>(oid.Length + 4);
        AppendBase128(content, (oid[0] * 40L) + oid[1]);
        for (int i = 2; i < oid.Length; i++)
        {
            AppendBase128(content, oid[i]);
        }

        return Tlv(ObjectIdentifierTag, content.ToArray());
    }

    /// <summary>Encodes an explicit context-specific tag around encoded contents.</summary>
    /// <param name="tag">The tag number.</param>
    /// <param name="content">The encoded inner element.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] ContextExplicit(int tag, ReadOnlySpan<byte> content)
    {
        return Tlv((byte)(0xa0 | tag), content);
    }

    /// <summary>Encodes an implicit context-specific primitive element.</summary>
    /// <param name="tag">The tag number.</param>
    /// <param name="content">The contents.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] ContextPrimitive(int tag, ReadOnlySpan<byte> content)
    {
        return Tlv((byte)(0x80 | tag), content);
    }

    /// <summary>
    /// Encodes a UTC time with second precision as Go's <c>asn1.Marshal</c> does: UTCTime for years 1950 through
    /// 2049, otherwise GeneralizedTime.
    /// </summary>
    /// <param name="unixSeconds">The time as seconds since the Unix epoch.</param>
    /// <returns>The encoding.</returns>
    internal static byte[] Time(long unixSeconds)
    {
        DateTime time = DateTimeOffset.FromUnixTimeSeconds(unixSeconds).UtcDateTime;
        if (time.Year is < 1950 or >= 2050)
        {
            return Tlv(GeneralizedTimeTag, SprigCryptoText.Ascii(time.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
        }

        return Tlv(UtcTimeTag, SprigCryptoText.Ascii(time.ToString("yyMMddHHmmss", CultureInfo.InvariantCulture) + "Z"));
    }

    private static void AppendBase128(List<byte> destination, long value)
    {
        int length = 1;
        for (long i = value; i > 127; i >>= 7)
        {
            length++;
        }

        for (int i = length - 1; i >= 0; i--)
        {
            byte octet = (byte)((value >> (i * 7)) & 0x7f);
            if (i != 0)
            {
                octet |= 0x80;
            }

            destination.Add(octet);
        }
    }
}

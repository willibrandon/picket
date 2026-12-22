using Picket.Engine;
using System.Globalization;
using System.Text;

namespace Picket.Report;

/// <summary>
/// Byte-string helpers for building the Go strings Sprig's crypto functions return.
/// </summary>
internal static class SprigCryptoText
{
    /// <summary>Concatenates ASCII text and Go string bytes.</summary>
    /// <param name="prefix">The ASCII prefix.</param>
    /// <param name="value">The bytes that follow.</param>
    /// <returns>The concatenated bytes.</returns>
    internal static byte[] Concat(string prefix, ReadOnlySpan<byte> value)
    {
        var builder = new GoByteBuilder(prefix.Length + value.Length);
        builder.AppendAscii(prefix);
        builder.Append(value);
        return builder.ToArray();
    }

    /// <summary>Concatenates ASCII text, Go string bytes, and more ASCII text.</summary>
    /// <param name="prefix">The ASCII prefix.</param>
    /// <param name="value">The bytes in the middle.</param>
    /// <param name="suffix">The ASCII suffix.</param>
    /// <returns>The concatenated bytes.</returns>
    internal static byte[] Concat(string prefix, ReadOnlySpan<byte> value, string suffix)
    {
        var builder = new GoByteBuilder(prefix.Length + value.Length + suffix.Length);
        builder.AppendAscii(prefix);
        builder.Append(value);
        builder.AppendAscii(suffix);
        return builder.ToArray();
    }

    /// <summary>Returns the bytes of ASCII text.</summary>
    /// <param name="value">The ASCII text.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Ascii(string value)
    {
        var bytes = new byte[value.Length];
        for (int i = 0; i < value.Length; i++)
        {
            bytes[i] = (byte)value[i];
        }

        return bytes;
    }

    /// <summary>Formats an integer as Go's <c>%d</c> does.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The decimal text.</returns>
    internal static string Decimal(long value)
    {
        return value.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>Formats an object identifier as Go's <c>asn1.ObjectIdentifier.String</c> does.</summary>
    /// <param name="oid">The components.</param>
    /// <returns>The dotted text.</returns>
    internal static string FormatOid(ReadOnlySpan<int> oid)
    {
        var builder = new StringBuilder(32);
        for (int i = 0; i < oid.Length; i++)
        {
            if (i > 0)
            {
                builder.Append('.');
            }

            builder.Append(oid[i].ToString(CultureInfo.InvariantCulture));
        }

        return builder.ToString();
    }
}

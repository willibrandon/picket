using System.Buffers;
using System.Text;
using System.Text.Unicode;

namespace Picket.Engine;

/// <summary>
/// Converts between source bytes and report strings the way Gitleaks' Go strings carry them.
/// </summary>
/// <remarks>
/// <para>
/// A Go string is a byte sequence, so Gitleaks reports keep every byte of a finding, including bytes that are not
/// valid UTF-8. Its JSON, SARIF, and JUnit reports write each such byte as <c>\ufffd</c>, while its CSV and template
/// reports and its verbose output write the byte itself.
/// </para>
/// <para>
/// Strict findings keep such a byte as the lone low surrogate <c>U+DC80</c> through <c>U+DCFF</c> whose low byte is the
/// original byte. A .NET string cannot otherwise hold a lone surrogate decoded from UTF-8, so the escape cannot be
/// confused with source text, and encoders that do not know it write it as <c>U+FFFD</c>.
/// </para>
/// </remarks>
internal static class GitleaksText
{
    private const char FirstEscapedByte = '\uDC80';
    private const char LastEscapedByte = '\uDCFF';

    /// <summary>
    /// Decodes UTF-8 as Go ranges over a string: each byte that does not start a valid sequence is kept on its own.
    /// </summary>
    internal static string Decode(ReadOnlySpan<byte> bytes)
    {
        if (Utf8.IsValid(bytes))
        {
            return Encoding.UTF8.GetString(bytes);
        }

        var builder = new StringBuilder(bytes.Length);
        Span<char> chars = stackalloc char[2];
        while (!bytes.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(bytes, out Rune rune, out int consumed) == OperationStatus.Done)
            {
                int length = rune.EncodeToUtf16(chars);
                builder.Append(chars[..length]);
                bytes = bytes[consumed..];
                continue;
            }

            builder.Append((char)(FirstEscapedByte - 0x80 + bytes[0]));
            bytes = bytes[1..];
        }

        return builder.ToString();
    }

    /// <summary>
    /// Returns whether a character is an escaped source byte, and the byte.
    /// </summary>
    internal static bool TryGetEscapedByte(char value, out byte escapedByte)
    {
        if (value is >= FirstEscapedByte and <= LastEscapedByte)
        {
            escapedByte = (byte)(value - FirstEscapedByte + 0x80);
            return true;
        }

        escapedByte = 0;
        return false;
    }

    /// <summary>
    /// Returns whether a string holds an escaped source byte.
    /// </summary>
    internal static bool ContainsEscapedBytes(string value)
    {
        return value.AsSpan().IndexOfAnyInRange(FirstEscapedByte, LastEscapedByte) >= 0;
    }

    /// <summary>
    /// Encodes a string as UTF-8, writing each escaped source byte as the original byte.
    /// </summary>
    internal static byte[] GetBytes(string value)
    {
        if (!ContainsEscapedBytes(value))
        {
            return Encoding.UTF8.GetBytes(value);
        }

        var bytes = new List<byte>(value.Length + 16);
        Span<byte> utf8 = stackalloc byte[4];
        int index = 0;
        while (index < value.Length)
        {
            if (TryGetEscapedByte(value[index], out byte escapedByte))
            {
                bytes.Add(escapedByte);
                index++;
                continue;
            }

            // A lone surrogate that is not an escape encodes as U+FFFD, as Encoding.UTF8 writes it.
            Rune.DecodeFromUtf16(value.AsSpan(index), out Rune rune, out int consumed);
            int length = rune.EncodeToUtf8(utf8);
            for (int i = 0; i < length; i++)
            {
                bytes.Add(utf8[i]);
            }

            index += consumed;
        }

        return [.. bytes];
    }

    /// <summary>
    /// Returns the length of a string in the bytes Gitleaks counts.
    /// </summary>
    internal static int GetByteCount(string value)
    {
        return ContainsEscapedBytes(value) ? GetBytes(value).Length : Encoding.UTF8.GetByteCount(value);
    }
}

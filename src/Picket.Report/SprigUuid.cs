using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Random UUIDs from <c>github.com/google/uuid</c> v1.6.0, which Sprig's <c>uuidv4</c> function formats with
/// <c>uuid.New().String()</c>.
/// </summary>
internal static class SprigUuid
{
    private const int UuidLength = 16;

    /// <summary>
    /// Creates a version 4, RFC 4122 variant UUID from a cryptographic source, as Go's <c>uuid.NewRandom</c> does,
    /// and formats it in lower-case <c>xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx</c> form.
    /// </summary>
    /// <returns>The 36-byte UUID text.</returns>
    internal static byte[] NewRandomString()
    {
        Span<byte> uuid = stackalloc byte[UuidLength];
        RandomNumberGenerator.Fill(uuid);
        uuid[6] = (byte)((uuid[6] & 0x0F) | 0x40);
        uuid[8] = (byte)((uuid[8] & 0x3F) | 0x80);
        return Format(uuid);
    }

    /// <summary>Formats 16 bytes as Go's <c>UUID.String</c> does.</summary>
    /// <param name="uuid">The UUID bytes.</param>
    /// <returns>The 36-byte UUID text.</returns>
    internal static byte[] Format(ReadOnlySpan<byte> uuid)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(uuid.Length, UuidLength);
        byte[] text = new byte[36];
        int written = 0;
        for (int index = 0; index < UuidLength; index++)
        {
            if (index is 4 or 6 or 8 or 10)
            {
                text[written++] = (byte)'-';
            }

            text[written++] = HexDigit(uuid[index] >> 4);
            text[written++] = HexDigit(uuid[index] & 0x0F);
        }

        return text;
    }

    private static byte HexDigit(int value)
    {
        return (byte)(value < 10 ? '0' + value : 'a' + value - 10);
    }
}

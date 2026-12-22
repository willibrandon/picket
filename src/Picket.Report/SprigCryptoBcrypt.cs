using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// bcrypt hashing as <c>golang.org/x/crypto/bcrypt.GenerateFromPassword</c> performs it: version <c>2a</c>, a random
/// 16-byte salt, and bcrypt's own base64 alphabet without padding.
/// </summary>
internal static class SprigCryptoBcrypt
{
    /// <summary>The longest password bcrypt accepts.</summary>
    internal const int MaxPasswordLength = 72;

    /// <summary>The cost Sprig uses (<c>bcrypt.DefaultCost</c>).</summary>
    internal const int DefaultCost = 10;

    private const string Alphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const int SaltSize = 16;
    private const int HashSize = 23;
    private static readonly byte[] s_magic = SprigCryptoText.Ascii("OrpheanBeholderScryDoubt");

    /// <summary>Hashes a password with a random salt.</summary>
    /// <param name="password">The password, at most <see cref="MaxPasswordLength" /> bytes.</param>
    /// <param name="cost">The cost, from 4 through 31.</param>
    /// <returns>The 60-byte hash, such as <c>$2a$10$...</c>.</returns>
    internal static byte[] Generate(ReadOnlySpan<byte> password, int cost)
    {
        Span<byte> salt = stackalloc byte[SaltSize];
        RandomNumberGenerator.Fill(salt);
        return Generate(password, cost, salt);
    }

    /// <summary>Hashes a password with a given salt.</summary>
    /// <param name="password">The password, at most <see cref="MaxPasswordLength" /> bytes.</param>
    /// <param name="cost">The cost, from 4 through 31.</param>
    /// <param name="salt">The 16-byte salt.</param>
    /// <returns>The 60-byte hash.</returns>
    internal static byte[] Generate(ReadOnlySpan<byte> password, int cost, ReadOnlySpan<byte> salt)
    {
        var key = new byte[password.Length + 1];
        password.CopyTo(key);
        var cipher = new SprigCryptoBlowfish(key, salt);
        long rounds = 1L << cost;
        for (long i = 0; i < rounds; i++)
        {
            cipher.ExpandKey(key);
            cipher.ExpandKey(salt);
        }

        byte[] data = [.. s_magic];
        for (int i = 0; i < data.Length; i += 8)
        {
            for (int j = 0; j < 64; j++)
            {
                cipher.Encrypt(data.AsSpan(i, 8));
            }
        }

        var result = new List<byte>(60);
        result.AddRange("$2a$"u8);
        result.Add((byte)('0' + (cost / 10)));
        result.Add((byte)('0' + (cost % 10)));
        result.Add((byte)'$');
        Encode(salt, result);
        Encode(data.AsSpan(0, HashSize), result);
        return [.. result];
    }

    private static void Encode(ReadOnlySpan<byte> source, List<byte> destination)
    {
        int i = 0;
        for (; i + 3 <= source.Length; i += 3)
        {
            int value = source[i] << 16 | source[i + 1] << 8 | source[i + 2];
            destination.Add((byte)Alphabet[(value >> 18) & 0x3f]);
            destination.Add((byte)Alphabet[(value >> 12) & 0x3f]);
            destination.Add((byte)Alphabet[(value >> 6) & 0x3f]);
            destination.Add((byte)Alphabet[value & 0x3f]);
        }

        int remaining = source.Length - i;
        if (remaining == 0)
        {
            return;
        }

        int last = source[i] << 16;
        if (remaining == 2)
        {
            last |= source[i + 1] << 8;
        }

        destination.Add((byte)Alphabet[(last >> 18) & 0x3f]);
        destination.Add((byte)Alphabet[(last >> 12) & 0x3f]);
        if (remaining == 2)
        {
            destination.Add((byte)Alphabet[(last >> 6) & 0x3f]);
        }
    }
}

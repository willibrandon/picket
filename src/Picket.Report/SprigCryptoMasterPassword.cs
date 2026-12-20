using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Sprig's <c>derivePassword</c>: the Master Password algorithm (scrypt over the user name, HMAC-SHA256 over the
/// site name and counter, then a password template chosen by the HMAC seed).
/// </summary>
internal static class SprigCryptoMasterPassword
{
    private const string Scope = "com.lyndir.masterpassword";

    private static readonly string[] s_maximum = ["anoxxxxxxxxxxxxxxxxx", "axxxxxxxxxxxxxxxxxno"];

    private static readonly string[] s_long =
    [
        "CvcvnoCvcvCvcv", "CvcvCvcvnoCvcv", "CvcvCvcvCvcvno", "CvccnoCvcvCvcv", "CvccCvcvnoCvcv",
        "CvccCvcvCvcvno", "CvcvnoCvccCvcv", "CvcvCvccnoCvcv", "CvcvCvccCvcvno", "CvcvnoCvcvCvcc",
        "CvcvCvcvnoCvcc", "CvcvCvcvCvccno", "CvccnoCvccCvcv", "CvccCvccnoCvcv", "CvccCvccCvcvno",
        "CvcvnoCvccCvcc", "CvcvCvccnoCvcc", "CvcvCvccCvccno", "CvccnoCvcvCvcc", "CvccCvcvnoCvcc",
        "CvccCvcvCvccno",
    ];

    private static readonly string[] s_medium = ["CvcnoCvc", "CvcCvcno"];
    private static readonly string[] s_short = ["Cvcn"];
    private static readonly string[] s_basic = ["aaanaaan", "aannaaan", "aaannaaa"];
    private static readonly string[] s_pin = ["nnnn"];

    /// <summary>Derives a site password the way Sprig's <c>derivePassword</c> does.</summary>
    /// <param name="counter">The site counter.</param>
    /// <param name="passwordType">The template class: maximum, long, medium, short, basic, or pin.</param>
    /// <param name="password">The master password.</param>
    /// <param name="user">The user name.</param>
    /// <param name="site">The site name.</param>
    /// <returns>The password, or Sprig's <c>cannot find password template TYPE</c> text.</returns>
    internal static byte[] Derive(uint counter, ReadOnlySpan<byte> passwordType, ReadOnlySpan<byte> password, ReadOnlySpan<byte> user, ReadOnlySpan<byte> site)
    {
        string[]? templates = Templates(passwordType);
        if (templates is null)
        {
            return SprigCryptoText.Concat("cannot find password template ", passwordType);
        }

        byte[] salt = Scoped(user, counter: null);
        byte[] key = SprigCryptoScrypt.DeriveKey(password, salt, 32768, 8, 2, 64);
        byte[] seed = HMACSHA256.HashData(key, Scoped(site, counter));
        string template = templates[seed[0] % templates.Length];
        var result = new byte[template.Length];
        for (int i = 0; i < template.Length; i++)
        {
            string characters = Characters(template[i]);
            result[i] = (byte)characters[seed[i + 1] % characters.Length];
        }

        return result;
    }

    private static byte[] Scoped(ReadOnlySpan<byte> name, uint? counter)
    {
        var buffer = new byte[Scope.Length + 4 + name.Length + (counter is null ? 0 : 4)];
        SprigCryptoText.Ascii(Scope).CopyTo(buffer, 0);
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(Scope.Length), (uint)name.Length);
        name.CopyTo(buffer.AsSpan(Scope.Length + 4));
        if (counter is uint value)
        {
            BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(Scope.Length + 4 + name.Length), value);
        }

        return buffer;
    }

    private static string[]? Templates(ReadOnlySpan<byte> passwordType)
    {
        if (passwordType.SequenceEqual("maximum"u8))
        {
            return s_maximum;
        }

        if (passwordType.SequenceEqual("long"u8))
        {
            return s_long;
        }

        if (passwordType.SequenceEqual("medium"u8))
        {
            return s_medium;
        }

        if (passwordType.SequenceEqual("short"u8))
        {
            return s_short;
        }

        if (passwordType.SequenceEqual("basic"u8))
        {
            return s_basic;
        }

        return passwordType.SequenceEqual("pin"u8) ? s_pin : null;
    }

    private static string Characters(char templateCharacter)
    {
        return templateCharacter switch
        {
            'V' => "AEIOU",
            'C' => "BCDFGHJKLMNPQRSTVWXYZ",
            'v' => "aeiou",
            'c' => "bcdfghjklmnpqrstvwxyz",
            'A' => "AEIOUBCDFGHJKLMNPQRSTVWXYZ",
            'a' => "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz",
            'n' => "0123456789",
            'o' => "@&%?,=[]_:-+*$#!'^~;()/.",
            _ => "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz0123456789!@#$%^&*()",
        };
    }
}

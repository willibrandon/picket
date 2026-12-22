using Picket.Engine;
using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Sprig v3.3.0's crypto template functions (<c>crypto.go</c>) as Gitleaks 8.30.1 runs them: the same output bytes
/// for deterministic functions, the same structures for random ones, and the same error and panic text.
/// </summary>
/// <remarks>
/// <para>
/// Go strings are byte sequences, so arguments and results are bytes. A Go <c>int</c> is <see cref="long" />.
/// Functions that return Go errors, and Go panics inside them, throw <see cref="SprigCryptoException" />; the
/// template engine reports either as <c>error calling NAME: TEXT</c>.
/// </para>
/// <para>
/// Keys are generated and certificates signed with portable arithmetic (DSA, ECDSA, Ed25519) or with the platform's
/// RSA prime generation, so every function works on every platform.
/// </para>
/// </remarks>
internal static class SprigCrypto
{
    private const long NanosecondsPerDay = 86_400_000_000_000;
    private const long MaxGoAllocation = 1L << 48;
    private static readonly BigInteger s_serialLimit = BigInteger.One << 128;

    /// <summary>Implements <c>sha1sum</c>: the lowercase hexadecimal SHA-1 digest.</summary>
    /// <param name="input">The input string.</param>
    /// <returns>The digest text.</returns>
    internal static byte[] Sha1Sum(ReadOnlySpan<byte> input)
    {
        return SprigCryptoText.Ascii(Convert.ToHexStringLower(SHA1.HashData(input)));
    }

    /// <summary>Implements <c>sha256sum</c>: the lowercase hexadecimal SHA-256 digest.</summary>
    /// <param name="input">The input string.</param>
    /// <returns>The digest text.</returns>
    internal static byte[] Sha256Sum(ReadOnlySpan<byte> input)
    {
        return SprigCryptoText.Ascii(Convert.ToHexStringLower(SHA256.HashData(input)));
    }

    /// <summary>Implements <c>sha512sum</c>: the lowercase hexadecimal SHA-512 digest.</summary>
    /// <param name="input">The input string.</param>
    /// <returns>The digest text.</returns>
    internal static byte[] Sha512Sum(ReadOnlySpan<byte> input)
    {
        return SprigCryptoText.Ascii(Convert.ToHexStringLower(SHA512.HashData(input)));
    }

    /// <summary>Implements <c>adler32sum</c>: the Adler-32 checksum in decimal.</summary>
    /// <param name="input">The input string.</param>
    /// <returns>The checksum text.</returns>
    internal static byte[] Adler32Sum(ReadOnlySpan<byte> input)
    {
        const uint Modulus = 65521;
        uint a = 1;
        uint b = 0;
        while (!input.IsEmpty)
        {
            ReadOnlySpan<byte> chunk = input[..Math.Min(input.Length, 5552)];
            input = input[chunk.Length..];
            foreach (byte value in chunk)
            {
                a += value;
                b += a;
            }

            a %= Modulus;
            b %= Modulus;
        }

        return SprigCryptoText.Ascii(SprigCryptoText.Decimal((b << 16) | a));
    }

    /// <summary>
    /// Implements <c>bcrypt</c>: a <c>$2a$10$</c> hash with a random salt, or Sprig's failure text (returned as the
    /// result, not as an error) for passwords longer than 72 bytes.
    /// </summary>
    /// <param name="input">The password.</param>
    /// <returns>The hash or failure text.</returns>
    internal static byte[] Bcrypt(ReadOnlySpan<byte> input)
    {
        if (input.Length > SprigCryptoBcrypt.MaxPasswordLength)
        {
            return SprigCryptoText.Ascii("failed to encrypt string with bcrypt: bcrypt: password length exceeds 72 bytes");
        }

        return SprigCryptoBcrypt.Generate(input, SprigCryptoBcrypt.DefaultCost);
    }

    /// <summary>Implements <c>htpasswd</c>: <c>USER:BCRYPT</c>, or <c>invalid username: USER</c> when it contains a colon.</summary>
    /// <param name="username">The user name.</param>
    /// <param name="password">The password.</param>
    /// <returns>The line or failure text.</returns>
    internal static byte[] Htpasswd(ReadOnlySpan<byte> username, ReadOnlySpan<byte> password)
    {
        if (username.IndexOf((byte)':') >= 0)
        {
            return SprigCryptoText.Concat("invalid username: ", username);
        }

        byte[] hash = Bcrypt(password);
        var builder = new GoByteBuilder(username.Length + 1 + hash.Length);
        builder.Append(username);
        builder.Append((byte)':');
        builder.Append(hash);
        return builder.ToArray();
    }

    /// <summary>Implements <c>derivePassword</c> (the Master Password algorithm).</summary>
    /// <param name="counter">The counter.</param>
    /// <param name="passwordType">The password template class.</param>
    /// <param name="password">The master password.</param>
    /// <param name="user">The user name.</param>
    /// <param name="site">The site name.</param>
    /// <returns>The password, or <c>cannot find password template TYPE</c>.</returns>
    internal static byte[] DerivePassword(uint counter, ReadOnlySpan<byte> passwordType, ReadOnlySpan<byte> password, ReadOnlySpan<byte> user, ReadOnlySpan<byte> site)
    {
        return SprigCryptoMasterPassword.Derive(counter, passwordType, password, user, site);
    }

    /// <summary>
    /// Implements <c>genPrivateKey</c>: a PEM key for <c>rsa</c> (or empty; 4096 bits, PKCS #1), <c>dsa</c>
    /// (L = 2048, N = 256), <c>ecdsa</c> (P-256, SEC 1), or <c>ed25519</c> (PKCS #8), and otherwise
    /// <c>Unknown type TYPE</c>.
    /// </summary>
    /// <param name="type">The key type.</param>
    /// <returns>The PEM text or failure text.</returns>
    internal static byte[] GenPrivateKey(ReadOnlySpan<byte> type)
    {
        GoX509PrivateKey key;
        if (type.IsEmpty || type.SequenceEqual("rsa"u8))
        {
            key = GoX509KeyGenerator.Rsa(4096);
        }
        else if (type.SequenceEqual("dsa"u8))
        {
            key = GoX509KeyGenerator.Dsa();
        }
        else if (type.SequenceEqual("ecdsa"u8))
        {
            key = GoX509KeyGenerator.EcdsaP256();
        }
        else if (type.SequenceEqual("ed25519"u8))
        {
            key = GoX509KeyGenerator.Ed25519();
        }
        else
        {
            return SprigCryptoText.Concat("Unknown type ", type);
        }

        (string blockType, byte[] der) = key.PemBlock();
        return GoPem.Encode(blockType, der);
    }

    /// <summary>
    /// Implements <c>buildCustomCert</c>: decodes base64 PEM certificate and key text, checks that Go can parse both,
    /// and returns the decoded text.
    /// </summary>
    /// <param name="base64Cert">The base64-encoded PEM certificate.</param>
    /// <param name="base64Key">The base64-encoded PEM private key.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error.</exception>
    internal static SprigCryptoCertificate BuildCustomCert(ReadOnlySpan<byte> base64Cert, ReadOnlySpan<byte> base64Key)
    {
        if (!SprigCryptoBase64.TryDecode(base64Cert, out byte[] certBuffer, out int certLength, out _))
        {
            throw SprigCryptoException.Error("unable to decode base64 certificate");
        }

        if (!SprigCryptoBase64.TryDecode(base64Key, out byte[] keyBuffer, out int keyLength, out _))
        {
            throw SprigCryptoException.Error("unable to decode base64 private key");
        }

        byte[] cert = certBuffer.AsSpan(0, certLength).ToArray();
        byte[] key = keyBuffer.AsSpan(0, keyLength).ToArray();
        GoPemBlock block = GoPem.Decode(cert) ?? throw SprigCryptoException.Error("unable to decode certificate");
        ParseCertificate(block.Bytes, "error parsing certificate: decodedCert.Bytes: ");
        ParsePrivateKey(key, "error parsing private key: ");
        return new SprigCryptoCertificate(cert, key);
    }

    /// <summary>Implements <c>genCA</c>: a self-signed CA certificate with a new 2048-bit RSA key.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error.</exception>
    internal static SprigCryptoCertificate GenCA(ReadOnlySpan<byte> commonName, long daysValid)
    {
        GoX509PrivateKey key = GoX509KeyGenerator.Rsa(2048);
        GoX509CertificateTemplate template = Template(commonName, AlternativeNames(null, null), daysValid, isCA: true);
        return CertificateAndKey(template, key, null, key);
    }

    /// <summary>Implements <c>genCAWithKey</c>: a self-signed CA certificate with a PEM private key.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <param name="privateKeyPem">The PEM private key.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error, or Go panics.</exception>
    internal static SprigCryptoCertificate GenCAWithKey(ReadOnlySpan<byte> commonName, long daysValid, ReadOnlySpan<byte> privateKeyPem)
    {
        GoX509PrivateKey key = ParsePrivateKey(privateKeyPem, "parsing private key: ");
        GoX509CertificateTemplate template = Template(commonName, AlternativeNames(null, null), daysValid, isCA: true);
        return CertificateAndKey(template, key, null, key);
    }

    /// <summary>Implements <c>genSelfSignedCert</c> with a new 2048-bit RSA key.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="ips">The IP address list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="alternateDns">The DNS name list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error.</exception>
    internal static SprigCryptoCertificate GenSelfSignedCert(ReadOnlySpan<byte> commonName, IReadOnlyList<SprigCryptoListItem>? ips, IReadOnlyList<SprigCryptoListItem>? alternateDns, long daysValid)
    {
        (List<byte[]> Addresses, List<byte[]> Names) alternativeNames = AlternativeNames(ips, alternateDns);
        GoX509PrivateKey key = GoX509KeyGenerator.Rsa(2048);
        GoX509CertificateTemplate template = Template(commonName, alternativeNames, daysValid, isCA: false);
        return CertificateAndKey(template, key, null, key);
    }

    /// <summary>Implements <c>genSelfSignedCertWithKey</c> with a PEM private key.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="ips">The IP address list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="alternateDns">The DNS name list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <param name="privateKeyPem">The PEM private key.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error, or Go panics.</exception>
    internal static SprigCryptoCertificate GenSelfSignedCertWithKey(ReadOnlySpan<byte> commonName, IReadOnlyList<SprigCryptoListItem>? ips, IReadOnlyList<SprigCryptoListItem>? alternateDns, long daysValid, ReadOnlySpan<byte> privateKeyPem)
    {
        GoX509PrivateKey key = ParsePrivateKey(privateKeyPem, "parsing private key: ");
        GoX509CertificateTemplate template = Template(commonName, AlternativeNames(ips, alternateDns), daysValid, isCA: false);
        return CertificateAndKey(template, key, null, key);
    }

    /// <summary>Implements <c>genSignedCert</c>: a certificate for a new 2048-bit RSA key, signed by a CA value.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="ips">The IP address list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="alternateDns">The DNS name list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <param name="ca">The signing certificate and key.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error, or Go panics.</exception>
    internal static SprigCryptoCertificate GenSignedCert(ReadOnlySpan<byte> commonName, IReadOnlyList<SprigCryptoListItem>? ips, IReadOnlyList<SprigCryptoListItem>? alternateDns, long daysValid, SprigCryptoCertificate ca)
    {
        ArgumentNullException.ThrowIfNull(ca);
        (GoX509Certificate parent, GoX509PrivateKey signer) = ParseSigner(ca);
        (List<byte[]> Addresses, List<byte[]> Names) alternativeNames = AlternativeNames(ips, alternateDns);
        GoX509PrivateKey key = GoX509KeyGenerator.Rsa(2048);
        GoX509CertificateTemplate template = Template(commonName, alternativeNames, daysValid, isCA: false);
        return CertificateAndKey(template, key, parent, signer);
    }

    /// <summary>Implements <c>genSignedCertWithKey</c>: a certificate for a PEM private key, signed by a CA value.</summary>
    /// <param name="commonName">The subject common name.</param>
    /// <param name="ips">The IP address list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="alternateDns">The DNS name list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <param name="ca">The signing certificate and key.</param>
    /// <param name="privateKeyPem">The subject's PEM private key.</param>
    /// <returns>The certificate value.</returns>
    /// <exception cref="SprigCryptoException">Sprig returns an error, or Go panics.</exception>
    internal static SprigCryptoCertificate GenSignedCertWithKey(ReadOnlySpan<byte> commonName, IReadOnlyList<SprigCryptoListItem>? ips, IReadOnlyList<SprigCryptoListItem>? alternateDns, long daysValid, SprigCryptoCertificate ca, ReadOnlySpan<byte> privateKeyPem)
    {
        ArgumentNullException.ThrowIfNull(ca);
        GoX509PrivateKey key = ParsePrivateKey(privateKeyPem, "parsing private key: ");
        (GoX509Certificate parent, GoX509PrivateKey signer) = ParseSigner(ca);
        GoX509CertificateTemplate template = Template(commonName, AlternativeNames(ips, alternateDns), daysValid, isCA: false);
        return CertificateAndKey(template, key, parent, signer);
    }

    /// <summary>Implements <c>encryptAES</c>: AES-256-CBC with PKCS #7 padding and a random IV prefix, base64-encoded.</summary>
    /// <param name="password">The password, zero-padded or truncated to 32 bytes.</param>
    /// <param name="plaintext">The plaintext; empty input returns empty output.</param>
    /// <returns>The base64 text.</returns>
    internal static byte[] EncryptAes(ReadOnlySpan<byte> password, ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.IsEmpty)
        {
            return [];
        }

        int padding = 16 - (plaintext.Length % 16);
        var content = new byte[plaintext.Length + padding];
        plaintext.CopyTo(content);
        content.AsSpan(plaintext.Length).Fill((byte)padding);
        var output = new byte[16 + content.Length];
        RandomNumberGenerator.Fill(output.AsSpan(0, 16));
        using (Aes aes = CreateAes(password))
        {
            aes.EncryptCbc(content, output.AsSpan(0, 16), output.AsSpan(16), PaddingMode.None);
        }

        return SprigCryptoBase64.Encode(output);
    }

    /// <summary>
    /// Implements <c>decryptAES</c>, including Go's failures: base64 errors are returned as errors, and short,
    /// misaligned, or badly padded input panics with Go's runtime text. Padding bytes are not validated.
    /// </summary>
    /// <param name="password">The password, zero-padded or truncated to 32 bytes.</param>
    /// <param name="crypt64">The base64 text; empty input returns empty output.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="SprigCryptoException">Go returns an error or panics.</exception>
    internal static byte[] DecryptAes(ReadOnlySpan<byte> password, ReadOnlySpan<byte> crypt64)
    {
        if (crypt64.IsEmpty)
        {
            return [];
        }

        if (!SprigCryptoBase64.TryDecode(crypt64, out byte[] buffer, out int length, out long errorOffset))
        {
            throw SprigCryptoException.Error(SprigCryptoBase64.FormatError(errorOffset));
        }

        if (buffer.Length < 16)
        {
            throw SprigCryptoException.Panic("runtime error: slice bounds out of range [:16] with capacity " + SprigCryptoText.Decimal(buffer.Length));
        }

        if (length < 16)
        {
            throw SprigCryptoException.Panic("runtime error: slice bounds out of range [16:" + SprigCryptoText.Decimal(length) + "]");
        }

        int dataLength = length - 16;
        if (dataLength % 16 != 0)
        {
            throw SprigCryptoException.Panic("crypto/cipher: input not full blocks");
        }

        if (dataLength == 0)
        {
            throw SprigCryptoException.Panic("runtime error: index out of range [-1]");
        }

        var decrypted = new byte[dataLength];
        using (Aes aes = CreateAes(password))
        {
            aes.DecryptCbc(buffer.AsSpan(16, dataLength), buffer.AsSpan(0, 16), decrypted, PaddingMode.None);
        }

        int end = dataLength - decrypted[^1];
        if (end < 0)
        {
            throw SprigCryptoException.Panic("runtime error: slice bounds out of range [:" + SprigCryptoText.Decimal(end) + "]");
        }

        return decrypted.AsSpan(0, end).ToArray();
    }

    /// <summary>Implements <c>randBytes</c>: base64 of <paramref name="count" /> random bytes.</summary>
    /// <param name="count">The byte count.</param>
    /// <returns>The base64 text.</returns>
    /// <exception cref="SprigCryptoException">The count is negative or beyond Go's allocation limit (a Go panic).</exception>
    /// <exception cref="OutOfMemoryException">The count fits Go's limit but not a .NET array.</exception>
    internal static byte[] RandBytes(long count)
    {
        if (count < 0 || count > MaxGoAllocation)
        {
            throw SprigCryptoException.Panic("runtime error: makeslice: len out of range");
        }

        byte[] bytes = GoStrings.AllocateGoBytes(count);
        RandomNumberGenerator.Fill(bytes);
        return SprigCryptoBase64.Encode(bytes);
    }

    /// <summary>
    /// Returns the Unix second Go writes for <c>time.Now().Add(time.Hour * 24 * time.Duration(daysValid))</c>,
    /// where the duration product wraps like Go's <c>int64</c>.
    /// </summary>
    /// <param name="nowUnixNanoseconds">The current time in nanoseconds since the Unix epoch.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <returns>The end of the validity period, truncated to seconds.</returns>
    internal static long NotAfterUnixSeconds(long nowUnixNanoseconds, long daysValid)
    {
        long duration = unchecked(NanosecondsPerDay * daysValid);
        return FloorSeconds((Int128)nowUnixNanoseconds + duration);
    }

    private static long FloorSeconds(Int128 nanoseconds)
    {
        (Int128 quotient, Int128 remainder) = Int128.DivRem(nanoseconds, 1_000_000_000);
        return (long)(remainder < 0 ? quotient - 1 : quotient);
    }

    private static long NowUnixNanoseconds()
    {
        return (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;
    }

    private static Aes CreateAes(ReadOnlySpan<byte> password)
    {
        var key = new byte[32];
        password[..Math.Min(32, password.Length)].CopyTo(key);
        var aes = Aes.Create();
        aes.Key = key;
        return aes;
    }

    private static (GoX509Certificate Parent, GoX509PrivateKey Signer) ParseSigner(SprigCryptoCertificate ca)
    {
        GoPemBlock block = GoPem.Decode(ca.Cert) ?? throw SprigCryptoException.Error("unable to decode certificate");
        GoX509Certificate parent = ParseCertificate(block.Bytes, "error parsing certificate: decodedSignerCert.Bytes: ");
        GoX509PrivateKey signer = ParsePrivateKey(ca.Key, "error parsing private key: ");
        return (parent, signer);
    }

    private static GoX509Certificate ParseCertificate(byte[] der, string errorPrefix)
    {
        try
        {
            return GoX509CertificateParser.Parse(der);
        }
        catch (GoX509Exception exception)
        {
            throw SprigCryptoException.Error(SprigCryptoText.Concat(errorPrefix, exception.GoMessage));
        }
    }

    private static GoX509PrivateKey ParsePrivateKey(ReadOnlySpan<byte> pem, string errorPrefix)
    {
        try
        {
            return SprigCryptoPrivateKeyPem.Parse(pem);
        }
        catch (GoX509Exception exception)
        {
            throw SprigCryptoException.Error(SprigCryptoText.Concat(errorPrefix, exception.GoMessage));
        }
    }

    private static (List<byte[]> Addresses, List<byte[]> Names) AlternativeNames(IReadOnlyList<SprigCryptoListItem>? ips, IReadOnlyList<SprigCryptoListItem>? alternateDns)
    {
        var addresses = new List<byte[]>();
        if (ips is not null)
        {
            foreach (SprigCryptoListItem item in ips)
            {
                if (!item.IsString)
                {
                    throw SprigCryptoException.Error(SprigCryptoText.Concat("error parsing ip: ", item.Value, " is not a string"));
                }

                addresses.Add(GoX509NetIP.ParseIP(item.Value) ?? throw SprigCryptoException.Error(SprigCryptoText.Concat("error parsing ip: ", item.Value)));
            }
        }

        var names = new List<byte[]>();
        if (alternateDns is not null)
        {
            foreach (SprigCryptoListItem item in alternateDns)
            {
                if (!item.IsString)
                {
                    throw SprigCryptoException.Error(SprigCryptoText.Concat("error processing alternate dns name: ", item.Value, " is not a string"));
                }

                names.Add(item.Value);
            }
        }

        return (addresses, names);
    }

    private static GoX509CertificateTemplate Template(ReadOnlySpan<byte> commonName, (List<byte[]> Addresses, List<byte[]> Names) alternativeNames, long daysValid, bool isCA)
    {
        BigInteger serial = GoX509BigMath.RandomBelow(s_serialLimit);
        long notBefore = FloorSeconds(NowUnixNanoseconds());
        long notAfter = NotAfterUnixSeconds(NowUnixNanoseconds(), daysValid);
        return new GoX509CertificateTemplate(serial, commonName.ToArray(), alternativeNames.Names, alternativeNames.Addresses, notBefore, notAfter, isCA);
    }

    private static SprigCryptoCertificate CertificateAndKey(GoX509CertificateTemplate template, GoX509PrivateKey signee, GoX509Certificate? parent, GoX509PrivateKey signer)
    {
        byte[] der;
        try
        {
            der = GoX509CertificateBuilder.Create(template, parent, signee.Public(), signer);
        }
        catch (GoX509Exception exception)
        {
            throw SprigCryptoException.Error(SprigCryptoText.Concat("error creating certificate: ", exception.GoMessage));
        }

        (string keyType, byte[] keyDer) = signee.PemBlock();
        return new SprigCryptoCertificate(GoPem.Encode("CERTIFICATE", der), GoPem.Encode(keyType, keyDer));
    }
}

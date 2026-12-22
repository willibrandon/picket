using Picket.Report;
using System.Globalization;

namespace Picket.Tests;

/// <summary>
/// Tests for the hash, password, AES, and random functions of <see cref="SprigCrypto" />, with expectations captured
/// from Sprig v3.3.0 under Go 1.24.11.
/// </summary>
[TestClass]
public sealed class SprigCryptoTests
{
    private const string BcryptAlphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>
    /// Verifies <c>sha1sum</c>, <c>sha256sum</c>, <c>sha512sum</c>, and <c>adler32sum</c>, including non-UTF-8
    /// input and Adler-32's 5552-byte reduction boundary.
    /// </summary>
    /// <param name="inputHex">The input bytes in hexadecimal.</param>
    /// <param name="repeat">How many times the input repeats.</param>
    /// <param name="sha1">The expected <c>sha1sum</c>.</param>
    /// <param name="sha256">The expected <c>sha256sum</c>.</param>
    /// <param name="sha512">The expected <c>sha512sum</c>.</param>
    /// <param name="adler32">The expected <c>adler32sum</c>.</param>
    [TestMethod]
    [DataRow("", 1, "da39a3ee5e6b4b0d3255bfef95601890afd80709", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e", "1")]
    [DataRow("61", 1, "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb", "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75", "6422626")]
    [DataRow("616263", 1, "a9993e364706816aba3e25717850c26c9cd0d89d", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", "38600999")]
    [DataRow("68c3a96c6c6f2077c3b6726c6420e4b896e7958c", 1, "6fab6abeb742ac5bd461c5e932988a2ef5e9d1da", "ddd6f4e934afddd0c854124f78cf9ec69459343f297c642110867836d78e9479", "3104bb808fd2414b3c98b55b15651532e9dee17f6c3868aee3c65b2da81fcf278007c8e545962ef9182ab8840d798d46e1ca224aaf3e15b0019dbdd63d63ff1d", "1806699208")]
    [DataRow("fffe0001", 1, "4cde9fef03d2bab2d8b13af26212e2cb50391d18", "d2ad9277baaee14856d20ec2b21f87a0cb8a7f86c6ef090fd5a082b1e85135ac", "b6adbe49af8d16a2b93ea2e066a2c2766ed743293b69b8acda6b2cdd85d432dc97cec398c93af274c676cd9d54a44e92bb1c6e861750dfee81c7a13129a55857", "117113343")]
    [DataRow("78", 100000, "f6ee99edde6199a3e982c46ef72bdd5cb5e41ddf", "d69e68988157833272305aaf21f453c800346e8a3640db6578e260215542e5d4", "2d23dd09caf6e50db183bab106d2fd4c222fcc552d2c708d1606009e981c74605c604dd4302c72b052bd0e3fcbb006bb55c813469b10b85abab30b964a16d18c", "2116691386")]
    [DataRow("ff", 5552, "72252ebfd6c2e0b6b2b2260ebc8b0f1cff4cd46e", "bdc0ebebea7776df0b743296785bef92b1f672ffbb3456145ae36096a6f514cd", "24e3ddbfbe0990d301f56da3023a3e617acb9f4828bfd66474649455f6505bba90004af626fba88dbfceb7237a14f426cd2f7f92bf91184ea2ec11df7a828f10", "4052720524")]
    [DataRow("ff", 5553, "92e5f54ca755ae27cd401cc3912b2e39d7d1af40", "ecc814598caefea41eeec29ec240e98b2d6c4ff3b1f76e05e3562e24fcbbd937", "10307fa843d0c2a87837bf3661e58ffcb2327ce729641fa431e4a0176a6721fba81167c16e702154124c0b49d6d66fcf1292cc1aebd45204e459614e23fb766f", "2385091723")]
    [DataRow("ff", 16663, "b139e7928a202e456af458b63a9114833dddebbe", "a86015f212a497eb664468ee2e87641c941a20ed4b5a89faa07afe373e9fc28d", "65aa71eaa7d8c0876cc5a24cf6bef2a083d4c9caa7d9670cc5ff8c6ae83a4e651c59c2d174f3537781a351f197a1e60365a0856da539fa27254115b47f69557a", "146135466")]
    public void HashFunctionsMatchGo(string inputHex, int repeat, string sha1, string sha256, string sha512, string adler32)
    {
        byte[] unit = Convert.FromHexString(inputHex);
        var input = new byte[unit.Length * repeat];
        for (int i = 0; i < repeat; i++)
        {
            unit.CopyTo(input, i * unit.Length);
        }

        Assert.AreEqual(sha1, SprigCryptoTestData.Text(SprigCrypto.Sha1Sum(input)));
        Assert.AreEqual(sha256, SprigCryptoTestData.Text(SprigCrypto.Sha256Sum(input)));
        Assert.AreEqual(sha512, SprigCryptoTestData.Text(SprigCrypto.Sha512Sum(input)));
        Assert.AreEqual(adler32, SprigCryptoTestData.Text(SprigCrypto.Adler32Sum(input)));
    }

    /// <summary>Verifies the text <c>htpasswd</c> returns instead of an error.</summary>
    /// <param name="user">The user name.</param>
    /// <param name="password">The password.</param>
    /// <param name="expected">The expected result.</param>
    [TestMethod]
    [DataRow("a:b", "pw", "invalid username: a:b")]
    [DataRow("u", "ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp", "u:failed to encrypt string with bcrypt: bcrypt: password length exceeds 72 bytes")]
    public void HtpasswdReturnsGoFailureText(string user, string password, string expected)
    {
        Assert.AreEqual(expected, SprigCryptoTestData.Text(SprigCrypto.Htpasswd(SprigCryptoTestData.Bytes(user), SprigCryptoTestData.Bytes(password))));
    }

    /// <summary>Verifies that <c>bcrypt</c> returns its failure text for passwords longer than 72 bytes.</summary>
    [TestMethod]
    public void BcryptReturnsFailureTextForLongPasswords()
    {
        Assert.AreEqual(
            "failed to encrypt string with bcrypt: bcrypt: password length exceeds 72 bytes",
            SprigCryptoTestData.Text(SprigCrypto.Bcrypt(new byte[73])));
    }

    /// <summary>Verifies bcrypt against hashes Go generated, by hashing again with the same salt and cost.</summary>
    /// <param name="passwordHex">The password bytes in hexadecimal.</param>
    /// <param name="hash">The Go hash.</param>
    [TestMethod]
    [DataRow("", "$2a$04$NZW1fW6SBqjvwLayWvfxPe9nbSZJfwijS5PxdoXKIJ9vjqtm.uizW")]
    [DataRow("70617373776f7264", "$2a$04$MRfUv4lRn674ualhP0W.WuuSxc9G9Jt3eUJ0y7sFIV5GEDhUEln6y")]
    [DataRow("68c3a96c6c6f00ff", "$2a$04$NzJ3gvCaiy5/VIU9IxmkQO1UaoBZtaRGQrPZWn2ZVL.iiYpfgTTuC")]
    [DataRow("7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a", "$2a$04$3HmhlmiwqVIeMrZS26wneOskBcX5zC4TwF4TpvTSsR7z44JVF85n6")]
    [DataRow("736563726574", "$2a$10$OrC3LXzVeKCe0ykZlKCN1.Kci4fncilBweEb40cidB6gCKQ12GlKG")]
    public void BcryptMatchesGoForTheSameSalt(string passwordHex, string hash)
    {
        int cost = int.Parse(hash.AsSpan(4, 2), CultureInfo.InvariantCulture);
        byte[] salt = DecodeBcryptBase64(hash.Substring(7, 22));

        Assert.AreEqual(hash, SprigCryptoTestData.Text(SprigCryptoBcrypt.Generate(Convert.FromHexString(passwordHex), cost, salt)));
    }

    /// <summary>Verifies that <c>bcrypt</c> and <c>htpasswd</c> use Go's version, default cost, and a fresh salt.</summary>
    [TestMethod]
    public void BcryptAndHtpasswdUseDefaultCostAndRandomSalt()
    {
        string first = SprigCryptoTestData.Text(SprigCrypto.Bcrypt("password"u8));
        string second = SprigCryptoTestData.Text(SprigCrypto.Htpasswd("user"u8, "password"u8));

        Assert.StartsWith("$2a$10$", first);
        Assert.HasCount(60, first);
        Assert.StartsWith("user:$2a$10$", second);
        Assert.AreNotEqual(first, second["user:".Length..]);
        Assert.AreEqual(first, SprigCryptoTestData.Text(SprigCryptoBcrypt.Generate("password"u8, 10, DecodeBcryptBase64(first.Substring(7, 22)))));
    }

    /// <summary>Verifies <c>derivePassword</c> for every template class and its unknown-class text.</summary>
    /// <param name="counter">The counter.</param>
    /// <param name="passwordType">The template class.</param>
    /// <param name="password">The master password.</param>
    /// <param name="user">The user name.</param>
    /// <param name="site">The site.</param>
    /// <param name="expected">The expected result.</param>
    [TestMethod]
    [DataRow(1U, "maximum", "secret", "user", "example.com", "o4$eWXtJieZ#%UQyhThd")]
    [DataRow(2U, "long", "secret", "user", "example.com", "Xoma1]BidvQavw")]
    [DataRow(3U, "medium", "secret", "user", "example.com", "XebXos9'")]
    [DataRow(4U, "short", "secret", "user", "example.com", "Zaf4")]
    [DataRow(5U, "basic", "secret", "user", "example.com", "lsc42dOG")]
    [DataRow(6U, "pin", "secret", "user", "example.com", "3903")]
    [DataRow(0U, "long", "", "", "", "Rozi8;WilbQoyu")]
    [DataRow(4294967295U, "maximum", "p\u00c3\u00a4ss", "\u00c3\u00bcser", "s\u00c3\u00aete", "d4^&vsTaI)NMV8$b)iDS")]
    [DataRow(1U, "MAXIMUM", "a", "b", "c", "cannot find password template MAXIMUM")]
    [DataRow(1U, "", "a", "b", "c", "cannot find password template ")]
    public void DerivePasswordMatchesGo(uint counter, string passwordType, string password, string user, string site, string expected)
    {
        byte[] result = SprigCrypto.DerivePassword(
            counter,
            SprigCryptoTestData.Bytes(passwordType),
            SprigCryptoTestData.Bytes(password),
            SprigCryptoTestData.Bytes(user),
            SprigCryptoTestData.Bytes(site));

        Assert.AreEqual(expected, SprigCryptoTestData.Text(result));
    }

    /// <summary>Verifies that <c>decryptAES</c> decrypts what Go's <c>encryptAES</c> produced.</summary>
    /// <param name="password">The password.</param>
    /// <param name="ciphertext">The Go ciphertext.</param>
    /// <param name="plaintextHex">The expected plaintext in hexadecimal.</param>
    [TestMethod]
    [DataRow("pw", "3lrUzxogxljkK4ddwXkgeC8RWmulz7iotPVRAlIkytU=", "68656c6c6f")]
    [DataRow("", "TVkqPDBQMjRFeG+H+VghFkT2RIETHvuX1LOLtZiFvvXH8qNoTitPdhBWPv1pULXd", "78787878787878787878787878787878")]
    [DataRow("kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk", "ja7INI5FHPzxsh/8ZkNynOaFwLNu3dk1+EW+uVUjv4Q=", "e4b896e7958cff00")]
    [DataRow("p\u00c3\u00a4ss", "VNmnV966evJbdZzg/FOaVkORA5K1QT/gG+wzUP4Xz5Vzmz2i8pfcvXuAP6cZ7Wl+9xfgT7x328uNXU4ZFn9gMg==", "797979797979797979797979797979797979797979797979797979797979797979")]
    [DataRow("", "AAAAAAAAAAAAAAAAAAAAANyVwHiiQImJrUiiFJKEIIc=", "00000000000000000000000000000000")]
    public void DecryptAesMatchesGo(string password, string ciphertext, string plaintextHex)
    {
        byte[] plaintext = SprigCrypto.DecryptAes(SprigCryptoTestData.Bytes(password), SprigCryptoTestData.Bytes(ciphertext));

        Assert.AreEqual(plaintextHex, Convert.ToHexStringLower(plaintext));
    }

    /// <summary>
    /// Verifies <c>decryptAES</c>'s base64 errors and the Go panics that short, misaligned, or badly padded input
    /// causes.
    /// </summary>
    /// <param name="ciphertext">The input.</param>
    /// <param name="expected">The expected error or panic text.</param>
    /// <param name="isPanic">Whether Go panics rather than returning an error.</param>
    [TestMethod]
    [DataRow("!", "illegal base64 data at input byte 0", false)]
    [DataRow("QQ", "illegal base64 data at input byte 0", false)]
    [DataRow("QQ==", "runtime error: slice bounds out of range [:16] with capacity 3", true)]
    [DataRow("AAAA", "runtime error: slice bounds out of range [:16] with capacity 3", true)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAA==", "runtime error: index out of range [-1]", true)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAA===", "illegal base64 data at input byte 21", false)]
    [DataRow("AAAAAAAAAAAAAAAAAAAA\n\n\n\n", "runtime error: slice bounds out of range [16:15]", true)]
    [DataRow("AA=A", "illegal base64 data at input byte 2", false)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAAA=x", "illegal base64 data at input byte 24", false)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAAAAAAA=", "crypto/cipher: input not full blocks", true)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "runtime error: slice bounds out of range [:-148]", true)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAE7W326Cwb/HKlmtU6nA5DQ=", "runtime error: slice bounds out of range [:-1]", true)]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAK30xCFkUAuQaXI8POQaTBo=", "runtime error: slice bounds out of range [:-184]", true)]
    public void DecryptAesFailsLikeGo(string ciphertext, string expected, bool isPanic)
    {
        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(() => SprigCrypto.DecryptAes([], SprigCryptoTestData.Bytes(ciphertext)));

        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
        Assert.AreEqual(isPanic, exception.IsPanic);
    }

    /// <summary>Verifies that <c>encryptAES</c> output has a random IV, PKCS #7 padding, and decrypts again.</summary>
    /// <param name="length">The plaintext length.</param>
    [TestMethod]
    [DataRow(1)]
    [DataRow(15)]
    [DataRow(16)]
    [DataRow(17)]
    [DataRow(100)]
    public void EncryptAesRoundTrips(int length)
    {
        byte[] plaintext = new byte[length];
        Array.Fill(plaintext, (byte)0xa5);
        byte[] password = SprigCryptoTestData.Bytes(new string('k', 40));

        byte[] first = SprigCrypto.EncryptAes(password, plaintext);
        byte[] second = SprigCrypto.EncryptAes(password, plaintext);

        Assert.HasCount(16 + ((length / 16) + 1) * 16, Convert.FromBase64String(SprigCryptoTestData.Text(first)));
        Assert.AreNotEqual(SprigCryptoTestData.Text(first), SprigCryptoTestData.Text(second));
        CollectionAssert.AreEqual(plaintext, SprigCrypto.DecryptAes(password, first));
    }

    /// <summary>Verifies that empty input encrypts and decrypts to empty output.</summary>
    [TestMethod]
    public void AesOfEmptyInputIsEmpty()
    {
        Assert.IsEmpty(SprigCrypto.EncryptAes("pw"u8, []));
        Assert.IsEmpty(SprigCrypto.DecryptAes("pw"u8, []));
    }

    /// <summary>Verifies that <c>randBytes</c> encodes the requested number of bytes.</summary>
    /// <param name="count">The byte count.</param>
    [TestMethod]
    [DataRow(0L)]
    [DataRow(1L)]
    [DataRow(3L)]
    [DataRow(100L)]
    public void RandBytesEncodesRequestedLength(long count)
    {
        string text = SprigCryptoTestData.Text(SprigCrypto.RandBytes(count));

        Assert.HasCount((int)count, Convert.FromBase64String(text));
    }

    /// <summary>Verifies the Go panic for a negative <c>randBytes</c> count.</summary>
    [TestMethod]
    public void RandBytesPanicsForNegativeCount()
    {
        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(() => SprigCrypto.RandBytes(-1));

        Assert.AreEqual("runtime error: makeslice: len out of range", SprigCryptoTestData.Text(exception.GoMessage));
        Assert.IsTrue(exception.IsPanic);
    }

    /// <summary>Verifies the certificate end time, including Go's wrapping duration arithmetic.</summary>
    /// <param name="nowNanoseconds">The current time in Unix nanoseconds.</param>
    /// <param name="daysValid">The validity in days.</param>
    /// <param name="expected">The expected Unix second.</param>
    [TestMethod]
    [DataRow(1735787045123456789L, 365L, 1767323045L)]
    [DataRow(1735787045123456789L, -1L, 1735700645L)]
    [DataRow(1735787045999999999L, 0L, 1735787045L)]
    [DataRow(1735787045123456789L, 106752L, -7487584229L)]
    [DataRow(1735787045123456789L, 1099511627776L, 7428336974L)]
    [DataRow(1735787045123456789L, -9223372036854775808L, 1735787045L)]
    [DataRow(-1L, 0L, -1L)]
    public void NotAfterMatchesGo(long nowNanoseconds, long daysValid, long expected)
    {
        Assert.AreEqual(expected, SprigCrypto.NotAfterUnixSeconds(nowNanoseconds, daysValid));
    }

    /// <summary>Verifies the text <c>genPrivateKey</c> returns for an unknown key type.</summary>
    [TestMethod]
    public void GenPrivateKeyReturnsTextForUnknownType()
    {
        Assert.AreEqual("Unknown type RSA", SprigCryptoTestData.Text(SprigCrypto.GenPrivateKey("RSA"u8)));
    }

    private static byte[] DecodeBcryptBase64(string text)
    {
        var bytes = new List<byte>();
        int buffer = 0;
        int bits = 0;
        foreach (char c in text)
        {
            buffer = (buffer << 6) | BcryptAlphabet.IndexOf(c, StringComparison.Ordinal);
            bits += 6;
            if (bits >= 8)
            {
                bits -= 8;
                bytes.Add((byte)(buffer >> bits));
                buffer &= (1 << bits) - 1;
            }
        }

        return [.. bytes];
    }
}

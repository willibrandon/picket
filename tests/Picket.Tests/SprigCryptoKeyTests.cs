using Picket.Report;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Tests;

/// <summary>
/// Tests for private key parsing, re-encoding, and generation in <see cref="SprigCrypto" />, with expectations captured
/// from Sprig v3.3.0 under Go 1.24.11.
/// </summary>
[TestClass]
public sealed class SprigCryptoKeyTests
{
    /// <summary>
    /// Verifies Sprig's and Go's errors for malformed or unusable keys passed to <c>genCAWithKey</c>: PEM selection,
    /// PKCS #1, SEC 1, PKCS #8, and DSA parsing, RSA consistency checks, and keys that cannot sign.
    /// </summary>
    /// <param name="pemType">The PEM block type, or empty to pass the text as is.</param>
    /// <param name="der">The block contents in hexadecimal, or <c>text:</c> and the raw text.</param>
    /// <param name="expected">The expected error, or empty when Go accepts the key.</param>
    [TestMethod]
    [DataRow("", "text:not pem", "parsing private key: no PEM data in input")]
    [DataRow("RSA PRIVATE KEY", "30030201", "parsing private key: parsing RSA private key from PEM: asn1: syntax error: data truncated")]
    [DataRow("RSA PRIVATE KEY", "", "parsing private key: parsing RSA private key from PEM: asn1: syntax error: sequence truncated")]
    [DataRow("RSA PRIVATE KEY", "020107", "parsing private key: parsing RSA private key from PEM: asn1: structure error: tags don't match (16 vs {class:0 tag:2 length:1 isCompound:false}) {optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false} pkcs1PrivateKey @2")]
    [DataRow("RSA PRIVATE KEY", "301202010202010f020103020103020105020103", "parsing private key: parsing RSA private key from PEM: x509: unsupported private key version")]
    [DataRow("RSA PRIVATE KEY", "3012020100020100020103020103020105020103", "parsing private key: parsing RSA private key from PEM: x509: private key contains zero or negative value")]
    [DataRow("RSA PRIVATE KEY", "3012020100020101020103020103020105020103", "parsing private key: parsing RSA private key from PEM: modulus must be > 1")]
    [DataRow("RSA PRIVATE KEY", "301202010002010f020103020103020105020103", "parsing private key: parsing RSA private key from PEM: crypto/rsa: d too small")]
    [DataRow("RSA PRIVATE KEY", "3012020100020110020103020103020104020104", "parsing private key: parsing RSA private key from PEM: crypto/rsa: p is even")]
    [DataRow("RSA PRIVATE KEY", "301202010002010f020101020103020105020103", "parsing private key: parsing RSA private key from PEM: crypto/rsa: public exponent too small or negative")]
    [DataRow("RSA PRIVATE KEY", "301202010002010f020104020103020105020103", "parsing private key: parsing RSA private key from PEM: crypto/rsa: public exponent is even")]
    [DataRow("RSA PRIVATE KEY", "301602010002010f02050080000001020103020105020103", "parsing private key: parsing RSA private key from PEM: crypto/rsa: public exponent too large")]
    [DataRow("RSA PRIVATE KEY", "301502010002010f020103020103020105020103020101", "parsing private key: parsing RSA private key from PEM: crypto/rsa: d too small")]
    [DataRow("RSA PRIVATE KEY", "3028020101020169020105020105020105020107020101020101020101300b3009020103020101020101", "error creating certificate: crypto/rsa: 7-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)")]
    [DataRow("RSA PRIVATE KEY", "307702010104200870a8c51c2bbabda0b26cfde8fbc374f3c9165b4dc545159fa0484423b56ebda00a06082a8648ce3d030107a144034200045717b36e3669e1694b0898861bb57747065dc4d06f9f87ad77a003fd3e58c854295bbe3565edb3b523af21cfddc4fa902f6924c76ca950da31f1864c4a8828bf", "parsing private key: parsing RSA private key from PEM: x509: failed to parse private key (use ParseECPrivateKey instead for this key format)")]
    [DataRow("RSA PRIVATE KEY", "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200870a8c51c2bbabda0b26cfde8fbc374f3c9165b4dc545159fa0484423b56ebda144034200045717b36e3669e1694b0898861bb57747065dc4d06f9f87ad77a003fd3e58c854295bbe3565edb3b523af21cfddc4fa902f6924c76ca950da31f1864c4a8828bf", "parsing private key: parsing RSA private key from PEM: x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)")]
    [DataRow("EC PRIVATE KEY", "301202010002010f020103020103020105020103", "parsing private key: parsing EC private key from PEM: x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)")]
    [DataRow("EC PRIVATE KEY", "300f020101040101a00706052b8104000a", "parsing private key: parsing EC private key from PEM: x509: unknown elliptic curve")]
    [DataRow("EC PRIVATE KEY", "3012020102040101a00a06082a8648ce3d030107", "parsing private key: parsing EC private key from PEM: x509: unknown EC private key version 2")]
    [DataRow("EC PRIVATE KEY", "3012020101040100a00a06082a8648ce3d030107", "error creating certificate: x509: invalid elliptic curve public key")]
    [DataRow("EC PRIVATE KEY", "30310201010420ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551a00a06082a8648ce3d030107", "parsing private key: parsing EC private key from PEM: x509: invalid elliptic curve private key value")]
    [DataRow("EC PRIVATE KEY", "30320201010421010000000000000000000000000000000000000000000000000000000000000000a00a06082a8648ce3d030107", "parsing private key: parsing EC private key from PEM: x509: invalid elliptic curve private key value")]
    [DataRow("EC PRIVATE KEY", "3006020101040101", "parsing private key: parsing EC private key from PEM: x509: unknown elliptic curve")]
    [DataRow("EC PRIVATE KEY", "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02010104200870a8c51c2bbabda0b26cfde8fbc374f3c9165b4dc545159fa0484423b56ebda144034200045717b36e3669e1694b0898861bb57747065dc4d06f9f87ad77a003fd3e58c854295bbe3565edb3b523af21cfddc4fa902f6924c76ca950da31f1864c4a8828bf", "parsing private key: parsing EC private key from PEM: x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)")]
    [DataRow("PRIVATE KEY", "300c020100300506032a03040400", "parsing private key: decoding PEM as PKCS#8: x509: PKCS#8 wrapping contained private key with unknown algorithm: 1.2.3.4")]
    [DataRow("PRIVATE KEY", "3010020100300906072a8648ce3804010400", "parsing private key: decoding PEM as PKCS#8: x509: PKCS#8 wrapping contained private key with unknown algorithm: 1.2.840.10040.4.1")]
    [DataRow("PRIVATE KEY", "3030020100300706032b65700500042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "parsing private key: decoding PEM as PKCS#8: x509: invalid Ed25519 private key parameters")]
    [DataRow("PRIVATE KEY", "302d020100300506032b65700421041f9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f", "parsing private key: decoding PEM as PKCS#8: x509: invalid Ed25519 private key length: 31")]
    [DataRow("PRIVATE KEY", "300f020100300506032b65700403020105", "parsing private key: decoding PEM as PKCS#8: x509: invalid Ed25519 private key: asn1: structure error: tags don't match (4 vs {class:0 tag:2 length:1 isCompound:false}) {optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}  @2")]
    [DataRow("PRIVATE KEY", "3030020100300706032b656e0500042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "parsing private key: decoding PEM as PKCS#8: x509: invalid X25519 private key parameters")]
    [DataRow("PRIVATE KEY", "302d020100300506032b656e0421041f9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f", "parsing private key: decoding PEM as PKCS#8: crypto/ecdh: invalid private key size")]
    [DataRow("PRIVATE KEY", "301a020100300b06072a8648ce3d0201050004083006020101040101", "parsing private key: decoding PEM as PKCS#8: x509: failed to parse EC private key embedded in PKCS#8: x509: unknown elliptic curve")]
    [DataRow("PRIVATE KEY", "302b020100301006072a8648ce3d020106052b8104002204143012020101040101a00a06082a8648ce3d030107", "")]
    [DataRow("PRIVATE KEY", "307702010104200870a8c51c2bbabda0b26cfde8fbc374f3c9165b4dc545159fa0484423b56ebda00a06082a8648ce3d030107a144034200045717b36e3669e1694b0898861bb57747065dc4d06f9f87ad77a003fd3e58c854295bbe3565edb3b523af21cfddc4fa902f6924c76ca950da31f1864c4a8828bf", "parsing private key: decoding PEM as PKCS#8: x509: failed to parse private key (use ParseECPrivateKey instead for this key format)")]
    [DataRow("PRIVATE KEY", "301202010002010f020103020103020105020103", "parsing private key: decoding PEM as PKCS#8: x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)")]
    [DataRow("PRIVATE KEY", "3080", "parsing private key: decoding PEM as PKCS#8: asn1: syntax error: indefinite length found (not DER)")]
    [DataRow("DSA PRIVATE KEY", "020105", "parsing private key: parsing DSA private key from PEM: asn1: structure error: tags don't match (16 vs {class:0 tag:2 length:1 isCompound:false}) {optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false} DSAKeyFormat @2")]
    [DataRow("DSA PRIVATE KEY", "300c02010002011702010b020104", "parsing private key: parsing DSA private key from PEM: asn1: syntax error: sequence truncated")]
    [DataRow("DSA PRIVATE KEY", "3003040101", "parsing private key: parsing DSA private key from PEM: asn1: structure error: tags don't match (2 vs {class:0 tag:4 length:1 isCompound:false}) {optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false} int @2")]
    [DataRow("DSA PRIVATE KEY", "3006020100040101", "parsing private key: parsing DSA private key from PEM: asn1: structure error: tags don't match (2 vs {class:0 tag:4 length:1 isCompound:false}) {optional:false explicit:false application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}  @5")]
    [DataRow("DSA PRIVATE KEY", "301202010002011702010b0201040201090201030500", "error creating certificate: x509: certificate private key does not implement crypto.Signer")]
    [DataRow("FOO PRIVATE KEY", "010203", "parsing private key: invalid private key type FOO PRIVATE KEY")]
    [DataRow("OPENSSH PRIVATE KEY", "00", "parsing private key: invalid private key type OPENSSH PRIVATE KEY")]
    [DataRow(" PRIVATE KEY", "00", "parsing private key: invalid private key type  PRIVATE KEY")]
    [DataRow("CERTIFICATE", "", "parsing private key: no private key data in PEM block of type CERTIFICATE")]
    [DataRow("PRIVATE KEY", "302e020100300506032b656e042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "error creating certificate: x509: certificate private key does not implement crypto.Signer")]
    public void PrivateKeyErrorsMatchGo(string pemType, string der, string expected)
    {
        byte[] pem = pemType.Length == 0
            ? SprigCryptoTestData.Bytes(der["text:".Length..])
            : GoPem.Encode(pemType, Convert.FromHexString(der));

        AssertGenCAWithKey(pem, expected);
    }

    /// <summary>Verifies Go's RSA consistency errors for a real key with one changed value.</summary>
    /// <param name="field">The PKCS #1 field index (1 = n, 2 = e, 3 = d, 4 = p, 5 = q, 6 = dP, 7 = dQ, 8 = qInv).</param>
    /// <param name="delta">The amount added to the field.</param>
    /// <param name="expected">The expected error, or empty when Go accepts the key.</param>
    [TestMethod]
    [DataRow(1, 2, "parsing private key: parsing RSA private key from PEM: crypto/rsa: p * q != n")]
    [DataRow(1, 1, "parsing private key: parsing RSA private key from PEM: crypto/rsa: public modulus is even")]
    [DataRow(2, -65534, "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT exponent")]
    [DataRow(2, 1, "parsing private key: parsing RSA private key from PEM: crypto/rsa: public exponent is even")]
    [DataRow(3, 2, "")]
    [DataRow(3, 1, "")]
    [DataRow(4, 2, "parsing private key: parsing RSA private key from PEM: crypto/rsa: p * q != n")]
    [DataRow(5, 2, "parsing private key: parsing RSA private key from PEM: crypto/rsa: p * q != n")]
    [DataRow(6, 1, "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT exponent")]
    [DataRow(7, 2, "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT exponent")]
    [DataRow(8, 1, "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT coefficient")]
    [DataRow(6, -1, "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT exponent")]
    public void RsaKeyConsistencyErrorsMatchGo(int field, int delta, string expected)
    {
        BigInteger[] values = ReadIntegers(Convert.FromBase64String(SprigCryptoTestData.RsaKey));
        values[field] += delta;

        AssertGenCAWithKey(GoPem.Encode("RSA PRIVATE KEY", WriteIntegers(values)), expected);
    }

    /// <summary>Verifies Go's error for an RSA key whose primes are swapped.</summary>
    [TestMethod]
    public void RsaKeyWithSwappedPrimesFailsLikeGo()
    {
        BigInteger[] values = ReadIntegers(Convert.FromBase64String(SprigCryptoTestData.RsaKey));
        (values[4], values[5]) = (values[5], values[4]);

        AssertGenCAWithKey(
            GoPem.Encode("RSA PRIVATE KEY", WriteIntegers(values)),
            "parsing private key: parsing RSA private key from PEM: crypto/rsa: invalid CRT exponent");
    }

    /// <summary>Verifies Go's signing error for an RSA key shorter than 1024 bits.</summary>
    [TestMethod]
    public void GenCAWithKeyRejectsInsecureRsaKey()
    {
        AssertGenCAWithKey(
            GoPem.Encode("RSA PRIVATE KEY", Convert.FromBase64String(SprigCryptoTestData.Rsa512Key)),
            "error creating certificate: crypto/rsa: 512-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)");
    }

    /// <summary>Verifies that RSA keys come back as Go's PKCS #1 encoding with recomputed CRT values.</summary>
    /// <param name="pemType">The input PEM type.</param>
    /// <param name="base64Der">The input key.</param>
    [TestMethod]
    [DataRow("RSA PRIVATE KEY", SprigCryptoTestData.RsaKeyNoCrt)]
    [DataRow("PRIVATE KEY", SprigCryptoTestData.RsaKeyPkcs8)]
    [DataRow("RSA PRIVATE KEY", SprigCryptoTestData.RsaKey)]
    public void GenCAWithKeyReencodesRsaKeys(string pemType, string base64Der)
    {
        SprigCryptoCertificate result = SprigCrypto.GenCAWithKey("k"u8, 1, GoPem.Encode(pemType, Convert.FromBase64String(base64Der)));

        Assert.AreEqual(SprigCryptoTestData.Text(SprigCryptoTestData.RsaKeyPem), SprigCryptoTestData.Text(result.Key));
    }

    /// <summary>Verifies that EC keys come back with the public point Go derives from the private scalar.</summary>
    /// <param name="inputHex">The input SEC 1 key without a public point.</param>
    /// <param name="expectedHex">Go's SEC 1 encoding.</param>
    [TestMethod]
    [DataRow("302a020101041c8880a1ef6a5431a3696f36bc0dc9a566be42bf1afc81f4a273797bc7a00706052b81040021", "3068020101041c8880a1ef6a5431a3696f36bc0dc9a566be42bf1afc81f4a273797bc7a00706052b81040021a13c033a0004f0cfe3613b1bb674b4b93a898b3b39f049cb48a8e7f87348a0ba34fec917fa9793d5e87eb634adb1fb1e5a86278c47c6ded970c7870b5abe")]
    [DataRow("30310201010420dfbfde214a1d6119391807d7eeacc97add803d6f8de95a4f8f1ff024a16a0eeca00a06082a8648ce3d030107", "30770201010420dfbfde214a1d6119391807d7eeacc97add803d6f8de95a4f8f1ff024a16a0eeca00a06082a8648ce3d030107a14403420004fdf2fbc624880d2c35353cea9bc35e91f7e920ee32180f54bbe29fa8dd56a131f16105c76fef630fc45b799519481882427b7a31ec03b61e13b03bd332ecb0a8")]
    [DataRow("303e0201010430720e4b8d9bc8832677d2c3e77c08733958f4f68ad6eec41afe4977886d45563963b97e39d78bc26ffe2f0193aac34a58a00706052b81040022", "3081a40201010430720e4b8d9bc8832677d2c3e77c08733958f4f68ad6eec41afe4977886d45563963b97e39d78bc26ffe2f0193aac34a58a00706052b81040022a16403620004df768dadf39caca66aad005c995b12ff61eaba2a77a0600929708c2395a99542ac90661ee30d15ed8e1a9522eb3518c5e9488cb4adaf7f2f84217d1858661cf89a718c6270d4c80829516e0489951a5a19f184db2b49487465d173b8dcc00f73")]
    [DataRow("304f02010104418a39f07b9b0b5499a7404dd1d1c23c14837a5fbd6214549e89851bd776abfdd0e684b211738042b8a988350f79b568dec7470f35803d111e5e5d838530ad7b7b0ba00706052b81040023", "3081dc0201010442008a39f07b9b0b5499a7404dd1d1c23c14837a5fbd6214549e89851bd776abfdd0e684b211738042b8a988350f79b568dec7470f35803d111e5e5d838530ad7b7b0ba00706052b81040023a181890381860004003c1b8df96ccffc1d71ea3a57b04940093b8986364355631920d1f406b256b85c8b90c2f02ba938fa4378bcc7acf41e782b87a6b679eb2c2400c478777202521f0b00862c13526256b97bf06fc430a5e3f482284a74bd847f64b14247a764787c5614331d2693b74b26fe41beaafbbf8c9044c5679d64eab6ecf683b65bc236174765ad")]
    public void GenCAWithKeyDerivesEcPublicKeys(string inputHex, string expectedHex)
    {
        SprigCryptoCertificate result = SprigCrypto.GenCAWithKey("k"u8, 1, GoPem.Encode("EC PRIVATE KEY", Convert.FromHexString(inputHex)));

        Assert.AreEqual(SprigCryptoTestData.Text(GoPem.Encode("EC PRIVATE KEY", Convert.FromHexString(expectedHex))), SprigCryptoTestData.Text(result.Key));
    }

    /// <summary>Verifies that a stored EC public point is replaced and that short scalars are padded.</summary>
    [TestMethod]
    public void GenCAWithKeyReencodesEcKeys()
    {
        SprigCryptoCertificate wrongPublic = SprigCrypto.GenCAWithKey("k"u8, 1, GoPem.Encode("EC PRIVATE KEY", Convert.FromBase64String(SprigCryptoTestData.EcKeyWrongPublic)));
        SprigCryptoCertificate one = SprigCrypto.GenCAWithKey("k"u8, 1, GoPem.Encode("EC PRIVATE KEY", Convert.FromHexString(SprigCryptoTestData.EcKeyOne)));

        Assert.AreEqual(SprigCryptoTestData.Text(SprigCryptoTestData.EcKeyPem), SprigCryptoTestData.Text(wrongPublic.Key));
        Assert.AreEqual(SprigCryptoTestData.Text(GoPem.Encode("EC PRIVATE KEY", Convert.FromBase64String(SprigCryptoTestData.EcKeyOneEncoded))), SprigCryptoTestData.Text(one.Key));
    }

    /// <summary>Verifies that Ed25519 keys come back as PKCS #8.</summary>
    [TestMethod]
    public void GenCAWithKeyKeepsEd25519Pkcs8()
    {
        byte[] pem = GoPem.Encode("PRIVATE KEY", Convert.FromHexString(SprigCryptoTestData.Ed25519Key));

        Assert.AreEqual(SprigCryptoTestData.Text(pem), SprigCryptoTestData.Text(SprigCrypto.GenCAWithKey("k"u8, 1, pem).Key));
    }

    /// <summary>Verifies that <c>genPrivateKey "rsa"</c> writes a 4096-bit PKCS #1 key with Go's private exponent.</summary>
    [TestMethod]
    public void GenPrivateKeyWritesRsaKey()
    {
        string pem = SprigCryptoTestData.Text(SprigCrypto.GenPrivateKey("rsa"u8));
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(pem);

        // Read the key's own fields: Windows CNG recomputes the private exponent when it imports a key.
        PemFields fields = PemEncoding.Find(pem);
        var reader = new AsnReader(Convert.FromBase64String(pem[fields.Base64Data]), AsnEncodingRules.DER);
        AsnReader sequence = reader.ReadSequence();
        Assert.AreEqual(BigInteger.Zero, sequence.ReadInteger());
        BigInteger n = sequence.ReadInteger();
        BigInteger e = sequence.ReadInteger();
        BigInteger d = sequence.ReadInteger();
        BigInteger p = sequence.ReadInteger();
        BigInteger q = sequence.ReadInteger();
        BigInteger lambda = (p - 1) * (q - 1) / BigInteger.GreatestCommonDivisor(p - 1, q - 1);

        Assert.StartsWith("-----BEGIN RSA PRIVATE KEY-----\n", pem);
        Assert.AreEqual(4096, rsa.KeySize);
        Assert.AreEqual(n, p * q);
        Assert.AreEqual(new BigInteger(65537), e);
        Assert.AreEqual(Inverse(65537, lambda), d);
        Assert.AreEqual(pem, SprigCryptoTestData.Text(SprigCrypto.GenCAWithKey("k"u8, 1, SprigCryptoTestData.Bytes(pem)).Key));
    }

    /// <summary>Verifies that <c>genPrivateKey "ecdsa"</c> writes a SEC 1 P-256 key whose public point matches its scalar.</summary>
    [TestMethod]
    public void GenPrivateKeyWritesEcdsaKey()
    {
        string pem = SprigCryptoTestData.Text(SprigCrypto.GenPrivateKey("ecdsa"u8));
        using ECDsa key = ECDsa.Create();
        key.ImportFromPem(pem);
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);
        using ECDsa publicKey = ECDsa.Create(parameters);
        byte[] signature = key.SignData("message"u8, HashAlgorithmName.SHA256);

        Assert.StartsWith("-----BEGIN EC PRIVATE KEY-----\n", pem);
        Assert.AreEqual("1.2.840.10045.3.1.7", parameters.Curve.Oid.Value);
        Assert.IsTrue(publicKey.VerifyData("message"u8, signature, HashAlgorithmName.SHA256));
    }

    /// <summary>Verifies that <c>genPrivateKey "ed25519"</c> writes a PKCS #8 seed.</summary>
    [TestMethod]
    public void GenPrivateKeyWritesEd25519Key()
    {
        GoPemBlock block = GoPem.Decode(SprigCrypto.GenPrivateKey("ed25519"u8))!;

        Assert.AreEqual("PRIVATE KEY", SprigCryptoTestData.Text(block.Type));
        Assert.HasCount(48, block.Bytes);
        Assert.AreEqual("302e020100300506032b657004220420", Convert.ToHexStringLower(block.Bytes.AsSpan(0, 16)));
    }

    /// <summary>
    /// Verifies that <c>genPrivateKey "dsa"</c> writes Go's L2048N256 parameters: prime sizes, <c>g = 2^((p-1)/q)</c>,
    /// and a matching key pair.
    /// </summary>
    [TestMethod]
    public void GenPrivateKeyWritesDsaKey()
    {
        GoPemBlock block = GoPem.Decode(SprigCrypto.GenPrivateKey("dsa"u8))!;
        BigInteger[] values = ReadIntegers(block.Bytes);
        (BigInteger p, BigInteger q, BigInteger g, BigInteger y, BigInteger x) = (values[1], values[2], values[3], values[4], values[5]);

        Assert.AreEqual("DSA PRIVATE KEY", SprigCryptoTestData.Text(block.Type));
        Assert.HasCount(6, values);
        Assert.AreEqual(BigInteger.Zero, values[0]);
        Assert.AreEqual(2048L, p.GetBitLength());
        Assert.AreEqual(256L, q.GetBitLength());
        Assert.AreEqual(BigInteger.One, BigInteger.ModPow(3, p - 1, p));
        Assert.AreEqual(BigInteger.One, BigInteger.ModPow(3, q - 1, q));
        Assert.AreEqual(BigInteger.Zero, (p - 1) % q);
        Assert.AreEqual(BigInteger.ModPow(2, (p - 1) / q, p), g);
        Assert.AreEqual(BigInteger.ModPow(g, x, p), y);
        Assert.IsTrue(x > 0 && x < q);
    }

    private static void AssertGenCAWithKey(byte[] pem, string expected)
    {
        if (expected.Length == 0)
        {
            Assert.IsNotEmpty(SprigCrypto.GenCAWithKey("k"u8, 1, pem).Cert);
            return;
        }

        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(() => SprigCrypto.GenCAWithKey("k"u8, 1, pem));
        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
        Assert.IsFalse(exception.IsPanic);
    }

    private static BigInteger[] ReadIntegers(byte[] der)
    {
        AsnReader sequence = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        var values = new List<BigInteger>();
        while (sequence.HasData)
        {
            values.Add(sequence.ReadInteger());
        }

        return [.. values];
    }

    private static byte[] WriteIntegers(BigInteger[] values)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            foreach (BigInteger value in values)
            {
                writer.WriteInteger(value);
            }
        }

        return writer.Encode();
    }

    private static BigInteger Inverse(BigInteger value, BigInteger modulus)
    {
        (BigInteger oldR, BigInteger r) = (value, modulus);
        (BigInteger oldS, BigInteger s) = (BigInteger.One, BigInteger.Zero);
        while (!r.IsZero)
        {
            BigInteger quotient = oldR / r;
            (oldR, r) = (r, oldR - (quotient * r));
            (oldS, s) = (s, oldS - (quotient * s));
        }

        return ((oldS % modulus) + modulus) % modulus;
    }
}

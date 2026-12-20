using Picket.Report;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Picket.Tests;

/// <summary>
/// Tests for the certificate functions of <see cref="SprigCrypto" />: byte-exact certificates where Go's signature is
/// deterministic, Sprig's certificate structure where keys, serials, and times are random, and Go's error text.
/// </summary>
[TestClass]
public sealed class SprigCryptoCertificateTests
{
    private const string P256Key = "30770201010420dfbfde214a1d6119391807d7eeacc97add803d6f8de95a4f8f1ff024a16a0eeca00a06082a8648ce3d030107a14403420004fdf2fbc624880d2c35353cea9bc35e91f7e920ee32180f54bbe29fa8dd56a131f16105c76fef630fc45b799519481882427b7a31ec03b61e13b03bd332ecb0a8";
    private const string P384Key = "3081a40201010430720e4b8d9bc8832677d2c3e77c08733958f4f68ad6eec41afe4977886d45563963b97e39d78bc26ffe2f0193aac34a58a00706052b81040022a16403620004df768dadf39caca66aad005c995b12ff61eaba2a77a0600929708c2395a99542ac90661ee30d15ed8e1a9522eb3518c5e9488cb4adaf7f2f84217d1858661cf89a718c6270d4c80829516e0489951a5a19f184db2b49487465d173b8dcc00f73";
    private const string P521Key = "3081dc0201010442008a39f07b9b0b5499a7404dd1d1c23c14837a5fbd6214549e89851bd776abfdd0e684b211738042b8a988350f79b568dec7470f35803d111e5e5d838530ad7b7b0ba00706052b81040023a181890381860004003c1b8df96ccffc1d71ea3a57b04940093b8986364355631920d1f406b256b85c8b90c2f02ba938fa4378bcc7acf41e782b87a6b679eb2c2400c478777202521f0b00862c13526256b97bf06fc430a5e3f482284a74bd847f64b14247a764787c5614331d2693b74b26fe41beaafbbf8c9044c5679d64eab6ecf683b65bc236174765ad";
    private const string ServerAndClientAuth = "301406082b0601050507030106082b06010505070302";

    /// <summary>Verifies a CA certificate byte for byte against Go, including a GeneralizedTime end date.</summary>
    [TestMethod]
    public void CreateMatchesGoForRsaCertificateAuthority()
    {
        GoX509PrivateKey key = SprigCryptoPrivateKeyPem.Parse(SprigCryptoTestData.RsaKeyPem);
        var template = new GoX509CertificateTemplate(
            SprigCryptoTestData.HexInteger(SprigCryptoTestData.CaSerial),
            SprigCryptoTestData.Bytes("Picket Test CA"),
            [],
            [],
            SprigCryptoTestData.NotBefore,
            SprigCryptoTestData.NotAfter,
            IsCA: true);

        byte[] der = GoX509CertificateBuilder.Create(template, null, key.Public(), key);

        Assert.AreEqual(SprigCryptoTestData.CaCertificate, Convert.ToBase64String(der));
    }

    /// <summary>
    /// Verifies a CA-signed certificate byte for byte against Go: authority key identifier, IPv4, IPv6, and
    /// IPv4-mapped addresses, wildcard DNS names, a 17-byte serial, and a pre-1950 start date.
    /// </summary>
    [TestMethod]
    public void CreateMatchesGoForSignedCertificate()
    {
        GoX509PrivateKey caKey = SprigCryptoPrivateKeyPem.Parse(SprigCryptoTestData.RsaKeyPem);
        GoX509PrivateKey leafKey = SprigCryptoPrivateKeyPem.Parse(SprigCryptoTestData.EcKeyPem);
        GoX509Certificate parent = GoX509CertificateParser.Parse(Convert.FromBase64String(SprigCryptoTestData.CaCertificate));
        var template = new GoX509CertificateTemplate(
            SprigCryptoTestData.HexInteger(SprigCryptoTestData.LeafSerial),
            SprigCryptoTestData.Bytes("leaf.example"),
            [SprigCryptoTestData.Bytes("leaf.example"), SprigCryptoTestData.Bytes("*.leaf.example")],
            [IP("192.0.2.1"), IP("2001:db8::1"), IP("::ffff:198.51.100.7")],
            -631152001,
            2524607999,
            IsCA: false);

        byte[] der = GoX509CertificateBuilder.Create(template, parent, leafKey.Public(), caKey);

        Assert.AreEqual(SprigCryptoTestData.LeafCertificate, Convert.ToBase64String(der));
    }

    /// <summary>Verifies that an empty subject makes the subject alternative name extension critical, as in Go.</summary>
    [TestMethod]
    public void CreateMatchesGoForEmptySubject()
    {
        GoX509PrivateKey key = SprigCryptoPrivateKeyPem.Parse(SprigCryptoTestData.RsaKeyPem);
        var template = new GoX509CertificateTemplate(
            1,
            [],
            [SprigCryptoTestData.Bytes("only.example")],
            [],
            SprigCryptoTestData.NotBefore,
            SprigCryptoTestData.NotBefore + 86400,
            IsCA: false);

        byte[] der = GoX509CertificateBuilder.Create(template, null, key.Public(), key);

        Assert.AreEqual(SprigCryptoTestData.EmptySubjectCertificate, Convert.ToBase64String(der));
    }

    /// <summary>Verifies an Ed25519 CA certificate byte for byte against Go, with a UTF8String common name.</summary>
    [TestMethod]
    public void CreateMatchesGoForEd25519CertificateAuthority()
    {
        GoX509PrivateKey key = GoX509PrivateKey.FromEd25519Seed(Convert.FromHexString(SprigCryptoTestData.Ed25519Seed));
        var template = new GoX509CertificateTemplate(
            2,
            SprigCryptoTestData.Bytes("h\u00c3\u00a9 *&"),
            [],
            [],
            SprigCryptoTestData.NotBefore,
            SprigCryptoTestData.NotAfter,
            IsCA: true);

        byte[] der = GoX509CertificateBuilder.Create(template, null, key.Public(), key);

        Assert.AreEqual(SprigCryptoTestData.Ed25519Certificate, Convert.ToBase64String(der));
    }

    /// <summary>Verifies an ECDSA certificate's signed bytes against Go and its random signature with .NET.</summary>
    [TestMethod]
    public void CreateMatchesGoForEcdsaCertificate()
    {
        GoX509PrivateKey key = SprigCryptoPrivateKeyPem.Parse(SprigCryptoTestData.EcKeyPem);
        var template = new GoX509CertificateTemplate(
            3,
            SprigCryptoTestData.Bytes("ec"),
            [],
            [IP("10.0.0.1")],
            SprigCryptoTestData.NotBefore,
            SprigCryptoTestData.NotAfter,
            IsCA: false);
        using ECDsa verifier = ECDsa.Create();
        verifier.ImportECPrivateKey(Convert.FromBase64String(SprigCryptoTestData.EcKey), out _);

        (byte[] tbs, byte[] signature) = SplitCertificate(GoX509CertificateBuilder.Create(template, null, key.Public(), key));

        Assert.AreEqual(SprigCryptoTestData.EcdsaTbs, Convert.ToBase64String(tbs));
        Assert.IsTrue(verifier.VerifyData(tbs, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    /// <summary>Verifies <c>genCA</c>'s structure: extensions, key usage, basic constraints, key identifier, and signature.</summary>
    [TestMethod]
    public void GenCAHasSprigStructure()
    {
        SprigCryptoCertificate ca = SprigCrypto.GenCA("Picket CA"u8, 365);
        using X509Certificate2 certificate = Load(ca.Cert);
        using RSA key = ImportRsa(ca.Key);

        AssertPem(ca, "RSA PRIVATE KEY");
        Assert.AreEqual("CN=Picket CA", certificate.Subject);
        Assert.AreEqual(certificate.Subject, certificate.Issuer);
        AssertCommonFields(certificate, 365, "1.2.840.113549.1.1.11");
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!", "2.5.29.14");
        Assert.AreEqual("030202a4", ExtensionHex(certificate, "2.5.29.15"));
        Assert.AreEqual("30030101ff", ExtensionHex(certificate, "2.5.29.19"));
        Assert.AreEqual("0414" + Convert.ToHexStringLower(SHA1.HashData(certificate.PublicKey.EncodedKeyValue.RawData)), ExtensionHex(certificate, "2.5.29.14"));
        Assert.AreEqual(2048, key.KeySize);
        CollectionAssert.AreEqual(key.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
        AssertRsaSignature(certificate, key);
    }

    /// <summary>Verifies <c>genSelfSignedCert</c>'s structure, including the address and name order of the SAN extension.</summary>
    [TestMethod]
    public void GenSelfSignedCertHasSprigStructure()
    {
        SprigCryptoCertificate result = SprigCrypto.GenSelfSignedCert(
            "self.example"u8,
            SprigCryptoTestData.Items("s:10.0.0.1|s:::1"),
            SprigCryptoTestData.Items("s:self.example|s:*.self.example"),
            30);
        using X509Certificate2 certificate = Load(result.Cert);
        using RSA key = ImportRsa(result.Key);

        AssertPem(result, "RSA PRIVATE KEY");
        Assert.AreEqual("CN=self.example", certificate.Subject);
        Assert.AreEqual(certificate.Subject, certificate.Issuer);
        AssertCommonFields(certificate, 30, "1.2.840.113549.1.1.11");
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!", "2.5.29.17");
        Assert.AreEqual("030205a0", ExtensionHex(certificate, "2.5.29.15"));
        Assert.AreEqual("3000", ExtensionHex(certificate, "2.5.29.19"));
        Assert.AreEqual(
            "3036820c73656c662e6578616d706c65820e2a2e73656c662e6578616d706c6587040a000001871000000000000000000000000000000001",
            ExtensionHex(certificate, "2.5.29.17"));
        CollectionAssert.AreEqual(key.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
        AssertRsaSignature(certificate, key);
    }

    /// <summary>Verifies <c>genSelfSignedCertWithKey</c>: the key's Go encoding and a critical SAN for an empty subject.</summary>
    [TestMethod]
    public void GenSelfSignedCertWithKeyKeepsKeyAndMarksSanCritical()
    {
        SprigCryptoCertificate result = SprigCrypto.GenSelfSignedCertWithKey([], null, SprigCryptoTestData.Items("s:only.example"), 1, SprigCryptoTestData.RsaKeyPem);
        using X509Certificate2 certificate = Load(result.Cert);
        using RSA key = ImportRsa(result.Key);

        Assert.AreEqual(SprigCryptoTestData.Text(SprigCryptoTestData.RsaKeyPem), SprigCryptoTestData.Text(result.Key));
        Assert.AreEqual(string.Empty, certificate.Subject);
        AssertCommonFields(certificate, 1, "1.2.840.113549.1.1.11");
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!", "2.5.29.17!");
        AssertRsaSignature(certificate, key);
    }

    /// <summary>Verifies <c>genSignedCert</c>: the CA as issuer, an authority key identifier, and the CA's signature.</summary>
    [TestMethod]
    public void GenSignedCertHasSprigStructure()
    {
        SprigCryptoCertificate ca = SprigCrypto.GenCA("Signing CA"u8, 30);
        SprigCryptoCertificate result = SprigCrypto.GenSignedCert("leaf.example"u8, null, SprigCryptoTestData.Items("s:leaf.example"), 7, ca);
        using X509Certificate2 caCertificate = Load(ca.Cert);
        using X509Certificate2 certificate = Load(result.Cert);
        using RSA caKey = ImportRsa(ca.Key);
        using RSA key = ImportRsa(result.Key);

        AssertPem(result, "RSA PRIVATE KEY");
        Assert.AreEqual("CN=leaf.example", certificate.Subject);
        Assert.AreEqual(caCertificate.Subject, certificate.Issuer);
        AssertCommonFields(certificate, 7, "1.2.840.113549.1.1.11");
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!", "2.5.29.35", "2.5.29.17");
        Assert.AreEqual("30168014" + ExtensionHex(caCertificate, "2.5.29.14")[4..], ExtensionHex(certificate, "2.5.29.35"));
        CollectionAssert.AreEqual(key.ExportSubjectPublicKeyInfo(), certificate.PublicKey.ExportSubjectPublicKeyInfo());
        AssertRsaSignature(certificate, caKey);
    }

    /// <summary>Verifies <c>genSignedCertWithKey</c> with an EC subject key, and that a parent without a key identifier adds no authority key identifier.</summary>
    [TestMethod]
    public void GenSignedCertWithKeyKeepsKeyAndOmitsMissingAuthorityKeyId()
    {
        var parent = new SprigCryptoCertificate(GoPem.Encode("CERTIFICATE", Convert.FromBase64String(SprigCryptoTestData.EmptySubjectCertificate)), SprigCryptoTestData.RsaKeyPem);
        SprigCryptoCertificate result = SprigCrypto.GenSignedCertWithKey("ec"u8, null, null, 2, parent, SprigCryptoTestData.EcKeyPem);
        using X509Certificate2 certificate = Load(result.Cert);
        using RSA caKey = ImportRsa(SprigCryptoTestData.RsaKeyPem);

        Assert.AreEqual(SprigCryptoTestData.Text(SprigCryptoTestData.EcKeyPem), SprigCryptoTestData.Text(result.Key));
        Assert.AreEqual("1.2.840.10045.2.1", certificate.PublicKey.Oid.Value);
        Assert.AreEqual(string.Empty, certificate.Issuer);
        AssertCommonFields(certificate, 2, "1.2.840.113549.1.1.11");
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!");
        AssertRsaSignature(certificate, caKey);
    }

    /// <summary>Verifies <c>genCAWithKey</c>'s ECDSA signature algorithm per curve and that .NET verifies the signature.</summary>
    /// <param name="keyHex">The SEC 1 key.</param>
    /// <param name="signatureOid">The expected signature algorithm.</param>
    /// <param name="hash">The signature hash name.</param>
    [TestMethod]
    [DataRow(P256Key, "1.2.840.10045.4.3.2", "SHA256")]
    [DataRow(P384Key, "1.2.840.10045.4.3.3", "SHA384")]
    [DataRow(P521Key, "1.2.840.10045.4.3.4", "SHA512")]
    public void GenCAWithKeySignsWithEcdsa(string keyHex, string signatureOid, string hash)
    {
        SprigCryptoCertificate result = SprigCrypto.GenCAWithKey("ec ca"u8, 10, GoPem.Encode("EC PRIVATE KEY", Convert.FromHexString(keyHex)));
        using X509Certificate2 certificate = Load(result.Cert);
        using ECDsa key = ECDsa.Create();
        key.ImportECPrivateKey(Convert.FromHexString(keyHex), out _);
        (byte[] tbs, byte[] signature) = SplitCertificate(certificate.RawData);

        AssertCommonFields(certificate, 10, signatureOid);
        AssertExtensions(certificate, "2.5.29.15!", "2.5.29.37", "2.5.29.19!", "2.5.29.14");
        Assert.IsTrue(key.VerifyData(tbs, signature, new HashAlgorithmName(hash), DSASignatureFormat.Rfc3279DerSequence));
    }

    /// <summary>Verifies Sprig's and Go's errors for IP and DNS list items and for a common name that is not UTF-8.</summary>
    /// <param name="commonName">The common name.</param>
    /// <param name="ips">The encoded IP list.</param>
    /// <param name="dns">The encoded DNS list.</param>
    /// <param name="expected">The expected error.</param>
    [TestMethod]
    [DataRow("x", "o:1", null, "error parsing ip: 1 is not a string")]
    [DataRow("x", "s:1.2.3", null, "error parsing ip: 1.2.3")]
    [DataRow("x", "s:fe80::1%eth0", null, "error parsing ip: fe80::1%eth0")]
    [DataRow("x", "o:<nil>", null, "error parsing ip: <nil> is not a string")]
    [DataRow("x", "s:1.1.1.1|o:true", "o:3", "error parsing ip: true is not a string")]
    [DataRow("x", null, "o:3", "error processing alternate dns name: 3 is not a string")]
    [DataRow("x", null, "s:ok|s:h\u00c3\u00a9", "error creating certificate: x509: \"h\u00c3\u00a9\" cannot be encoded as an IA5String")]
    [DataRow("x", null, "s:\u00ff", "error creating certificate: x509: \"\\xff\" cannot be encoded as an IA5String")]
    [DataRow("\u00ff", null, null, "error creating certificate: asn1: string not valid UTF-8")]
    public void CertificateCreationErrorsMatchGo(string commonName, string? ips, string? dns, string expected)
    {
        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(
            () => SprigCrypto.GenSelfSignedCertWithKey(SprigCryptoTestData.Bytes(commonName), SprigCryptoTestData.Items(ips), SprigCryptoTestData.Items(dns), 1, SprigCryptoTestData.RsaKeyPem));

        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
        Assert.IsFalse(exception.IsPanic);
    }

    /// <summary>Verifies Go's errors for CA values and subject keys that cannot be used.</summary>
    /// <param name="scenario">The case.</param>
    /// <param name="expected">The expected error.</param>
    [TestMethod]
    [DataRow("mismatched CA key", "error creating certificate: x509: provided PrivateKey doesn't match parent's PublicKey")]
    [DataRow("DSA subject key", "error creating certificate: x509: unsupported public key type: *dsa.PublicKey")]
    [DataRow("X25519 subject key", "error creating certificate: x509: unsupported public key type: *ecdh.PublicKey")]
    [DataRow("CA certificate without PEM", "unable to decode certificate")]
    [DataRow("CA key without PEM", "error parsing private key: no PEM data in input")]
    public void SignedCertificateErrorsMatchGo(string scenario, string expected)
    {
        SprigCryptoCertificate ca = SprigCryptoTestData.Ca;
        Action action = scenario switch
        {
            "mismatched CA key" => () => SprigCrypto.GenSignedCert("x"u8, null, null, 1, new SprigCryptoCertificate(ca.Cert, SprigCryptoTestData.EcKeyPem)),
            "DSA subject key" => () => SprigCrypto.GenSignedCertWithKey("x"u8, null, null, 1, ca, GoPem.Encode("DSA PRIVATE KEY", Convert.FromHexString(SprigCryptoTestData.DsaKey))),
            "X25519 subject key" => () => SprigCrypto.GenSignedCertWithKey("x"u8, null, null, 1, ca, GoPem.Encode("PRIVATE KEY", Convert.FromHexString(SprigCryptoTestData.X25519Key))),
            "CA certificate without PEM" => () => SprigCrypto.GenSignedCert("x"u8, null, null, 1, new SprigCryptoCertificate("junk"u8.ToArray(), ca.Key)),
            _ => () => SprigCrypto.GenSignedCert("x"u8, null, null, 1, new SprigCryptoCertificate(ca.Cert, "junk"u8.ToArray())),
        };

        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(action);

        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
    }

    /// <summary>Verifies that <c>buildCustomCert</c> returns the decoded PEM text, even when the base64 is line-wrapped.</summary>
    [TestMethod]
    public void BuildCustomCertReturnsDecodedPem()
    {
        SprigCryptoCertificate ca = SprigCryptoTestData.Ca;
        string certificate = Convert.ToBase64String(ca.Cert);

        SprigCryptoCertificate result = SprigCrypto.BuildCustomCert(
            SprigCryptoTestData.Bytes(certificate[..20] + "\r\n" + certificate[20..]),
            SprigCryptoTestData.Bytes(Convert.ToBase64String(ca.Key)));

        CollectionAssert.AreEqual(ca.Cert, result.Cert);
        CollectionAssert.AreEqual(ca.Key, result.Key);
    }

    /// <summary>Verifies <c>buildCustomCert</c>'s base64, PEM, and key errors.</summary>
    /// <param name="certificate">The certificate argument: <c>CA</c>, <c>hello</c>, or literal text.</param>
    /// <param name="key">The key argument: <c>KEY</c>, <c>CA</c>, or literal text.</param>
    /// <param name="expected">The expected error.</param>
    [TestMethod]
    [DataRow("!!!", "KEY", "unable to decode base64 certificate")]
    [DataRow("CA", "!!!", "unable to decode base64 private key")]
    [DataRow("", "KEY", "unable to decode certificate")]
    [DataRow("CA", "", "error parsing private key: no PEM data in input")]
    [DataRow("aGVsbG8=", "KEY", "unable to decode certificate")]
    [DataRow("CA", "CA", "error parsing private key: no private key data in PEM block of type CERTIFICATE")]
    public void BuildCustomCertErrorsMatchGo(string certificate, string key, string expected)
    {
        SprigCryptoCertificate ca = SprigCryptoTestData.Ca;
        byte[] certificateArgument = SprigCryptoTestData.Bytes(certificate == "CA" ? Convert.ToBase64String(ca.Cert) : certificate);
        byte[] keyArgument = SprigCryptoTestData.Bytes(key switch
        {
            "KEY" => Convert.ToBase64String(ca.Key),
            "CA" => Convert.ToBase64String(ca.Cert),
            _ => key,
        });

        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(() => SprigCrypto.BuildCustomCert(certificateArgument, keyArgument));

        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
    }

    private static byte[] IP(string text)
    {
        return GoX509NetIP.ParseIP(SprigCryptoTestData.Bytes(text))!;
    }

    private static X509Certificate2 Load(byte[] pem)
    {
        return X509CertificateLoader.LoadCertificate(GoPem.Decode(pem)!.Bytes);
    }

    private static RSA ImportRsa(byte[] pem)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(SprigCryptoTestData.Text(pem));
        return rsa;
    }

    private static (byte[] Tbs, byte[] Signature) SplitCertificate(byte[] der)
    {
        AsnReader certificate = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        byte[] tbs = certificate.ReadEncodedValue().ToArray();
        certificate.ReadSequence();
        byte[] signature = certificate.ReadBitString(out _);
        return (tbs, signature);
    }

    private static void AssertPem(SprigCryptoCertificate value, string keyType)
    {
        Assert.AreEqual(SprigCryptoTestData.Text(GoPem.Encode("CERTIFICATE", GoPem.Decode(value.Cert)!.Bytes)), SprigCryptoTestData.Text(value.Cert));
        Assert.AreEqual(SprigCryptoTestData.Text(GoPem.Encode(keyType, GoPem.Decode(value.Key)!.Bytes)), SprigCryptoTestData.Text(value.Key));
    }

    private static void AssertCommonFields(X509Certificate2 certificate, long daysValid, string signatureOid)
    {
        byte[] serial = certificate.SerialNumberBytes.ToArray();
        double seconds = (certificate.NotAfter.ToUniversalTime() - certificate.NotBefore.ToUniversalTime()).TotalSeconds;

        Assert.AreEqual(3, certificate.Version);
        Assert.AreEqual(signatureOid, certificate.SignatureAlgorithm.Value);
        Assert.IsLessThanOrEqualTo(17, serial.Length);
        Assert.AreEqual(0, serial[0] & 0x80, "The serial is positive.");
        Assert.IsInRange(daysValid * 86400.0, (daysValid * 86400.0) + 1, seconds);
        Assert.IsLessThan(10.0, Math.Abs((certificate.NotBefore.ToUniversalTime() - DateTime.UtcNow).TotalMinutes));
        Assert.AreEqual(ServerAndClientAuth, ExtensionHex(certificate, "2.5.29.37"));
    }

    private static void AssertExtensions(X509Certificate2 certificate, params string[] expected)
    {
        string[] actual = [.. certificate.Extensions.Select(static extension => extension.Oid!.Value + (extension.Critical ? "!" : string.Empty))];

        CollectionAssert.AreEqual(expected, actual);
    }

    private static string ExtensionHex(X509Certificate2 certificate, string oid)
    {
        return Convert.ToHexStringLower(certificate.Extensions[oid]!.RawData);
    }

    private static void AssertRsaSignature(X509Certificate2 certificate, RSA signer)
    {
        (byte[] tbs, byte[] signature) = SplitCertificate(certificate.RawData);

        Assert.IsTrue(signer.VerifyData(tbs, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }
}

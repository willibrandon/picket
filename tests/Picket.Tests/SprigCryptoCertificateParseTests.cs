using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests that <c>buildCustomCert</c> accepts and rejects certificates exactly as Go 1.24.11's
/// <c>x509.ParseCertificate</c> does, with Go's error text.
/// </summary>
/// <remarks>
/// Each case replaces one field of a small Ed25519 certificate (or the whole DER) with the given bytes; the expected
/// results were captured from Sprig v3.3.0 under Go 1.24.11.
/// </remarks>
[TestClass]
public sealed class SprigCryptoCertificateParseTests
{
    private static readonly Dictionary<string, string> s_defaults = new(StringComparer.Ordinal)
    {
        ["version"] = "a003020102",
        ["serial"] = "020101",
        ["signature"] = "300506032b6570",
        ["issuer"] = "300f310d300b0603550403130474657374",
        ["validity"] = "301e170d3235303130313030303030305a170d3335303130313030303030305a",
        ["subject"] = "300f310d300b0603550403130474657374",
        ["spki"] = "302a300506032b65700321001111111111111111111111111111111111111111111111111111111111111111",
        ["extra"] = string.Empty,
        ["extensions"] = string.Empty,
        ["outerSignature"] = "300506032b6570",
        ["signatureValue"] = "030100",
        ["trailing"] = string.Empty,
    };

    /// <summary>
    /// Verifies certificate structure checks: version, serial, algorithm identifiers, names and string types,
    /// UTCTime and GeneralizedTime forms, public keys, unique identifiers, and extension parsing (key usage, basic
    /// constraints, subject alternative names and their URIs, name constraints, and the rest).
    /// </summary>
    /// <param name="field">The replaced field, or <c>certificate</c> for the whole DER.</param>
    /// <param name="valueHex">The replacement in hexadecimal.</param>
    /// <param name="expected">The expected error, or empty when Go accepts the certificate.</param>
    [TestMethod]
    [DataRow("version", "", "")]
    [DataRow("version", "a003020101", "")]
    [DataRow("version", "a003020103", "error parsing certificate: decodedCert.Bytes: x509: invalid version")]
    [DataRow("version", "a0030201ff", "error parsing certificate: decodedCert.Bytes: x509: malformed version")]
    [DataRow("version", "a0050201020500", "error parsing certificate: decodedCert.Bytes: x509: malformed version")]
    [DataRow("version", "800102", "error parsing certificate: decodedCert.Bytes: x509: malformed serial number")]
    [DataRow("serial", "020180", "error parsing certificate: decodedCert.Bytes: x509: negative serial number")]
    [DataRow("serial", "020100", "")]
    [DataRow("serial", "02020001", "error parsing certificate: decodedCert.Bytes: x509: malformed serial number")]
    [DataRow("serial", "02290100000000000000000000000000000000000000000000000000000000000000000000000000000000", "")]
    [DataRow("signature", "300d06092a864886f70d0101050500", "error parsing certificate: decodedCert.Bytes: x509: inner and outer signature algorithm identifiers don't match")]
    [DataRow("signature", "30020600", "error parsing certificate: decodedCert.Bytes: x509: inner and outer signature algorithm identifiers don't match")]
    [DataRow("outerSignature", "0500", "error parsing certificate: decodedCert.Bytes: x509: malformed algorithm identifier")]
    [DataRow("signatureValue", "03020800", "error parsing certificate: decodedCert.Bytes: x509: malformed signature")]
    [DataRow("signatureValue", "030204f0", "")]
    [DataRow("signatureValue", "", "error parsing certificate: decodedCert.Bytes: x509: malformed signature")]
    [DataRow("trailing", "00", "error parsing certificate: decodedCert.Bytes: x509: trailing data")]
    [DataRow("certificate", "3100", "error parsing certificate: decodedCert.Bytes: x509: malformed certificate")]
    [DataRow("certificate", "", "error parsing certificate: decodedCert.Bytes: x509: malformed certificate")]
    [DataRow("issuer", "300e310c300a06035504031303614062", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: invalid PrintableString")]
    [DataRow("issuer", "3019311730150603550403130e2a2e6578616d706c65202620636f", "")]
    [DataRow("subject", "300c310a300806035504030c01ff", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: invalid UTF-8 string")]
    [DataRow("subject", "300e310c300a06035504031e03004100", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: invalid BMPString")]
    [DataRow("subject", "300d310b3009060355040316024180", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: invalid IA5String")]
    [DataRow("subject", "300e310c300a06035504031203313261", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: invalid NumericString")]
    [DataRow("subject", "300d310b300906035504031402ff00", "")]
    [DataRow("subject", "300b3109300706035504033000", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value: unsupported string type: 48")]
    [DataRow("subject", "300431020500", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute")]
    [DataRow("subject", "3009310730050603550403", "error parsing certificate: decodedCert.Bytes: x509: invalid RDNSequence: invalid attribute value")]
    [DataRow("issuer", "3100", "error parsing certificate: decodedCert.Bytes: x509: malformed issuer")]
    [DataRow("validity", "301c170b323530313031303030305a170d3335303130313030303030305a", "")]
    [DataRow("validity", "302217113235303130313030303030302b30313330170d3335303130313030303030305a", "")]
    [DataRow("validity", "302217113235303130313030303030302b30303030170d3335303130313030303030305a", "error parsing certificate: decodedCert.Bytes: x509: malformed UTCTime")]
    [DataRow("validity", "301e170d3235303233303030303030305a170d3335303130313030303030305a", "error parsing certificate: decodedCert.Bytes: x509: malformed UTCTime")]
    [DataRow("validity", "3024170d3235303130313030303030305a181332303235303130313030303030302e3132335a", "error parsing certificate: decodedCert.Bytes: x509: malformed GeneralizedTime")]
    [DataRow("validity", "3020170d3235303130313030303030305a180f32313030303232393030303030305a", "error parsing certificate: decodedCert.Bytes: x509: malformed GeneralizedTime")]
    [DataRow("validity", "3012170d3235303130313030303030305a020101", "error parsing certificate: decodedCert.Bytes: x509: unsupported time format")]
    [DataRow("validity", "300f170d3235303130313030303030305a", "error parsing certificate: decodedCert.Bytes: x509: unsupported time format")]
    [DataRow("spki", "3018300b06092a864886f70d0101010309003006020105020103", "error parsing certificate: decodedCert.Bytes: x509: RSA key missing NULL parameters")]
    [DataRow("spki", "301a300d06092a864886f70d010101050003090030060201fb020103", "error parsing certificate: decodedCert.Bytes: x509: RSA modulus is not a positive number")]
    [DataRow("spki", "301a300d06092a864886f70d01010105000309003006020105020100", "error parsing certificate: decodedCert.Bytes: x509: RSA public exponent is not a positive number")]
    [DataRow("spki", "3018301006072a8648ce3d020106052b8104000a030400040102", "error parsing certificate: decodedCert.Bytes: x509: unsupported elliptic curve")]
    [DataRow("spki", "3059301306072a8648ce3d020106082a8648ce3d0301070342000400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", "error parsing certificate: decodedCert.Bytes: x509: failed to unmarshal elliptic curve point")]
    [DataRow("spki", "302c300706032b657005000321000000000000000000000000000000000000000000000000000000000000000000", "error parsing certificate: decodedCert.Bytes: x509: Ed25519 key encoded with illegal parameters")]
    [DataRow("spki", "3029300506032b657003200000000000000000000000000000000000000000000000000000000000000000", "error parsing certificate: decodedCert.Bytes: x509: wrong Ed25519 public key size")]
    [DataRow("spki", "3029300506032b656e03200000000000000000000000000000000000000000000000000000000000000000", "")]
    [DataRow("spki", "300b300506032a030403020001", "")]
    [DataRow("spki", "301c301406072a8648ce380401300902011702010b020100030400020109", "error parsing certificate: decodedCert.Bytes: x509: zero or negative DSA parameter")]
    [DataRow("spki", "3011300906072a8648ce380401030400020109", "error parsing certificate: decodedCert.Bytes: x509: invalid DSA parameters")]
    [DataRow("extra", "810500", "error parsing certificate: decodedCert.Bytes: x509: malformed issuerUniqueID")]
    [DataRow("extra", "820200ff", "")]
    [DataRow("extensions", "8300", "")]
    [DataRow("extensions", "a3023000", "")]
    [DataRow("extensions", "a3023100", "error parsing certificate: decodedCert.Bytes: x509: malformed extensions")]
    [DataRow("extensions", "a30d300b300906022a030101010400", "error parsing certificate: decodedCert.Bytes: x509: malformed extension critical field")]
    [DataRow("extensions", "a3153013300606022a030400300906022a030101ff0400", "error parsing certificate: decodedCert.Bytes: x509: certificate contains duplicate extension with OID \"1.2.3\"")]
    [DataRow("extensions", "a310300e300c06032a03040101ff04020102", "")]
    [DataRow("extensions", "a311300f300d0603551d0f0101ff0403020100", "error parsing certificate: decodedCert.Bytes: x509: invalid key usage")]
    [DataRow("extensions", "a310300e300c0603551d130101ff04020500", "error parsing certificate: decodedCert.Bytes: x509: invalid basic constraints")]
    [DataRow("extensions", "a31e301c301a0603551d130101ff0410300e0101ff0209010000000000000000", "error parsing certificate: decodedCert.Bytes: x509: invalid basic constraints")]
    [DataRow("extensions", "a30d300b30090603551d1104023000", "")]
    [DataRow("extensions", "a3123010300e0603551d1104073005810361ff62", "error parsing certificate: decodedCert.Bytes: x509: SAN rfc822Name is malformed")]
    [DataRow("extensions", "a3123010300e0603551d1104073005820368c3a9", "error parsing certificate: decodedCert.Bytes: x509: SAN dNSName is malformed")]
    [DataRow("extensions", "a314301230100603551d110409300787050102030405", "error parsing certificate: decodedCert.Bytes: x509: cannot parse IP address of length 5")]
    [DataRow("extensions", "a3133011300f0603551d110408300686043a666f6f", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \":foo\": parse \":foo\": missing protocol scheme")]
    [DataRow("extensions", "a319301730150603551d11040e300c860a687474703a2f2f612062", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://a b\": parse \"http://a b\": invalid character \" \" in host name")]
    [DataRow("extensions", "a31a301830160603551d11040f300d860b687474703a2f2f5b3a3a31", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://[::1\": parse \"http://[::1\": missing ']' in host")]
    [DataRow("extensions", "a31f301d301b0603551d11041430128610687474703a2f2f5b312e322e332e345d", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://[1.2.3.4]\": parse \"http://[1.2.3.4]\": invalid IP-literal")]
    [DataRow("extensions", "a325302330210603551d11041a30188616687474703a2f2f5b666538303a3a312532352534315d", "")]
    [DataRow("extensions", "a31b301930170603551d110410300e860c687474703a2f2f5b3a3a675d", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://[::g]\": parse \"http://[::g]\": invalid host: ParseAddr(\"::g\"): each colon-separated field must have at least one digit (at \"g\")")]
    [DataRow("extensions", "a31a301830160603551d11040f300d860b687474703a2f2f61257a7a", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://a%zz\": parse \"http://a%zz\": invalid URL escape \"%zz\"")]
    [DataRow("extensions", "a31f301d301b0603551d11041430128610687474703a2f2f75257a7a40686f7374", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://u%zz@host\": parse \"http://u%zz@host\": invalid URL escape \"%zz\"")]
    [DataRow("extensions", "a31d301b30190603551d1104123010860e687474703a2f2f783a38303a3930", "")]
    [DataRow("extensions", "a31a301830160603551d11040f300d860b687474703a2f2f612e2e62", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://a..b\": invalid domain")]
    [DataRow("extensions", "a318301630140603551d11040d300b8609687474703a2f2f6801", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"http://h\\x01\": parse \"http://h\\x01\": net/url: invalid control character in URL")]
    [DataRow("extensions", "a315301330110603551d11040a3008860661257a7a2362", "error parsing certificate: decodedCert.Bytes: x509: cannot parse URI \"a%zz#b\": parse \"a%zz\": invalid URL escape \"%zz\"")]
    [DataRow("extensions", "a327302530230603551d11041c301a861868747470733a2f2f6f6b2e6578616d706c652f703f712366", "")]
    [DataRow("extensions", "a310300e300c0603551d1e0101ff04023000", "error parsing certificate: decodedCert.Bytes: x509: empty name constraints extension")]
    [DataRow("extensions", "a319301730150603551d1e0101ff040b3009a0073005820368c3a9", "error parsing certificate: decodedCert.Bytes: x509: invalid constraint value: x509: \"h\u00c3\u00a9\" cannot be encoded as an IA5String")]
    [DataRow("extensions", "a31a301830160603551d1e0101ff040c300aa10830068204612e2e62", "error parsing certificate: decodedCert.Bytes: x509: failed to parse dnsName constraint \"a..b\"")]
    [DataRow("extensions", "a31d301b30190603551d1e0101ff040f300da00b3009870701020304050607", "error parsing certificate: decodedCert.Bytes: x509: IP constraint contained value of length 7")]
    [DataRow("extensions", "a31e301c301a0603551d1e0101ff0410300ea00c300a87080a000000ff00ff00", "error parsing certificate: decodedCert.Bytes: x509: IP constraint contained invalid mask ff00ff00")]
    [DataRow("extensions", "a31c301a30180603551d1e0101ff040e300ca00a30088106612e2e624063", "error parsing certificate: decodedCert.Bytes: x509: failed to parse rfc822Name constraint \"a..b@c\"")]
    [DataRow("extensions", "a318301630140603551d1e0101ff040a3008a006300481022271", "")]
    [DataRow("extensions", "a31d301b30190603551d1e0101ff040f300da00b30098607312e322e332e34", "error parsing certificate: decodedCert.Bytes: x509: failed to parse URI constraint \"1.2.3.4\": cannot be IP address")]
    [DataRow("extensions", "a3223020301e0603551d1e0101ff04143012a010300e860c666538303a3a312565746830", "")]
    [DataRow("extensions", "a316301430120603551d1e0101ff04083006a0043002a400", "")]
    [DataRow("extensions", "a3133011300f0603551d1f040830063004a0020500", "error parsing certificate: decodedCert.Bytes: x509: invalid CRL distribution point")]
    [DataRow("extensions", "a310300e300c0603551d230101ff04023000", "error parsing certificate: decodedCert.Bytes: x509: authority key identifier incorrectly marked critical")]
    [DataRow("extensions", "a311300f300d0603551d240406300481020001", "error parsing certificate: decodedCert.Bytes: x509: invalid policy constraints extension")]
    [DataRow("extensions", "a30f300d300b0603551d25040430020500", "error parsing certificate: decodedCert.Bytes: x509: invalid extended key usages")]
    [DataRow("extensions", "a311300f300d0603551d0e0101ff0403040101", "error parsing certificate: decodedCert.Bytes: x509: subject key identifier incorrectly marked critical")]
    [DataRow("extensions", "a319301730150603551d20040e300c300406022a03300406022a03", "error parsing certificate: decodedCert.Bytes: x509: invalid certificate policies")]
    [DataRow("extensions", "a3133011300f0603551d2004083006300406022a80", "error parsing certificate: decodedCert.Bytes: x509: invalid certificate policies")]
    [DataRow("extensions", "a3123010300e0603551d2104073005300306012a", "error parsing certificate: decodedCert.Bytes: x509: invalid policy mappings extension")]
    [DataRow("extensions", "a30d300b30090603551d3604020500", "error parsing certificate: decodedCert.Bytes: x509: invalid inhibit any policy extension")]
    [DataRow("extensions", "a3153013301106082b060105050701010101ff04023000", "error parsing certificate: decodedCert.Bytes: x509: authority info access incorrectly marked critical")]
    [DataRow("extensions", "a3163014301206082b060105050701010406300430020500", "error parsing certificate: decodedCert.Bytes: x509: invalid authority info access")]
    [DataRow("extensions", "a3193017300a0603551d0e040304010130090603551d0f04020500", "error parsing certificate: decodedCert.Bytes: x509: invalid key usage")]
    public void ParseMatchesGo(string field, string valueHex, string expected)
    {
        byte[] certificate = Certificate(field, valueHex);
        byte[] certificateArgument = SprigCryptoTestData.Bytes(Convert.ToBase64String(GoPem.Encode("CERTIFICATE", certificate)));
        byte[] keyArgument = SprigCryptoTestData.Bytes(Convert.ToBase64String(SprigCryptoTestData.RsaKeyPem));

        if (expected.Length == 0)
        {
            SprigCryptoCertificate result = SprigCrypto.BuildCustomCert(certificateArgument, keyArgument);
            CollectionAssert.AreEqual(certificate, GoPem.Decode(result.Cert)!.Bytes);
            return;
        }

        SprigCryptoException exception = Assert.ThrowsExactly<SprigCryptoException>(() => SprigCrypto.BuildCustomCert(certificateArgument, keyArgument));
        Assert.AreEqual(expected, SprigCryptoTestData.Text(exception.GoMessage));
        Assert.IsFalse(exception.IsPanic);
    }

    private static byte[] Certificate(string field, string valueHex)
    {
        if (field == "certificate")
        {
            return Convert.FromHexString(valueHex);
        }

        var fields = new Dictionary<string, string>(s_defaults, StringComparer.Ordinal)
        {
            [field] = valueHex,
        };
        byte[] tbs = Sequence(fields["version"], fields["serial"], fields["signature"], fields["issuer"], fields["validity"], fields["subject"], fields["spki"], fields["extra"], fields["extensions"]);
        return [.. Sequence(Convert.ToHexString(tbs), fields["outerSignature"], fields["signatureValue"]), .. Convert.FromHexString(fields["trailing"])];
    }

    private static byte[] Sequence(params string[] partsHex)
    {
        byte[] content = Convert.FromHexString(string.Concat(partsHex));
        return GoX509Der.Tlv(GoX509Der.SequenceTag, content);
    }
}

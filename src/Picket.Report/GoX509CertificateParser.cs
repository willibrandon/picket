using Picket.Engine;
using System.Numerics;

namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>x509.ParseCertificate</c>, which validates the whole certificate structure and the extensions it
/// understands, with Go's error text.
/// </summary>
internal static class GoX509CertificateParser
{
    private const byte SequenceTag = 0x30;
    private const byte SetTag = 0x31;
    private const byte BooleanTag = 0x01;
    private const byte IntegerTag = 0x02;
    private const byte OctetStringTag = 0x04;
    private const byte ObjectIdentifierTag = 0x06;

    private static readonly int[] s_rsaOid = [1, 2, 840, 113549, 1, 1, 1];
    private static readonly int[] s_dsaOid = [1, 2, 840, 10040, 4, 1];
    private static readonly int[] s_ecdsaOid = [1, 2, 840, 10045, 2, 1];
    private static readonly int[] s_ed25519Oid = [1, 3, 101, 112];
    private static readonly int[] s_authorityInfoAccessOid = [1, 3, 6, 1, 5, 5, 7, 1, 1];
    private static readonly byte[] s_nullBytes = [0x05, 0x00];

    /// <summary>Parses a DER certificate.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The certificate fields.</returns>
    /// <exception cref="GoX509Exception">Go rejects the certificate.</exception>
    internal static GoX509Certificate Parse(ReadOnlySpan<byte> der)
    {
        var input = new GoX509ByteString(der);
        if (!input.ReadAsn1Element(out input, SequenceTag))
        {
            throw Error("x509: malformed certificate");
        }

        int rawLength = input.Span.Length;
        if (!input.ReadAsn1(out input, SequenceTag))
        {
            throw Error("x509: malformed certificate");
        }

        if (!input.ReadAsn1Element(out GoX509ByteString tbs, SequenceTag) || !tbs.ReadAsn1(out tbs, SequenceTag))
        {
            throw Error("x509: malformed tbs certificate");
        }

        if (!tbs.ReadOptionalAsn1Int64(out long version, 0xa0, 0) || version < 0)
        {
            throw Error("x509: malformed version");
        }

        version++;
        if (version > 3)
        {
            throw Error("x509: invalid version");
        }

        if (!tbs.ReadAsn1BigInteger(out BigInteger serial))
        {
            throw Error("x509: malformed serial number");
        }

        if (serial.Sign < 0)
        {
            throw Error("x509: negative serial number");
        }

        if (!tbs.ReadAsn1(out GoX509ByteString signatureAlgorithm, SequenceTag))
        {
            throw Error("x509: malformed signature algorithm identifier");
        }

        if (!input.ReadAsn1(out GoX509ByteString outerSignatureAlgorithm, SequenceTag))
        {
            throw Error("x509: malformed algorithm identifier");
        }

        if (!outerSignatureAlgorithm.Span.SequenceEqual(signatureAlgorithm.Span))
        {
            throw Error("x509: inner and outer signature algorithm identifiers don't match");
        }

        ParseAlgorithmIdentifier(signatureAlgorithm, out _, out _);
        if (!tbs.ReadAsn1Element(out GoX509ByteString issuer, SequenceTag))
        {
            throw Error("x509: malformed issuer");
        }

        ParseName(issuer);
        if (!tbs.ReadAsn1(out GoX509ByteString validity, SequenceTag))
        {
            throw Error("x509: malformed validity");
        }

        ParseTime(ref validity);
        ParseTime(ref validity);
        if (!tbs.ReadAsn1Element(out GoX509ByteString subject, SequenceTag))
        {
            throw Error("x509: malformed issuer");
        }

        byte[] rawSubject = subject.Span.ToArray();
        ParseName(subject);
        if (!tbs.ReadAsn1Element(out GoX509ByteString spki, SequenceTag) || !spki.ReadAsn1(out spki, SequenceTag))
        {
            throw Error("x509: malformed spki");
        }

        if (!spki.ReadAsn1(out GoX509ByteString publicKeyAlgorithm, SequenceTag))
        {
            throw Error("x509: malformed public key algorithm identifier");
        }

        ParseAlgorithmIdentifier(publicKeyAlgorithm, out int[] algorithm, out byte[]? parameters);
        if (!spki.ReadAsn1BitString(out ReadOnlySpan<byte> keyBits, out int keyBitLength))
        {
            throw Error("x509: malformed subjectPublicKey");
        }

        GoX509PublicKey? publicKey = null;
        if (IsKnownPublicKeyAlgorithm(algorithm))
        {
            publicKey = ParsePublicKey(algorithm, parameters, RightAlign(keyBits, keyBitLength));
        }

        byte[] subjectKeyId = [];
        if (version > 1)
        {
            if (!tbs.SkipOptionalAsn1(0x81))
            {
                throw Error("x509: malformed issuerUniqueID");
            }

            if (!tbs.SkipOptionalAsn1(0x82))
            {
                throw Error("x509: malformed subjectUniqueID");
            }

            if (version == 3)
            {
                subjectKeyId = ParseExtensions(ref tbs);
            }
        }

        if (!input.ReadAsn1BitString(out _, out _))
        {
            throw Error("x509: malformed signature");
        }

        if (der.Length != rawLength)
        {
            throw Error("x509: trailing data");
        }

        return new GoX509Certificate(rawSubject, subjectKeyId, publicKey);
    }

    /// <summary>Returns the <c>isIA5String</c> error for a string, or <see langword="null" />.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The error text, or <see langword="null" /> when every byte is ASCII.</returns>
    internal static byte[]? IA5StringError(ReadOnlySpan<byte> value)
    {
        if (value.IndexOfAnyInRange((byte)0x80, (byte)0xff) < 0)
        {
            return null;
        }

        return SprigCryptoText.Concat("x509: ", GoStrconv.Quote(value), " cannot be encoded as an IA5String");
    }

    private static GoX509Exception Error(string message)
    {
        return new GoX509Exception(message);
    }

    private static byte[] ParseExtensions(ref GoX509ByteString tbs)
    {
        if (!tbs.ReadOptionalAsn1(out GoX509ByteString extensions, out bool present, 0xa3))
        {
            throw Error("x509: malformed extensions");
        }

        byte[] subjectKeyId = [];
        if (!present)
        {
            return subjectKeyId;
        }

        if (!extensions.ReadAsn1(out extensions, SequenceTag))
        {
            throw Error("x509: malformed extensions");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var parsed = new List<(int[] Oid, bool Critical, byte[] Value)>();
        while (!extensions.IsEmpty)
        {
            if (!extensions.ReadAsn1(out GoX509ByteString extension, SequenceTag))
            {
                throw Error("x509: malformed extension");
            }

            if (!extension.ReadAsn1ObjectIdentifier(out int[] oid))
            {
                throw Error("x509: malformed extension OID field");
            }

            bool critical = false;
            if (extension.PeekAsn1Tag(BooleanTag) && !extension.ReadAsn1Boolean(out critical))
            {
                throw Error("x509: malformed extension critical field");
            }

            if (!extension.ReadAsn1(out GoX509ByteString value, OctetStringTag))
            {
                throw Error("x509: malformed extension value field");
            }

            string dotted = SprigCryptoText.FormatOid(oid);
            if (!seen.Add(dotted))
            {
                throw new GoX509Exception(SprigCryptoText.Concat(
                    "x509: certificate contains duplicate extension with OID ",
                    GoStrconv.Quote(SprigCryptoText.Ascii(dotted))));
            }

            parsed.Add((oid, critical, value.Span.ToArray()));
        }

        foreach ((int[] oid, bool critical, byte[] value) in parsed)
        {
            if (oid.Length == 4 && oid[0] == 2 && oid[1] == 5 && oid[2] == 29)
            {
                byte[]? keyId = ProcessStandardExtension(oid[3], critical, value);
                if (keyId is not null)
                {
                    subjectKeyId = keyId;
                }
            }
            else if (oid.AsSpan().SequenceEqual(s_authorityInfoAccessOid))
            {
                ParseAuthorityInfoAccess(critical, value);
            }
        }

        return subjectKeyId;
    }

    private static byte[]? ProcessStandardExtension(int id, bool critical, byte[] value)
    {
        var der = new GoX509ByteString(value);
        switch (id)
        {
            case 15:
                if (!der.ReadAsn1BitString(out _, out _))
                {
                    throw Error("x509: invalid key usage");
                }

                break;
            case 19:
                ParseBasicConstraints(der);
                break;
            case 17:
                ParseSubjectAltNames(der);
                break;
            case 30:
                ParseNameConstraints(der);
                break;
            case 31:
                ParseCrlDistributionPoints(der);
                break;
            case 35:
                if (critical)
                {
                    throw Error("x509: authority key identifier incorrectly marked critical");
                }

                if (!der.ReadAsn1(out GoX509ByteString authorityKeyId, SequenceTag)
                    || (authorityKeyId.PeekAsn1Tag(0x80) && !authorityKeyId.ReadAsn1(out _, 0x80)))
                {
                    throw Error("x509: invalid authority key identifier");
                }

                break;
            case 36:
                if (!der.ReadAsn1(out der, SequenceTag)
                    || (der.PeekAsn1Tag(0x80) && !der.ReadAsn1Int64WithTag(out _, 0x80))
                    || (der.PeekAsn1Tag(0x81) && !der.ReadAsn1Int64WithTag(out _, 0x81)))
                {
                    throw Error("x509: invalid policy constraints extension");
                }

                break;
            case 37:
                if (!der.ReadAsn1(out der, SequenceTag))
                {
                    throw Error("x509: invalid extended key usages");
                }

                while (!der.IsEmpty)
                {
                    if (!der.ReadAsn1ObjectIdentifier(out _))
                    {
                        throw Error("x509: invalid extended key usages");
                    }
                }

                break;
            case 14:
                if (critical)
                {
                    throw Error("x509: subject key identifier incorrectly marked critical");
                }

                if (!der.ReadAsn1(out GoX509ByteString subjectKeyId, OctetStringTag))
                {
                    throw Error("x509: invalid subject key identifier");
                }

                return subjectKeyId.Span.ToArray();
            case 32:
                ParseCertificatePolicies(der);
                break;
            case 33:
                if (!der.ReadAsn1(out der, SequenceTag))
                {
                    throw Error("x509: invalid policy mappings extension");
                }

                while (!der.IsEmpty)
                {
                    if (!der.ReadAsn1(out GoX509ByteString mapping, SequenceTag)
                        || !mapping.ReadAsn1(out _, ObjectIdentifierTag)
                        || !mapping.ReadAsn1(out _, ObjectIdentifierTag))
                    {
                        throw Error("x509: invalid policy mappings extension");
                    }
                }

                break;
            case 54:
                if (!der.ReadAsn1Int64(out _))
                {
                    throw Error("x509: invalid inhibit any policy extension");
                }

                break;
        }

        return null;
    }

    private static void ParseBasicConstraints(GoX509ByteString der)
    {
        if (!der.ReadAsn1(out der, SequenceTag)
            || (der.PeekAsn1Tag(BooleanTag) && !der.ReadAsn1Boolean(out _))
            || (der.PeekAsn1Tag(IntegerTag) && !der.ReadAsn1Int64(out _)))
        {
            throw Error("x509: invalid basic constraints");
        }
    }

    private static void ParseSubjectAltNames(GoX509ByteString der)
    {
        if (!der.ReadAsn1(out der, SequenceTag))
        {
            throw Error("x509: invalid subject alternative names");
        }

        while (!der.IsEmpty)
        {
            if (!der.ReadAnyAsn1(out GoX509ByteString name, out byte tag))
            {
                throw Error("x509: invalid subject alternative name");
            }

            ReadOnlySpan<byte> data = name.Span;
            switch (tag ^ 0x80)
            {
                case 1:
                    if (IA5StringError(data) is not null)
                    {
                        throw Error("x509: SAN rfc822Name is malformed");
                    }

                    break;
                case 2:
                    if (IA5StringError(data) is not null)
                    {
                        throw Error("x509: SAN dNSName is malformed");
                    }

                    break;
                case 6:
                    ParseUriName(data);
                    break;
                case 7:
                    if (data.Length is not 4 and not 16)
                    {
                        throw Error("x509: cannot parse IP address of length " + SprigCryptoText.Decimal(data.Length));
                    }

                    break;
            }
        }
    }

    private static void ParseUriName(ReadOnlySpan<byte> uri)
    {
        if (IA5StringError(uri) is not null)
        {
            throw Error("x509: SAN uniformResourceIdentifier is malformed");
        }

        byte[]? error = GoX509UriParser.Parse(uri, out byte[] host);
        if (error is null && (host.Length == 0 || IsValidDomainName(host, constraint: false)))
        {
            return;
        }

        var builder = new GoByteBuilder(uri.Length + 64);
        builder.AppendAscii("x509: cannot parse URI ");
        builder.Append(GoStrconv.Quote(uri));
        builder.AppendAscii(": ");
        if (error is null)
        {
            builder.AppendAscii("invalid domain");
        }
        else
        {
            builder.Append(error);
        }

        throw new GoX509Exception(builder.ToArray());
    }

    private static void ParseNameConstraints(GoX509ByteString outer)
    {
        if (!outer.ReadAsn1(out GoX509ByteString topLevel, SequenceTag)
            || !outer.IsEmpty
            || !topLevel.ReadOptionalAsn1(out GoX509ByteString permitted, out bool hasPermitted, 0xa0)
            || !topLevel.ReadOptionalAsn1(out GoX509ByteString excluded, out bool hasExcluded, 0xa1)
            || !topLevel.IsEmpty)
        {
            throw Error("x509: invalid NameConstraints extension");
        }

        if ((!hasPermitted && !hasExcluded) || (permitted.IsEmpty && excluded.IsEmpty))
        {
            throw Error("x509: empty name constraints extension");
        }

        ParseConstraintSubtrees(permitted);
        ParseConstraintSubtrees(excluded);
    }

    private static void ParseConstraintSubtrees(GoX509ByteString subtrees)
    {
        while (!subtrees.IsEmpty)
        {
            if (!subtrees.ReadAsn1(out GoX509ByteString sequence, SequenceTag) || !sequence.ReadAnyAsn1(out GoX509ByteString name, out byte tag))
            {
                throw Error("x509: invalid NameConstraints extension");
            }

            ReadOnlySpan<byte> value = name.Span;
            switch (tag)
            {
                case 0x82:
                    ThrowIfConstraintNotIA5(value);
                    if (!IsValidDomainName(value, constraint: true))
                    {
                        throw QuotedError("x509: failed to parse dnsName constraint ", value, string.Empty);
                    }

                    break;
                case 0x87:
                    if (value.Length is not 8 and not 32)
                    {
                        throw Error("x509: IP constraint contained value of length " + SprigCryptoText.Decimal(value.Length));
                    }

                    ReadOnlySpan<byte> mask = value[(value.Length / 2)..];
                    if (!IsValidIPMask(mask))
                    {
                        throw Error("x509: IP constraint contained invalid mask " + Convert.ToHexStringLower(mask));
                    }

                    break;
                case 0x81:
                    ThrowIfConstraintNotIA5(value);
                    bool valid = value.IndexOf((byte)'@') >= 0 ? IsValidMailbox(value) : IsValidDomainName(value, constraint: true);
                    if (!valid)
                    {
                        throw QuotedError("x509: failed to parse rfc822Name constraint ", value, string.Empty);
                    }

                    break;
                case 0x86:
                    ThrowIfConstraintNotIA5(value);
                    if (GoX509NetIP.ParseIP(value) is not null)
                    {
                        throw QuotedError("x509: failed to parse URI constraint ", value, ": cannot be IP address");
                    }

                    if (!IsValidDomainName(value, constraint: true))
                    {
                        throw QuotedError("x509: failed to parse URI constraint ", value, string.Empty);
                    }

                    break;
            }
        }
    }

    private static void ThrowIfConstraintNotIA5(ReadOnlySpan<byte> value)
    {
        if (IA5StringError(value) is byte[] error)
        {
            throw new GoX509Exception(SprigCryptoText.Concat("x509: invalid constraint value: ", error));
        }
    }

    private static GoX509Exception QuotedError(string prefix, ReadOnlySpan<byte> value, string suffix)
    {
        return new GoX509Exception(SprigCryptoText.Concat(prefix, GoStrconv.Quote(value), suffix));
    }

    private static void ParseCrlDistributionPoints(GoX509ByteString der)
    {
        if (!der.ReadAsn1(out der, SequenceTag))
        {
            throw Error("x509: invalid CRL distribution points");
        }

        while (!der.IsEmpty)
        {
            if (!der.ReadAsn1(out GoX509ByteString point, SequenceTag)
                || !point.ReadOptionalAsn1(out GoX509ByteString pointName, out bool present, 0xa0))
            {
                throw Error("x509: invalid CRL distribution point");
            }

            if (!present)
            {
                continue;
            }

            if (!pointName.ReadAsn1(out pointName, 0xa0))
            {
                throw Error("x509: invalid CRL distribution point");
            }

            while (!pointName.IsEmpty && pointName.PeekAsn1Tag(0x86))
            {
                if (!pointName.ReadAsn1(out _, 0x86))
                {
                    throw Error("x509: invalid CRL distribution point");
                }
            }
        }
    }

    private static void ParseCertificatePolicies(GoX509ByteString der)
    {
        if (!der.ReadAsn1(out der, SequenceTag))
        {
            throw Error("x509: invalid certificate policies");
        }

        var seen = new HashSet<string>(StringComparer.Ordinal);
        while (!der.IsEmpty)
        {
            if (!der.ReadAsn1(out GoX509ByteString policy, SequenceTag)
                || !policy.ReadAsn1(out GoX509ByteString oid, ObjectIdentifierTag)
                || !seen.Add(Convert.ToHexString(oid.Span))
                || !IsValidOidDer(oid.Span))
            {
                throw Error("x509: invalid certificate policies");
            }
        }
    }

    private static void ParseAuthorityInfoAccess(bool critical, byte[] value)
    {
        if (critical)
        {
            throw Error("x509: authority info access incorrectly marked critical");
        }

        var der = new GoX509ByteString(value);
        if (!der.ReadAsn1(out der, SequenceTag))
        {
            throw Error("x509: invalid authority info access");
        }

        while (!der.IsEmpty)
        {
            if (!der.ReadAsn1(out GoX509ByteString access, SequenceTag) || !access.ReadAsn1ObjectIdentifier(out _))
            {
                throw Error("x509: invalid authority info access");
            }

            if (access.PeekAsn1Tag(0x86) && !access.ReadAsn1(out _, 0x86))
            {
                throw Error("x509: invalid authority info access");
            }
        }
    }

    private static void ParseAlgorithmIdentifier(GoX509ByteString der, out int[] oid, out byte[]? parameters)
    {
        parameters = null;
        if (!der.ReadAsn1ObjectIdentifier(out oid))
        {
            throw Error("x509: malformed OID");
        }

        if (der.IsEmpty)
        {
            return;
        }

        if (!der.ReadAnyAsn1Element(out GoX509ByteString element, out _))
        {
            throw Error("x509: malformed parameters");
        }

        parameters = element.Span.ToArray();
    }

    private static void ParseTime(ref GoX509ByteString der)
    {
        if (der.PeekAsn1Tag(GoX509Der.UtcTimeTag))
        {
            if (!der.ReadAsn1UtcTime())
            {
                throw Error("x509: malformed UTCTime");
            }
        }
        else if (der.PeekAsn1Tag(GoX509Der.GeneralizedTimeTag))
        {
            if (!der.ReadAsn1GeneralizedTime())
            {
                throw Error("x509: malformed GeneralizedTime");
            }
        }
        else
        {
            throw Error("x509: unsupported time format");
        }
    }

    private static void ParseName(GoX509ByteString raw)
    {
        if (!raw.ReadAsn1(out raw, SequenceTag))
        {
            throw Error("x509: invalid RDNSequence");
        }

        while (!raw.IsEmpty)
        {
            if (!raw.ReadAsn1(out GoX509ByteString set, SetTag))
            {
                throw Error("x509: invalid RDNSequence");
            }

            while (!set.IsEmpty)
            {
                if (!set.ReadAsn1(out GoX509ByteString attribute, SequenceTag))
                {
                    throw Error("x509: invalid RDNSequence: invalid attribute");
                }

                if (!attribute.ReadAsn1ObjectIdentifier(out _))
                {
                    throw Error("x509: invalid RDNSequence: invalid attribute type");
                }

                if (!attribute.ReadAnyAsn1(out GoX509ByteString value, out byte tag))
                {
                    throw Error("x509: invalid RDNSequence: invalid attribute value");
                }

                string? error = StringValueError(tag, value.Span);
                if (error is not null)
                {
                    throw Error("x509: invalid RDNSequence: invalid attribute value: " + error);
                }
            }
        }
    }

    private static string? StringValueError(byte tag, ReadOnlySpan<byte> value)
    {
        switch (tag)
        {
            case 20:
                return null;
            case 19:
                foreach (byte b in value)
                {
                    if (!IsPrintable(b))
                    {
                        return "invalid PrintableString";
                    }
                }

                return null;
            case 12:
                return GoUtf8.Valid(value) ? null : "invalid UTF-8 string";
            case 30:
                return value.Length % 2 != 0 ? "invalid BMPString" : null;
            case 22:
                return IA5StringError(value) is null ? null : "invalid IA5String";
            case 18:
                foreach (byte b in value)
                {
                    if (b is not ((>= (byte)'0' and <= (byte)'9') or (byte)' '))
                    {
                        return "invalid NumericString";
                    }
                }

                return null;
            default:
                return "unsupported string type: " + SprigCryptoText.Decimal(tag);
        }
    }

    /// <summary>Returns whether a byte is allowed in a PrintableString by Go's parser.</summary>
    /// <param name="b">The byte.</param>
    /// <returns>Whether it is printable.</returns>
    internal static bool IsPrintable(byte b)
    {
        return b is (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'0' and <= (byte)'9')
            or (>= (byte)'\'' and <= (byte)')') or (>= (byte)'+' and <= (byte)'/')
            or (byte)' ' or (byte)':' or (byte)'=' or (byte)'?' or (byte)'*' or (byte)'&';
    }

    private static bool IsKnownPublicKeyAlgorithm(ReadOnlySpan<int> oid)
    {
        return oid.SequenceEqual(s_rsaOid) || oid.SequenceEqual(s_dsaOid) || oid.SequenceEqual(s_ecdsaOid) || oid.SequenceEqual(s_ed25519Oid);
    }

    private static GoX509PublicKey ParsePublicKey(int[] oid, byte[]? parameters, byte[] key)
    {
        var der = new GoX509ByteString(key);
        if (oid.AsSpan().SequenceEqual(s_rsaOid))
        {
            if (!(parameters ?? []).AsSpan().SequenceEqual(s_nullBytes))
            {
                throw Error("x509: RSA key missing NULL parameters");
            }

            if (!der.ReadAsn1(out der, SequenceTag))
            {
                throw Error("x509: invalid RSA public key");
            }

            if (!der.ReadAsn1BigInteger(out BigInteger n))
            {
                throw Error("x509: invalid RSA modulus");
            }

            if (!der.ReadAsn1Int64(out long e))
            {
                throw Error("x509: invalid RSA public exponent");
            }

            if (n.Sign <= 0)
            {
                throw Error("x509: RSA modulus is not a positive number");
            }

            if (e <= 0)
            {
                throw Error("x509: RSA public exponent is not a positive number");
            }

            return GoX509PublicKey.Rsa(n, e);
        }

        if (oid.AsSpan().SequenceEqual(s_ecdsaOid))
        {
            var parametersDer = new GoX509ByteString(parameters ?? []);
            if (!parametersDer.ReadAsn1ObjectIdentifier(out int[] curveOid))
            {
                throw Error("x509: invalid ECDSA parameters");
            }

            GoX509Curve curve = GoX509Curve.FromOid(curveOid) ?? throw Error("x509: unsupported elliptic curve");
            if (!curve.TryUnmarshal(key, out BigInteger x, out BigInteger y))
            {
                throw Error("x509: failed to unmarshal elliptic curve point");
            }

            return GoX509PublicKey.Ecdsa(curve, x, y);
        }

        if (oid.AsSpan().SequenceEqual(s_ed25519Oid))
        {
            if (parameters is { Length: > 0 })
            {
                throw Error("x509: Ed25519 key encoded with illegal parameters");
            }

            if (key.Length != GoX509Ed25519.PublicKeySize)
            {
                throw Error("x509: wrong Ed25519 public key size");
            }

            return GoX509PublicKey.Ed25519(key);
        }

        if (!der.ReadAsn1BigInteger(out BigInteger publicValue))
        {
            throw Error("x509: invalid DSA public key");
        }

        var dsaParameters = new GoX509ByteString(parameters ?? []);
        if (!dsaParameters.ReadAsn1(out dsaParameters, SequenceTag)
            || !dsaParameters.ReadAsn1BigInteger(out BigInteger p)
            || !dsaParameters.ReadAsn1BigInteger(out BigInteger q)
            || !dsaParameters.ReadAsn1BigInteger(out BigInteger g))
        {
            throw Error("x509: invalid DSA parameters");
        }

        if (publicValue.Sign <= 0 || p.Sign <= 0 || q.Sign <= 0 || g.Sign <= 0)
        {
            throw Error("x509: zero or negative DSA parameter");
        }

        return GoX509PublicKey.Dsa(publicValue);
    }

    private static byte[] RightAlign(ReadOnlySpan<byte> bytes, int bitLength)
    {
        int shift = 8 - (bitLength % 8);
        if (shift == 8 || bytes.IsEmpty)
        {
            return bytes.ToArray();
        }

        var result = new byte[bytes.Length];
        result[0] = (byte)(bytes[0] >> shift);
        for (int i = 1; i < bytes.Length; i++)
        {
            result[i] = (byte)((bytes[i - 1] << (8 - shift)) | (bytes[i] >> shift));
        }

        return result;
    }

    private static bool IsValidIPMask(ReadOnlySpan<byte> mask)
    {
        bool seenZero = false;
        foreach (byte b in mask)
        {
            if (seenZero)
            {
                if (b != 0)
                {
                    return false;
                }

                continue;
            }

            switch (b)
            {
                case 0x00:
                case 0x80:
                case 0xc0:
                case 0xe0:
                case 0xf0:
                case 0xf8:
                case 0xfc:
                case 0xfe:
                    seenZero = true;
                    break;
                case 0xff:
                    break;
                default:
                    return false;
            }
        }

        return true;
    }

    private static bool IsValidOidDer(ReadOnlySpan<byte> der)
    {
        if (der.IsEmpty || (der[^1] & 0x80) != 0)
        {
            return false;
        }

        int start = 0;
        for (int i = 0; i < der.Length; i++)
        {
            if (i == start && der[i] == 0x80)
            {
                return false;
            }

            if ((der[i] & 0x80) == 0)
            {
                start = i + 1;
            }
        }

        return true;
    }

    /// <summary>Returns what Go's <c>domainNameValid</c> returns.</summary>
    /// <param name="s">The name.</param>
    /// <param name="constraint">Whether the name is a name constraint, which may start with a dot.</param>
    /// <returns>Whether the name is valid.</returns>
    internal static bool IsValidDomainName(ReadOnlySpan<byte> s, bool constraint)
    {
        if (s.IsEmpty)
        {
            return true;
        }

        if (s[^1] == (byte)'.')
        {
            return false;
        }

        if (constraint && s[0] == (byte)'.')
        {
            s = s[1..];
        }

        int lastDot = -1;
        for (int i = 0; i <= s.Length; i++)
        {
            if (i < s.Length && (s[i] < 33 || s[i] > 126))
            {
                return false;
            }

            if (i == s.Length || s[i] == (byte)'.')
            {
                int labelLength = i;
                if (lastDot >= 0)
                {
                    labelLength -= lastDot + 1;
                }

                if (labelLength == 0)
                {
                    return false;
                }

                lastDot = i;
            }
        }

        return true;
    }

    private static bool IsValidMailbox(ReadOnlySpan<byte> s)
    {
        if (s.IsEmpty)
        {
            return false;
        }

        var local = new List<byte>(s.Length);
        if (s[0] == (byte)'"')
        {
            s = s[1..];
            while (true)
            {
                if (s.IsEmpty)
                {
                    return false;
                }

                byte c = s[0];
                s = s[1..];
                if (c == (byte)'"')
                {
                    break;
                }

                if (c == (byte)'\\')
                {
                    if (s.IsEmpty)
                    {
                        return false;
                    }

                    byte next = s[0];
                    if (next is 11 or 12 or (>= 1 and <= 9) or (>= 14 and <= 127))
                    {
                        local.Add(next);
                        s = s[1..];
                        continue;
                    }

                    return false;
                }

                if (c is 11 or 12 or 32 or 33 or 127 or (>= 1 and <= 8) or (>= 14 and <= 31) or (>= 35 and <= 91) or (>= 93 and <= 126))
                {
                    local.Add(c);
                    continue;
                }

                return false;
            }
        }
        else
        {
            while (!s.IsEmpty)
            {
                byte c = s[0];
                if (c == (byte)'\\')
                {
                    s = s[1..];
                    if (s.IsEmpty)
                    {
                        return false;
                    }
                }
                else if (!IsAtomCharacter(c))
                {
                    break;
                }

                local.Add(s[0]);
                s = s[1..];
            }

            if (local.Count == 0 || local[0] == (byte)'.' || local[^1] == (byte)'.')
            {
                return false;
            }

            for (int i = 1; i < local.Count; i++)
            {
                if (local[i] == (byte)'.' && local[i - 1] == (byte)'.')
                {
                    return false;
                }
            }
        }

        if (s.IsEmpty || s[0] != (byte)'@')
        {
            return false;
        }

        return IsValidReverseLabels(s[1..]);
    }

    private static bool IsAtomCharacter(byte c)
    {
        return c is (>= (byte)'0' and <= (byte)'9') or (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z')
            or (byte)'!' or (byte)'#' or (byte)'$' or (byte)'%' or (byte)'&' or (byte)'\'' or (byte)'*' or (byte)'+'
            or (byte)'-' or (byte)'/' or (byte)'=' or (byte)'?' or (byte)'^' or (byte)'_' or (byte)'`' or (byte)'{'
            or (byte)'|' or (byte)'}' or (byte)'~' or (byte)'.';
    }

    private static bool IsValidReverseLabels(ReadOnlySpan<byte> domain)
    {
        if (domain.IsEmpty)
        {
            return true;
        }

        if (domain[^1] == (byte)'.' || domain[0] == (byte)'.')
        {
            return false;
        }

        int labelLength = 0;
        foreach (byte c in domain)
        {
            if (c == (byte)'.')
            {
                if (labelLength == 0)
                {
                    return false;
                }

                labelLength = 0;
                continue;
            }

            if (c is < 33 or > 126)
            {
                return false;
            }

            labelLength++;
        }

        return labelLength > 0;
    }
}

using Picket.Engine;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Go 1.24's <c>x509.CreateCertificate</c> for the templates Sprig builds, producing the same DER structure,
/// extension order, and error text.
/// </summary>
internal static class GoX509CertificateBuilder
{
    private static readonly int[] s_rsaOid = [1, 2, 840, 113549, 1, 1, 1];
    private static readonly int[] s_ecdsaOid = [1, 2, 840, 10045, 2, 1];
    private static readonly int[] s_ed25519Oid = [1, 3, 101, 112];
    private static readonly int[] s_commonNameOid = [2, 5, 4, 3];
    private static readonly int[] s_keyUsageOid = [2, 5, 29, 15];
    private static readonly int[] s_extendedKeyUsageOid = [2, 5, 29, 37];
    private static readonly int[] s_basicConstraintsOid = [2, 5, 29, 19];
    private static readonly int[] s_subjectKeyIdOid = [2, 5, 29, 14];
    private static readonly int[] s_authorityKeyIdOid = [2, 5, 29, 35];
    private static readonly int[] s_subjectAltNameOid = [2, 5, 29, 17];
    private static readonly int[] s_serverAuthOid = [1, 3, 6, 1, 5, 5, 7, 3, 1];
    private static readonly int[] s_clientAuthOid = [1, 3, 6, 1, 5, 5, 7, 3, 2];
    private static readonly byte[] s_emptySubject = [0x30, 0x00];
    private static readonly byte[] s_leafKeyUsage = [0x03, 0x02, 0x05, 0xa0];
    private static readonly byte[] s_caKeyUsage = [0x03, 0x02, 0x02, 0xa4];

    /// <summary>Creates a DER certificate.</summary>
    /// <param name="template">The template.</param>
    /// <param name="parent">The parsed issuer certificate, or <see langword="null" /> for a self-signed certificate.</param>
    /// <param name="publicKey">The subject public key.</param>
    /// <param name="signingKey">The issuer private key.</param>
    /// <returns>The DER certificate.</returns>
    /// <exception cref="GoX509Exception">Go returns an error.</exception>
    internal static byte[] Create(GoX509CertificateTemplate template, GoX509Certificate? parent, GoX509PublicKey publicKey, GoX509PrivateKey signingKey)
    {
        if (!signingKey.IsSigner)
        {
            throw new GoX509Exception("x509: certificate private key does not implement crypto.Signer");
        }

        byte[] signatureAlgorithm = signingKey.SignatureAlgorithmIdentifier();
        (byte[] publicKeyBytes, byte[] publicKeyAlgorithm) = MarshalPublicKey(publicKey);
        byte[] subject = MarshalSubject(template.CommonName);
        byte[] issuer = parent?.RawSubject ?? subject;
        byte[] authorityKeyId = [];
        if (parent is not null && !issuer.AsSpan().SequenceEqual(subject) && parent.SubjectKeyId.Length > 0)
        {
            authorityKeyId = parent.SubjectKeyId;
        }

        byte[] subjectKeyId = template.IsCA ? SHA1.HashData(publicKeyBytes) : [];
        if (parent?.PublicKey is GoX509PublicKey parentKey && !signingKey.Public().GoEquals(parentKey))
        {
            throw new GoX509Exception("x509: provided PrivateKey doesn't match parent's PublicKey");
        }

        byte[] extensions = BuildExtensions(template, subject.AsSpan().SequenceEqual(s_emptySubject), authorityKeyId, subjectKeyId);
        byte[] tbs = GoX509Der.Sequence(
            GoX509Der.ContextExplicit(0, GoX509Der.Integer(2)),
            GoX509Der.Integer(template.SerialNumber),
            signatureAlgorithm,
            issuer,
            GoX509Der.Sequence(GoX509Der.Time(template.NotBeforeUnixSeconds), GoX509Der.Time(template.NotAfterUnixSeconds)),
            subject,
            GoX509Der.Sequence(publicKeyAlgorithm, GoX509Der.BitString(publicKeyBytes, publicKeyBytes.Length * 8)),
            extensions);
        byte[] signature = signingKey.Sign(tbs);
        return GoX509Der.Sequence(tbs, signatureAlgorithm, GoX509Der.BitString(signature, signature.Length * 8));
    }

    private static (byte[] Bytes, byte[] Algorithm) MarshalPublicKey(GoX509PublicKey key)
    {
        switch (key.Kind)
        {
            case GoX509KeyKind.Rsa:
                return (
                    GoX509Der.Sequence(GoX509Der.Integer(key.N), GoX509Der.Integer(key.E)),
                    GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_rsaOid), GoX509Der.Null()));
            case GoX509KeyKind.Ecdsa:
                GoX509Curve curve = key.Curve!;
                if (!curve.IsOnCurve(key.X, key.Y))
                {
                    throw new GoX509Exception("x509: invalid elliptic curve public key");
                }

                return (
                    curve.Marshal(key.X, key.Y),
                    GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_ecdsaOid), GoX509Der.ObjectIdentifier(curve.Oid)));
            case GoX509KeyKind.Ed25519:
                return (key.Bytes, GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_ed25519Oid)));
            default:
                throw new GoX509Exception("x509: unsupported public key type: " + key.GoTypeName);
        }
    }

    private static byte[] MarshalSubject(byte[] commonName)
    {
        if (commonName.Length == 0)
        {
            return GoX509Der.Sequence();
        }

        byte tag = GoX509Der.PrintableStringTag;
        foreach (byte b in commonName)
        {
            if (b >= 0x80 || !GoX509CertificateParser.IsPrintable(b) || b is (byte)'*' or (byte)'&')
            {
                if (!GoUtf8.Valid(commonName))
                {
                    throw new GoX509Exception("asn1: string not valid UTF-8");
                }

                tag = GoX509Der.Utf8StringTag;
                break;
            }
        }

        byte[] attribute = GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_commonNameOid), GoX509Der.Tlv(tag, commonName));
        return GoX509Der.Sequence(GoX509Der.Tlv(GoX509Der.SetTag, attribute));
    }

    private static byte[] BuildExtensions(GoX509CertificateTemplate template, bool subjectIsEmpty, byte[] authorityKeyId, byte[] subjectKeyId)
    {
        var extensions = new List<byte[]>
        {
            Extension(s_keyUsageOid, critical: true, template.IsCA ? s_caKeyUsage : s_leafKeyUsage),
            Extension(
                s_extendedKeyUsageOid,
                critical: false,
                GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_serverAuthOid), GoX509Der.ObjectIdentifier(s_clientAuthOid))),
            Extension(s_basicConstraintsOid, critical: true, template.IsCA ? GoX509Der.Sequence(GoX509Der.Boolean(true)) : GoX509Der.Sequence()),
        };

        if (subjectKeyId.Length > 0)
        {
            extensions.Add(Extension(s_subjectKeyIdOid, critical: false, GoX509Der.OctetString(subjectKeyId)));
        }

        if (authorityKeyId.Length > 0)
        {
            extensions.Add(Extension(s_authorityKeyIdOid, critical: false, GoX509Der.Sequence(GoX509Der.ContextPrimitive(0, authorityKeyId))));
        }

        if (template.DnsNames.Count > 0 || template.IPAddresses.Count > 0)
        {
            var names = new List<byte[]>();
            foreach (byte[] name in template.DnsNames)
            {
                if (GoX509CertificateParser.IA5StringError(name) is byte[] error)
                {
                    throw new GoX509Exception(error);
                }

                names.Add(GoX509Der.ContextPrimitive(2, name));
            }

            foreach (byte[] address in template.IPAddresses)
            {
                names.Add(GoX509Der.ContextPrimitive(7, GoX509NetIP.To4OrSelf(address)));
            }

            extensions.Add(Extension(s_subjectAltNameOid, subjectIsEmpty, GoX509Der.Sequence(names.ToArray())));
        }

        return GoX509Der.ContextExplicit(3, GoX509Der.Sequence(extensions.ToArray()));
    }

    private static byte[] Extension(int[] oid, bool critical, byte[] value)
    {
        return critical
            ? GoX509Der.Sequence(GoX509Der.ObjectIdentifier(oid), GoX509Der.Boolean(true), GoX509Der.OctetString(value))
            : GoX509Der.Sequence(GoX509Der.ObjectIdentifier(oid), GoX509Der.OctetString(value));
    }
}

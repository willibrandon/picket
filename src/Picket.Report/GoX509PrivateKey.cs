using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// A private key of one of the Go types Sprig handles, with the operations <c>x509.CreateCertificate</c> and
/// Sprig's <c>pemBlockForKey</c> perform on it.
/// </summary>
internal sealed class GoX509PrivateKey
{
    private static readonly int[] s_ed25519Oid = [1, 3, 101, 112];
    private static readonly int[] s_x25519Oid = [1, 3, 101, 110];
    private static readonly int[] s_rsaSha256Oid = [1, 2, 840, 113549, 1, 1, 11];
    private static readonly int[] s_ecdsaSha256Oid = [1, 2, 840, 10045, 4, 3, 2];
    private static readonly int[] s_ecdsaSha384Oid = [1, 2, 840, 10045, 4, 3, 3];
    private static readonly int[] s_ecdsaSha512Oid = [1, 2, 840, 10045, 4, 3, 4];

    private GoX509PrivateKey(GoX509KeyKind kind)
    {
        Kind = kind;
        Seed = [];
    }

    /// <summary>Gets the key type.</summary>
    internal GoX509KeyKind Kind { get; }

    /// <summary>Gets the RSA key.</summary>
    internal GoX509RsaPrivateKey? Rsa { get; private init; }

    /// <summary>Gets the ECDSA curve.</summary>
    internal GoX509Curve? Curve { get; private init; }

    /// <summary>Gets the ECDSA private scalar, or the DSA private value.</summary>
    internal BigInteger D { get; private init; }

    /// <summary>Gets the ECDSA public x coordinate.</summary>
    internal BigInteger X { get; private init; }

    /// <summary>Gets the ECDSA public y coordinate, or the DSA public value.</summary>
    internal BigInteger Y { get; private init; }

    /// <summary>Gets the DSA prime P.</summary>
    internal BigInteger P { get; private init; }

    /// <summary>Gets the DSA subgroup order Q.</summary>
    internal BigInteger Q { get; private init; }

    /// <summary>Gets the DSA generator G.</summary>
    internal BigInteger G { get; private init; }

    /// <summary>Gets the Ed25519 seed or the X25519 scalar.</summary>
    internal byte[] Seed { get; private init; }

    /// <summary>Gets whether the Go type implements <c>crypto.Signer</c>.</summary>
    internal bool IsSigner => Kind is GoX509KeyKind.Rsa or GoX509KeyKind.Ecdsa or GoX509KeyKind.Ed25519;

    /// <summary>Wraps an RSA key.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The private key.</returns>
    internal static GoX509PrivateKey FromRsa(GoX509RsaPrivateKey key)
    {
        return new GoX509PrivateKey(GoX509KeyKind.Rsa) { Rsa = key };
    }

    /// <summary>Creates an ECDSA key whose public point Go derived with <c>ScalarBaseMult</c>.</summary>
    /// <param name="curve">The curve.</param>
    /// <param name="d">The scalar.</param>
    /// <returns>The private key.</returns>
    internal static GoX509PrivateKey FromEcdsa(GoX509Curve curve, BigInteger d)
    {
        (BigInteger x, BigInteger y) = curve.ScalarBaseMult(d);
        return new GoX509PrivateKey(GoX509KeyKind.Ecdsa) { Curve = curve, D = d, X = x, Y = y };
    }

    /// <summary>Creates an Ed25519 key from its seed.</summary>
    /// <param name="seed">The 32-byte seed.</param>
    /// <returns>The private key.</returns>
    internal static GoX509PrivateKey FromEd25519Seed(byte[] seed)
    {
        return new GoX509PrivateKey(GoX509KeyKind.Ed25519) { Seed = seed };
    }

    /// <summary>Creates an X25519 key.</summary>
    /// <param name="scalar">The 32-byte scalar.</param>
    /// <returns>The private key.</returns>
    internal static GoX509PrivateKey FromX25519(byte[] scalar)
    {
        return new GoX509PrivateKey(GoX509KeyKind.X25519) { Seed = scalar };
    }

    /// <summary>Creates a DSA key.</summary>
    /// <param name="p">The prime P.</param>
    /// <param name="q">The subgroup order Q.</param>
    /// <param name="g">The generator G.</param>
    /// <param name="y">The public value.</param>
    /// <param name="x">The private value.</param>
    /// <returns>The private key.</returns>
    internal static GoX509PrivateKey FromDsa(BigInteger p, BigInteger q, BigInteger g, BigInteger y, BigInteger x)
    {
        return new GoX509PrivateKey(GoX509KeyKind.Dsa) { P = p, Q = q, G = g, Y = y, D = x };
    }

    /// <summary>Returns the public key, as Sprig's <c>getPublicKey</c> does.</summary>
    /// <returns>The public key.</returns>
    internal GoX509PublicKey Public()
    {
        return Kind switch
        {
            GoX509KeyKind.Rsa => Rsa!.Public,
            GoX509KeyKind.Ecdsa => GoX509PublicKey.Ecdsa(Curve!, X, Y),
            GoX509KeyKind.Ed25519 => GoX509PublicKey.Ed25519(GoX509Ed25519.PublicKeyFromSeed(Seed)),
            GoX509KeyKind.Dsa => GoX509PublicKey.Dsa(Y),
            _ => GoX509PublicKey.X25519(),
        };
    }

    /// <summary>
    /// Returns the DER <c>AlgorithmIdentifier</c> of the signature algorithm <c>signingParamsForKey</c> picks.
    /// </summary>
    /// <returns>The encoding.</returns>
    internal byte[] SignatureAlgorithmIdentifier()
    {
        switch (Kind)
        {
            case GoX509KeyKind.Rsa:
                return GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_rsaSha256Oid), GoX509Der.Null());
            case GoX509KeyKind.Ed25519:
                return GoX509Der.Sequence(GoX509Der.ObjectIdentifier(s_ed25519Oid));
            default:
                int[] oid = Curve!.BitSize switch
                {
                    384 => s_ecdsaSha384Oid,
                    521 => s_ecdsaSha512Oid,
                    _ => s_ecdsaSha256Oid,
                };
                return GoX509Der.Sequence(GoX509Der.ObjectIdentifier(oid));
        }
    }

    /// <summary>Signs certificate contents as Go's <c>signTBS</c> does.</summary>
    /// <param name="tbs">The DER <c>TBSCertificate</c>.</param>
    /// <returns>The signature.</returns>
    /// <exception cref="GoX509Exception">Go's signer returns an error.</exception>
    internal byte[] Sign(byte[] tbs)
    {
        switch (Kind)
        {
            case GoX509KeyKind.Rsa:
                return Rsa!.SignSha256(SHA256.HashData(tbs));
            case GoX509KeyKind.Ed25519:
                return GoX509Ed25519.Sign(Seed, tbs);
            default:
                byte[] digest = Curve!.BitSize switch
                {
                    384 => SHA384.HashData(tbs),
                    521 => SHA512.HashData(tbs),
                    _ => SHA256.HashData(tbs),
                };
                return Curve.SignAsn1(D, digest);
        }
    }

    /// <summary>Returns the PEM block type and DER bytes Sprig's <c>pemBlockForKey</c> produces.</summary>
    /// <returns>The block type and contents.</returns>
    internal (string Type, byte[] Bytes) PemBlock()
    {
        switch (Kind)
        {
            case GoX509KeyKind.Rsa:
                return ("RSA PRIVATE KEY", Rsa!.MarshalPkcs1());
            case GoX509KeyKind.Dsa:
                return ("DSA PRIVATE KEY", GoX509Der.Sequence(
                    GoX509Der.Integer(0),
                    GoX509Der.Integer(P),
                    GoX509Der.Integer(Q),
                    GoX509Der.Integer(G),
                    GoX509Der.Integer(Y),
                    GoX509Der.Integer(D)));
            case GoX509KeyKind.Ecdsa:
                return ("EC PRIVATE KEY", MarshalEcPrivateKey());
            case GoX509KeyKind.Ed25519:
                return ("PRIVATE KEY", MarshalPkcs8Curve(s_ed25519Oid));
            default:
                return ("PRIVATE KEY", MarshalPkcs8Curve(s_x25519Oid));
        }
    }

    private byte[] MarshalEcPrivateKey()
    {
        GoX509Curve curve = Curve!;
        if (!curve.IsOnCurve(X, Y))
        {
            return [];
        }

        var scalar = new byte[curve.OrderByteLength];
        GoX509Curve.WriteFixed(D, scalar);
        byte[] point = curve.Marshal(X, Y);
        return GoX509Der.Sequence(
            GoX509Der.Integer(1),
            GoX509Der.OctetString(scalar),
            GoX509Der.ContextExplicit(0, GoX509Der.ObjectIdentifier(curve.Oid)),
            GoX509Der.ContextExplicit(1, GoX509Der.BitString(point, point.Length * 8)));
    }

    private byte[] MarshalPkcs8Curve(ReadOnlySpan<int> oid)
    {
        return GoX509Der.Sequence(
            GoX509Der.Integer(0),
            GoX509Der.Sequence(GoX509Der.ObjectIdentifier(oid)),
            GoX509Der.OctetString(GoX509Der.OctetString(Seed)));
    }
}

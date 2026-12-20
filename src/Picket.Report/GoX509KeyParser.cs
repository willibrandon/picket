using System.Numerics;

namespace Picket.Report;

/// <summary>
/// Go's <c>x509.ParsePKCS1PrivateKey</c>, <c>x509.ParseECPrivateKey</c>, and <c>x509.ParsePKCS8PrivateKey</c>,
/// plus Sprig's DSA key decoding, with Go's error text.
/// </summary>
internal static class GoX509KeyParser
{
    private static readonly int[] s_rsaOid = [1, 2, 840, 113549, 1, 1, 1];
    private static readonly int[] s_ecdsaOid = [1, 2, 840, 10045, 2, 1];
    private static readonly int[] s_ed25519Oid = [1, 3, 101, 112];
    private static readonly int[] s_x25519Oid = [1, 3, 101, 110];

    /// <summary>Parses a PKCS #1 RSA private key.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Go rejects the key.</exception>
    internal static GoX509PrivateKey ParsePkcs1PrivateKey(ReadOnlySpan<byte> der)
    {
        string? error = GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs1PrivateKey, out GoX509Asn1Value value, out int rest);
        if (rest > 0)
        {
            throw new GoX509Exception(GoX509Asn1.Syntax("trailing data"));
        }

        if (error is not null)
        {
            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.EcPrivateKey, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParseECPrivateKey instead for this key format)");
            }

            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs8, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)");
            }

            throw new GoX509Exception(error);
        }

        GoX509Asn1Value[] fields = value.Fields;
        if (fields[0].Int > 1)
        {
            throw new GoX509Exception("x509: unsupported private key version");
        }

        BigInteger n = fields[1].BigInt!.Value;
        BigInteger d = fields[3].BigInt!.Value;
        BigInteger p = fields[4].BigInt!.Value;
        BigInteger q = fields[5].BigInt!.Value;
        BigInteger? dp = fields[6].BigInt;
        BigInteger? dq = fields[7].BigInt;
        BigInteger? qinv = fields[8].BigInt;
        if (n.Sign <= 0 || d.Sign <= 0 || p.Sign <= 0 || q.Sign <= 0
            || (dp is BigInteger dpValue && dpValue.Sign <= 0)
            || (dq is BigInteger dqValue && dqValue.Sign <= 0)
            || (qinv is BigInteger qinvValue && qinvValue.Sign <= 0))
        {
            throw new GoX509Exception("x509: private key contains zero or negative value");
        }

        List<GoX509Asn1Value>? additional = fields[9].Elements;
        var primes = new BigInteger[2 + (additional?.Count ?? 0)];
        primes[0] = p;
        primes[1] = q;
        for (int i = 2; i < primes.Length; i++)
        {
            BigInteger prime = additional![i - 2].Fields[0].BigInt!.Value;
            if (prime.Sign <= 0)
            {
                throw new GoX509Exception("x509: private key contains zero or negative prime");
            }

            primes[i] = prime;
        }

        return GoX509PrivateKey.FromRsa(GoX509RsaPrivateKey.Create(n, fields[2].Int, d, primes, dp, dq, qinv));
    }

    /// <summary>Parses a SEC 1 EC private key, as <c>x509.ParseECPrivateKey</c> does.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Go rejects the key.</exception>
    internal static GoX509PrivateKey ParseEcPrivateKey(ReadOnlySpan<byte> der)
    {
        return ParseEcPrivateKey(null, der);
    }

    /// <summary>Parses a PKCS #8 private key, as <c>x509.ParsePKCS8PrivateKey</c> does.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Go rejects the key.</exception>
    internal static GoX509PrivateKey ParsePkcs8PrivateKey(ReadOnlySpan<byte> der)
    {
        string? error = GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs8, out GoX509Asn1Value value, out _);
        if (error is not null)
        {
            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.EcPrivateKey, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParseECPrivateKey instead for this key format)");
            }

            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs1PrivateKey, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)");
            }

            throw new GoX509Exception(error);
        }

        GoX509Asn1Value algorithm = value.Fields[1];
        int[] oid = algorithm.Fields[0].ObjectIdentifier!;
        byte[] parameters = algorithm.Fields[1].RawFullBytes ?? [];
        byte[] privateKey = value.Fields[2].Bytes!;
        if (oid.AsSpan().SequenceEqual(s_rsaOid))
        {
            try
            {
                return ParsePkcs1PrivateKey(privateKey);
            }
            catch (GoX509Exception exception)
            {
                throw GoX509Exception.Wrap("x509: failed to parse RSA private key embedded in PKCS#8: ", exception);
            }
        }

        if (oid.AsSpan().SequenceEqual(s_ecdsaOid))
        {
            int[]? namedCurve = null;
            if (GoX509Asn1.Unmarshal(parameters, GoX509Asn1Schemas.ObjectIdentifier, out GoX509Asn1Value curveValue, out _) is null)
            {
                namedCurve = curveValue.ObjectIdentifier;
            }

            try
            {
                return ParseEcPrivateKey(namedCurve, privateKey);
            }
            catch (GoX509Exception exception)
            {
                throw GoX509Exception.Wrap("x509: failed to parse EC private key embedded in PKCS#8: ", exception);
            }
        }

        if (oid.AsSpan().SequenceEqual(s_ed25519Oid))
        {
            if (parameters.Length != 0)
            {
                throw new GoX509Exception("x509: invalid Ed25519 private key parameters");
            }

            error = GoX509Asn1.Unmarshal(privateKey, GoX509Asn1Schemas.OctetString, out GoX509Asn1Value seed, out _);
            if (error is not null)
            {
                throw new GoX509Exception("x509: invalid Ed25519 private key: " + error);
            }

            if (seed.Bytes!.Length != GoX509Ed25519.SeedSize)
            {
                throw new GoX509Exception("x509: invalid Ed25519 private key length: " + SprigCryptoText.Decimal(seed.Bytes.Length));
            }

            return GoX509PrivateKey.FromEd25519Seed(seed.Bytes);
        }

        if (oid.AsSpan().SequenceEqual(s_x25519Oid))
        {
            if (parameters.Length != 0)
            {
                throw new GoX509Exception("x509: invalid X25519 private key parameters");
            }

            error = GoX509Asn1.Unmarshal(privateKey, GoX509Asn1Schemas.OctetString, out GoX509Asn1Value scalar, out _);
            if (error is not null)
            {
                throw new GoX509Exception("x509: invalid X25519 private key: " + error);
            }

            if (scalar.Bytes!.Length != 32)
            {
                throw new GoX509Exception("crypto/ecdh: invalid private key size");
            }

            return GoX509PrivateKey.FromX25519(scalar.Bytes);
        }

        throw new GoX509Exception("x509: PKCS#8 wrapping contained private key with unknown algorithm: " + SprigCryptoText.FormatOid(oid));
    }

    /// <summary>Parses Sprig's <c>DSAKeyFormat</c>; Go ignores trailing data and does not validate the values.</summary>
    /// <param name="der">The DER bytes.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Go's <c>asn1.Unmarshal</c> fails.</exception>
    internal static GoX509PrivateKey ParseDsaKeyFormat(ReadOnlySpan<byte> der)
    {
        string? error = GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.DsaKeyFormat, out GoX509Asn1Value value, out _);
        if (error is not null)
        {
            throw new GoX509Exception(error);
        }

        GoX509Asn1Value[] fields = value.Fields;
        return GoX509PrivateKey.FromDsa(
            fields[1].BigInt!.Value,
            fields[2].BigInt!.Value,
            fields[3].BigInt!.Value,
            fields[4].BigInt!.Value,
            fields[5].BigInt!.Value);
    }

    private static GoX509PrivateKey ParseEcPrivateKey(int[]? namedCurveOid, ReadOnlySpan<byte> der)
    {
        string? error = GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.EcPrivateKey, out GoX509Asn1Value value, out _);
        if (error is not null)
        {
            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs8, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParsePKCS8PrivateKey instead for this key format)");
            }

            if (GoX509Asn1.Unmarshal(der, GoX509Asn1Schemas.Pkcs1PrivateKey, out _, out _) is null)
            {
                throw new GoX509Exception("x509: failed to parse private key (use ParsePKCS1PrivateKey instead for this key format)");
            }

            throw new GoX509Exception("x509: failed to parse EC private key: " + error);
        }

        GoX509Asn1Value[] fields = value.Fields;
        if (fields[0].Int != 1)
        {
            throw new GoX509Exception("x509: unknown EC private key version " + SprigCryptoText.Decimal(fields[0].Int));
        }

        GoX509Curve curve = GoX509Curve.FromOid(namedCurveOid ?? fields[2].ObjectIdentifier ?? [])
            ?? throw new GoX509Exception("x509: unknown elliptic curve");
        ReadOnlySpan<byte> scalar = fields[1].Bytes!;
        var k = new BigInteger(scalar, isUnsigned: true, isBigEndian: true);
        if (k >= curve.N)
        {
            throw new GoX509Exception("x509: invalid elliptic curve private key value");
        }

        while (scalar.Length > curve.OrderByteLength)
        {
            if (scalar[0] != 0)
            {
                throw new GoX509Exception("x509: invalid private key length");
            }

            scalar = scalar[1..];
        }

        return GoX509PrivateKey.FromEcdsa(curve, k);
    }
}

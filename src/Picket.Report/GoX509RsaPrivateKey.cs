using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// An RSA private key with the validation, PKCS #1 marshaling, and PKCS #1 v1.5 signing of Go 1.24's
/// <c>crypto/rsa</c> (including its FIPS 140-3 key checks).
/// </summary>
/// <remarks>
/// Keys with exactly two primes use the CRT path, validated by <c>checkPrivateKey</c>. Keys with more primes use Go's
/// legacy path, which signs with <c>c^d mod N</c> and checks only that the primes are greater than one and pairwise
/// invertible.
/// </remarks>
internal sealed class GoX509RsaPrivateKey
{
    private static readonly byte[] s_sha256Prefix =
    [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];

    private readonly bool _crt;

    private GoX509RsaPrivateKey(BigInteger n, long e, BigInteger d, BigInteger[] primes, bool crt)
    {
        N = n;
        E = e;
        D = d;
        Primes = primes;
        _crt = crt;
        CrtExponents = [];
        CrtCoefficients = [];
    }

    /// <summary>Gets the modulus.</summary>
    internal BigInteger N { get; }

    /// <summary>Gets the public exponent.</summary>
    internal long E { get; }

    /// <summary>Gets the private exponent.</summary>
    internal BigInteger D { get; }

    /// <summary>Gets the prime factors.</summary>
    internal BigInteger[] Primes { get; }

    /// <summary>Gets <c>D mod (P - 1)</c>, as Go stores it.</summary>
    internal BigInteger Dp { get; private set; }

    /// <summary>Gets <c>D mod (Q - 1)</c>, as Go stores it.</summary>
    internal BigInteger Dq { get; private set; }

    /// <summary>Gets <c>Q^-1 mod P</c>, as Go stores it.</summary>
    internal BigInteger Qinv { get; private set; }

    /// <summary>Gets the CRT exponents of the additional primes.</summary>
    internal BigInteger[] CrtExponents { get; private set; }

    /// <summary>Gets the CRT coefficients of the additional primes.</summary>
    internal BigInteger[] CrtCoefficients { get; private set; }

    /// <summary>Gets the public key.</summary>
    internal GoX509PublicKey Public => GoX509PublicKey.Rsa(N, E);

    /// <summary>
    /// Builds a key the way <c>x509.ParsePKCS1PrivateKey</c> does after decoding, running Go's
    /// <c>Precompute</c> and <c>Validate</c>.
    /// </summary>
    /// <param name="n">The modulus.</param>
    /// <param name="e">The public exponent.</param>
    /// <param name="d">The private exponent.</param>
    /// <param name="primes">The primes.</param>
    /// <param name="dp">The stored <c>Dp</c>, if present.</param>
    /// <param name="dq">The stored <c>Dq</c>, if present.</param>
    /// <param name="qinv">The stored <c>Qinv</c>, if present.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Go rejects the key.</exception>
    internal static GoX509RsaPrivateKey Create(BigInteger n, long e, BigInteger d, BigInteger[] primes, BigInteger? dp, BigInteger? dq, BigInteger? qinv)
    {
        if (primes.Length != 2)
        {
            return CreateLegacy(n, e, d, primes);
        }

        BigInteger p = primes[0];
        BigInteger q = primes[1];
        GoX509BigMath.CheckModulus(n);
        GoX509BigMath.CheckModulus(p);
        GoX509BigMath.CheckModulus(q);
        ThrowIfSetBytesFails(d, n);
        var key = new GoX509RsaPrivateKey(n, e, d, primes, crt: true);
        if (dp is BigInteger storedDp && dq is BigInteger storedDq && qinv is BigInteger storedQinv)
        {
            ThrowIfSetBytesFails(storedQinv, p);
            CheckPrivateKey(n, e, d, p, q, storedDp, storedDq, storedQinv);
            key.Dp = storedDp;
            key.Dq = storedDq;
            key.Qinv = storedQinv;
            return key;
        }

        GoX509BigMath.CheckModulus(p - 1);
        BigInteger derivedDp = GoX509BigMath.Mod(d, p - 1);
        GoX509BigMath.CheckModulus(q - 1);
        BigInteger derivedDq = GoX509BigMath.Mod(d, q - 1);
        if (p.IsEven)
        {
            throw new GoX509Exception("crypto/rsa: p is even");
        }

        BigInteger derivedQinv = BigInteger.ModPow(q % p, p - 2, p);
        CheckPrivateKey(n, e, d, p, q, derivedDp, derivedDq, derivedQinv);
        key.Dp = derivedDp;
        key.Dq = derivedDq;
        key.Qinv = derivedQinv;
        return key;
    }

    /// <summary>
    /// Generates a two-prime key with exponent 65537 and <c>D = E^-1 mod lcm(P - 1, Q - 1)</c>, as Go 1.24's
    /// <c>rsa.GenerateKey</c> does. The primes come from the platform's RSA key generator.
    /// </summary>
    /// <param name="bits">The modulus size.</param>
    /// <returns>The key.</returns>
    internal static GoX509RsaPrivateKey Generate(int bits)
    {
        BigInteger e = 65537;
        while (true)
        {
            RSAParameters parameters;
            using (var rsa = RSA.Create(bits))
            {
                parameters = rsa.ExportParameters(includePrivateParameters: true);
            }

            var p = new BigInteger(parameters.P, isUnsigned: true, isBigEndian: true);
            var q = new BigInteger(parameters.Q, isUnsigned: true, isBigEndian: true);
            BigInteger n = p * q;
            BigInteger pMinusOne = p - 1;
            BigInteger qMinusOne = q - 1;
            BigInteger lambda = pMinusOne / BigInteger.GreatestCommonDivisor(pMinusOne, qMinusOne) * qMinusOne;
            if (GoX509BigMath.BitLength(n) != bits || GoX509BigMath.ModInverse(e, lambda) is not BigInteger d || GoX509BigMath.BitLength(d) <= bits / 2)
            {
                continue;
            }

            try
            {
                return Create(n, (long)e, d, [p, q], dp: null, dq: null, qinv: null);
            }
            catch (GoX509Exception)
            {
                // Go's generator retries until the key passes its checks.
            }
        }
    }

    /// <summary>Marshals the key as <c>x509.MarshalPKCS1PrivateKey</c> does.</summary>
    /// <returns>The DER encoding.</returns>
    internal byte[] MarshalPkcs1()
    {
        var elements = new List<byte[]>
        {
            GoX509Der.Integer(Primes.Length > 2 ? 1 : 0),
            GoX509Der.Integer(N),
            GoX509Der.Integer(E),
            GoX509Der.Integer(D),
            GoX509Der.Integer(Primes[0]),
            GoX509Der.Integer(Primes[1]),
            GoX509Der.Integer(Dp),
            GoX509Der.Integer(Dq),
            GoX509Der.Integer(Qinv),
        };
        if (Primes.Length > 2)
        {
            var additional = new byte[Primes.Length - 2][];
            for (int i = 2; i < Primes.Length; i++)
            {
                additional[i - 2] = GoX509Der.Sequence(
                    GoX509Der.Integer(Primes[i]),
                    GoX509Der.Integer(CrtExponents[i - 2]),
                    GoX509Der.Integer(CrtCoefficients[i - 2]));
            }

            elements.Add(GoX509Der.Sequence(additional));
        }

        return GoX509Der.Sequence(elements.ToArray());
    }

    /// <summary>Signs a SHA-256 digest with PKCS #1 v1.5, as Go's <c>rsa.SignPKCS1v15</c> does.</summary>
    /// <param name="digest">The 32-byte digest.</param>
    /// <returns>The signature.</returns>
    /// <exception cref="GoX509Exception">Go rejects the key or the result.</exception>
    /// <exception cref="SprigCryptoException">Go panics because a CRT prime is even.</exception>
    internal byte[] SignSha256(ReadOnlySpan<byte> digest)
    {
        long bitLength = GoX509BigMath.BitLength(N);
        if (bitLength < 1024)
        {
            throw new GoX509Exception(string.Concat(
                "crypto/rsa: ",
                SprigCryptoText.Decimal(bitLength),
                "-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"));
        }

        int k = (int)((bitLength + 7) / 8);
        int tLength = s_sha256Prefix.Length + digest.Length;
        if (k < tLength + 11)
        {
            throw new GoX509Exception("crypto/rsa: message too long for RSA key size");
        }

        var em = new byte[k];
        em[1] = 0x01;
        em.AsSpan(2, k - tLength - 3).Fill(0xff);
        s_sha256Prefix.CopyTo(em, k - tLength);
        digest.CopyTo(em.AsSpan(k - digest.Length));

        var c = new BigInteger(em, isUnsigned: true, isBigEndian: true);
        BigInteger m;
        if (_crt)
        {
            BigInteger p = Primes[0];
            BigInteger q = Primes[1];
            if (p.IsEven || q.IsEven)
            {
                throw SprigCryptoException.Panic("bigmod: modulus for Exp must be odd");
            }

            BigInteger m1 = BigInteger.ModPow(c % p, Dp, p);
            BigInteger m2 = BigInteger.ModPow(c % q, Dq, q);
            m = GoX509BigMath.Mod(m1 - (m2 % p), p);
            m = m * Qinv % p;
            m = m * (q % N) % N;
            m = (m + m2) % N;
        }
        else
        {
            m = BigInteger.ModPow(c, D, N);
        }

        if (BigInteger.ModPow(m, E, N) != c)
        {
            throw new GoX509Exception("crypto/rsa: decryption error");
        }

        var signature = new byte[k];
        GoX509Curve.WriteFixed(m, signature);
        return signature;
    }

    private static GoX509RsaPrivateKey CreateLegacy(BigInteger n, long e, BigInteger d, BigInteger[] primes)
    {
        GoX509BigMath.CheckModulus(n);
        ThrowIfSetBytesFails(d, n);
        CheckPublicKey(n, e);
        foreach (BigInteger prime in primes)
        {
            if (prime <= BigInteger.One)
            {
                throw new GoX509Exception("crypto/rsa: prime factor is <= 1");
            }
        }

        var key = new GoX509RsaPrivateKey(n, e, d, primes, crt: false)
        {
            Dp = GoX509BigMath.Mod(d, primes[0] - 1),
            Dq = GoX509BigMath.Mod(d, primes[1] - 1),
            Qinv = GoX509BigMath.ModInverse(primes[1], primes[0]) ?? throw NotRelativelyPrime(),
        };

        BigInteger r = primes[0] * primes[1];
        key.CrtExponents = new BigInteger[primes.Length - 2];
        key.CrtCoefficients = new BigInteger[primes.Length - 2];
        for (int i = 2; i < primes.Length; i++)
        {
            key.CrtExponents[i - 2] = GoX509BigMath.Mod(d, primes[i] - 1);
            key.CrtCoefficients[i - 2] = GoX509BigMath.ModInverse(r, primes[i]) ?? throw NotRelativelyPrime();
            r *= primes[i];
        }

        return key;
    }

    private static GoX509Exception NotRelativelyPrime()
    {
        return new GoX509Exception("crypto/rsa: prime factors are not relatively prime");
    }

    private static void ThrowIfSetBytesFails(BigInteger value, BigInteger modulus)
    {
        if (GoX509BigMath.SetBytesError(value, modulus) is string error)
        {
            throw new GoX509Exception(error);
        }
    }

    private static void CheckPublicKey(BigInteger n, long e)
    {
        if (n.IsEven)
        {
            throw new GoX509Exception("crypto/rsa: public modulus is even");
        }

        if (e < 2)
        {
            throw new GoX509Exception("crypto/rsa: public exponent too small or negative");
        }

        if ((e & 1) == 0)
        {
            throw new GoX509Exception("crypto/rsa: public exponent is even");
        }

        if (e > int.MaxValue)
        {
            throw new GoX509Exception("crypto/rsa: public exponent too large");
        }
    }

    private static void CheckPrivateKey(BigInteger n, long e, BigInteger d, BigInteger p, BigInteger q, BigInteger dp, BigInteger dq, BigInteger qinv)
    {
        CheckPublicKey(n, e);
        if (GoX509BigMath.SetBytesError(p, n) is not null || GoX509BigMath.SetBytesError(q, n) is not null)
        {
            throw new GoX509Exception("crypto/rsa: invalid prime");
        }

        if (!(p * q % n).IsZero)
        {
            throw new GoX509Exception("crypto/rsa: p * q != n");
        }

        CheckCrtExponent(e, p, dp);
        CheckCrtExponent(e, q, dq);
        if (!(q % p * qinv % p).IsOne)
        {
            throw new GoX509Exception("crypto/rsa: invalid CRT coefficient");
        }

        if (p == q)
        {
            throw new GoX509Exception("crypto/rsa: p == q");
        }

        long half = GoX509BigMath.BitLength(n) / 2;
        if (GoX509BigMath.BitLength(BigInteger.Abs(p - q)) <= half - 100)
        {
            throw new GoX509Exception("crypto/rsa: |p - q| too small");
        }

        if (GoX509BigMath.BitLength(d) <= half)
        {
            throw new GoX509Exception("crypto/rsa: d too small");
        }
    }

    private static void CheckCrtExponent(long e, BigInteger prime, BigInteger exponent)
    {
        BigInteger primeMinusOne = prime - 1;
        if (primeMinusOne <= BigInteger.One)
        {
            throw new GoX509Exception("crypto/rsa: invalid prime");
        }

        if (GoX509BigMath.SetBytesError(exponent, primeMinusOne) is not null
            || !(e % primeMinusOne * exponent % primeMinusOne).IsOne)
        {
            throw new GoX509Exception("crypto/rsa: invalid CRT exponent");
        }
    }
}

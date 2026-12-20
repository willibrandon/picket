using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// The key generation Sprig's <c>genPrivateKey</c> and certificate functions perform: RSA, DSA with L = 2048 and
/// N = 256 parameters, ECDSA on P-256, and Ed25519, following the Go generators' structure.
/// </summary>
internal static class GoX509KeyGenerator
{
    private const int DsaL = 2048;
    private const int DsaN = 256;
    private const int MillerRabinRounds = 64;

    /// <summary>Generates an RSA key, as <c>rsa.GenerateKey</c> does.</summary>
    /// <param name="bits">The modulus size.</param>
    /// <returns>The key.</returns>
    internal static GoX509PrivateKey Rsa(int bits)
    {
        return GoX509PrivateKey.FromRsa(GoX509RsaPrivateKey.Generate(bits));
    }

    /// <summary>Generates an ECDSA key on P-256, as <c>ecdsa.GenerateKey</c> does.</summary>
    /// <returns>The key.</returns>
    internal static GoX509PrivateKey EcdsaP256()
    {
        return GoX509PrivateKey.FromEcdsa(GoX509Curve.P256, GoX509Curve.P256.RandomScalar());
    }

    /// <summary>Generates an Ed25519 key from a random seed, as <c>ed25519.GenerateKey</c> does.</summary>
    /// <returns>The key.</returns>
    internal static GoX509PrivateKey Ed25519()
    {
        return GoX509PrivateKey.FromEd25519Seed(RandomNumberGenerator.GetBytes(GoX509Ed25519.SeedSize));
    }

    /// <summary>
    /// Generates DSA parameters and a key as <c>dsa.GenerateParameters</c> with <c>dsa.L2048N256</c> and
    /// <c>dsa.GenerateKey</c> do. The arithmetic is portable, so DSA works on every platform, including those whose
    /// cryptography libraries no longer provide DSA.
    /// </summary>
    /// <returns>The key.</returns>
    internal static GoX509PrivateKey Dsa()
    {
        var qBytes = new byte[DsaN / 8];
        var pBytes = new byte[DsaL / 8];
        BigInteger p;
        BigInteger q;
        while (true)
        {
            RandomNumberGenerator.Fill(qBytes);
            qBytes[^1] |= 1;
            qBytes[0] |= 0x80;
            q = new BigInteger(qBytes, isUnsigned: true, isBigEndian: true);
            if (!GoX509BigMath.IsProbablePrime(q, MillerRabinRounds))
            {
                continue;
            }

            if (TryFindDsaPrime(q, pBytes, out p))
            {
                break;
            }
        }

        BigInteger exponent = (p - 1) / q;
        BigInteger g;
        for (BigInteger h = 2; ; h++)
        {
            g = BigInteger.ModPow(h, exponent, p);
            if (!g.IsOne)
            {
                break;
            }
        }

        var xBytes = new byte[GoX509BigMath.BitLength(q) / 8];
        BigInteger x;
        do
        {
            RandomNumberGenerator.Fill(xBytes);
            x = new BigInteger(xBytes, isUnsigned: true, isBigEndian: true);
        }
        while (x.IsZero || x >= q);

        return GoX509PrivateKey.FromDsa(p, q, g, BigInteger.ModPow(g, x, p), x);
    }

    private static bool TryFindDsaPrime(BigInteger q, byte[] pBytes, out BigInteger p)
    {
        for (int i = 0; i < 4 * DsaL; i++)
        {
            RandomNumberGenerator.Fill(pBytes);
            pBytes[^1] |= 1;
            pBytes[0] |= 0x80;
            p = new BigInteger(pBytes, isUnsigned: true, isBigEndian: true);
            p -= (p % q) - 1;
            if (GoX509BigMath.BitLength(p) < DsaL)
            {
                continue;
            }

            if (GoX509BigMath.IsProbablePrime(p, MillerRabinRounds))
            {
                return true;
            }
        }

        p = default;
        return false;
    }
}

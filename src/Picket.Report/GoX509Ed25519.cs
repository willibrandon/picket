using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Ed25519 (RFC 8032) key derivation and signing, matching Go's <c>crypto/ed25519</c> byte for byte.
/// </summary>
/// <remarks>
/// .NET has no Ed25519 API, so this uses <see cref="BigInteger" /> arithmetic over <c>2^255 - 19</c> in extended
/// twisted Edwards coordinates. It is not constant time; Sprig writes the private keys it uses into the template
/// output, so timing reveals nothing that output does not already contain.
/// </remarks>
internal static class GoX509Ed25519
{
    /// <summary>The seed (private key) size.</summary>
    internal const int SeedSize = 32;

    /// <summary>The public key size.</summary>
    internal const int PublicKeySize = 32;

    private static readonly BigInteger s_p = (BigInteger.One << 255) - 19;
    private static readonly BigInteger s_order = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493", CultureInfo.InvariantCulture);
    private static readonly BigInteger s_d = Mod(-121665 * Inverse(121666));
    private static readonly BigInteger s_d2 = Mod(2 * s_d);
    private static readonly BigInteger s_sqrtMinusOne = BigInteger.ModPow(2, (s_p - 1) / 4, s_p);
    private static readonly GoX509EdwardsPoint s_base = BasePoint();

    /// <summary>Derives the public key from a seed, as Go's <c>ed25519.NewKeyFromSeed</c> does.</summary>
    /// <param name="seed">The 32-byte seed.</param>
    /// <returns>The 32-byte public key.</returns>
    internal static byte[] PublicKeyFromSeed(ReadOnlySpan<byte> seed)
    {
        byte[] digest = SHA512.HashData(seed);
        BigInteger scalar = ClampedScalar(digest.AsSpan(0, 32));
        return Encode(Multiply(s_base, scalar));
    }

    /// <summary>Signs a message, as Go's <c>ed25519.Sign</c> does.</summary>
    /// <param name="seed">The 32-byte seed.</param>
    /// <param name="message">The message.</param>
    /// <returns>The 64-byte signature.</returns>
    internal static byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message)
    {
        byte[] digest = SHA512.HashData(seed);
        BigInteger scalar = ClampedScalar(digest.AsSpan(0, 32));
        byte[] publicKey = Encode(Multiply(s_base, scalar));

        BigInteger r = Reduce(HashConcat(digest.AsSpan(32, 32), message, []));
        byte[] encodedR = Encode(Multiply(s_base, r));
        BigInteger k = Reduce(HashConcat(encodedR, publicKey, message));
        BigInteger s = (r + (k * scalar)) % s_order;

        var signature = new byte[64];
        encodedR.CopyTo(signature, 0);
        byte[] sBytes = s.ToByteArray(isUnsigned: true, isBigEndian: false);
        sBytes.AsSpan(0, Math.Min(32, sBytes.Length)).CopyTo(signature.AsSpan(32));
        return signature;
    }

    private static byte[] HashConcat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, ReadOnlySpan<byte> third)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(first);
        hash.AppendData(second);
        hash.AppendData(third);
        return hash.GetHashAndReset();
    }

    private static BigInteger Reduce(ReadOnlySpan<byte> littleEndian)
    {
        return new BigInteger(littleEndian, isUnsigned: true, isBigEndian: false) % s_order;
    }

    private static BigInteger ClampedScalar(ReadOnlySpan<byte> bytes)
    {
        Span<byte> clamped = stackalloc byte[32];
        bytes.CopyTo(clamped);
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        return new BigInteger(clamped, isUnsigned: true, isBigEndian: false);
    }

    private static byte[] Encode(GoX509EdwardsPoint point)
    {
        BigInteger zInverse = Inverse(point.Z);
        BigInteger x = Mod(point.X * zInverse);
        BigInteger y = Mod(point.Y * zInverse);
        var result = new byte[32];
        byte[] yBytes = y.ToByteArray(isUnsigned: true, isBigEndian: false);
        yBytes.AsSpan(0, Math.Min(32, yBytes.Length)).CopyTo(result);
        if (!x.IsEven)
        {
            result[31] |= 0x80;
        }

        return result;
    }

    private static GoX509EdwardsPoint Multiply(GoX509EdwardsPoint point, BigInteger scalar)
    {
        var result = new GoX509EdwardsPoint(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        for (long bit = scalar.GetBitLength() - 1; bit >= 0; bit--)
        {
            result = Add(result, result);
            if (!(scalar >> (int)bit).IsEven)
            {
                result = Add(result, point);
            }
        }

        return result;
    }

    private static GoX509EdwardsPoint Add(GoX509EdwardsPoint p, GoX509EdwardsPoint q)
    {
        BigInteger a = Mod((p.Y - p.X) * (q.Y - q.X));
        BigInteger b = Mod((p.Y + p.X) * (q.Y + q.X));
        BigInteger c = Mod(p.T * s_d2 * q.T);
        BigInteger d = Mod(2 * p.Z * q.Z);
        BigInteger e = b - a;
        BigInteger f = d - c;
        BigInteger g = d + c;
        BigInteger h = b + a;
        return new GoX509EdwardsPoint(Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h));
    }

    private static GoX509EdwardsPoint BasePoint()
    {
        BigInteger y = Mod(4 * Inverse(5));
        BigInteger y2 = Mod(y * y);
        BigInteger x2 = Mod((y2 - 1) * Inverse((s_d * y2) + 1));
        BigInteger x = BigInteger.ModPow(x2, (s_p + 3) / 8, s_p);
        if (Mod(x * x) != x2)
        {
            x = Mod(x * s_sqrtMinusOne);
        }

        if (!x.IsEven)
        {
            x = s_p - x;
        }

        return new GoX509EdwardsPoint(x, y, BigInteger.One, Mod(x * y));
    }

    private static BigInteger Inverse(BigInteger value)
    {
        return BigInteger.ModPow(Mod(value), s_p - 2, s_p);
    }

    private static BigInteger Mod(BigInteger value)
    {
        BigInteger result = value % s_p;
        return result.Sign < 0 ? result + s_p : result;
    }

}

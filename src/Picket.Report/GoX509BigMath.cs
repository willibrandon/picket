using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// Integer helpers with the semantics of Go's <c>math/big</c> and of the limb-based checks in
/// <c>crypto/internal/fips140/bigmod</c> (64-bit limbs, as on the platforms Gitleaks ships for).
/// </summary>
internal static class GoX509BigMath
{
    private static readonly int[] s_smallPrimes = BuildSmallPrimes(2000);

    /// <summary>Returns the bit length of a non-negative integer (<c>big.Int.BitLen</c>).</summary>
    /// <param name="value">The value.</param>
    /// <returns>The bit length.</returns>
    internal static long BitLength(BigInteger value)
    {
        return value.IsZero ? 0 : BigInteger.Abs(value).GetBitLength();
    }

    /// <summary>Returns the length of <c>big.Int.Bytes</c> for an integer.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The byte length.</returns>
    internal static long ByteLength(BigInteger value)
    {
        return (BitLength(value) + 7) / 8;
    }

    /// <summary>Returns <c>big.Int.Bytes</c>: the absolute value, big-endian, without leading zeros.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Bytes(BigInteger value)
    {
        return value.IsZero ? [] : BigInteger.Abs(value).ToByteArray(isUnsigned: true, isBigEndian: true);
    }

    /// <summary>Returns the Euclidean remainder (<c>big.Int.Mod</c>), which is never negative.</summary>
    /// <param name="value">The dividend.</param>
    /// <param name="modulus">The positive modulus.</param>
    /// <returns>The remainder.</returns>
    internal static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        BigInteger result = BigInteger.Remainder(value, modulus);
        return result.Sign < 0 ? result + modulus : result;
    }

    /// <summary>Returns the inverse of <paramref name="g" /> modulo <paramref name="n" /> (<c>big.Int.ModInverse</c>).</summary>
    /// <param name="g">The value.</param>
    /// <param name="n">The positive modulus.</param>
    /// <returns>The inverse, or <see langword="null" /> when the values are not relatively prime.</returns>
    internal static BigInteger? ModInverse(BigInteger g, BigInteger n)
    {
        BigInteger a = Mod(g, n);
        BigInteger b = n;
        BigInteger x0 = BigInteger.One;
        BigInteger x1 = BigInteger.Zero;
        while (!b.IsZero)
        {
            BigInteger quotient = BigInteger.DivRem(a, b, out BigInteger remainder);
            a = b;
            b = remainder;
            (x0, x1) = (x1, x0 - (quotient * x1));
        }

        if (!a.IsOne)
        {
            return n.IsOne ? BigInteger.Zero : null;
        }

        return Mod(x0, n);
    }

    /// <summary>Checks a value for <c>bigmod.NewModulus</c>.</summary>
    /// <param name="value">The value.</param>
    internal static void CheckModulus(BigInteger value)
    {
        if (value <= BigInteger.One)
        {
            throw new GoX509Exception("modulus must be > 1");
        }
    }

    /// <summary>Returns the error <c>bigmod.Nat.SetBytes</c> reports, or <see langword="null" />.</summary>
    /// <param name="value">The non-negative value.</param>
    /// <param name="modulus">The modulus.</param>
    /// <returns>The error text, or <see langword="null" /> when the value is reduced.</returns>
    internal static string? SetBytesError(BigInteger value, BigInteger modulus)
    {
        long limbs = (BitLength(modulus) + 63) / 64;
        if (ByteLength(value) > limbs * 8)
        {
            return "input overflows the modulus size";
        }

        return value >= modulus ? "input overflows the modulus" : null;
    }

    /// <summary>Returns a uniformly random integer in [0, <paramref name="max" />) (<c>crypto/rand.Int</c>).</summary>
    /// <param name="max">The positive bound.</param>
    /// <returns>The value.</returns>
    internal static BigInteger RandomBelow(BigInteger max)
    {
        BigInteger bound = max - 1;
        long bits = BitLength(bound);
        if (bits == 0)
        {
            return BigInteger.Zero;
        }

        var buffer = new byte[(bits + 7) / 8];
        int excess = (int)((buffer.Length * 8) - bits);
        while (true)
        {
            RandomNumberGenerator.Fill(buffer);
            buffer[0] &= (byte)(0xff >> excess);
            var value = new BigInteger(buffer, isUnsigned: true, isBigEndian: true);
            if (value < max)
            {
                return value;
            }
        }
    }

    /// <summary>Returns whether an odd integer is probably prime (trial division and Miller-Rabin).</summary>
    /// <param name="value">The value.</param>
    /// <param name="rounds">The number of Miller-Rabin rounds with random bases.</param>
    /// <returns>Whether the value is probably prime.</returns>
    internal static bool IsProbablePrime(BigInteger value, int rounds)
    {
        if (value < 2)
        {
            return false;
        }

        foreach (int prime in s_smallPrimes)
        {
            if (value == prime)
            {
                return true;
            }

            if ((value % prime).IsZero)
            {
                return false;
            }
        }

        BigInteger minusOne = value - 1;
        BigInteger d = minusOne;
        int s = 0;
        while (d.IsEven)
        {
            d >>= 1;
            s++;
        }

        for (int round = 0; round < rounds; round++)
        {
            BigInteger a = RandomBelow(value - 3) + 2;
            BigInteger x = BigInteger.ModPow(a, d, value);
            if (x.IsOne || x == minusOne)
            {
                continue;
            }

            bool composite = true;
            for (int i = 1; i < s; i++)
            {
                x = BigInteger.ModPow(x, 2, value);
                if (x == minusOne)
                {
                    composite = false;
                    break;
                }
            }

            if (composite)
            {
                return false;
            }
        }

        return true;
    }

    private static int[] BuildSmallPrimes(int limit)
    {
        var sieve = new bool[limit + 1];
        var primes = new List<int>();
        for (int i = 2; i <= limit; i++)
        {
            if (sieve[i])
            {
                continue;
            }

            primes.Add(i);
            for (int j = i * i; j <= limit; j += i)
            {
                sieve[j] = true;
            }
        }

        return [.. primes];
    }
}

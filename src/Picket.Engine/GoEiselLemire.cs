using System.Numerics;

namespace Picket.Engine;

/// <summary>
/// The Eisel-Lemire decimal-to-binary conversion of Go 1.24's <c>strconv/eisel_lemire.go</c>.
/// </summary>
/// <remarks>
/// When it succeeds the result is correctly rounded, which .NET's parser also produces. <see cref="GoStrconv" />
/// needs it only to know when Go gives up and takes its slow path, whose result can differ for inputs with more
/// than 800 significant digits.
/// </remarks>
internal static class GoEiselLemire
{
    private const int MinExp10 = -348;
    private const int MaxExp10 = 347;

    private static ulong[]? s_powersOfTen;

    /// <summary>
    /// Converts <c>mantissa * 10^exp10</c> to a <see cref="double" />, as Go's <c>eiselLemire64</c> does.
    /// </summary>
    /// <param name="mantissa">The decimal mantissa.</param>
    /// <param name="exp10">The decimal exponent.</param>
    /// <param name="negative">Whether the value is negative.</param>
    /// <param name="value">The value on success.</param>
    /// <returns><see langword="false" /> when the algorithm cannot decide the rounding or the value is out of range.</returns>
    internal static bool TryConvert64(ulong mantissa, int exp10, bool negative, out double value)
    {
        if (!TryConvert(mantissa, exp10, mantissaBits: 52, exponentBias: 1023, maximumExponent: 0x7FF, out ulong bits))
        {
            value = 0;
            return false;
        }

        value = BitConverter.UInt64BitsToDouble(negative ? bits | 0x8000000000000000 : bits);
        return true;
    }

    /// <summary>
    /// Converts <c>mantissa * 10^exp10</c> to a <see cref="float" />, as Go's <c>eiselLemire32</c> does.
    /// </summary>
    /// <param name="mantissa">The decimal mantissa.</param>
    /// <param name="exp10">The decimal exponent.</param>
    /// <param name="negative">Whether the value is negative.</param>
    /// <param name="value">The value on success.</param>
    /// <returns><see langword="false" /> when the algorithm cannot decide the rounding or the value is out of range.</returns>
    internal static bool TryConvert32(ulong mantissa, int exp10, bool negative, out float value)
    {
        if (!TryConvert(mantissa, exp10, mantissaBits: 23, exponentBias: 127, maximumExponent: 0xFF, out ulong bits))
        {
            value = 0;
            return false;
        }

        value = BitConverter.UInt32BitsToSingle((uint)(negative ? bits | 0x80000000 : bits));
        return true;
    }

    private static bool TryConvert(ulong mantissa, int exp10, int mantissaBits, int exponentBias, ulong maximumExponent, out ulong bits)
    {
        bits = 0;
        if (mantissa == 0)
        {
            return true;
        }

        if (exp10 < MinExp10 || exp10 > MaxExp10)
        {
            return false;
        }

        unchecked
        {
            // The low bits of the product's high word that fall below the result's mantissa.
            ulong lowMask = (1UL << (63 - mantissaBits - 1 - 1)) - 1;
            int shift = 64 - mantissaBits - 3;
            int leadingZeros = BitOperations.LeadingZeroCount(mantissa);
            mantissa <<= leadingZeros;
            ulong exponent = (ulong)(((217706 * exp10) >> 16) + 64 + exponentBias) - (ulong)leadingZeros;

            ulong[] powers = s_powersOfTen ??= BuildPowersOfTen();
            int row = (exp10 - MinExp10) * 2;
            ulong high = Math.BigMul(mantissa, powers[row + 1], out ulong low);
            if ((high & lowMask) == lowMask && low + mantissa < mantissa)
            {
                // Use the low 64 bits of the power as well when the narrow product cannot settle the rounding.
                ulong wideHigh = Math.BigMul(mantissa, powers[row], out ulong wideLow);
                ulong mergedHigh = high;
                ulong mergedLow = low + wideHigh;
                if (mergedLow < low)
                {
                    mergedHigh++;
                }

                if ((mergedHigh & lowMask) == lowMask && mergedLow + 1 == 0 && wideLow + mantissa < mantissa)
                {
                    return false;
                }

                high = mergedHigh;
                low = mergedLow;
            }

            ulong topBit = high >> 63;
            ulong result = high >> (int)(topBit + (ulong)shift);
            exponent -= 1 ^ topBit;
            if (low == 0 && (high & lowMask) == 0 && (result & 3) == 1)
            {
                // Exactly halfway between two values.
                return false;
            }

            result += result & 1;
            result >>= 1;
            if ((result >> (mantissaBits + 1)) > 0)
            {
                result >>= 1;
                exponent++;
            }

            if (exponent - 1 >= maximumExponent - 1)
            {
                // Subnormal, infinite, or NaN space.
                return false;
            }

            bits = (exponent << mantissaBits) | (result & ((1UL << mantissaBits) - 1));
            return true;
        }
    }

    private static ulong[] BuildPowersOfTen()
    {
        // Each row is 10^e normalized to 128 bits with the top bit set, rounded down: the table Go lists in source.
        var powers = new ulong[(MaxExp10 - MinExp10 + 1) * 2];
        for (int exp10 = MinExp10; exp10 <= MaxExp10; exp10++)
        {
            BigInteger power = BigInteger.Pow(10, Math.Abs(exp10));
            int length = (int)power.GetBitLength();
            BigInteger normalized = exp10 >= 0
                ? length >= 128 ? power >> (length - 128) : power << (128 - length)
                : (BigInteger.One << (127 + length)) / power;
            int row = (exp10 - MinExp10) * 2;
            powers[row] = (ulong)(normalized & ulong.MaxValue);
            powers[row + 1] = (ulong)(normalized >> 64);
        }

        return powers;
    }
}

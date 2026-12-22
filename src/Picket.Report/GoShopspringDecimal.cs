using Picket.Engine;
using System.Globalization;
using System.Numerics;

namespace Picket.Report;

/// <summary>
/// A decimal <c>Coefficient * 10^Exponent</c> with the arithmetic of <c>github.com/shopspring/decimal</c> v1.4.0
/// that Sprig's <c>addf</c>, <c>subf</c>, <c>mulf</c>, and <c>divf</c> use, so results and panics match Go exactly.
/// </summary>
/// <remarks>
/// The default value is zero, as Go's zero <c>decimal.Decimal</c> is.
/// </remarks>
internal readonly struct GoShopspringDecimal
{
    /// <summary>The number of decimal places <see cref="Div" /> rounds to, as <c>decimal.DivisionPrecision</c> is by default.</summary>
    internal const int DivisionPrecision = 16;

    private const int MantissaBits = 52;
    private const int ExponentBias = -1023;

    private readonly BigInteger _coefficient;

    /// <summary>Creates a decimal from a coefficient and a power of ten.</summary>
    /// <param name="coefficient">The coefficient.</param>
    /// <param name="exponent">The power of ten.</param>
    internal GoShopspringDecimal(BigInteger coefficient, int exponent)
    {
        _coefficient = coefficient;
        Exponent = exponent;
    }

    /// <summary>Gets the coefficient, as <c>Coefficient</c> returns it.</summary>
    internal BigInteger Coefficient => _coefficient;

    /// <summary>Gets the power of ten, as <c>Exponent</c> returns it.</summary>
    internal int Exponent { get; }

    /// <summary>Creates <c>value * 10^exponent</c>, as <c>decimal.New</c> does.</summary>
    /// <param name="value">The coefficient.</param>
    /// <param name="exponent">The power of ten.</param>
    /// <returns>The decimal.</returns>
    internal static GoShopspringDecimal New(long value, int exponent)
    {
        return new GoShopspringDecimal(value, exponent);
    }

    /// <summary>
    /// Converts a float to the decimal with its shortest round-trip digits, as <c>decimal.NewFromFloat</c> does.
    /// </summary>
    /// <param name="value">The float.</param>
    /// <returns>The decimal; zero, including negative zero, is <c>0 * 10^0</c>.</returns>
    /// <exception cref="GoShopspringDecimalPanicException">The value is NaN or infinite.</exception>
    internal static GoShopspringDecimal FromFloat(double value)
    {
        if (value == 0)
        {
            return default;
        }

        if (double.IsNaN(value) || double.IsInfinity(value))
        {
            throw new GoShopspringDecimalPanicException(
                "Cannot create a Decimal from " + GoStrconv.FormatFloat(value, 'g', -1, 64));
        }

        ulong bits = BitConverter.DoubleToUInt64Bits(value);
        int exponent = (int)(bits >> MantissaBits) & 0x7ff;
        ulong mantissa = bits & ((1UL << MantissaBits) - 1);
        if (exponent == 0)
        {
            exponent++;
        }
        else
        {
            mantissa |= 1UL << MantissaBits;
        }

        exponent += ExponentBias;
        GoDecimal digits = GoDecimal.FromBinary(mantissa, exponent - MantissaBits);
        GoStrconv.RoundShortest(digits, mantissa, exponent, MantissaBits, ExponentBias);
        long coefficient = 0;
        foreach (byte digit in digits.Digits)
        {
            coefficient = (coefficient * 10) + (digit - '0');
        }

        if (value < 0)
        {
            coefficient = -coefficient;
        }

        return new GoShopspringDecimal(coefficient, digits.Point - digits.Count);
    }

    /// <summary>Returns the absolute value, as <c>Abs</c> does.</summary>
    /// <returns>The absolute value.</returns>
    internal GoShopspringDecimal Abs()
    {
        return _coefficient.Sign < 0 ? new GoShopspringDecimal(BigInteger.Abs(_coefficient), Exponent) : this;
    }

    /// <summary>Returns this plus <paramref name="other" />, as <c>Add</c> does.</summary>
    /// <param name="other">The addend.</param>
    /// <returns>The exact sum at the smaller exponent.</returns>
    internal GoShopspringDecimal Add(GoShopspringDecimal other)
    {
        RescalePair(this, other, out GoShopspringDecimal left, out GoShopspringDecimal right);
        return new GoShopspringDecimal(left._coefficient + right._coefficient, left.Exponent);
    }

    /// <summary>Returns this minus <paramref name="other" />, as <c>Sub</c> does.</summary>
    /// <param name="other">The subtrahend.</param>
    /// <returns>The exact difference at the smaller exponent.</returns>
    internal GoShopspringDecimal Sub(GoShopspringDecimal other)
    {
        RescalePair(this, other, out GoShopspringDecimal left, out GoShopspringDecimal right);
        return new GoShopspringDecimal(left._coefficient - right._coefficient, left.Exponent);
    }

    /// <summary>Returns this times <paramref name="other" />, as <c>Mul</c> does.</summary>
    /// <param name="other">The multiplier.</param>
    /// <returns>The exact product.</returns>
    /// <exception cref="GoShopspringDecimalPanicException">The exponent overflows a 32-bit integer.</exception>
    internal GoShopspringDecimal Mul(GoShopspringDecimal other)
    {
        long exponent = (long)Exponent + other.Exponent;
        if (exponent is > int.MaxValue or < int.MinValue)
        {
            throw new GoShopspringDecimalPanicException(
                "exponent " + exponent.ToString(CultureInfo.InvariantCulture) + " overflows an int32!");
        }

        return new GoShopspringDecimal(_coefficient * other._coefficient, (int)exponent);
    }

    /// <summary>
    /// Returns this divided by <paramref name="other" /> rounded to <see cref="DivisionPrecision" /> places, as
    /// <c>Div</c> does.
    /// </summary>
    /// <param name="other">The divisor.</param>
    /// <returns>The rounded quotient.</returns>
    /// <exception cref="GoShopspringDecimalPanicException">The divisor is zero.</exception>
    internal GoShopspringDecimal Div(GoShopspringDecimal other)
    {
        return DivRound(other, DivisionPrecision);
    }

    /// <summary>
    /// Returns this divided by <paramref name="other" /> rounded half away from zero to a multiple of
    /// <c>10^-precision</c>, as <c>DivRound</c> does.
    /// </summary>
    /// <param name="other">The divisor.</param>
    /// <param name="precision">The number of decimal places.</param>
    /// <returns>The rounded quotient.</returns>
    /// <exception cref="GoShopspringDecimalPanicException">The divisor is zero or the scale overflows.</exception>
    internal GoShopspringDecimal DivRound(GoShopspringDecimal other, int precision)
    {
        QuoRem(other, precision, out GoShopspringDecimal quotient, out GoShopspringDecimal remainder);
        var doubledRemainder = new GoShopspringDecimal(
            BigInteger.Abs(remainder._coefficient) << 1,
            unchecked(remainder.Exponent + precision));
        if (doubledRemainder.Cmp(other.Abs()) < 0)
        {
            return quotient;
        }

        GoShopspringDecimal unit = New(1, unchecked(-precision));
        return _coefficient.Sign * other._coefficient.Sign < 0 ? quotient.Sub(unit) : quotient.Add(unit);
    }

    /// <summary>
    /// Divides with remainder so that <c>this = other * quotient + remainder</c> with the quotient a multiple of
    /// <c>10^-precision</c>, as <c>QuoRem</c> does.
    /// </summary>
    /// <param name="other">The divisor.</param>
    /// <param name="precision">The number of decimal places of the quotient.</param>
    /// <param name="quotient">The truncated quotient.</param>
    /// <param name="remainder">The remainder, with the sign of this value.</param>
    /// <exception cref="GoShopspringDecimalPanicException">The divisor is zero or the scale overflows.</exception>
    internal void QuoRem(GoShopspringDecimal other, int precision, out GoShopspringDecimal quotient, out GoShopspringDecimal remainder)
    {
        if (other._coefficient.IsZero)
        {
            throw new GoShopspringDecimalPanicException("decimal division by 0");
        }

        int scale = unchecked(-precision);
        long shift = (long)Exponent - other.Exponent - scale;
        if (shift is > int.MaxValue or < int.MinValue)
        {
            throw new GoShopspringDecimalPanicException("overflow in decimal QuoRem");
        }

        BigInteger dividend;
        BigInteger divisor;
        int remainderExponent;
        if (shift < 0)
        {
            dividend = _coefficient;
            divisor = other._coefficient * BigInteger.Pow(10, (int)-shift);
            remainderExponent = Exponent;
        }
        else
        {
            dividend = _coefficient * BigInteger.Pow(10, (int)shift);
            divisor = other._coefficient;
            remainderExponent = unchecked(scale + other.Exponent);
        }

        BigInteger quotientValue = BigInteger.DivRem(dividend, divisor, out BigInteger remainderValue);
        quotient = new GoShopspringDecimal(quotientValue, scale);
        remainder = new GoShopspringDecimal(remainderValue, remainderExponent);
    }

    /// <summary>Compares two decimals by value, as <c>Cmp</c> does.</summary>
    /// <param name="other">The other decimal.</param>
    /// <returns>-1, 0, or 1.</returns>
    internal int Cmp(GoShopspringDecimal other)
    {
        if (Exponent == other.Exponent)
        {
            return _coefficient.CompareTo(other._coefficient);
        }

        RescalePair(this, other, out GoShopspringDecimal left, out GoShopspringDecimal right);
        return left._coefficient.CompareTo(right._coefficient);
    }

    /// <summary>
    /// Returns the nearest float, rounding half to even, and whether it is exact, as <c>Float64</c> does through
    /// <c>big.Rat.Float64</c>.
    /// </summary>
    /// <param name="exact">Whether the float equals the decimal, as Go reports it.</param>
    /// <returns>The float.</returns>
    internal double ToFloat64(out bool exact)
    {
        BigInteger numerator;
        BigInteger denominator;
        if (Exponent <= 0)
        {
            numerator = _coefficient;
            denominator = BigInteger.Pow(10, -Exponent);
        }
        else
        {
            numerator = _coefficient * BigInteger.Pow(10, Exponent);
            denominator = BigInteger.One;
        }

        double result = QuotientToFloat64(BigInteger.Abs(numerator), denominator, out exact);
        return numerator.Sign < 0 ? -result : result;
    }

    private static void RescalePair(
        GoShopspringDecimal first,
        GoShopspringDecimal second,
        out GoShopspringDecimal left,
        out GoShopspringDecimal right)
    {
        left = first;
        right = second;
        if (first.Exponent < second.Exponent)
        {
            right = second.Rescale(first.Exponent);
        }
        else if (first.Exponent > second.Exponent)
        {
            left = first.Rescale(second.Exponent);
        }
    }

    private static double QuotientToFloat64(BigInteger numerator, BigInteger denominator, out bool exact)
    {
        const int SignificandBits = 53;
        const int RoundingBits = SignificandBits + 1;
        const int MinimumExponent = -1022;
        if (numerator.IsZero)
        {
            exact = true;
            return 0;
        }

        int exponent = (int)(numerator.GetBitLength() - denominator.GetBitLength());
        int shift = RoundingBits - exponent;
        BigInteger scaledNumerator = shift > 0 ? numerator << shift : numerator;
        BigInteger scaledDenominator = shift < 0 ? denominator << -shift : denominator;
        BigInteger quotient = BigInteger.DivRem(scaledNumerator, scaledDenominator, out BigInteger remainder);
        ulong mantissa = (ulong)(quotient & ulong.MaxValue);
        bool haveRemainder = !remainder.IsZero;
        if (mantissa >> RoundingBits == 1)
        {
            if ((mantissa & 1) == 1)
            {
                haveRemainder = true;
            }

            mantissa >>= 1;
            exponent++;
        }

        if (exponent >= MinimumExponent - (SignificandBits - 1) && exponent <= MinimumExponent)
        {
            int denormalShift = MinimumExponent - (exponent - 1);
            ulong lostBits = mantissa & ((1UL << denormalShift) - 1);
            haveRemainder = haveRemainder || lostBits != 0;
            mantissa >>= denormalShift;
            exponent = MinimumExponent + 1;
        }

        exact = !haveRemainder;
        if ((mantissa & 1) != 0)
        {
            exact = false;
            if (haveRemainder || (mantissa & 2) != 0)
            {
                mantissa++;
                if (mantissa >= 1UL << RoundingBits)
                {
                    mantissa >>= 1;
                    exponent++;
                }
            }
        }

        mantissa >>= 1;
        double result = Ldexp(mantissa, exponent - SignificandBits);
        if (double.IsInfinity(result))
        {
            exact = false;
        }

        return result;
    }

    private static double Ldexp(double fraction, int exponent)
    {
        if (fraction == 0 || double.IsInfinity(fraction) || double.IsNaN(fraction))
        {
            return fraction;
        }

        if (Math.Abs(fraction) < 2.2250738585072014e-308)
        {
            fraction *= 1L << 52;
            exponent -= 52;
        }

        ulong bits = BitConverter.DoubleToUInt64Bits(fraction);
        exponent += (int)((bits >> 52) & 0x7ff) - 1023;
        if (exponent < -1075)
        {
            return double.CopySign(0, fraction);
        }

        if (exponent > 1023)
        {
            return fraction < 0 ? double.NegativeInfinity : double.PositiveInfinity;
        }

        double multiplier = 1;
        if (exponent < -1022)
        {
            exponent += 53;
            multiplier = 1.0 / (1L << 53);
        }

        bits &= ~(0x7ffUL << 52);
        bits |= (ulong)(exponent + 1023) << 52;
        return multiplier * BitConverter.UInt64BitsToDouble(bits);
    }

    private GoShopspringDecimal Rescale(int exponent)
    {
        if (Exponent == exponent)
        {
            return this;
        }

        int difference = (int)Math.Abs((double)exponent - Exponent);
        BigInteger scale = BigInteger.Pow(10, difference);
        return exponent > Exponent
            ? new GoShopspringDecimal(BigInteger.Divide(_coefficient, scale), exponent)
            : new GoShopspringDecimal(_coefficient * scale, exponent);
    }
}

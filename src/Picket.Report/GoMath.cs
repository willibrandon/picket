namespace Picket.Report;

/// <summary>
/// Ports the pure-Go math functions amd64 uses, where results can differ
/// from the .NET runtime's in the last bit.
/// </summary>
internal static class GoMath
{
    private const int Shift = 52;
    private const int Mask = 0x7FF;
    private const int Bias = 1023;
    private const double SmallestNormal = 2.2250738585072014e-308;

    /// <summary>
    /// Mirrors math.Modf.
    /// </summary>
    public static (double Int, double Frac) Modf(double f)
    {
        if (f < 1)
        {
            if (f < 0)
            {
                (double i, double fr) = Modf(-f);
                return (-i, -fr);
            }

            if (f == 0)
            {
                return (f, f);
            }

            return (0, f);
        }

        ulong x = (ulong)BitConverter.DoubleToInt64Bits(f);
        uint e = (uint)((x >> Shift) & Mask) - Bias;
        if (e < 64 - 12)
        {
            x &= ~((1UL << (int)(64 - 12 - e)) - 1);
        }

        double integer = BitConverter.Int64BitsToDouble((long)x);
        return (integer, f - integer);
    }

    /// <summary>
    /// Mirrors math.Frexp.
    /// </summary>
    public static (double Frac, int Exp) Frexp(double f)
    {
        if (f == 0 || double.IsInfinity(f) || double.IsNaN(f))
        {
            return (f, 0);
        }

        (f, int exp) = Normalize(f);
        ulong x = (ulong)BitConverter.DoubleToInt64Bits(f);
        exp += (int)((x >> Shift) & Mask) - Bias + 1;
        x &= ~((ulong)Mask << Shift);
        x |= (ulong)(-1 + Bias) << Shift;
        return (BitConverter.Int64BitsToDouble((long)x), exp);
    }

    /// <summary>
    /// Mirrors math.Ldexp.
    /// </summary>
    public static double Ldexp(double frac, long exp)
    {
        if (frac == 0 || double.IsInfinity(frac) || double.IsNaN(frac))
        {
            return frac;
        }

        (frac, int e) = Normalize(frac);
        exp += e;
        ulong x = (ulong)BitConverter.DoubleToInt64Bits(frac);
        exp += (long)((x >> Shift) & Mask) - Bias;
        if (exp < -1075)
        {
            return Math.CopySign(0, frac);
        }

        if (exp > 1023)
        {
            return frac < 0 ? double.NegativeInfinity : double.PositiveInfinity;
        }

        double m = 1;
        if (exp < -1022)
        {
            exp += 53;
            m = 1.0 / (1L << 53);
        }

        x &= ~((ulong)Mask << Shift);
        x |= (ulong)(exp + Bias) << Shift;
        return m * BitConverter.Int64BitsToDouble((long)x);
    }

    /// <summary>
    /// Mirrors math.Pow.
    /// </summary>
    public static double Pow(double x, double y)
    {
        if (y == 0 || x == 1)
        {
            return 1;
        }

        if (y == 1)
        {
            return x;
        }

        if (double.IsNaN(x) || double.IsNaN(y))
        {
            return double.NaN;
        }

        if (x == 0)
        {
            if (y < 0)
            {
                return double.IsNegative(x) && IsOddInt(y) ? double.NegativeInfinity : double.PositiveInfinity;
            }

            if (y > 0)
            {
                return double.IsNegative(x) && IsOddInt(y) ? x : 0;
            }
        }

        if (double.IsInfinity(y))
        {
            if (x == -1)
            {
                return 1;
            }

            return (Math.Abs(x) < 1) == double.IsPositiveInfinity(y) ? 0 : double.PositiveInfinity;
        }

        if (double.IsInfinity(x))
        {
            if (double.IsNegativeInfinity(x))
            {
                return Pow(1 / x, -y);
            }

            if (y < 0)
            {
                return 0;
            }

            if (y > 0)
            {
                return double.PositiveInfinity;
            }
        }

        if (y == 0.5)
        {
            return Math.Sqrt(x);
        }

        if (y == -0.5)
        {
            return 1 / Math.Sqrt(x);
        }

        (double yi, double yf) = Modf(Math.Abs(y));
        if (yf != 0 && x < 0)
        {
            return double.NaN;
        }

        if (yi >= 9.2233720368547758E18)
        {
            if (x == -1)
            {
                return 1;
            }

            return (Math.Abs(x) < 1) == (y > 0) ? 0 : double.PositiveInfinity;
        }

        double a1 = 1.0;
        long ae = 0;
        if (yf != 0)
        {
            if (yf > 0.5)
            {
                yf--;
                yi++;
            }

            a1 = Math.Exp(yf * Math.Log(x));
        }

        (double x1, int xe) = Frexp(x);
        long xeLong = xe;
        for (long i = (long)yi; i != 0; i >>= 1)
        {
            if (xeLong < -(1 << 12) || (1 << 12) < xeLong)
            {
                ae += xeLong;
                break;
            }

            if ((i & 1) == 1)
            {
                a1 *= x1;
                ae += xeLong;
            }

            x1 *= x1;
            xeLong <<= 1;
            if (x1 < .5)
            {
                x1 += x1;
                xeLong--;
            }
        }

        if (y < 0)
        {
            a1 = 1 / a1;
            ae = -ae;
        }

        return Ldexp(a1, ae);
    }

    private static bool IsOddInt(double x)
    {
        if (Math.Abs(x) >= 9007199254740992.0)
        {
            return false;
        }

        (double xi, double xf) = Modf(x);
        return xf == 0 && (((long)xi) & 1) == 1;
    }

    private static (double, int) Normalize(double x)
    {
        if (Math.Abs(x) < SmallestNormal)
        {
            return (x * (1L << 52), -52);
        }

        return (x, 0);
    }
}

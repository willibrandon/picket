using System.Numerics;

namespace Picket.Engine;

/// <summary>
/// An exact decimal digit string with a decimal point position, as Go's <c>strconv</c> uses to format floats.
/// </summary>
/// <remarks>
/// The digits hold the exact value of a binary floating-point number, so rounding matches Go's slow path
/// (<c>strconv/decimal.go</c>), which its fast paths reproduce.
/// </remarks>
internal sealed class GoDecimal
{
    private byte[] _digits;

    private GoDecimal(byte[] digits, int count, int point)
    {
        _digits = digits;
        Count = count;
        Point = point;
    }

    /// <summary>Gets the number of digits in use.</summary>
    internal int Count { get; private set; }

    /// <summary>Gets the decimal point position: the value is 0.d1d2... times 10 to this power.</summary>
    internal int Point { get; private set; }

    /// <summary>Gets the digits in use as ASCII bytes.</summary>
    internal ReadOnlySpan<byte> Digits => _digits.AsSpan(0, Count);

    /// <summary>
    /// Creates the exact decimal value of <c>mantissa * 2^exponent</c>.
    /// </summary>
    /// <param name="mantissa">The binary mantissa.</param>
    /// <param name="exponent">The binary exponent.</param>
    /// <returns>The decimal value with trailing zeros removed.</returns>
    internal static GoDecimal FromBinary(ulong mantissa, int exponent)
    {
        if (mantissa == 0)
        {
            return new GoDecimal([], 0, 0);
        }

        BigInteger value = mantissa;
        string text;
        int point;
        if (exponent >= 0)
        {
            text = (value << exponent).ToString(System.Globalization.CultureInfo.InvariantCulture);
            point = text.Length;
        }
        else
        {
            text = (value * BigInteger.Pow(5, -exponent)).ToString(System.Globalization.CultureInfo.InvariantCulture);
            point = text.Length + exponent;
        }

        int count = text.Length;
        while (count > 0 && text[count - 1] == '0')
        {
            count--;
        }

        byte[] digits = new byte[count];
        for (int index = 0; index < count; index++)
        {
            digits[index] = (byte)text[index];
        }

        return new GoDecimal(digits, count, point);
    }

    /// <summary>
    /// Reports whether rounding to <paramref name="count" /> digits rounds up, rounding exact halves to even.
    /// </summary>
    /// <param name="count">The number of digits to keep.</param>
    /// <returns><see langword="true" /> to round up.</returns>
    internal bool ShouldRoundUp(int count)
    {
        if (count < 0 || count >= Count)
        {
            return false;
        }

        if (_digits[count] == '5' && count + 1 == Count)
        {
            return count > 0 && (_digits[count - 1] - '0') % 2 != 0;
        }

        return _digits[count] >= '5';
    }

    /// <summary>Rounds to <paramref name="count" /> digits, halves to even.</summary>
    /// <param name="count">The number of digits to keep.</param>
    internal void Round(int count)
    {
        if (count < 0 || count >= Count)
        {
            return;
        }

        if (ShouldRoundUp(count))
        {
            RoundUp(count);
        }
        else
        {
            RoundDown(count);
        }
    }

    /// <summary>Truncates to <paramref name="count" /> digits.</summary>
    /// <param name="count">The number of digits to keep.</param>
    internal void RoundDown(int count)
    {
        if (count < 0 || count >= Count)
        {
            return;
        }

        Count = count;
        Trim();
    }

    /// <summary>Rounds up to <paramref name="count" /> digits.</summary>
    /// <param name="count">The number of digits to keep.</param>
    internal void RoundUp(int count)
    {
        if (count < 0 || count >= Count)
        {
            return;
        }

        for (int index = count - 1; index >= 0; index--)
        {
            if (_digits[index] < '9')
            {
                _digits[index]++;
                Count = index + 1;
                return;
            }
        }

        if (_digits.Length == 0)
        {
            _digits = new byte[1];
        }

        _digits[0] = (byte)'1';
        Count = 1;
        Point++;
    }

    private void Trim()
    {
        while (Count > 0 && _digits[Count - 1] == '0')
        {
            Count--;
        }

        if (Count == 0)
        {
            Point = 0;
        }
    }
}

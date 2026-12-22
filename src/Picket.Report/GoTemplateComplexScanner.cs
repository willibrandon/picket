using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Scans a complex literal the way fmt.Sscan does for a *complex128 operand.
/// </summary>
internal static class GoTemplateComplexScanner
{
    private const string ComplexError = "syntax error scanning complex number";

    /// <summary>
    /// Scans a complex number or returns Go's error text.
    /// </summary>
    public static bool TryScan(byte[] text, out System.Numerics.Complex value, out byte[] error)
    {
        value = default;
        error = [];
        int pos = 0;
        while (pos < text.Length && text[pos] is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n')
        {
            pos++;
        }

        if (pos >= text.Length)
        {
            error = "unexpected EOF"u8.ToArray();
            return false;
        }

        bool parens = Accept(text, ref pos, "(");
        byte[] real = FloatToken(text, ref pos);
        int signStart = pos;
        if (!Accept(text, ref pos, "+-"))
        {
            error = GitleaksText.GetBytes(ComplexError);
            return false;
        }

        byte[] sign = text.AsSpan(signStart, pos - signStart).ToArray();
        byte[] imag = [.. sign, .. FloatToken(text, ref pos)];
        if (!Accept(text, ref pos, "i") || (parens && !Accept(text, ref pos, ")")))
        {
            error = GitleaksText.GetBytes(ComplexError);
            return false;
        }

        if (!TryConvert(real, out double realValue, out error) || !TryConvert(imag, out double imagValue, out error))
        {
            return false;
        }

        value = new System.Numerics.Complex(realValue, imagValue);
        return true;
    }

    private static bool Accept(byte[] text, ref int pos, string valid)
    {
        if (pos < text.Length && text[pos] < 0x80 && valid.Contains((char)text[pos], StringComparison.Ordinal))
        {
            pos++;
            return true;
        }

        return false;
    }

    private static byte[] FloatToken(byte[] text, ref int pos)
    {
        int start = pos;
        if (Accept(text, ref pos, "nN") && Accept(text, ref pos, "aA") && Accept(text, ref pos, "nN"))
        {
            return text.AsSpan(start, pos - start).ToArray();
        }

        Accept(text, ref pos, "+-");
        if (Accept(text, ref pos, "iI") && Accept(text, ref pos, "nN") && Accept(text, ref pos, "fF"))
        {
            return text.AsSpan(start, pos - start).ToArray();
        }

        string digits = "0123456789_";
        string exponent = "eEpP";
        if (Accept(text, ref pos, "0") && Accept(text, ref pos, "xX"))
        {
            digits = "0123456789aAbBcCdDeEfF_";
            exponent = "pP";
        }

        while (Accept(text, ref pos, digits))
        {
        }

        if (Accept(text, ref pos, "."))
        {
            while (Accept(text, ref pos, digits))
            {
            }
        }

        if (Accept(text, ref pos, exponent))
        {
            Accept(text, ref pos, "+-");
            while (Accept(text, ref pos, "0123456789_"))
            {
            }
        }

        return text.AsSpan(start, pos - start).ToArray();
    }

    private static bool TryConvert(byte[] token, out double value, out byte[] error)
    {
        error = [];

        // fmt's convertFloat evaluates a decimal mantissa with a binary exponent (1.2p4) itself, but leaves a hex
        // float (0x1p4) to strconv.ParseFloat, and names the whole token in either error.
        int p = Array.IndexOf(token, (byte)'p');
        if (p >= 0 && token.AsSpan().IndexOfAny((byte)'x', (byte)'X') < 0)
        {
            if (!GoStrconv.TryParseFloat(token.AsSpan(0, p), 64, out double mantissa, out GoNumError? floatError))
            {
                value = 0;
                error = GitleaksText.GetBytes((floatError! with { Input = token }).Message);
                return false;
            }

            if (!GoStrconv.TryAtoi(token.AsSpan(p + 1), out long exponent, out GoNumError? intError))
            {
                value = 0;
                error = GitleaksText.GetBytes((intError! with { Input = token }).Message);
                return false;
            }

            value = GoMath.Ldexp(mantissa, exponent);
            return true;
        }

        if (!GoStrconv.TryParseFloat(token, 64, out value, out GoNumError? parseError))
        {
            error = GitleaksText.GetBytes(parseError!.Message);
            return false;
        }

        return true;
    }
}

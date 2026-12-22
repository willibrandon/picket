using System.Text;

namespace Picket.Engine;

/// <summary>
/// Finds bounded password assignments without constraining the password alphabet.
/// </summary>
/// <remarks>
/// Values are read where <see cref="NativePasswordLiteralDetector" /> reads them, so that the two rules report the same
/// secret for one assignment: a quoted value is the literal's content after any string prefix such as <c>@</c> or
/// <c>r</c>, an unquoted value in a configuration file ends where
/// <see cref="NativeCredentialSyntax.ReadUnquotedValueEnd" /> says, and in code a literal passed as the first argument
/// to the assigned call, as in <c>SecretStr("...")</c>, is the value. Other unquoted values in code run to whitespace,
/// a comma, a semicolon, or a closing bracket.
/// </remarks>
internal static class NativePasswordAssignmentDetector
{
    private const int MaxDelimiterDistance = 32;
    private const int MaxValueLength = 512;
    private const int MinValueLength = 12;
    private static readonly string[] s_tags = ["structured:assignment", "generated-password"];

    internal static List<NativeDetectorMatch> Find(
        ReadOnlySpan<byte> input,
        string fileName,
        Func<bool>? isCancellationRequested)
    {
        var matches = new List<NativeDetectorMatch>();
        bool unquotedValuesAreLiteral =
            NativeAssignmentSyntaxClassifier.Classify(fileName) == NativeAssignmentSyntax.Configuration;
        int offset = 0;
        while (offset < input.Length)
        {
            if (IsCancellationRequested(isCancellationRequested))
            {
                return matches;
            }

            if (!IsIdentifierStart(input[offset]))
            {
                offset++;
                continue;
            }

            int keyStart = offset;
            offset++;
            while (offset < input.Length && IsIdentifierCharacter(input[offset]))
            {
                offset++;
            }

            int keyEnd = offset;
            if (!IsPasswordKey(input[keyStart..keyEnd])
                || !TryReadValue(input, keyEnd, unquotedValuesAreLiteral, out int valueOffset, out int valueStart, out int valueEnd))
            {
                continue;
            }

            ReadOnlySpan<byte> value = input[valueStart..valueEnd];
            if (!IsCandidateValue(value)
                || !unquotedValuesAreLiteral && IsMemberAccessExpression(input, valueOffset, valueStart, value))
            {
                continue;
            }

            matches.Add(new NativeDetectorMatch(
                keyStart,
                valueEnd,
                valueStart,
                valueEnd,
                Encoding.UTF8.GetString(input[keyStart..valueEnd]),
                Encoding.UTF8.GetString(value),
                s_tags));
            offset = valueEnd;
        }

        return matches;
    }

    private static bool TryReadValue(
        ReadOnlySpan<byte> input,
        int offset,
        bool unquotedValuesAreLiteral,
        out int valueOffset,
        out int valueStart,
        out int valueEnd)
    {
        valueStart = 0;
        valueEnd = 0;
        int delimiterLimit = Math.Min(input.Length, offset + MaxDelimiterDistance);
        while (offset < delimiterLimit && IsDelimiterPadding(input[offset]))
        {
            offset++;
        }

        if (offset >= delimiterLimit || input[offset] is not ((byte)'=' or (byte)':'))
        {
            valueOffset = 0;
            return false;
        }

        offset++;
        while (offset < input.Length && IsHorizontalWhitespace(input[offset]))
        {
            offset++;
        }

        // The value is read as the strict password-literal detector reads it, so when both rules report one
        // assignment they report the same secret and the duplicate check keeps one finding.
        valueOffset = offset;
        if (NativeCredentialSyntax.TryFindOpeningQuote(input, offset, out int quoteOffset, out bool interpolated))
        {
            return TryReadQuotedValue(input, quoteOffset, interpolated, out valueStart, out valueEnd)
                && !NativeCredentialSyntax.CrossesEnclosingLiteral(input, valueOffset, valueStart, valueEnd);
        }

        if (unquotedValuesAreLiteral)
        {
            valueStart = offset;
            valueEnd = NativeCredentialSyntax.ReadUnquotedValueEnd(input, offset, MaxValueLength);
        }
        else if (TryReadCallArgument(input, offset, out bool isCall, out valueStart, out valueEnd) || isCall)
        {
            return isCall && valueEnd > valueStart;
        }
        else
        {
            valueStart = offset;
            valueEnd = offset;
            while (valueEnd < input.Length && valueEnd - valueStart <= MaxValueLength && !IsCodeValueTerminator(input[valueEnd]))
            {
                valueEnd++;
            }
        }

        return valueEnd > valueStart
            && valueEnd - valueStart <= MaxValueLength
            && !NativeCredentialSyntax.CrossesEnclosingLiteral(input, valueOffset, valueStart, valueEnd);
    }

    private static bool TryReadQuotedValue(
        ReadOnlySpan<byte> input,
        int quoteOffset,
        bool interpolated,
        out int valueStart,
        out int valueEnd)
    {
        byte quote = input[quoteOffset];
        valueStart = quoteOffset + 1;
        valueEnd = valueStart;
        int limit = Math.Min(input.Length, valueStart + MaxValueLength + 1);
        while (valueEnd < limit && (input[valueEnd] != quote || IsEscaped(input, valueEnd)))
        {
            valueEnd++;
        }

        // An interpolated string with a hole, such as $"{prefix}..." or f"{prefix}...", is a template.
        return valueEnd > valueStart
            && valueEnd - valueStart <= MaxValueLength
            && valueEnd < input.Length
            && input[valueEnd] == quote
            && !(interpolated && input[valueStart..valueEnd].IndexOf((byte)'{') >= 0);
    }

    private static bool TryReadCallArgument(
        ReadOnlySpan<byte> input,
        int offset,
        out bool isCall,
        out int valueStart,
        out int valueEnd)
    {
        // In code, a literal passed as the first argument to the assigned call, as in SecretStr("..."), is the value.
        // Member access, as in Crypto.Shift("..."), is left to the member-access check. Lookups such as getenv("...")
        // receive a name, and decode or decrypt helpers are left to the obfuscated-credential detector, so neither is
        // a value.
        isCall = false;
        valueStart = 0;
        valueEnd = 0;
        if (NativeCredentialSyntax.GetEnclosingQuote(input, offset) != 0)
        {
            return false;
        }

        int calleeOffset = NativeCredentialSyntax.SkipKeyword(input, offset, "new"u8);
        calleeOffset = NativeCredentialSyntax.SkipKeyword(input, calleeOffset, "await"u8);
        if (!NativeCredentialSyntax.TryReadCallee(input, calleeOffset, out int nameStart, out int nameEnd, out int argumentsStart)
            || nameStart != calleeOffset
            || !NativeCredentialSyntax.TryFindOpeningQuote(
                input,
                NativeCredentialSyntax.SkipHorizontalWhitespace(input, argumentsStart),
                out int quoteOffset,
                out bool interpolated))
        {
            return false;
        }

        isCall = true;
        ReadOnlySpan<byte> name = input[nameStart..nameEnd];
        if (NativeCredentialSyntax.IsDecodeHelperName(name)
            || NativeCredentialSyntax.IsLookupName(name)
            || !TryReadQuotedValue(input, quoteOffset, interpolated, out valueStart, out valueEnd))
        {
            valueStart = 0;
            valueEnd = 0;
            return false;
        }

        int next = NativeCredentialSyntax.SkipHorizontalWhitespace(input, valueEnd + 1);
        if (next >= input.Length || input[next] is not ((byte)',' or (byte)')'))
        {
            valueStart = 0;
            valueEnd = 0;
            return false;
        }

        return true;
    }

    private static bool IsMemberAccessExpression(
        ReadOnlySpan<byte> input,
        int valueOffset,
        int valueStart,
        ReadOnlySpan<byte> value)
    {
        // In program source an unquoted value outside a string literal is an expression, so a value that starts with a
        // member access, as in "destPassword = chkSameUID_PWD.Checked ? ...", is code. A value inside an enclosing
        // literal, as in "Server=db;Password=Xk9.mQ2pLm4zR7;", is literal text and stays a candidate.
        return valueStart == valueOffset
            && NativeCredentialSyntax.StartsWithMemberAccess(value)
            && NativeCredentialSyntax.GetEnclosingQuote(input, valueOffset) == 0;
    }

    private static bool IsCandidateValue(ReadOnlySpan<byte> value)
    {
        if (value.Length < MinValueLength || IsPlaceholder(value))
        {
            return false;
        }

        for (int i = 0; i < value.Length; i++)
        {
            if (value[i] is < 0x20 or 0x7f)
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPlaceholder(ReadOnlySpan<byte> value)
    {
        return value[0] is (byte)'$' or (byte)'%'
            || value.StartsWith("{{"u8) && value.EndsWith("}}"u8)
            || value.StartsWith("<"u8) && value.EndsWith(">"u8)
            || EqualsAsciiIgnoreCase(value, "changeme"u8)
            || EqualsAsciiIgnoreCase(value, "change_me"u8)
            || EqualsAsciiIgnoreCase(value, "example"u8)
            || EqualsAsciiIgnoreCase(value, "password"u8)
            || EqualsAsciiIgnoreCase(value, "placeholder"u8)
            || EqualsAsciiIgnoreCase(value, "redacted"u8);
    }

    private static bool IsPasswordKey(ReadOnlySpan<byte> key)
    {
        return EndsWithAsciiIgnoreCase(key, "password"u8)
            || EndsWithAsciiIgnoreCase(key, "passwd"u8);
    }

    private static bool EndsWithAsciiIgnoreCase(ReadOnlySpan<byte> value, ReadOnlySpan<byte> suffix)
    {
        return value.Length >= suffix.Length
            && EqualsAsciiIgnoreCase(value[^suffix.Length..], suffix);
    }

    private static bool EqualsAsciiIgnoreCase(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length)
        {
            return false;
        }

        for (int i = 0; i < left.Length; i++)
        {
            if (ToLowerAscii(left[i]) != right[i])
            {
                return false;
            }
        }

        return true;
    }

    private static byte ToLowerAscii(byte value)
    {
        return value is >= (byte)'A' and <= (byte)'Z'
            ? (byte)(value + ((byte)'a' - (byte)'A'))
            : value;
    }

    private static bool IsIdentifierStart(byte value)
    {
        return value is >= (byte)'A' and <= (byte)'Z'
            or >= (byte)'a' and <= (byte)'z'
            or (byte)'_';
    }

    private static bool IsIdentifierCharacter(byte value)
    {
        return IsIdentifierStart(value)
            || value is >= (byte)'0' and <= (byte)'9'
            or (byte)'-'
            or (byte)'.';
    }

    private static bool IsDelimiterPadding(byte value)
    {
        return value is (byte)' ' or (byte)'\t' or (byte)'\'' or (byte)'"' or (byte)'`';
    }

    private static bool IsHorizontalWhitespace(byte value)
    {
        return value is (byte)' ' or (byte)'\t';
    }

    private static bool IsCodeValueTerminator(byte value)
    {
        return value is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'
            or (byte)',' or (byte)';' or (byte)']' or (byte)'}';
    }

    private static bool IsEscaped(ReadOnlySpan<byte> input, int offset)
    {
        int slashCount = 0;
        for (int i = offset - 1; i >= 0 && input[i] == (byte)'\\'; i--)
        {
            slashCount++;
        }

        return (slashCount & 1) != 0;
    }

    private static bool IsCancellationRequested(Func<bool>? isCancellationRequested)
    {
        return isCancellationRequested is not null && isCancellationRequested();
    }
}

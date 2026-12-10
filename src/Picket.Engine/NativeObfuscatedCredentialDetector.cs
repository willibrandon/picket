using System.Text;

namespace Picket.Engine;

/// <summary>
/// Finds credential literals passed through decode, decrypt, or deobfuscation helpers.
/// </summary>
/// <remarks>
/// <para>
/// A credential-named key, such as <c>Password</c>, <c>ClientSecret</c>, <c>ApiKey</c>, or <c>PrivateKey</c>, assigned
/// from a call such as <c>Obfuscator.Decode("...")</c>, <c>Convert.FromBase64String("...")</c>, or
/// <c>Encoding.UTF8.GetString(Convert.FromBase64String("..."))</c> embeds its credential in source even though the
/// literal is encoded. The reported secret is the literal argument.
/// </para>
/// <para>
/// The invoked method name, not the receiver, must contain <c>decode</c>, <c>decrypt</c>, <c>deobfuscate</c>,
/// <c>unobfuscate</c>, <c>unprotect</c>, <c>unscramble</c>, <c>descramble</c>, <c>frombase64</c>, <c>atob</c>, or
/// <c>unhex</c>. Lookups such as <c>GetEnvironmentVariable("...")</c> are not helpers.
/// </para>
/// </remarks>
internal static class NativeObfuscatedCredentialDetector
{
    private const int MaxCallDepth = 4;
    private const int MaxCalleeLength = 128;
    private const int MaxGenericArgumentLength = 32;
    private const int MaxValueLength = 512;
    private const int MinValueLength = 4;
    private static readonly string[] s_tags = ["structured:assignment", "obfuscated-literal"];

    private static readonly byte[][] s_helperNames =
    [
        "decode"u8.ToArray(),
        "decrypt"u8.ToArray(),
        "deobfuscate"u8.ToArray(),
        "unobfuscate"u8.ToArray(),
        "unprotect"u8.ToArray(),
        "unscramble"u8.ToArray(),
        "descramble"u8.ToArray(),
        "frombase64"u8.ToArray(),
        "atob"u8.ToArray(),
        "unhex"u8.ToArray(),
    ];

    internal static List<NativeDetectorMatch> Find(
        ReadOnlySpan<byte> input,
        string fileName,
        Func<bool>? isCancellationRequested)
    {
        var matches = new List<NativeDetectorMatch>();
        NativeAssignmentSyntax syntax = NativeAssignmentSyntaxClassifier.Classify(fileName);
        int offset = 0;
        while (offset < input.Length)
        {
            byte current = input[offset];
            if (!NativeCredentialSyntax.IsKeyStart(current))
            {
                offset = NativeCredentialSyntax.IsAsciiDigit(current)
                    ? NativeCredentialSyntax.SkipIdentifierContinuation(input, offset)
                    : offset + 1;
                continue;
            }

            if (isCancellationRequested is not null && isCancellationRequested())
            {
                return matches;
            }

            int keyStart = offset;
            int keyEnd = NativeCredentialSyntax.ReadKeyEnd(input, offset);
            offset = keyEnd;
            if (keyEnd - keyStart > NativeCredentialSyntax.MaxKeyLength
                || NativeCredentialSyntax.IsExpansionParameter(input, keyStart)
                || !NativeCredentialSyntax.IsCredentialKey(input[keyStart..keyEnd])
                || !NativeCredentialSyntax.TryReadAssignmentOperator(input, keyEnd, syntax, out int valueOffset)
                || !TryReadHelperLiteral(input, valueOffset, out int valueStart, out int valueEnd))
            {
                continue;
            }

            matches.Add(new NativeDetectorMatch(
                keyStart,
                valueEnd,
                valueStart,
                valueEnd,
                Encoding.UTF8.GetString(input[keyStart..valueEnd]),
                Encoding.UTF8.GetString(input[valueStart..valueEnd]),
                s_tags));
            offset = valueEnd;
        }

        return matches;
    }

    private static bool TryReadHelperLiteral(
        ReadOnlySpan<byte> input,
        int offset,
        out int valueStart,
        out int valueEnd)
    {
        valueStart = 0;
        valueEnd = 0;
        bool helper = false;
        for (int depth = 0; depth < MaxCallDepth; depth++)
        {
            offset = SkipKeyword(input, offset, "new"u8);
            offset = SkipKeyword(input, offset, "await"u8);
            if (!TryReadCallee(input, offset, out int argumentsStart, out bool helperCall))
            {
                return false;
            }

            helper |= helperCall;
            offset = NativeCredentialSyntax.SkipHorizontalWhitespace(input, argumentsStart);
            if (NativeCredentialSyntax.TryReadQuotedLiteral(
                input,
                offset,
                MaxValueLength,
                out valueStart,
                out valueEnd,
                out bool interpolated))
            {
                int after = NativeCredentialSyntax.SkipHorizontalWhitespace(input, valueEnd + 1);
                return helper
                    && after < input.Length
                    && input[after] is (byte)',' or (byte)')'
                    && NativeCredentialValueFilter.IsCandidate(
                        input[valueStart..valueEnd],
                        MinValueLength,
                        interpolated,
                        unquoted: false);
            }
        }

        return false;
    }

    private static bool TryReadCallee(
        ReadOnlySpan<byte> input,
        int offset,
        out int argumentsStart,
        out bool helper)
    {
        argumentsStart = 0;
        helper = false;
        int limit = Math.Min(input.Length, offset + MaxCalleeLength);
        while (offset < limit && NativeCredentialSyntax.IsKeyStart(input[offset]))
        {
            int nameStart = offset;
            while (offset < limit
                && (NativeCredentialSyntax.IsKeyStart(input[offset]) || NativeCredentialSyntax.IsAsciiDigit(input[offset])))
            {
                offset++;
            }

            int nameEnd = offset;
            if (offset < limit && input[offset] == (byte)'<')
            {
                int genericEnd = input.Slice(offset, Math.Min(MaxGenericArgumentLength, limit - offset)).IndexOf((byte)'>');
                if (genericEnd < 0)
                {
                    return false;
                }

                offset += genericEnd + 1;
            }

            if (offset >= limit)
            {
                return false;
            }

            if (input[offset] == (byte)'(')
            {
                // Empty calls inside a member chain, such as Base64.getDecoder().decode(...).
                if (offset + 2 < input.Length && input[offset + 1] == (byte)')' && input[offset + 2] == (byte)'.')
                {
                    offset += 3;
                    continue;
                }

                argumentsStart = offset + 1;
                helper = IsHelperName(input[nameStart..nameEnd]);
                return true;
            }

            if (input[offset] == (byte)'.')
            {
                offset++;
            }
            else if (input[offset] == (byte)':' && offset + 1 < input.Length && input[offset + 1] == (byte)':')
            {
                offset += 2;
            }
            else
            {
                return false;
            }
        }

        return false;
    }

    private static int SkipKeyword(ReadOnlySpan<byte> input, int offset, ReadOnlySpan<byte> keyword)
    {
        int end = offset + keyword.Length;
        return end < input.Length
            && input.Slice(offset, keyword.Length).SequenceEqual(keyword)
            && input[end] is (byte)' ' or (byte)'\t'
                ? NativeCredentialSyntax.SkipHorizontalWhitespace(input, end)
                : offset;
    }

    private static bool IsHelperName(ReadOnlySpan<byte> name)
    {
        foreach (byte[] helperName in s_helperNames)
        {
            for (int i = 0; i <= name.Length - helperName.Length; i++)
            {
                if (NativeCredentialSyntax.EqualsAsciiIgnoreCase(name.Slice(i, helperName.Length), helperName))
                {
                    return true;
                }
            }
        }

        return false;
    }
}

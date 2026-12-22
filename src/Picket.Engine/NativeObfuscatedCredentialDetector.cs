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
/// <c>unhex</c>. The literal must be the first argument to that helper, directly or through string and byte
/// conversions such as <c>Encoding.UTF8.GetBytes("...")</c>. Lookups such as <c>GetEnvironmentVariable("...")</c> are
/// not helpers, and a lookup nested inside a helper, such as <c>Decrypt(LoadSetting("..."))</c>, is not reported.
/// </para>
/// </remarks>
internal static class NativeObfuscatedCredentialDetector
{
    private const int MaxCallDepth = 4;
    private const int MaxValueLength = 512;
    private const int MinValueLength = 4;
    private static readonly string[] s_tags = ["structured:assignment", "obfuscated-literal"];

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
            offset = NativeCredentialSyntax.SkipKeyword(input, offset, "new"u8);
            offset = NativeCredentialSyntax.SkipKeyword(input, offset, "await"u8);
            if (!NativeCredentialSyntax.TryReadCallee(input, offset, out int nameStart, out int nameEnd, out int argumentsStart))
            {
                return false;
            }

            // The literal must reach a helper directly or through string and byte conversions. Any other call between
            // them, such as Decrypt(LoadSetting("...")), receives a name rather than the encoded credential.
            ReadOnlySpan<byte> name = input[nameStart..nameEnd];
            if (NativeCredentialSyntax.IsDecodeHelperName(name))
            {
                helper = true;
            }
            else if (!NativeCredentialSyntax.IsConversionName(name))
            {
                helper = false;
            }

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
}

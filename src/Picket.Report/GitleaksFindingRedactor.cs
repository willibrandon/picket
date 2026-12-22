using Picket.Engine;
using System.Text;

namespace Picket.Report;

/// <summary>
/// Applies Gitleaks-compatible finding redaction before reports are written.
/// </summary>
public static class GitleaksFindingRedactor
{
    private const string RedactedValue = "REDACTED";

    /// <summary>
    /// Redacts secrets in each finding using the supplied percentage.
    /// </summary>
    /// <param name="findings">The findings to redact.</param>
    /// <param name="redactionPercent">The redaction percentage from 0 through 100.</param>
    /// <returns>The redacted findings.</returns>
    public static List<Finding> Redact(IReadOnlyList<Finding> findings, int redactionPercent)
    {
        return Redact(findings, redactionPercent, requirePartialMask: false);
    }

    /// <summary>
    /// Redacts secrets in each finding using the supplied percentage.
    /// </summary>
    /// <param name="findings">The findings to redact.</param>
    /// <param name="redactionPercent">The redaction percentage from 0 through 100.</param>
    /// <param name="requirePartialMask">A value indicating whether a non-zero redaction percentage must mask at least one character.</param>
    /// <returns>The redacted findings.</returns>
    public static List<Finding> Redact(IReadOnlyList<Finding> findings, int redactionPercent, bool requirePartialMask)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ValidateRedactionPercent(redactionPercent);

        var redacted = new List<Finding>(findings.Count);
        foreach (Finding finding in findings)
        {
            redacted.Add(Redact(finding, redactionPercent, requirePartialMask));
        }

        return redacted;
    }

    /// <summary>
    /// Redacts a finding secret using the supplied percentage.
    /// </summary>
    /// <param name="finding">The finding to redact.</param>
    /// <param name="redactionPercent">The redaction percentage from 0 through 100.</param>
    /// <returns>The redacted finding.</returns>
    public static Finding Redact(Finding finding, int redactionPercent)
    {
        return Redact(finding, redactionPercent, requirePartialMask: false);
    }

    /// <summary>
    /// Redacts a finding secret using the supplied percentage.
    /// </summary>
    /// <param name="finding">The finding to redact.</param>
    /// <param name="redactionPercent">The redaction percentage from 0 through 100.</param>
    /// <param name="requirePartialMask">A value indicating whether a non-zero redaction percentage must mask at least one character.</param>
    /// <returns>The redacted finding.</returns>
    public static Finding Redact(Finding finding, int redactionPercent, bool requirePartialMask)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ValidateRedactionPercent(redactionPercent);

        if (redactionPercent == 0)
        {
            return finding;
        }

        if (finding.Secret.Length == 0)
        {
            if (requirePartialMask)
            {
                return RedactMissingEvidence(finding);
            }
        }

        string secret = MaskSecret(finding.Secret, redactionPercent, requirePartialMask);
        string match = RedactMatch(finding, secret, requirePartialMask);
        string line = RedactLine(finding, secret);
        string secretSha256 = requirePartialMask
            ? PicketFindingMetadata.CreateSha256(secret)
            : finding.SecretSha256.Length == 0 ? PicketFindingMetadata.CreateSha256(finding.Secret) : finding.SecretSha256;
        string matchSha256 = requirePartialMask
            ? PicketFindingMetadata.CreateSha256(match)
            : finding.MatchSha256.Length == 0 ? PicketFindingMetadata.CreateSha256(finding.Match) : finding.MatchSha256;
        string nativeFingerprint = requirePartialMask
            ? StableFindingFingerprint.Create(finding)
            : finding.NativeFingerprint;
        Finding redacted = new(
            finding.RuleID,
            finding.Description,
            finding.StartLine,
            finding.EndLine,
            finding.StartColumn,
            finding.EndColumn,
            match,
            secret,
            finding.File,
            finding.SymlinkFile,
            finding.Commit,
            finding.Entropy,
            finding.Author,
            finding.Email,
            finding.Date,
            finding.Message,
            finding.Tags,
            finding.Fingerprint,
            line,
            finding.Link,
            secretSha256,
            matchSha256,
            finding.ValidationState,
            finding.BlobSha256,
            finding.DecodePath,
            randomness: null,
            positionKind: finding.PositionKind,
            requiredFindings: finding.RequiredFindings,
            provenanceType: finding.ProvenanceType);
        return redacted.WithNativeFingerprint(nativeFingerprint);
    }

    private static Finding RedactMissingEvidence(Finding finding)
    {
        string redactedSha256 = PicketFindingMetadata.CreateSha256(RedactedValue);
        string nativeFingerprint = StableFindingFingerprint.Create(finding);
        Finding redacted = new(
            finding.RuleID,
            finding.Description,
            finding.StartLine,
            finding.EndLine,
            finding.StartColumn,
            finding.EndColumn,
            RedactedValue,
            RedactedValue,
            finding.File,
            finding.SymlinkFile,
            finding.Commit,
            finding.Entropy,
            finding.Author,
            finding.Email,
            finding.Date,
            finding.Message,
            finding.Tags,
            finding.Fingerprint,
            RedactedValue,
            finding.Link,
            redactedSha256,
            redactedSha256,
            finding.ValidationState,
            finding.BlobSha256,
            finding.DecodePath,
            randomness: null,
            positionKind: finding.PositionKind,
            requiredFindings: finding.RequiredFindings,
            provenanceType: finding.ProvenanceType);
        return redacted.WithNativeFingerprint(nativeFingerprint);
    }

    private static string RedactLine(Finding finding, string redactedSecret)
    {
        if (finding.Secret.Length == 0)
        {
            return InterleaveReplacement(finding.Line, redactedSecret);
        }

        if (finding.DecodePath.Count != 0)
        {
            return redactedSecret;
        }

        string redactedLine = finding.Line.Replace(finding.Secret, redactedSecret, StringComparison.Ordinal);
        return redactedLine.Equals(finding.Line, StringComparison.Ordinal)
            ? redactedSecret
            : redactedLine;
    }

    private static string RedactMatch(Finding finding, string redactedSecret, bool requirePartialMask)
    {
        if (finding.Secret.Length == 0)
        {
            return InterleaveReplacement(finding.Match, redactedSecret);
        }

        string redactedMatch = finding.Match.Replace(finding.Secret, redactedSecret, StringComparison.Ordinal);
        return requirePartialMask && redactedMatch.Equals(finding.Match, StringComparison.Ordinal)
            ? redactedSecret
            : redactedMatch;
    }

    /// <summary>
    /// Redacts one secret value as Gitleaks redacts a finding's secret.
    /// </summary>
    /// <param name="secret">The secret value.</param>
    /// <param name="redactionPercent">The percentage of the secret to hide, from 1 to 100.</param>
    /// <returns><c>REDACTED</c> at 100 percent; otherwise the leading part of the secret followed by <c>...</c>.</returns>
    public static string RedactSecret(string secret, int redactionPercent)
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentOutOfRangeException.ThrowIfLessThan(redactionPercent, 1);
        return MaskSecret(secret, Math.Min(redactionPercent, 100), requirePartialMask: false);
    }

    private static string MaskSecret(string secret, int redactionPercent, bool requirePartialMask)
    {
        if (redactionPercent >= 100)
        {
            return RedactedValue;
        }

        if (!requirePartialMask)
        {
            // Gitleaks keeps an empty secret empty and otherwise cuts the secret's bytes, so a cut through a multibyte
            // character leaves bytes that are not valid UTF-8 (report/finding.go maskSecret).
            if (secret.Length == 0)
            {
                return secret;
            }

            byte[] secretBytes = GitleaksText.GetBytes(secret);
            double visibleByteLengthValue = Math.Round((double)secretBytes.Length * (100 - redactionPercent) / 100.0, MidpointRounding.ToEven);
            int visibleByteLength = (int)Math.Clamp(visibleByteLengthValue, 0, secretBytes.Length);
            return string.Concat(GitleaksText.Decode(secretBytes.AsSpan(0, visibleByteLength)), "...");
        }

        double visibleLengthValue = Math.Round((double)secret.Length * (100 - redactionPercent) / 100.0, MidpointRounding.ToEven);
        int visibleLength = (int)Math.Clamp(visibleLengthValue, 0, secret.Length);
        if (requirePartialMask && redactionPercent > 0 && visibleLength >= secret.Length)
        {
            visibleLength = secret.Length - 1;
        }

        return string.Concat(secret.AsSpan(0, visibleLength), "...");
    }

    private static string InterleaveReplacement(string value, string replacement)
    {
        // Go's strings.ReplaceAll with an empty pattern inserts the replacement before each character and at the end,
        // treating each byte that is not valid UTF-8 as a character.
        var builder = new StringBuilder(value.Length + ((value.Length + 1) * replacement.Length));
        builder.Append(replacement);
        int index = 0;
        while (index < value.Length)
        {
            int consumed = 1;
            if (!GitleaksText.TryGetEscapedByte(value[index], out _))
            {
                Rune.DecodeFromUtf16(value.AsSpan(index), out _, out consumed);
            }

            builder.Append(value, index, consumed);
            builder.Append(replacement);
            index += consumed;
        }

        return builder.ToString();
    }

    private static void ValidateRedactionPercent(int redactionPercent)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(redactionPercent);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(redactionPercent, 100);
    }
}

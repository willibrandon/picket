using Picket.Engine;
using System.Security.Cryptography;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Represents a Gitleaks-compatible baseline report used to suppress existing findings.
/// </summary>
/// <param name="findings">Findings loaded from an existing Gitleaks JSON report.</param>
/// <param name="comparisonMode">The comparison behavior.</param>
public sealed class GitleaksBaseline(
    IReadOnlyList<Finding> findings,
    GitleaksBaselineComparisonMode comparisonMode = GitleaksBaselineComparisonMode.Exact)
{
    private const string LegacyOpenAiApiKeyDescription = "Detected an OpenAI API key.";
    private const string LegacyOpenAiApiKeyRuleId = "picket-openai-api-key";
    private const string LowerHex = "0123456789abcdef";

    private readonly IReadOnlyList<Finding> _findings = findings ?? throw new ArgumentNullException(nameof(findings));

    private readonly GitleaksBaselineComparisonMode _comparisonMode = ValidateComparisonMode(comparisonMode);

    /// <summary>
    /// Gets an empty baseline.
    /// </summary>
    public static GitleaksBaseline Empty { get; } = new([]);

    /// <summary>
    /// Gets the number of findings in the baseline.
    /// </summary>
    public int Count => _findings.Count;

    /// <summary>
    /// Loads a Gitleaks JSON report from disk as a baseline.
    /// </summary>
    /// <param name="path">The report path.</param>
    /// <returns>The loaded baseline.</returns>
    public static GitleaksBaseline Load(string path)
    {
        return Load(path, GitleaksBaselineComparisonMode.Exact);
    }

    /// <summary>
    /// Loads a Gitleaks JSON report from disk as a baseline.
    /// </summary>
    /// <param name="path">The report path.</param>
    /// <param name="comparisonMode">The comparison behavior.</param>
    /// <returns>The loaded baseline.</returns>
    /// <remarks>
    /// The report is read as Gitleaks 8.30.1 reads a baseline, with Go's <c>json.Unmarshal</c> into
    /// <c>[]report.Finding</c>: field names match exactly or else with Unicode case folding, a later duplicate key
    /// replaces an earlier one, bytes that are not valid UTF-8 become U+FFFD, <c>null</c> entries are empty findings,
    /// and a value that does not fit its Go field, such as an entropy outside <c>float32</c> or a
    /// <c>Fragment.Bytes</c> value that is not base64, rejects the report.
    /// </remarks>
    public static GitleaksBaseline Load(string path, GitleaksBaselineComparisonMode comparisonMode)
    {
        return Load(path, comparisonMode, allowByteOrderMark: false);
    }

    /// <summary>
    /// Loads a Gitleaks JSON report from disk as a baseline.
    /// </summary>
    /// <param name="path">The report path.</param>
    /// <param name="comparisonMode">The comparison behavior.</param>
    /// <param name="allowByteOrderMark">
    /// A value indicating whether a leading UTF-8 byte order mark is skipped. Gitleaks rejects one; native commands
    /// skip it.
    /// </param>
    /// <returns>The loaded baseline.</returns>
    internal static GitleaksBaseline Load(string path, GitleaksBaselineComparisonMode comparisonMode, bool allowByteOrderMark)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ValidateComparisonMode(comparisonMode);

        byte[] data;
        try
        {
            data = File.ReadAllBytes(path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new IOException($"could not open {path}", exception);
        }

        ReadOnlySpan<byte> document = data;
        if (allowByteOrderMark && document.StartsWith("\uFEFF"u8))
        {
            document = document[3..];
        }

        return new GitleaksBaseline(ReadFindings(document, path), comparisonMode);
    }

    /// <summary>
    /// Returns findings not already present in this baseline.
    /// </summary>
    /// <param name="findings">Findings to filter.</param>
    /// <param name="redactionPercent">The active redaction percentage.</param>
    /// <returns>The findings that are new relative to the baseline.</returns>
    public IReadOnlyList<Finding> Filter(IReadOnlyList<Finding> findings, int redactionPercent = 0)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ValidateRedactionPercent(redactionPercent);

        if (_findings.Count == 0 || findings.Count == 0)
        {
            return findings;
        }

        var filtered = new List<Finding>(findings.Count);
        foreach (Finding finding in findings)
        {
            if (IsNew(finding, redactionPercent))
            {
                filtered.Add(finding);
            }
        }

        return filtered;
    }

    /// <summary>
    /// Returns a value indicating whether a finding is new relative to this baseline.
    /// </summary>
    /// <param name="finding">The finding to test.</param>
    /// <param name="redactionPercent">The active redaction percentage.</param>
    /// <returns><see langword="true" /> when the finding is not present in the baseline.</returns>
    public bool IsNew(Finding finding, int redactionPercent = 0)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ValidateRedactionPercent(redactionPercent);

        foreach (Finding baselineFinding in _findings)
        {
            if (Matches(finding, baselineFinding, redactionPercent, _comparisonMode))
            {
                return false;
            }
        }

        return true;
    }

    private static List<Finding> ReadFindings(ReadOnlySpan<byte> document, string path)
    {
        // detect/baseline.go LoadBaseline: json.Unmarshal(bytes, &previousFindings) into []report.Finding.
        if (!GoJsonFindingDecoder.TryUnmarshalFindings(document, out List<GoJsonFinding>? decoded, out _))
        {
            throw new InvalidDataException($"the format of the file {path} is not supported");
        }

        if (decoded is null)
        {
            return [];
        }

        var findings = new List<Finding>(decoded.Count);
        foreach (GoJsonFinding finding in decoded)
        {
            findings.Add(new Finding(
                finding.RuleId,
                finding.Description,
                ToPosition(finding.StartLine),
                ToPosition(finding.EndLine),
                ToPosition(finding.StartColumn),
                ToPosition(finding.EndColumn),
                finding.Match,
                finding.Secret,
                finding.File,
                finding.SymlinkFile,
                finding.Commit,
                finding.Entropy,
                finding.Author,
                finding.Email,
                finding.Date,
                finding.Message,
                finding.Tags is null ? [] : [.. finding.Tags],
                finding.Fingerprint,
                link: finding.Link));
        }

        return findings;
    }

    private static int ToPosition(long value)
    {
        // Go's int is 64-bit. A position outside the 32-bit range cannot equal a scanned finding's position, so it
        // becomes int.MinValue, which no scanned finding has.
        return value is >= int.MinValue and <= int.MaxValue ? (int)value : int.MinValue;
    }

    private static bool Matches(
        Finding finding,
        Finding baselineFinding,
        int redactionPercent,
        GitleaksBaselineComparisonMode comparisonMode)
    {
        bool portableEvidenceMatches = comparisonMode == GitleaksBaselineComparisonMode.PortableLineEndings
            && HasMatchingPortableEvidence(finding, baselineFinding);

        return HasMatchingRuleIdentity(finding, baselineFinding)
            && finding.StartLine == baselineFinding.StartLine
            && finding.EndLine == baselineFinding.EndLine
            && finding.StartColumn == baselineFinding.StartColumn
            && finding.EndColumn == baselineFinding.EndColumn
            && (redactionPercent > 0 || HasMatchingEvidence(finding, baselineFinding) || portableEvidenceMatches)
            && finding.File == baselineFinding.File
            && finding.Commit == baselineFinding.Commit
            && finding.Author == baselineFinding.Author
            && finding.Email == baselineFinding.Email
            && finding.Date == baselineFinding.Date
            && finding.Message == baselineFinding.Message
            && (finding.Entropy == baselineFinding.Entropy || portableEvidenceMatches);
    }

    private static bool HasMatchingRuleIdentity(Finding finding, Finding baselineFinding)
    {
        if (finding.RuleID == baselineFinding.RuleID)
        {
            return finding.Description == baselineFinding.Description;
        }

        if (baselineFinding.RuleID != LegacyOpenAiApiKeyRuleId
            || baselineFinding.Description != LegacyOpenAiApiKeyDescription)
        {
            return false;
        }

        return (finding.RuleID, finding.Description) is
            ("picket-openai-admin-api-key", "Detected an OpenAI organization admin API key.")
            or ("picket-openai-legacy-api-key", "Detected a legacy OpenAI API key.")
            or ("picket-openai-project-api-key", "Detected an OpenAI project API key.")
            or ("picket-openai-service-account-api-key", "Detected an OpenAI project service-account API key.");
    }

    private static bool HasMatchingEvidence(Finding finding, Finding baselineFinding)
    {
        if (finding.Match == baselineFinding.Match && finding.Secret == baselineFinding.Secret)
        {
            return true;
        }

        return finding.Match.Length == 0
            && finding.Secret.Length == 0
            && finding.MatchSha256.Length != 0
            && finding.SecretSha256.Length != 0
            && finding.MatchSha256 == CreateSha256(baselineFinding.Match)
            && finding.SecretSha256 == CreateSha256(baselineFinding.Secret);
    }

    private static bool HasMatchingPortableEvidence(Finding finding, Finding baselineFinding)
    {
        if (finding.Match.Length != 0 || finding.Secret.Length != 0)
        {
            return NormalizeLineEndings(finding.Match) == NormalizeLineEndings(baselineFinding.Match)
                && NormalizeLineEndings(finding.Secret) == NormalizeLineEndings(baselineFinding.Secret);
        }

        if (finding.MatchSha256.Length == 0 || finding.SecretSha256.Length == 0)
        {
            return false;
        }

        return HasMatchingPortableHash(finding.MatchSha256, baselineFinding.Match)
            && HasMatchingPortableHash(finding.SecretSha256, baselineFinding.Secret);
    }

    private static bool HasMatchingPortableHash(string hash, string baselineValue)
    {
        string normalized = NormalizeLineEndings(baselineValue);
        if (hash == CreateSha256(normalized))
        {
            return true;
        }

        return normalized.Contains('\n')
            && hash == CreateSha256(normalized.Replace("\n", "\r\n", StringComparison.Ordinal));
    }

    private static string NormalizeLineEndings(string value)
    {
        return value.Contains('\r')
            ? value.ReplaceLineEndings("\n")
            : value;
    }

    private static string CreateSha256(string value)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return string.Create(hash.Length * 2, hash, static (chars, bytes) =>
        {
            for (int i = 0; i < bytes.Length; i++)
            {
                byte value = bytes[i];
                chars[i * 2] = LowerHex[value >> 4];
                chars[(i * 2) + 1] = LowerHex[value & 0x0F];
            }
        });
    }

    private static void ValidateRedactionPercent(int redactionPercent)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(redactionPercent);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(redactionPercent, 100);
    }

    private static GitleaksBaselineComparisonMode ValidateComparisonMode(GitleaksBaselineComparisonMode comparisonMode)
    {
        if (comparisonMode is not GitleaksBaselineComparisonMode.Exact
            and not GitleaksBaselineComparisonMode.PortableLineEndings)
        {
            throw new ArgumentOutOfRangeException(nameof(comparisonMode));
        }

        return comparisonMode;
    }
}

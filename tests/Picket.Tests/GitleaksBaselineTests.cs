using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using System.Security.Cryptography;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GitleaksBaseline" />.
/// </summary>
[TestClass]
public sealed class GitleaksBaselineTests
{
    private const string LowerHex = "0123456789abcdef";

    /// <summary>
    /// Verifies that baseline suppression ignores fingerprints and tags like Gitleaks.
    /// </summary>
    [TestMethod]
    public void FilterSuppressesFindingWithoutComparingFingerprintOrTags()
    {
        Finding finding = CreateFinding(fingerprint: "new-fingerprint", tags: ["new"]);
        Finding baselineFinding = CreateFinding(fingerprint: "old-fingerprint", tags: ["old"]);
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that a baseline written before the OpenAI rule split suppresses each migrated family.
    /// </summary>
    /// <param name="ruleId">The privilege-specific OpenAI rule identifier.</param>
    /// <param name="description">The privilege-specific OpenAI rule description.</param>
    [TestMethod]
    [DataRow("picket-openai-admin-api-key", "Detected an OpenAI organization admin API key.")]
    [DataRow("picket-openai-legacy-api-key", "Detected a legacy OpenAI API key.")]
    [DataRow("picket-openai-project-api-key", "Detected an OpenAI project API key.")]
    [DataRow("picket-openai-service-account-api-key", "Detected an OpenAI project service-account API key.")]
    public void FilterSuppressesMigratedOpenAiApiKeyFamily(string ruleId, string description)
    {
        Finding finding = CreateFinding(ruleId: ruleId, description: description);
        Finding baselineFinding = CreateFinding(
            ruleId: "picket-openai-api-key",
            description: "Detected an OpenAI API key.");
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that privilege-specific OpenAI rule identities do not suppress one another.
    /// </summary>
    [TestMethod]
    public void FilterKeepsDifferentOpenAiApiKeyFamilies()
    {
        Finding finding = CreateFinding(
            ruleId: "picket-openai-admin-api-key",
            description: "Detected an OpenAI organization admin API key.");
        Finding baselineFinding = CreateFinding(
            ruleId: "picket-openai-project-api-key",
            description: "Detected an OpenAI project API key.");
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.HasCount(1, filtered);
    }

    /// <summary>
    /// Verifies that unredacted baseline suppression compares the match and secret fields.
    /// </summary>
    [TestMethod]
    public void FilterKeepsFindingWhenSecretDiffersWithoutRedaction()
    {
        Finding finding = CreateFinding(match: "token=new", secret: "new");
        Finding baselineFinding = CreateFinding(match: "token=old", secret: "old");
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.HasCount(1, filtered);
    }

    /// <summary>
    /// Verifies that redacted baseline suppression does not compare match or secret values.
    /// </summary>
    [TestMethod]
    public void FilterSuppressesRedactedFindingWithoutComparingSecret()
    {
        Finding finding = CreateFinding(match: "REDACTED", secret: "REDACTED");
        Finding baselineFinding = CreateFinding(match: "token=old", secret: "old");
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding], redactionPercent: 100);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that hash-only cached findings can still be suppressed by raw baselines.
    /// </summary>
    [TestMethod]
    public void FilterSuppressesHashOnlyFindingWithMatchingEvidenceHashes()
    {
        Finding baselineFinding = CreateFinding(match: "token=secret", secret: "secret");
        Finding finding = CreateFinding(
            match: string.Empty,
            secret: string.Empty,
            secretSha256: CreateSha256("secret"),
            matchSha256: CreateSha256("token=secret"));
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that exact comparison keeps a finding whose evidence differs by line endings.
    /// </summary>
    [TestMethod]
    public void ExactComparisonKeepsFindingWithDifferentLineEndings()
    {
        Finding finding = CreateFinding(match: "token=secret\nnext", secret: "secret\nnext");
        Finding baselineFinding = CreateFinding(match: "token=secret\r\nnext", secret: "secret\r\nnext");
        var baseline = new GitleaksBaseline([baselineFinding]);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.HasCount(1, filtered);
    }

    /// <summary>
    /// Verifies that portable comparison suppresses a finding whose evidence differs only by line endings.
    /// </summary>
    [TestMethod]
    public void PortableComparisonSuppressesFindingWithDifferentLineEndings()
    {
        Finding finding = CreateFinding(match: "token=secret\nnext", secret: "secret\nnext", entropy: 3.1);
        Finding baselineFinding = CreateFinding(match: "token=secret\r\nnext", secret: "secret\r\nnext", entropy: 3.2);
        var baseline = new GitleaksBaseline(
            [baselineFinding],
            GitleaksBaselineComparisonMode.PortableLineEndings);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that portable comparison does not suppress evidence with non-newline changes.
    /// </summary>
    [TestMethod]
    public void PortableComparisonKeepsFindingWithDifferentEvidence()
    {
        Finding finding = CreateFinding(match: "token=new\nnext", secret: "new\nnext");
        Finding baselineFinding = CreateFinding(match: "token=old\r\nnext", secret: "old\r\nnext");
        var baseline = new GitleaksBaseline(
            [baselineFinding],
            GitleaksBaselineComparisonMode.PortableLineEndings);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.HasCount(1, filtered);
    }

    /// <summary>
    /// Verifies that portable comparison handles hash-only findings produced from LF evidence.
    /// </summary>
    [TestMethod]
    public void PortableComparisonSuppressesHashOnlyFindingAcrossLineEndings()
    {
        Finding baselineFinding = CreateFinding(match: "token=secret\r\nnext", secret: "secret\r\nnext", entropy: 3.2);
        Finding finding = CreateFinding(
            match: string.Empty,
            secret: string.Empty,
            secretSha256: CreateSha256("secret\nnext"),
            matchSha256: CreateSha256("token=secret\nnext"),
            entropy: 3.1);
        var baseline = new GitleaksBaseline(
            [baselineFinding],
            GitleaksBaselineComparisonMode.PortableLineEndings);

        IReadOnlyList<Finding> filtered = baseline.Filter([finding]);

        Assert.IsEmpty(filtered);
    }

    /// <summary>
    /// Verifies that a Gitleaks-shaped JSON report can be loaded as a baseline.
    /// </summary>
    [TestMethod]
    public void LoadReadsJsonReport()
    {
        string path = Path.Combine(Path.GetTempPath(), "picket-tests", Guid.NewGuid().ToString("N"), "baseline.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        try
        {
            Finding finding = CreateFinding();
            File.WriteAllText(path, GitleaksJsonReportWriter.Write([finding]));

            GitleaksBaseline baseline = GitleaksBaseline.Load(path);

            Assert.AreEqual(1, baseline.Count);
            Assert.IsFalse(baseline.IsNew(finding));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    /// <summary>
    /// Verifies that baseline entropy round-trips through Gitleaks float precision.
    /// </summary>
    [TestMethod]
    public void LoadRoundsEntropyThroughGitleaksFloatPrecision()
    {
        string path = Path.Combine(Path.GetTempPath(), "picket-tests", Guid.NewGuid().ToString("N"), "baseline.json");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        try
        {
            Finding finding = CreateFinding(match: "token-12345", secret: "token-12345", entropy: 3.4594316482543945);
            File.WriteAllText(path, GitleaksJsonReportWriter.Write([finding]));

            GitleaksBaseline baseline = GitleaksBaseline.Load(path);

            Assert.IsFalse(baseline.IsNew(finding));
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    /// <summary>
    /// Verifies baseline field names are matched case-insensitively like Go JSON fields.
    /// </summary>
    [TestMethod]
    public void LoadMatchesJsonFieldsCaseInsensitively()
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(
            path,
            """
            [{"ruleid":"rule","description":"description","startline":1,"endline":1,"startcolumn":2,"endcolumn":13,"match":"token=secret","secret":"secret","file":"secrets.txt","commit":"commit","entropy":3.25,"author":"author","email":"author@example.com","date":"2026-07-05T00:00:00Z","message":"message"}]
            """);

        GitleaksBaseline baseline = GitleaksBaseline.Load(path);

        Assert.AreEqual(1, baseline.Count);
        Assert.IsFalse(baseline.IsNew(CreateFinding()));
    }

    /// <summary>
    /// Verifies a JSON null baseline is treated as an empty finding list.
    /// </summary>
    [TestMethod]
    public void LoadTreatsNullJsonAsEmptyBaseline()
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(path, "null");

        GitleaksBaseline baseline = GitleaksBaseline.Load(path);

        Assert.AreEqual(0, baseline.Count);
        Assert.IsTrue(baseline.IsNew(CreateFinding()));
    }

    /// <summary>
    /// Verifies field names and duplicate keys resolve as Go's <c>json.Unmarshal</c> resolves them for Gitleaks 8.30.1:
    /// a later duplicate wins even when it only matches after case folding, Unicode simple folding maps U+017F to
    /// <c>s</c>, and U+0131 does not fold to <c>i</c>.
    /// </summary>
    /// <param name="json">The baseline document.</param>
    /// <param name="suppressed">Whether the baseline suppresses <c>CreateFinding()</c>.</param>
    [TestMethod]
    [DataRow("""[{"ruleid":"rule","Description":"description","StartLine":1,"EndLine":1,"StartColumn":2,"EndColumn":13,"Match":"token=secret","Secret":"secret","File":"secrets.txt","Commit":"commit","Entropy":3.25,"Author":"author","Email":"author@example.com","Date":"2026-07-05T00:00:00Z","Message":"message","RuleID":"other"}]""", false)]
    [DataRow("""[{"RuleID":"other","Description":"description","StartLine":1,"EndLine":1,"StartColumn":2,"EndColumn":13,"Match":"token=secret","Secret":"secret","File":"secrets.txt","Commit":"commit","Entropy":3.25,"Author":"author","Email":"author@example.com","Date":"2026-07-05T00:00:00Z","Message":"message","ruleid":"rule"}]""", true)]
    [DataRow("""[{"RuleID":"rule","De\u017fcription":"description","StartLine":1,"EndLine":1,"StartColumn":2,"EndColumn":13,"Match":"token=secret","Secret":"secret","File":"secrets.txt","Commit":"commit","Entropy":3.25,"Author":"author","Email":"author@example.com","Date":"2026-07-05T00:00:00Z","Message":"message"}]""", true)]
    [DataRow("""[{"Rule\u0131D":"rule","Description":"description","StartLine":1,"EndLine":1,"StartColumn":2,"EndColumn":13,"Match":"token=secret","Secret":"secret","File":"secrets.txt","Commit":"commit","Entropy":3.25,"Author":"author","Email":"author@example.com","Date":"2026-07-05T00:00:00Z","Message":"message"}]""", false)]
    public void LoadResolvesFieldNamesAsGoJsonDoes(string json, bool suppressed)
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(path, json);

        GitleaksBaseline baseline = GitleaksBaseline.Load(path);

        Assert.AreEqual(!suppressed, baseline.IsNew(CreateFinding()));
    }

    /// <summary>
    /// Verifies baseline documents Go's <c>json.Unmarshal</c> accepts into <c>[]report.Finding</c> load, as Gitleaks
    /// 8.30.1 loads them: <c>null</c> entries, invalid UTF-8, lone surrogate escapes, deep unknown values, and integers
    /// beyond 32 bits.
    /// </summary>
    /// <param name="hex">The baseline document bytes as hexadecimal.</param>
    /// <param name="count">The number of findings Gitleaks loads.</param>
    [TestMethod]
    [DataRow("5b6e756c6c5d", 1)]
    [DataRow("5b7b224d657373616765223a22fffe227d5d", 1)]
    [DataRow("5b7b224d657373616765223a225c7564383030227d5d", 1)]
    [DataRow("5b7b2253746172744c696e65223a343239343936373239377d5d", 1)]
    public void LoadAcceptsDocumentsGoJsonAccepts(string hex, int count)
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllBytes(path, Convert.FromHexString(hex));

        GitleaksBaseline baseline = GitleaksBaseline.Load(path);

        Assert.AreEqual(count, baseline.Count);
        Assert.IsTrue(baseline.IsNew(CreateFinding()));
    }

    /// <summary>
    /// Verifies deeply nested unknown values load, because Go's decoder allows 10000 levels where
    /// <c>System.Text.Json</c> stops at 64.
    /// </summary>
    [TestMethod]
    public void LoadAcceptsDeeplyNestedUnknownField()
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllText(path, string.Concat("[{\"Nested\":", new string('[', 100), new string(']', 100), "}]"));

        GitleaksBaseline baseline = GitleaksBaseline.Load(path);

        Assert.AreEqual(1, baseline.Count);
    }

    /// <summary>
    /// Verifies baseline documents Go's <c>json.Unmarshal</c> rejects are not loaded: a UTF-8 byte order mark, an
    /// entropy outside <c>float32</c>, and <c>Fragment.Bytes</c> that are not base64.
    /// </summary>
    /// <param name="hex">The baseline document bytes as hexadecimal.</param>
    [TestMethod]
    [DataRow("efbbbf5b5d")]
    [DataRow("5b7b22456e74726f7079223a316533397d5d")]
    [DataRow("5b7b22467261676d656e74223a7b224279746573223a2221227d7d5d")]
    public void LoadRejectsDocumentsGoJsonRejects(string hex)
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllBytes(path, Convert.FromHexString(hex));

        InvalidDataException exception = Assert.ThrowsExactly<InvalidDataException>(() => GitleaksBaseline.Load(path));

        Assert.AreEqual($"the format of the file {path} is not supported", exception.Message);
    }

    /// <summary>
    /// Verifies native commands, which load baselines with <c>allowByteOrderMark</c>, skip a UTF-8 byte order mark.
    /// </summary>
    [TestMethod]
    public void LoadSkipsByteOrderMarkWhenAllowed()
    {
        using TempDirectory root = TempDirectory.Create();
        string path = Path.Combine(root.Path, "baseline.json");
        File.WriteAllBytes(path, [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes(GitleaksJsonReportWriter.Write([CreateFinding()]))]);

        GitleaksBaseline baseline = GitleaksBaseline.Load(path, GitleaksBaselineComparisonMode.Exact, allowByteOrderMark: true);

        Assert.IsFalse(baseline.IsNew(CreateFinding()));
    }

    /// <summary>
    /// Verifies that non-JSON baseline files are rejected.
    /// </summary>
    [TestMethod]
    public void LoadRejectsUnsupportedFormat()
    {
        string path = Path.Combine(Path.GetTempPath(), "picket-tests", Guid.NewGuid().ToString("N"), "baseline.csv");
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        try
        {
            File.WriteAllText(path, "RuleID,File");

            InvalidDataException exception = Assert.ThrowsExactly<InvalidDataException>(() => GitleaksBaseline.Load(path));

            Assert.Contains("the format of the file", exception.Message);
        }
        finally
        {
            Directory.Delete(Path.GetDirectoryName(path)!, recursive: true);
        }
    }

    private static Finding CreateFinding(
        string match = "token=secret",
        string secret = "secret",
        string secretSha256 = "",
        string matchSha256 = "",
        string fingerprint = "fingerprint",
        IReadOnlyList<string>? tags = null,
        double entropy = 3.25,
        string ruleId = "rule",
        string description = "description")
    {
        return new Finding(
            ruleId,
            description,
            1,
            1,
            2,
            13,
            match,
            secret,
            "secrets.txt",
            string.Empty,
            "commit",
            entropy,
            "author",
            "author@example.com",
            "2026-07-05T00:00:00Z",
            "message",
            tags ?? [],
            fingerprint,
            secretSha256: secretSha256,
            matchSha256: matchSha256);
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
}

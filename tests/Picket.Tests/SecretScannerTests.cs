using Picket.Compat;
using Picket.Engine;
using Picket.Report;
using Picket.Rules;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="SecretScanner" />.
/// </summary>
[TestClass]
public sealed class SecretScannerTests
{
    /// <summary>
    /// Verifies that the scanner detects an AWS access key from byte input.
    /// </summary>
    [TestMethod]
    public void ScanFindsAwsAccessTokenInByteInput()
    {
        byte[] input = Encoding.UTF8.GetBytes("before\nAWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF\nafter\n");

        CompiledRuleSet rules = CompiledRuleSet.Compile(TestRuleSets.AwsAccessToken);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("aws-access-token", finding.RuleID);
        Assert.AreEqual("AKIA1234567890ABCDEF", finding.Secret);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual("stdin:aws-access-token:2", finding.Fingerprint);
    }

    /// <summary>
    /// Verifies that concurrent scans can compile and share prevalidated regexes on first use.
    /// </summary>
    [TestMethod]
    public void ScanSupportsConcurrentFirstUseOfPrevalidatedRegexes()
    {
        const int ScanCount = 64;
        byte[] input = Encoding.UTF8.GetBytes("token-12345");
        SecretRule rule = SecretRule.Create(
            "token",
            "Token",
            "token-[0-9]+",
            pathPattern: "[.]txt$",
            allowlists: [SecretAllowlist.Create(
                pathPatterns: ["^excluded/"],
                regexPatterns: ["never-match"])]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule], regexesPrevalidated: true));
        var findingCounts = new int[ScanCount];

        Parallel.For(0, ScanCount, scanIndex =>
        {
            findingCounts[scanIndex] = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)).Count;
        });

        for (int scanIndex = 0; scanIndex < ScanCount; scanIndex++)
        {
            Assert.AreEqual(1, findingCounts[scanIndex]);
        }
    }

    /// <summary>
    /// Verifies that reported columns after a newline match Gitleaks' compatibility location model.
    /// </summary>
    [TestMethod]
    public void ScanUsesGitleaksCompatibleColumnsAfterNewline()
    {
        byte[] input = Encoding.UTF8.GetBytes("old = \"token-11111\"\nnew = \"token-22222\"");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(2, findings);
        Assert.AreEqual(8, findings[0].StartColumn);
        Assert.AreEqual(18, findings[0].EndColumn);
        Assert.AreEqual(9, findings[1].StartColumn);
        Assert.AreEqual(19, findings[1].EndColumn);
    }

    /// <summary>
    /// Verifies native positions use Unicode code points and exclusive end columns without changing compatibility positions.
    /// </summary>
    [TestMethod]
    public void ScanSeparatesNativeAndCompatibilityCoordinateSystems()
    {
        byte[] input = Encoding.UTF8.GetBytes("éé token-12345");
        CompiledRuleSet rules = CompileTokenRule();

        Finding compatibilityFinding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)));
        Finding nativeFinding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)
        {
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        }));

        Assert.AreEqual(6, compatibilityFinding.StartColumn);
        Assert.AreEqual(16, compatibilityFinding.EndColumn);
        Assert.AreEqual(FindingPositionKind.GitleaksUtf8BytesInclusive, compatibilityFinding.PositionKind);
        Assert.AreEqual(4, nativeFinding.StartColumn);
        Assert.AreEqual(15, nativeFinding.EndColumn);
        Assert.AreEqual(FindingPositionKind.UnicodeCodePointsExclusive, nativeFinding.PositionKind);
    }

    /// <summary>
    /// Verifies native scans decode BOM-marked UTF-16 while strict compatibility keeps byte semantics.
    /// </summary>
    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ScanDecodesBomMarkedUtf16OnlyInNativeMode(bool bigEndian)
    {
        const string Content = "heading\né 😀 token-12345\n";
        byte[] input = EncodeUtf16WithBom(Content, bigEndian);
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> compatibilityFindings = SecretScanner.Scan(
            new ScanRequest(input, "secret.txt", rules));
        Finding nativeFinding = Assert.ContainsSingle(SecretScanner.Scan(
            new ScanRequest(input, "secret.txt", rules)
            {
                PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
            }));

        Assert.IsEmpty(compatibilityFindings);
        Assert.AreEqual("token-12345", nativeFinding.Match);
        Assert.AreEqual("token-12345", nativeFinding.Secret);
        Assert.AreEqual(2, nativeFinding.StartLine);
        Assert.AreEqual(5, nativeFinding.StartColumn);
        Assert.AreEqual(16, nativeFinding.EndColumn);
        Assert.AreEqual("é 😀 token-12345", nativeFinding.Line);
        Assert.AreEqual(
            Convert.ToHexStringLower(SHA256.HashData(input)),
            nativeFinding.BlobSha256);
    }

    /// <summary>
    /// Verifies malformed UTF-16 is replaced without hiding valid content that follows it.
    /// </summary>
    [TestMethod]
    public void ScanReplacesMalformedUtf16AndContinues()
    {
        byte[] suffix = Encoding.Unicode.GetBytes("\ntoken-12345");
        var input = new byte[suffix.Length + 4];
        input[0] = 0xFF;
        input[1] = 0xFE;
        input[2] = 0x00;
        input[3] = 0xD8;
        suffix.CopyTo(input, 4);
        CompiledRuleSet rules = CompileTokenRule();

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(
            new ScanRequest(input, "secret.txt", rules)
            {
                PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
            }));

        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(1, finding.StartColumn);
        Assert.AreEqual("token-12345", finding.Line);
    }

    /// <summary>
    /// Verifies native size limits apply to original UTF-16 bytes before transcoding.
    /// </summary>
    [TestMethod]
    public void ScanAppliesTargetLimitBeforeUtf16Transcoding()
    {
        byte[] input = EncodeUtf16WithBom("token-12345", bigEndian: false);
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(
            new ScanRequest(
                input,
                "secret.txt",
                rules,
                maxTargetBytes: Encoding.UTF8.GetByteCount("token-12345"))
            {
                PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
            });

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that a specific rule takes precedence over a generic rule for the same secret and line.
    /// </summary>
    [TestMethod]
    public void ScanPrefersSpecificRuleOverGenericRuleOnSameLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("token = secret-12345; provider = prefix-secret-12345-suffix");
        CompiledRuleSet rules = CompileGenericPrecedenceRules();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "source.txt", rules, maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Assert.AreEqual("provider-oracle-token", findings[0].RuleID);
        Assert.AreEqual("prefix-secret-12345-suffix", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that generic precedence does not suppress findings on another source line.
    /// </summary>
    [TestMethod]
    public void ScanKeepsGenericRuleWhenSpecificRuleMatchesAnotherLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("token = oracle-secret-12345\nprovider = oracle-secret-12345");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "generic-oracle-token",
                "Generic token",
                "token\\s*=\\s*(oracle-secret-[0-9]{5})",
                secretGroup: 1,
                keywords: ["token"]),
            SecretRule.Create(
                "provider-oracle-token",
                "Provider token",
                "provider\\s*=\\s*(oracle-secret-[0-9]{5})",
                secretGroup: 1,
                keywords: ["provider"]),
        ]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "source.txt", rules, maxDecodeDepth: 0));

        Assert.HasCount(2, findings);
        Assert.AreEqual("generic-oracle-token", findings[0].RuleID);
        Assert.AreEqual("provider-oracle-token", findings[1].RuleID);
    }

    /// <summary>
    /// Verifies that fragment origin metadata produces absolute locations and preserves whole-blob identity.
    /// </summary>
    [TestMethod]
    public void ScanUsesFragmentOriginAndBlobIdentity()
    {
        byte[] input = Encoding.UTF8.GetBytes("xx token-12345");
        CompiledRuleSet rules = CompileTokenRule();
        string blobSha256 = new('A', 64);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)
        {
            BlobSha256 = blobSha256,
            SourceStartColumn = 20,
            SourceStartLine = 10,
        });

        Assert.HasCount(1, findings);
        Assert.AreEqual(10, findings[0].StartLine);
        Assert.AreEqual(10, findings[0].EndLine);
        Assert.AreEqual(23, findings[0].StartColumn);
        Assert.AreEqual(33, findings[0].EndColumn);
        Assert.AreEqual("secret.txt:token:10", findings[0].Fingerprint);
        Assert.AreEqual(blobSha256.ToLowerInvariant(), findings[0].BlobSha256);
    }

    /// <summary>
    /// Verifies that fragment requests reject malformed whole-blob identities.
    /// </summary>
    [TestMethod]
    public void ScanRequestRejectsInvalidBlobIdentity()
    {
        CompiledRuleSet rules = CompileTokenRule();

        Assert.ThrowsExactly<ArgumentException>(() => new ScanRequest(ReadOnlyMemory<byte>.Empty, "secret.txt", rules)
        {
            BlobSha256 = "../unsafe",
        });
    }

    /// <summary>
    /// Verifies native findings decode invalid UTF-8 bytes with replacement characters before reporting.
    /// </summary>
    [TestMethod]
    public void ScanDecodesInvalidUtf8AsReplacementCharacter()
    {
        byte[] input =
        [
            (byte)'p',
            (byte)'r',
            (byte)'e',
            0xC3,
            0x01,
            (byte)' ',
            (byte)'t',
            (byte)'o',
            (byte)'k',
            (byte)'e',
            (byte)'n',
            (byte)'-',
            (byte)'1',
            (byte)'2',
            (byte)'3',
            (byte)'4',
        ];
        SecretRule rule = SecretRule.Create("token", "Token", "token-[0-9]+");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.bin", rules)
        {
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        });
        string json = PicketJsonReportWriter.Write(findings, [rule]);

        Assert.HasCount(1, findings);
        Assert.AreEqual("token-1234", findings[0].Secret);
        Assert.Contains("\uFFFD", findings[0].Line);
        Assert.Contains("\\u0001", json);
        using JsonDocument document = JsonDocument.Parse(json);
        Assert.AreEqual("picket.report.v1", document.RootElement.GetProperty("schema").GetString());
    }

    /// <summary>
    /// Verifies Gitleaks-compatible findings keep invalid UTF-8 bytes so reports can write them as Gitleaks does.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports this line as <c>pre\xC3\x01 token-1234</c> and writes the byte as <c>\ufffd</c> in JSON.
    /// </remarks>
    [TestMethod]
    public void ScanKeepsInvalidUtf8BytesInGitleaksFindings()
    {
        byte[] input = [.. "pre"u8, 0xC3, 0x01, .. " token-1234"u8];
        SecretRule rule = SecretRule.Create("token", "Token", "pre.. token-[0-9]+");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.bin", rules)));
        string json = GitleaksJsonReportWriter.Write([finding]);
        string csv = GitleaksCsvReportWriter.Write([finding]);

        Assert.AreEqual("pre\uDCC3\u0001 token-1234", finding.Match);
        Assert.AreEqual(finding.Match, finding.Secret);
        Assert.AreEqual(finding.Match, finding.Line);
        Assert.AreEqual(1, finding.StartColumn);
        Assert.AreEqual(16, finding.EndColumn);
        Assert.Contains("\"Match\": \"pre\\ufffd\\u0001 token-1234\"", json);
        Assert.Contains("pre\uDCC3\u0001 token-1234", csv);
    }

    /// <summary>
    /// Verifies that non-matching input returns no findings.
    /// </summary>
    [TestMethod]
    public void ScanReturnsEmptyWhenNoRuleMatches()
    {
        byte[] input = Encoding.UTF8.GetBytes("no secrets here");

        CompiledRuleSet rules = CompiledRuleSet.Compile(TestRuleSets.AwsAccessToken);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that the Gitleaks generic API key rule runs through the Scout regex engine.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanHandlesGitleaksGenericApiKeyRule()
    {
        byte[] input = Encoding.UTF8.GetBytes("picket_key = abc123def456ghi7890");
        CompiledRuleSet rules = CompileGenericApiKeyRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("generic-api-key", findings[0].RuleID);
        Assert.AreEqual("abc123def456ghi7890", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that generic API key match allowlists retain the leftmost match above the DFA threshold.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanAppliesGenericApiKeyMatchAllowlistAboveDfaThreshold()
    {
        const string Secret = "a1B2c3D4e5F6g7H8";
        string padding = new(' ', 4096);
        RuleSet sourceRules = SelectRules(GitleaksConfigLoader.LoadRuleSet(null, "__picket-test__"), "generic-api-key");
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        byte[] allowedInput = Encoding.UTF8.GetBytes($"{padding}PublicKeyToken={Secret}\"");
        byte[] detectedInput = Encoding.UTF8.GetBytes($"{padding}ServiceKeyToken={Secret}\"");

        IReadOnlyList<Finding> allowed = SecretScanner.Scan(new ScanRequest(allowedInput, "allowed.txt", rules, maxDecodeDepth: 0));
        Finding detected = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(detectedInput, "detected.txt", rules, maxDecodeDepth: 0)));

        Assert.IsEmpty(allowed);
        Assert.AreEqual(Secret, detected.Secret);
    }

    /// <summary>
    /// Verifies that the generic API key rule accepts the canonical API assignment spelling.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanHandlesCanonicalGenericApiAssignment()
    {
        byte[] input = Encoding.UTF8.GetBytes("API = \"Zq7Rw9Xt2Kp5\"");
        CompiledRuleSet rules = CompileGenericApiKeyRule();

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "stdin", rules)));

        Assert.AreEqual("Zq7Rw9Xt2Kp5", finding.Secret);
    }

    /// <summary>
    /// Verifies that the generic API key rule accepts mixed-case base64 values.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanHandlesMixedCaseBase64GenericApiKey()
    {
        byte[] input = Encoding.UTF8.GetBytes("key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"");
        CompiledRuleSet rules = CompileGenericApiKeyRule();

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "stdin", rules)));

        Assert.AreEqual("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", finding.Secret);
    }

    /// <summary>
    /// Verifies that native Google API key detection is intentionally broader than the Gitleaks-compatible allowlisted rule.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanSeparatesNativeGoogleApiKeyDetectionFromGitleaksAllowlist()
    {
        byte[] input = File.ReadAllBytes(Path.Combine(FindRepositoryRoot(), "src", "Picket.Compat", "EmbeddedGitleaksConfig.cs"));
        string fileName = "src/Picket.Compat/EmbeddedGitleaksConfig.cs";
        RuleSet gitleaksRule = SelectRules(GitleaksConfigLoader.LoadRuleSet(null, "__picket-test__"), "gcp-api-key");
        RuleSet nativeRule = SelectRules(PicketConfigLoader.LoadRuleSet(null, "__picket-test__"), "picket-google-api-key");

        IReadOnlyList<Finding> gitleaksFindings = SecretScanner.Scan(new ScanRequest(
            input,
            fileName,
            CompiledRuleSet.Compile(gitleaksRule),
            maxDecodeDepth: 0));
        IReadOnlyList<Finding> nativeFindings = SecretScanner.Scan(new ScanRequest(
            input,
            fileName,
            CompiledRuleSet.Compile(nativeRule),
            maxDecodeDepth: 0));

        Assert.IsEmpty(gitleaksFindings);
        Assert.AreEqual(16, CountFindings(nativeFindings, "picket-google-api-key"));
    }

    /// <summary>
    /// Verifies that native defaults replace the inherited Sourcegraph rule with a prefixed-token rule.
    /// </summary>
    [TestMethod]
    public void ScanUsesNativeSourcegraphAccessTokenRule()
    {
        RuleSet ruleSet = PicketConfigLoader.LoadRuleSet(null, "__picket-test__");
        List<string> ruleIds = CreateRuleIds(ruleSet);

        Assert.Contains("picket-sourcegraph-access-token", ruleIds);
        Assert.DoesNotContain("sourcegraph-access-token", ruleIds);
    }

    /// <summary>
    /// Verifies that native Sourcegraph detection does not report arbitrary commit hashes.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanSkipsBareCommitHashForNativeSourcegraphAccessTokenRule()
    {
        byte[] input = File.ReadAllBytes(Path.Combine(FindRepositoryRoot(), "src", "Picket.Compat", "EmbeddedGitleaksConfig.cs"));
        RuleSet nativeRule = SelectRules(PicketConfigLoader.LoadRuleSet(null, "__picket-test__"), "picket-sourcegraph-access-token");

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "src/Picket.Compat/EmbeddedGitleaksConfig.cs",
            CompiledRuleSet.Compile(nativeRule),
            maxDecodeDepth: 0));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that native Sourcegraph detection still reports prefixed access tokens.
    /// </summary>
    [TestMethod]
    public void ScanFindsNativeSourcegraphAccessToken()
    {
        string sourcegraphAccessToken = CreateSourcegraphAccessToken();
        byte[] input = Encoding.UTF8.GetBytes($"sourcegraph_token = \"{sourcegraphAccessToken}\"");
        RuleSet nativeRule = SelectRules(PicketConfigLoader.LoadRuleSet(null, "__picket-test__"), "picket-sourcegraph-access-token");

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "settings.txt",
            CompiledRuleSet.Compile(nativeRule),
            maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Assert.AreEqual("picket-sourcegraph-access-token", findings[0].RuleID);
        Assert.AreEqual(sourcegraphAccessToken, findings[0].Secret);
    }

    /// <summary>
    /// Verifies that native database URL detection reports credentialed connection URLs.
    /// </summary>
    [TestMethod]
    public void ScanFindsNativeDatabaseConnectionUrl()
    {
        const long MaximumAllocatedBytes = 16L * 1024 * 1024;
        string connectionUrl = CreateDatabaseConnectionUrl();
        byte[] input = Encoding.UTF8.GetBytes($"DATABASE_URL=\"{connectionUrl}\"");
        RuleSet nativeRule = SelectRules(PicketConfigLoader.LoadRuleSet(null, "__picket-test__"), "picket-database-connection-url");
        CompiledRuleSet compiledRules = CompiledRuleSet.Compile(nativeRule);

        long before = GC.GetAllocatedBytesForCurrentThread();
        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "settings.env",
            compiledRules,
            maxDecodeDepth: 0));
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.HasCount(1, findings);
        Assert.AreEqual("picket-database-connection-url", findings[0].RuleID);
        Assert.AreEqual(connectionUrl, findings[0].Secret);
        Assert.IsLessThan(MaximumAllocatedBytes, allocated);
    }

    /// <summary>
    /// Verifies that native database URL detection skips passwordless connection URLs.
    /// </summary>
    [TestMethod]
    public void ScanSkipsPasswordlessDatabaseConnectionUrl()
    {
        byte[] input = Encoding.UTF8.GetBytes("DATABASE_URL=\"postgresql://app_user@db.internal.local:5432/appdb\"");
        RuleSet nativeRule = SelectRules(PicketConfigLoader.LoadRuleSet(null, "__picket-test__"), "picket-database-connection-url");

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "settings.env",
            CompiledRuleSet.Compile(nativeRule),
            maxDecodeDepth: 0));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that native GitHub token coverage uses Picket-owned rule IDs rather than inherited compatibility IDs.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanUsesNativeGitHubPersonalAccessTokenRule()
    {
        byte[] input = Encoding.UTF8.GetBytes(CreateGitHubPat());
        var rule = new SecretRule(
            id: "picket-github-personal-access-token",
            description: "Detected a GitHub personal access token.",
            pattern: @"\b(ghp_[0-9A-Za-z]{36})\b",
            secretGroup: 1,
            entropy: 3,
            keywords: ["ghp_"],
            rulePack: "picket-default");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Assert.AreEqual("picket-github-personal-access-token", findings[0].RuleID);
        Assert.AreEqual(CreateGitHubPat(), findings[0].Secret);
    }

    /// <summary>
    /// Verifies that native scans detect rule matches split across deterministic C# string concatenations, reading the
    /// joined value as one quoted literal the way the compiler folds a constant concatenation.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanFindsNativeRuleMatchInCSharpStringConcat()
    {
        byte[] input = Encoding.UTF8.GetBytes(
            """
            internal static string CreateToken()
            {
                return string.Concat("token-", "12345");
            }
            """);
        var rule = new SecretRule(
            id: "picket-test-token",
            description: "Detected a split test token.",
            pattern: @"return ""(token-[0-9]{5})"";",
            keywords: ["token"],
            secretGroup: 1,
            rulePack: "picket-default");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> disabledFindings = SecretScanner.Scan(new ScanRequest(input, "CredentialAnalyzerTests.cs", rules));
        IReadOnlyList<Finding> enabledFindings = SecretScanner.Scan(new ScanRequest(
            input,
            "CredentialAnalyzerTests.cs",
            rules,
            enableCSharpStringConcatenation: true)
        {
            EnableNativeDecoding = true,
        });

        Assert.IsEmpty(disabledFindings);
        Assert.HasCount(1, enabledFindings);
        Finding finding = enabledFindings[0];
        Assert.AreEqual("picket-test-token", finding.RuleID);
        Assert.AreEqual("token-12345", finding.Secret);
        Assert.Contains("decoded:csharp-string-concat", finding.Tags);
        Assert.Contains("csharp-string-concat", finding.DecodePath);
        Assert.Contains("string.Concat", finding.Line);
    }

    /// <summary>
    /// Verifies that Gitleaks vendor assignment rules can scan rule text without stalling.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanHandlesVendorAssignmentRuleTextWithoutStalling()
    {
        string secret = "abc123def456ghi789jkl012mno345pq";
        string ruleText = """
            [[rules]]
            id = "adafruit-api-key"
            regex = '''(?i)[\w.-]{0,50}?(?:adafruit)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([a-z0-9_-]{32})(?:[\x60'"\s;]|\\[nr]|$)'''
            keywords = ["adafruit"]
            """;
        RuleSet sourceRules = GitleaksConfigLoader.FromToml(ruleText, "memory");
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);
        byte[] negativeInput = Encoding.UTF8.GetBytes(ruleText);
        byte[] positiveInput = Encoding.UTF8.GetBytes($"adafruit_api_key = {secret}\n");

        IReadOnlyList<Finding> negativeFindings = SecretScanner.Scan(new ScanRequest(negativeInput, "rules.toml", rules, maxDecodeDepth: 0));
        IReadOnlyList<Finding> positiveFindings = SecretScanner.Scan(new ScanRequest(positiveInput, "settings.txt", rules, maxDecodeDepth: 0));

        Assert.IsEmpty(negativeFindings);
        Assert.HasCount(1, positiveFindings);
        Assert.AreEqual(secret, positiveFindings[0].Secret);
    }

    /// <summary>
    /// Verifies that TOML-loaded rules compile through Scout and scan nested quantifiers without backtracking stalls.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanHandlesTomlLoadedNestedQuantifierRuleWithoutBacktracking()
    {
        RuleSet sourceRules = GitleaksConfigLoader.FromToml(
            """
            [[rules]]
            id = "nested-quantifier"
            regex = '''(?:a+)+b'''
            """,
            "memory");
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);
        byte[] input = Encoding.UTF8.GetBytes(new string('a', 10_000));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "pathological.txt", rules, maxDecodeDepth: 0));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that native AWS pair detection reports a nearby labeled secret access key.
    /// </summary>
    [TestMethod]
    public void ScanFindsNativeAwsAccessKeyPair()
    {
        string accessKeyId = CreateAwsAccessKeyId();
        string secretAccessKey = CreateAwsSecretAccessKey();
        byte[] input = Encoding.UTF8.GetBytes($"aws_access_key_id = {accessKeyId}\naws_secret_access_key = {secretAccessKey}\n");
        CompiledRuleSet rules = CompileAwsCredentialPairRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "credentials.ini", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("picket-aws-access-key-pair", finding.RuleID);
        Assert.Contains(accessKeyId, finding.Match);
        Assert.AreEqual(secretAccessKey, finding.Secret);
        Assert.AreEqual("credentials.ini:picket-aws-access-key-pair:1", finding.Fingerprint);
    }

    /// <summary>
    /// Verifies that native AWS pair detection requires a labeled secret access key near the access key ID.
    /// </summary>
    [TestMethod]
    public void ScanSkipsNativeAwsAccessKeyPairWhenSecretIsUnlabeled()
    {
        string accessKeyId = CreateAwsAccessKeyId();
        string secretAccessKey = CreateAwsSecretAccessKey();
        byte[] input = Encoding.UTF8.GetBytes($"aws_access_key_id = {accessKeyId}\nunrelated = {secretAccessKey}\n");
        CompiledRuleSet rules = CompileAwsCredentialPairRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "credentials.ini", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that a missing keyword prevents regex execution for keyword-scoped rules.
    /// </summary>
    [TestMethod]
    public void ScanSkipsRulesWhenKeywordsAreMissing()
    {
        byte[] input = Encoding.UTF8.GetBytes("secret-value");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "keyword-gated",
                "Keyword gated",
                "secret-[a-z]+",
                keywords: ["missing"]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that keyword matching is ASCII case-insensitive.
    /// </summary>
    [TestMethod]
    public void ScanMatchesKeywordsCaseInsensitively()
    {
        byte[] input = Encoding.UTF8.GetBytes("secret-value");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "keyword-gated",
                "Keyword gated",
                "secret-[a-z]+",
                keywords: ["SECRET"]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("keyword-gated", findings[0].RuleID);
    }

    /// <summary>
    /// Verifies that overlapping keywords activate every owning rule.
    /// </summary>
    [TestMethod]
    public void ScanMatchesOverlappingKeywordsForEveryRule()
    {
        byte[] input = Encoding.UTF8.GetBytes("secret-value");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "short-keyword",
                "Short keyword",
                "secret-[a-z]+",
                keywords: ["secret"]),
            SecretRule.Create(
                "long-keyword",
                "Long keyword",
                "secret-[a-z]+",
                keywords: ["secret-value"]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(2, findings);
        Assert.AreEqual("short-keyword", findings[0].RuleID);
        Assert.AreEqual("long-keyword", findings[1].RuleID);
    }

    /// <summary>
    /// Verifies that shared keyword candidate selection preserves independent rule matches.
    /// </summary>
    [TestMethod]
    public void ScanMatchesIndependentRuleResultsWithSharedKeywordPrefilter()
    {
        byte[] input = Encoding.UTF8.GetBytes("marker-value");
        SecretRule[] sourceRules =
        [
            SecretRule.Create(
                "prefix-owner",
                "Prefix owner",
                "marker-[a-z]+",
                keywords: ["marker"]),
            SecretRule.Create(
                "full-value-owner",
                "Full value owner",
                "marker-[a-z]+",
                keywords: ["marker-value"]),
        ];

        string[] sharedRuleIds =
        [
            .. SecretScanner.Scan(new ScanRequest(
                input,
                "fixture.txt",
                CompiledRuleSet.Compile(new RuleSet(sourceRules))))
                .Select(static finding => finding.RuleID),
        ];
        string[] independentRuleIds =
        [
            .. sourceRules.SelectMany(rule => SecretScanner.Scan(new ScanRequest(
                input,
                "fixture.txt",
                CompiledRuleSet.Compile(new RuleSet([rule])))))
                .Select(static finding => finding.RuleID),
        ];

        Assert.HasCount(sourceRules.Length, independentRuleIds);
        CollectionAssert.AreEqual(independentRuleIds, sharedRuleIds);
    }

    /// <summary>
    /// Verifies that non-ASCII keywords retain invariant case-insensitive matching.
    /// </summary>
    [TestMethod]
    public void ScanMatchesUnicodeKeywordsCaseInsensitively()
    {
        byte[] input = Encoding.UTF8.GetBytes("töken secret-12345");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "unicode-keyword",
                "Unicode keyword",
                "secret-[0-9]+",
                keywords: ["TÖKEN"]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("unicode-keyword", findings[0].RuleID);
    }

    /// <summary>
    /// Verifies that rules without keywords still run.
    /// </summary>
    [TestMethod]
    public void ScanRunsRulesWithoutKeywords()
    {
        byte[] input = Encoding.UTF8.GetBytes("nokey-123");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "no-keyword",
                "No keyword",
                "nokey-[0-9]+"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("no-keyword", findings[0].RuleID);
    }

    /// <summary>
    /// Verifies that entropy uses Gitleaks' strict greater-than threshold.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesSecretsAtEntropyThreshold()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-abcdef12");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "entropy-gated",
                "Entropy gated",
                "token-([a-z0-9]+)",
                secretGroup: 1,
                entropy: 3),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that secrets above the configured entropy threshold are reported.
    /// </summary>
    [TestMethod]
    public void ScanReportsSecretsAboveEntropyThreshold()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-abcdef12");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "entropy-gated",
                "Entropy gated",
                "token-([a-z0-9]+)",
                secretGroup: 1,
                entropy: 2.9),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("abcdef12", findings[0].Secret);
        Assert.AreEqual(3, findings[0].Entropy);
    }

    /// <summary>
    /// Verifies that path-scoped rules scan only matching file paths.
    /// </summary>
    [TestMethod]
    public void ScanAppliesRulePathFilter()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-abcdef12");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "path-scoped",
                "Path scoped",
                "token-([a-z0-9]+)",
                secretGroup: 1,
                pathPattern: @"\.py$"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> skipped = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));
        IReadOnlyList<Finding> matched = SecretScanner.Scan(new ScanRequest(input, "secret.py", rules));

        Assert.IsEmpty(skipped);
        Assert.HasCount(1, matched);
        Assert.AreEqual("secret.py", matched[0].File);
    }

    /// <summary>
    /// Verifies that path-only rules create file findings without content regex matches.
    /// </summary>
    [TestMethod]
    public void ScanReportsPathOnlyRule()
    {
        RuleSet sourceRules = new([
            SecretRule.Create(
                "python-files-only",
                "Python Files",
                string.Empty,
                pathPattern: ".py"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(ReadOnlyMemory<byte>.Empty, "tmp.py", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("python-files-only", findings[0].RuleID);
        Assert.AreEqual("file detected: tmp.py", findings[0].Match);
        Assert.AreEqual(string.Empty, findings[0].Secret);
        Assert.AreEqual("tmp.py:python-files-only:0", findings[0].Fingerprint);
    }

    /// <summary>
    /// Verifies that skipReport rules suppress normal findings.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesSkipReportRules()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-1234");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "supporting-rule",
                "Supporting Rule",
                "token-[0-9]+",
                skipReport: true),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that required supporting rules enable composite findings.
    /// </summary>
    [TestMethod]
    public void ScanReportsFindingWhenRequiredRuleMatches()
    {
        byte[] input = Encoding.UTF8.GetBytes("username=\"alice\"\npassword=\"secret\"");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "password=\"([^\"]+)\"",
                requiredRules: [new SecretRequiredRule("username-rule")]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "config.txt", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("primary-rule", findings[0].RuleID);
        Assert.AreEqual("secret", findings[0].Secret);
        Assert.HasCount(1, findings[0].RequiredFindings);
        Assert.AreEqual("username-rule", findings[0].RequiredFindings[0].RuleID);
        Assert.AreEqual(1, findings[0].RequiredFindings[0].StartLine);
        Assert.AreEqual("alice", findings[0].RequiredFindings[0].Secret);
    }

    /// <summary>
    /// Verifies that a native original-pass finding can use required evidence exposed by decoding.
    /// </summary>
    [TestMethod]
    public void ScanReportsCompositeFindingWithRequiredEvidenceFromDecodedPass()
    {
        byte[] input = Encoding.UTF8.GetBytes("c2VjcmV0 dXNlcm5hbWU9ImFsaWNlIg==");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "c2VjcmV0",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 20)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            sourceRules,
            maxDecodeDepth: 1)
        {
            EnableNativeDecoding = true,
        });

        Assert.HasCount(1, findings);
        Assert.AreEqual("primary-rule", findings[0].RuleID);
        Assert.AreEqual(1, findings[0].StartLine);
        Assert.AreEqual(1, findings[0].StartColumn);
        Assert.AreEqual("secret.txt:primary-rule:1", findings[0].Fingerprint);
        Assert.IsEmpty(findings[0].DecodePath);
        Assert.HasCount(1, findings[0].RequiredFindings);
        Assert.AreEqual("username-rule", findings[0].RequiredFindings[0].RuleID);
        Assert.AreEqual(1, findings[0].RequiredFindings[0].StartLine);
        Assert.AreEqual("alice", findings[0].RequiredFindings[0].Secret);
    }

    /// <summary>
    /// Verifies that native required evidence can satisfy a composite finding after recursive decoding.
    /// </summary>
    [TestMethod]
    public void ScanReportsCompositeFindingWithRequiredEvidenceFromRecursiveDecodedPass()
    {
        byte[] input = Encoding.UTF8.GetBytes("c2VjcmV0 ZFhObGNtNWhiV1U5SW1Gc2FXTmxJZz09");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "c2VjcmV0",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 20)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            sourceRules,
            maxDecodeDepth: 2)
        {
            EnableNativeDecoding = true,
        });

        Assert.HasCount(1, findings);
        Assert.AreEqual("primary-rule", findings[0].RuleID);
        Assert.HasCount(1, findings[0].RequiredFindings);
        Assert.AreEqual("username-rule", findings[0].RequiredFindings[0].RuleID);
        Assert.AreEqual(1, findings[0].RequiredFindings[0].StartLine);
        Assert.AreEqual("alice", findings[0].RequiredFindings[0].Secret);
    }

    /// <summary>
    /// Verifies Gitleaks-compatible composite rules use only required evidence found in the same decoding pass.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports neither input: the original pass has no username, and the decoded pass skips the primary
    /// match because it is not decoded text (detect/detect.go processRequiredRules).
    /// </remarks>
    [TestMethod]
    [DataRow("c2VjcmV0 dXNlcm5hbWU9ImFsaWNlIg==", 1)]
    [DataRow("c2VjcmV0 ZFhObGNtNWhiV1U5SW1Gc2FXTmxJZz09", 2)]
    public void ScanCorrelatesGitleaksCompositeEvidenceWithinOneDecodingPass(string text, int maxDecodeDepth)
    {
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "c2VjcmV0",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 20)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(text),
            "secret.txt",
            sourceRules,
            maxDecodeDepth: maxDecodeDepth));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies a Gitleaks-compatible composite finding decoded in one pass is not satisfied by evidence from an earlier pass.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports only the partner, from the original pass, for this input.
    /// </remarks>
    [TestMethod]
    public void ScanIgnoresGitleaksCompositeEvidenceFromEarlierPass()
    {
        string encodedPrimary = Convert.ToBase64String(Encoding.ASCII.GetBytes("PRIMTWO_111111"));
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary",
                "Primary",
                "PRIMTWO_[0-9]{6}",
                requiredRules: [new SecretRequiredRule("partner")]),
            SecretRule.Create("partner", "Partner", "PARTNER_[0-9]{6}"),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(string.Concat("p = ", encodedPrimary, "\nq = PARTNER_222222\n")),
            "b.txt",
            sourceRules));

        Finding finding = Assert.ContainsSingle(findings);
        Assert.AreEqual("partner", finding.RuleID);
    }

    /// <summary>
    /// Verifies Gitleaks-compatible composite rules find required evidence whose keywords the input lacks.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports the primary finding: required rules are evaluated without their keyword gate.
    /// </remarks>
    [TestMethod]
    public void ScanFindsGitleaksRequiredEvidenceWithoutItsKeywords()
    {
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary",
                "Primary",
                "PRIMTHREE_[0-9]{6}",
                requiredRules: [new SecretRequiredRule("partner")]),
            SecretRule.Create(
                "partner",
                "Partner",
                "[A-Z]{4}_PART_[0-9]{4}",
                keywords: ["zzzkeyword"],
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("p = PRIMTHREE_333333\nq = ABCD_PART_1234\n"),
            "c.txt",
            sourceRules));

        Finding finding = Assert.ContainsSingle(findings);
        Assert.AreEqual("primary", finding.RuleID);
        Assert.AreEqual("PRIMTHREE_333333", finding.Secret);
        Assert.AreEqual("ABCD_PART_1234", Assert.ContainsSingle(finding.RequiredFindings).Secret);
    }

    /// <summary>
    /// Verifies that cross-pass required evidence uses its original source column for proximity.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesCrossPassRequiredEvidenceOutsideOriginalColumnProximity()
    {
        byte[] input = Encoding.UTF8.GetBytes("c2VjcmV0 dXNlcm5hbWU9ImFsaWNlIg==");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "c2VjcmV0",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 8)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            sourceRules,
            maxDecodeDepth: 1)
        {
            EnableNativeDecoding = true,
        });

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that required supporting rules honor line proximity.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesFindingWhenRequiredRuleIsOutsideLineProximity()
    {
        byte[] input = Encoding.UTF8.GetBytes("username=\"alice\"\nother=true\npassword=\"secret\"");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "password=\"([^\"]+)\"",
                requiredRules: [new SecretRequiredRule("username-rule", withinLines: 1)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=\"([^\"]+)\"",
                skipReport: true),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "config.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies native required-rule column proximity is only evaluated on the same source line.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesRequiredRuleColumnMatchOnAnotherLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("username=alice\npassword=secret");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "password=([^\\s]+)",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 1)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=([^\\s]+)",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "config.txt", sourceRules)
        {
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        });

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies Gitleaks-compatible column proximity compares start columns on any line.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports this finding at 2:2, with the unterminated final line's column quirk
    /// (detect/detect.go withinProximity).
    /// </remarks>
    [TestMethod]
    public void ScanAcceptsGitleaksRequiredRuleColumnMatchOnAnotherLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("username=alice\npassword=secret");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "password=([^\\s]+)",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 1)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=([^\\s]+)",
                skipReport: true),
        ]);

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "config.txt", sourceRules)));

        Assert.AreEqual("secret", finding.Secret);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(2, finding.StartColumn);
        Assert.AreEqual(2, finding.EndLine);
        Assert.AreEqual(16, finding.EndColumn);
    }

    /// <summary>
    /// Verifies required-rule column proximity accepts nearby findings on the same source line.
    /// </summary>
    [TestMethod]
    public void ScanAcceptsRequiredRuleColumnMatchOnSameLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("username=alice password=secret");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "primary-rule",
                "Primary Rule",
                "password=([^\\s]+)",
                requiredRules: [new SecretRequiredRule("username-rule", withinColumns: 20)]),
            SecretRule.Create(
                "username-rule",
                "Username Rule",
                "username=([^\\s]+)",
                skipReport: true),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "config.txt", sourceRules));

        Assert.HasCount(1, findings);
    }

    /// <summary>
    /// Verifies that rule path patterns can match Windows separators against normalized paths.
    /// </summary>
    [TestMethod]
    public void ScanMatchesWindowsRulePathSeparator()
    {
        RuleSet sourceRules = new([
            SecretRule.Create(
                "maven-settings",
                "Maven Settings",
                string.Empty,
                pathPattern: @"(^|\\)\.m2\\settings\.xml"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(ReadOnlyMemory<byte>.Empty, ".m2/settings.xml", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual(".m2/settings.xml", findings[0].File);
    }

    /// <summary>
    /// Verifies that an unset secret group reports the first non-empty capture group.
    /// </summary>
    [TestMethod]
    public void ScanUsesFirstCaptureGroupWhenSecretGroupIsUnset()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=ABCD");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "capture-default",
                "Capture default",
                "key=([A-Z]+)"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("key=ABCD", findings[0].Match);
        Assert.AreEqual("ABCD", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that empty or nonparticipating captures are skipped when secret group is unset.
    /// </summary>
    [TestMethod]
    public void ScanSkipsEmptyCaptureGroupsWhenSecretGroupIsUnset()
    {
        byte[] input = Encoding.UTF8.GetBytes("bar");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "capture-default",
                "Capture default",
                "(foo)?(bar)"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "stdin", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("bar", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that inline gitleaks:allow comments suppress same-line findings by default.
    /// </summary>
    [TestMethod]
    public void ScanSuppressesInlineGitleaksAllowByDefault()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=token-1234 // gitleaks:allow");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that inline gitleaks:allow comments can be ignored for compatibility flags.
    /// </summary>
    [TestMethod]
    public void ScanReportsInlineGitleaksAllowWhenIgnored()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=token-1234 // gitleaks:allow");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, ignoreGitleaksAllow: true));

        Assert.HasCount(1, findings);
        Assert.AreEqual("token-1234", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that gitleaks:allow on a different line does not suppress a finding.
    /// </summary>
    [TestMethod]
    public void ScanDoesNotSuppressGitleaksAllowOnDifferentLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=token-1234\n// gitleaks:allow");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(1, findings);
        Assert.AreEqual("token-1234", findings[0].Secret);
    }

    /// <summary>
    /// Verifies that inline suppression on the final line of a multiline match is honored.
    /// </summary>
    [TestMethod]
    [DataRow("BEGIN\ntoken-1234\nEND # gitleaks:allow\n", FindingPositionKind.GitleaksUtf8BytesInclusive)]
    [DataRow("BEGIN\ntoken-1234\nEND # gitleaks:allow", FindingPositionKind.UnicodeCodePointsExclusive)]
    public void ScanSuppressesMultilineMatchFromFinalLine(string text, FindingPositionKind positionKind)
    {
        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(text),
            "secret.txt",
            CompileMultilineTokenRule())
        {
            PositionKind = positionKind,
        });

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that line-target allowlists inspect every line touched by a match.
    /// </summary>
    [TestMethod]
    [DataRow("BEGIN\ntoken-1234\nEND # fixture\n", FindingPositionKind.GitleaksUtf8BytesInclusive)]
    [DataRow("BEGIN\ntoken-1234\nEND # fixture", FindingPositionKind.UnicodeCodePointsExclusive)]
    public void ScanAppliesLineAllowlistAcrossMultilineMatch(string text, FindingPositionKind positionKind)
    {
        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(text),
            "secret.txt",
            CompileMultilineTokenRule(SecretAllowlist.Create(regexTarget: AllowlistRegexTarget.Line, regexPatterns: ["# fixture"])))
        {
            PositionKind = positionKind,
        });

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies a Gitleaks-compatible multiline match that runs onto an unterminated final line keeps Gitleaks' location.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 1:1-1:0 and a line that stops at the match end, so neither inline suppression nor a
    /// line allowlist after the match applies (detect/location.go).
    /// </remarks>
    [TestMethod]
    [DataRow(" # gitleaks:allow", false)]
    [DataRow(" # fixture", true)]
    public void ScanReportsGitleaksMultilineMatchEndingOnUnterminatedFinalLine(string suffix, bool useAllowlist)
    {
        CompiledRuleSet rules = useAllowlist
            ? CompileMultilineTokenRule(SecretAllowlist.Create(regexTarget: AllowlistRegexTarget.Line, regexPatterns: ["# fixture"]))
            : CompileMultilineTokenRule();

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(string.Concat("BEGIN\ntoken-1234\nEND", suffix)),
            "a.txt",
            rules)));

        Assert.AreEqual("token-1234", finding.Secret);
        Assert.AreEqual("BEGIN\ntoken-1234\nEND", finding.Match);
        Assert.AreEqual("BEGIN\ntoken-1234\nEND", finding.Line);
        Assert.AreEqual(1, finding.StartLine);
        Assert.AreEqual(1, finding.StartColumn);
        Assert.AreEqual(1, finding.EndLine);
        Assert.AreEqual(0, finding.EndColumn);
    }

    /// <summary>
    /// Verifies Gitleaks-compatible findings on an unterminated final line see inline suppression earlier in the input.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 takes the line of a match that starts on an unterminated final line from the start of the input,
    /// so <c>gitleaks:allow</c> on an earlier line suppresses it (detect/location.go).
    /// </remarks>
    [TestMethod]
    public void ScanAppliesGitleaksInlineSuppressionFromEarlierLineToUnterminatedFinalLine()
    {
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> unterminated = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("note # gitleaks:allow\nvalue token-12345"),
            "a.txt",
            rules));
        IReadOnlyList<Finding> terminated = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("note # gitleaks:allow\nvalue token-12345\n"),
            "a.txt",
            rules));
        IReadOnlyList<Finding> native = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("note # gitleaks:allow\nvalue token-12345"),
            "a.txt",
            rules)
        {
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        });

        Assert.IsEmpty(unterminated);
        Finding finding = Assert.ContainsSingle(terminated);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(8, finding.StartColumn);
        Assert.AreEqual("\nvalue token-12345", finding.Line);
        Assert.ContainsSingle(native);
    }

    /// <summary>
    /// Verifies a Gitleaks-compatible match that starts on a newline reports the next line, as Gitleaks does.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 2:1-2:6 for this match (detect/location.go).
    /// </remarks>
    [TestMethod]
    public void ScanReportsGitleaksMatchStartingOnNewlineAtNextLine()
    {
        SecretRule rule = SecretRule.Create("newline", "Newline", "\\nkey=[0-9]+");

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("first\nkey=12\nlast\n"),
            "a.txt",
            new RuleSet([rule]))));

        Assert.AreEqual("key=12", finding.Match);
        Assert.AreEqual("\nkey=12", finding.Line);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(1, finding.StartColumn);
        Assert.AreEqual(2, finding.EndLine);
        Assert.AreEqual(6, finding.EndColumn);
    }

    /// <summary>
    /// Verifies Gitleaks' duplicate filter compares reported start lines, so a generic match that starts on a newline is
    /// dropped by the specific finding for the same secret on the next line.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports the generic match on the line after the newline, beside the vendor finding, and drops it
    /// (detect/utils.go filter). Reporting the generic match on the newline's own line kept it as a second finding.
    /// </remarks>
    /// <param name="input">The scanned text.</param>
    /// <param name="vendorStartLine">The start line of the vendor finding.</param>
    [TestMethod]
    [DataRow("a\nkey=123456\n", 2)]
    [DataRow("a \nkey=123456\n", 2)]
    [DataRow("a\n\nkey=123456\n", 3)]
    [DataRow("a key=123456\n", 1)]
    public void ScanFiltersGitleaksGenericDuplicateByReportedStartLine(string input, int vendorStartLine)
    {
        var ruleSet = new RuleSet([
            SecretRule.Create("generic-key", "Generic key", "\\s?key=([0-9]{6,})", secretGroup: 1),
            SecretRule.Create("vendor-key", "Vendor key", "key=([0-9]{6,})", secretGroup: 1),
        ]);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(Encoding.UTF8.GetBytes(input), "a.txt", ruleSet));

        Finding finding = Assert.ContainsSingle(findings);
        Assert.AreEqual("vendor-key", finding.RuleID);
        Assert.AreEqual("123456", finding.Secret);
        Assert.AreEqual(vendorStartLine, finding.StartLine);
    }

    /// <summary>
    /// Verifies that per-rule regex allowlists suppress matching findings.
    /// </summary>
    [TestMethod]
    public void ScanAppliesRuleRegexAllowlist()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=AKIALALEMEL33243OLIA");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "aws-access-key",
                "AWS Access Key",
                "AKIA[0-9A-Z]{16}",
                allowlists: [
                    SecretAllowlist.Create(regexPatterns: ["AKIALALEMEL33243OLIA"]),
                ]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that global path allowlists suppress findings from matching files.
    /// </summary>
    [TestMethod]
    public void ScanAppliesGlobalPathAllowlist()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=AKIA1234567890ABCDEF");
        RuleSet sourceRules = new(
            [
                SecretRule.Create(
                    "aws-access-key",
                    "AWS Access Key",
                    "AKIA[0-9A-Z]{16}"),
            ],
            [
                SecretAllowlist.Create(pathPatterns: ["vendor/"]),
            ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "vendor/secret.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that per-rule path allowlists suppress matching files before content matching.
    /// </summary>
    [TestMethod]
    public void ScanAppliesRulePathAllowlist()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=AKIA1234567890ABCDEF");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "aws-access-key",
                "AWS Access Key",
                "AKIA[0-9A-Z]{16}",
                allowlists: [
                    SecretAllowlist.Create(pathPatterns: ["vendor/"]),
                ]),
        ]));

        IReadOnlyList<Finding> allowed = SecretScanner.Scan(new ScanRequest(input, "vendor/secret.txt", rules));
        IReadOnlyList<Finding> detected = SecretScanner.Scan(new ScanRequest(input, "src/secret.txt", rules));

        Assert.IsEmpty(allowed);
        Assert.HasCount(1, detected);
    }

    /// <summary>
    /// Verifies that allowlist regexTarget can suppress based on the source line.
    /// </summary>
    [TestMethod]
    public void ScanAppliesAllowlistRegexTargetLine()
    {
        byte[] input = Encoding.UTF8.GetBytes("prefix token-1234 # test fixture");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "token",
                "Token",
                "token-([0-9]+)",
                allowlists: [
                    SecretAllowlist.Create(
                        regexTarget: AllowlistRegexTarget.Line,
                        regexPatterns: ["test fixture"]),
                ]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that AND allowlists require every configured check.
    /// </summary>
    [TestMethod]
    public void ScanRequiresEveryAllowlistCheckForAndCondition()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-1234");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "token",
                "Token",
                "token-([0-9]+)",
                allowlists: [
                    SecretAllowlist.Create(
                        condition: AllowlistCondition.And,
                        pathPatterns: [@"\.txt$"],
                        regexPatterns: ["1234"]),
                ]),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> allowed = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));
        IReadOnlyList<Finding> detected = SecretScanner.Scan(new ScanRequest(input, "secret.py", rules));

        Assert.IsEmpty(allowed);
        Assert.HasCount(1, detected);
    }

    /// <summary>
    /// Verifies that global AND allowlists defer finding-dependent checks until after a match.
    /// </summary>
    [TestMethod]
    public void ScanRequiresEveryGlobalAllowlistCheckForAndCondition()
    {
        RuleSet sourceRules = new(
            [
                SecretRule.Create(
                    "token",
                    "Token",
                    "token-([0-9]+)"),
            ],
            [
                SecretAllowlist.Create(
                    condition: AllowlistCondition.And,
                    pathPatterns: [@"\.txt$"],
                    regexPatterns: ["1234"]),
            ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> allowed = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("token-1234"),
            "secret.txt",
            rules));
        IReadOnlyList<Finding> pathOnly = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("token-5678"),
            "secret.txt",
            rules));
        IReadOnlyList<Finding> regexOnly = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes("token-1234"),
            "secret.py",
            rules));

        Assert.IsEmpty(allowed);
        Assert.HasCount(1, pathOnly);
        Assert.HasCount(1, regexOnly);
    }

    /// <summary>
    /// Verifies that global path allowlists support long paths and Windows separator patterns.
    /// </summary>
    [TestMethod]
    public void GlobalPathAllowlistMatchesLongWindowsSeparatorPath()
    {
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet(
            [SecretRule.Create("token", "Token", "token-[0-9]+")],
            [SecretAllowlist.Create(pathPatterns: [@"\\generated\\"])]));
        string longPrefix = new('a', 600);

        Assert.IsTrue(rules.IsGlobalPathAllowed($"{longPrefix}/generated/secret.txt"));
        Assert.IsFalse(rules.IsGlobalPathAllowed($"{longPrefix}/source/secret.txt"));
    }

    /// <summary>
    /// Verifies that base64 decoded findings report decoded text with Gitleaks' original source location.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 2:10-2:29, and its line for a match after the first line starts with the newline.
    /// </remarks>
    [TestMethod]
    public void ScanFindsBase64EncodedSecretWithOriginalLocation()
    {
        byte[] input = Encoding.UTF8.GetBytes("before\nencoded=dG9rZW4tMTIzNDU2Nzg5\nafter\n");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("token-123456789", finding.Secret);
        Assert.AreEqual("token-123456789", finding.Match);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(10, finding.StartColumn);
        Assert.AreEqual(2, finding.EndLine);
        Assert.AreEqual(29, finding.EndColumn);
        Assert.AreEqual("\nencoded=dG9rZW4tMTIzNDU2Nzg5", finding.Line);
        Assert.AreEqual("secret.txt:token:2", finding.Fingerprint);
        Assert.AreEqual("decoded:base64 decode-depth:1", string.Join(' ', finding.Tags));
    }

    /// <summary>
    /// Verifies Gitleaks-compatible scans decode base64 only when the text before padding has 16 or more characters.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 does not decode <c>dG9rZW4tMTIzNDU=</c>, whose text before padding has 15 characters
    /// (detect/codec/encodings.go).
    /// </remarks>
    [TestMethod]
    public void ScanSkipsGitleaksBase64CandidateShorterThanSixteenCharacters()
    {
        byte[] input = Encoding.UTF8.GetBytes("before\nencoded=dG9rZW4tMTIzNDU=\nafter\n");

        IReadOnlyList<Finding> strict = SecretScanner.Scan(new ScanRequest(input, "secret.txt", CompileTokenRule()));
        IReadOnlyList<Finding> native = SecretScanner.Scan(new ScanRequest(input, "secret.txt", CompileTokenRule())
        {
            EnableNativeDecoding = true,
        });

        Assert.IsEmpty(strict);
        Assert.AreEqual("token-12345", Assert.ContainsSingle(native).Secret);
    }

    /// <summary>
    /// Verifies that a plain match abutting a decoded segment does not inherit that segment's decode metadata.
    /// </summary>
    [TestMethod]
    public void ScanDoesNotTagPlainSecretAbuttingDecodedSegment()
    {
        byte[] input = Encoding.UTF8.GetBytes("aGVsbG8td29ybGQ=token-12345");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.IsNotEmpty(findings);
        foreach (Finding finding in findings)
        {
            Assert.AreEqual("token-12345", finding.Secret);
            Assert.DoesNotContain("decoded:base64", finding.Tags);
            Assert.IsEmpty(finding.DecodePath);
        }
    }

    /// <summary>
    /// Verifies that long non-decoding base64-like tokens do not cause repeated decoder probes.
    /// </summary>
    [TestMethod]
    [Timeout(5000, CooperativeCancellation = true)]
    public void ScanSkipsLongNonDecodingBase64LikeToken()
    {
        byte[] input = Encoding.UTF8.GetBytes(new string('a', 100_000) + "\nencoded=dG9rZW4tMTIzNDU2Nzg5\n");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("token-123456789", finding.Secret);
        Assert.AreEqual("\nencoded=dG9rZW4tMTIzNDU2Nzg5", finding.Line);
        Assert.Contains("decoded:base64", finding.Tags);
    }

    /// <summary>
    /// Verifies that Unicode code point encoded findings report decoded text with Gitleaks' original source location.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 2:10-3:1: its code point pattern consumes the whitespace after the last code point,
    /// including the newline.
    /// </remarks>
    [TestMethod]
    public void ScanFindsUnicodeCodePointEncodedSecretWithOriginalLocation()
    {
        byte[] input = Encoding.UTF8.GetBytes(
            "before\nencoded=U+0074 U+006f U+006b U+0065 U+006e U+002d U+0031 U+0032 U+0033 U+0034 U+0035\nafter\n");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("token-12345", finding.Secret);
        Assert.AreEqual("token-12345", finding.Match);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(10, finding.StartColumn);
        Assert.AreEqual(3, finding.EndLine);
        Assert.AreEqual(1, finding.EndColumn);
        Assert.AreEqual(
            "\nencoded=U+0074 U+006f U+006b U+0065 U+006e U+002d U+0031 U+0032 U+0033 U+0034 U+0035\nafter",
            finding.Line);
        Assert.AreEqual("secret.txt:token:2", finding.Fingerprint);
        Assert.Contains("decoded:unicode", finding.Tags);
        Assert.Contains("decode-depth:1", finding.Tags);
    }

    /// <summary>
    /// Verifies that Unicode escape encoded findings report decoded text with Gitleaks' original source location.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 2:10-2:86.
    /// </remarks>
    [TestMethod]
    public void ScanFindsUnicodeEscapeEncodedSecretWithOriginalLocation()
    {
        byte[] input = Encoding.UTF8.GetBytes(
            """
            before
            encoded=\\u0074\\u006f\\u006b\\u0065\\u006e\\u002d\\u0031\\u0032\\u0033\\u0034\\u0035
            after
            """);
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("token-12345", finding.Secret);
        Assert.AreEqual("token-12345", finding.Match);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(10, finding.StartColumn);
        Assert.AreEqual(2, finding.EndLine);
        Assert.AreEqual(86, finding.EndColumn);
        Assert.AreEqual(
            "\nencoded=\\\\u0074\\\\u006f\\\\u006b\\\\u0065\\\\u006e\\\\u002d\\\\u0031\\\\u0032\\\\u0033\\\\u0034\\\\u0035",
            finding.Line);
        Assert.Contains("decoded:unicode", finding.Tags);
        Assert.Contains("decode-depth:1", finding.Tags);
    }

    /// <summary>
    /// Verifies that the max-target byte cap skips content regex rules.
    /// </summary>
    [TestMethod]
    public void ScanHonorsMaxTargetBytesForContentRules()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-12345");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxTargetBytes: input.Length - 1));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies that the max-target byte cap does not suppress path-only rules.
    /// </summary>
    [TestMethod]
    public void ScanKeepsPathOnlyRulesWhenMaxTargetBytesIsExceeded()
    {
        byte[] input = Encoding.UTF8.GetBytes("oversized content");
        RuleSet sourceRules = new([
            SecretRule.Create(
                "path-secret",
                "Path Secret",
                string.Empty,
                pathPattern: @"secret\.txt$"),
        ]);
        CompiledRuleSet rules = CompiledRuleSet.Compile(sourceRules);

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxTargetBytes: input.Length - 1));

        Assert.HasCount(1, findings);
        Assert.AreEqual("path-secret", findings[0].RuleID);
        Assert.AreEqual("file detected: secret.txt", findings[0].Match);
    }

    /// <summary>
    /// Verifies that symlink paths flow into findings without changing fingerprints.
    /// </summary>
    [TestMethod]
    public void ScanIncludesSymlinkFileInFindings()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-12345");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "target.txt", rules, symlinkFile: "link.txt"));

        Assert.HasCount(1, findings);
        Assert.AreEqual("target.txt", findings[0].File);
        Assert.AreEqual("link.txt", findings[0].SymlinkFile);
        Assert.AreEqual("target.txt:token:1", findings[0].Fingerprint);
    }

    /// <summary>
    /// Verifies that recursive decoding honors the configured maximum depth.
    /// </summary>
    [TestMethod]
    public void ScanHonorsMaxDecodeDepth()
    {
        byte[] input = Encoding.UTF8.GetBytes(
            "encoded=%64%47%39%72%5a%57%34%74%4d%54%49%7a%4e%44%55%32%4e%7a%67%35");
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> shallowFindings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxDecodeDepth: 1));
        IReadOnlyList<Finding> recursiveFindings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxDecodeDepth: 2));

        Assert.IsEmpty(shallowFindings);
        Assert.HasCount(1, recursiveFindings);
        Finding finding = recursiveFindings[0];
        Assert.AreEqual("token-123456789", finding.Secret);
        Assert.AreEqual(9, finding.StartColumn);
        Assert.AreEqual(68, finding.EndColumn);
        Assert.Contains("decoded:percent", finding.Tags);
        Assert.Contains("decoded:base64", finding.Tags);
        Assert.Contains("decode-depth:2", finding.Tags);
        Assert.HasCount(2, finding.DecodePath);
        Assert.AreEqual("percent", finding.DecodePath[0]);
        Assert.AreEqual("base64", finding.DecodePath[1]);
    }

    /// <summary>
    /// Verifies that decoding time grows linearly with the number of encoded values. Each pass used to compare every
    /// encoded value with every value of the previous pass, so 60,000 doubly encoded values took about a minute in a
    /// Debug build; they now take under a second.
    /// </summary>
    /// <param name="enableNativeDecoding">Whether to use the native decoder instead of Gitleaks' decoder.</param>
    [TestMethod]
    [DoNotParallelize]
    [DataRow(false)]
    [DataRow(true)]
    public void ScanDecodesManyNestedValuesInLinearTime(bool enableNativeDecoding)
    {
        const int ValueCount = 60_000;
        var text = new StringBuilder(ValueCount * 64);
        for (int i = 0; i < ValueCount; i++)
        {
            string value = string.Create(CultureInfo.InvariantCulture, $"value-{i:D8}-padding");
            text.Append("k = ").Append(EncodeBase64Twice(value)).Append('\n');
        }

        text.Append("k = ").Append(EncodeBase64Twice("token-123456789")).Append('\n');
        byte[] input = Encoding.UTF8.GetBytes(text.ToString());

        var stopwatch = Stopwatch.StartNew();
        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", CompileTokenRule(), maxDecodeDepth: 3)
        {
            EnableNativeDecoding = enableNativeDecoding,
        });
        stopwatch.Stop();

        Assert.IsLessThan(TimeSpan.FromSeconds(15), stopwatch.Elapsed);
        Finding finding = Assert.ContainsSingle(findings);
        Assert.AreEqual("token-123456789", finding.Secret);
        Assert.AreEqual(ValueCount + 1, finding.StartLine);
        Assert.AreEqual(ValueCount + 1, finding.EndLine);
        Assert.Contains("base64", finding.DecodePath);
        Assert.HasCount(2, finding.DecodePath);
    }

    private static string EncodeBase64Twice(string value)
    {
        return Convert.ToBase64String(Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.ASCII.GetBytes(value))));
    }

    /// <summary>
    /// Verifies a decode pass without candidates does not copy the complete input.
    /// </summary>
    [TestMethod]
    public void ScanReusesOriginalInputWhenNoDecodeCandidateExists()
    {
        byte[] input = GC.AllocateUninitializedArray<byte>(100_000);
        input.AsSpan().Fill((byte)'!');
        SecretRule rule = SecretRule.Create("decode-allocation", "Decode allocation test", "never-match");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));
        var request = new ScanRequest(input, "input.txt", rules, maxDecodeDepth: 5);
        Assert.IsEmpty(SecretScanner.Scan(request));

        long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        for (int iteration = 0; iteration < 8; iteration++)
        {
            Assert.IsEmpty(SecretScanner.Scan(request));
        }

        long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        Assert.IsLessThan(input.Length, allocated);
    }

    /// <summary>
    /// Verifies the native decoder accepts printable non-ASCII UTF-8 text, and the Gitleaks decoder does not.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 keeps decoded text only when every byte is printable ASCII, tab, or a line break
    /// (detect/codec/decoder.go).
    /// </remarks>
    [TestMethod]
    public void ScanDecodesPrintableUtf8Secret()
    {
        const string Secret = "token-éclair-12345";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Secret));
        SecretRule rule = SecretRule.Create("unicode-token", "Unicode token", Secret, keywords: ["token-"]);
        byte[] input = Encoding.UTF8.GetBytes(string.Concat("encoded=", encoded));

        IReadOnlyList<Finding> native = SecretScanner.Scan(new ScanRequest(input, "secret.txt", new RuleSet([rule]), maxDecodeDepth: 1)
        {
            EnableNativeDecoding = true,
        });
        IReadOnlyList<Finding> strict = SecretScanner.Scan(new ScanRequest(input, "secret.txt", new RuleSet([rule]), maxDecodeDepth: 1));

        Finding finding = Assert.ContainsSingle(native);
        Assert.AreEqual(Secret, finding.Secret);
        Assert.Contains("base64", finding.DecodePath);
        Assert.IsEmpty(strict);
    }

    /// <summary>
    /// Verifies the native decoder rejects decoded control characters, and the Gitleaks decoder keeps line breaks.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports this secret at 1:9-1:24.
    /// </remarks>
    [TestMethod]
    public void ScanRejectsDecodedUtf8ControlCharacters()
    {
        const string Secret = "token-\n12345";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Secret));
        SecretRule rule = SecretRule.Create("control-token", "Control token", "(?s)token-\\n12345", keywords: ["token-"]);
        byte[] input = Encoding.UTF8.GetBytes(string.Concat("encoded=", encoded));

        IReadOnlyList<Finding> native = SecretScanner.Scan(new ScanRequest(input, "secret.txt", new RuleSet([rule]), maxDecodeDepth: 1)
        {
            EnableNativeDecoding = true,
        });
        IReadOnlyList<Finding> strict = SecretScanner.Scan(new ScanRequest(input, "secret.txt", new RuleSet([rule]), maxDecodeDepth: 1));

        Assert.IsEmpty(native);
        Finding finding = Assert.ContainsSingle(strict);
        Assert.AreEqual(Secret, finding.Secret);
        Assert.AreEqual(9, finding.StartColumn);
        Assert.AreEqual(24, finding.EndColumn);
    }

    /// <summary>
    /// Verifies recursive decode segments map a Unicode secret to the complete original encoded span.
    /// </summary>
    [TestMethod]
    public void ScanMapsRecursiveUnicodeDecodeToOriginalSpan()
    {
        const string Secret = "token-éclair-12345";
        string base64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Secret));
        string encoded = PercentEncode(Encoding.ASCII.GetBytes(base64));
        string inputText = string.Concat("encoded=", encoded);
        SecretRule rule = SecretRule.Create("unicode-token", "Unicode token", Secret, keywords: ["token-"]);

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(inputText),
            "secret.txt",
            new RuleSet([rule]),
            maxDecodeDepth: 2)
        {
            EnableNativeDecoding = true,
            PositionKind = FindingPositionKind.UnicodeCodePointsExclusive,
        }));

        Assert.AreEqual(9, finding.StartColumn);
        Assert.AreEqual(inputText.Length + 1, finding.EndColumn);
        Assert.AreEqual(inputText, finding.Line);
        Assert.HasCount(2, finding.DecodePath);
        Assert.AreEqual("percent", finding.DecodePath[0]);
        Assert.AreEqual("base64", finding.DecodePath[1]);
    }

    /// <summary>
    /// Verifies that dense finding position mapping stays responsive on large files.
    /// </summary>
    [TestMethod]
    [Timeout(10000, CooperativeCancellation = true)]
    public void ScanManyFindingsKeepsSourcePositionsResponsive()
    {
        const int lineCount = 20_000;
        var builder = new StringBuilder(lineCount * 12);
        for (int i = 0; i < lineCount; i++)
        {
            builder.Append("token-12345\n");
        }

        byte[] input = Encoding.UTF8.GetBytes(builder.ToString());
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules));

        Assert.HasCount(lineCount, findings);
        Assert.AreEqual(lineCount, findings[^1].StartLine);
        Assert.AreEqual(2, findings[^1].StartColumn);
    }

    /// <summary>
    /// Verifies that scan cancellation can stop a large file before all matches are processed.
    /// </summary>
    [TestMethod]
    public void ScanStopsWhenCancellationIsRequested()
    {
        const int lineCount = 1_000;
        var builder = new StringBuilder(lineCount * 12);
        for (int i = 0; i < lineCount; i++)
        {
            builder.Append("token-12345\n");
        }

        byte[] input = Encoding.UTF8.GetBytes(builder.ToString());
        CompiledRuleSet rules = CompileTokenRule();
        int checks = 0;

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            isCancellationRequested: () => ++checks > 25));

        Assert.IsLessThan(lineCount, findings.Count);
    }

    /// <summary>
    /// Verifies that a canceled token stops scanning through the public request API.
    /// </summary>
    [TestMethod]
    public void ScanStopsWhenCancellationTokenIsCanceled()
    {
        byte[] input = Encoding.UTF8.GetBytes("token-12345\n");
        CompiledRuleSet rules = CompileTokenRule();
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            cancellationToken: cancellation.Token));

        Assert.IsEmpty(findings);
    }

    private static CompiledRuleSet CompileMultilineTokenRule(params SecretAllowlist[] allowlists)
    {
        return CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "multiline-token",
                "Multiline token",
                "(?s)BEGIN\\n(token-[0-9]+)\\nEND",
                secretGroup: 1,
                keywords: ["BEGIN"],
                allowlists: allowlists),
        ]));
    }

    private static CompiledRuleSet CompileTokenRule()
    {
        return CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "token",
                "Token",
                "token-[0-9]+"),
        ]));
    }

    private static byte[] EncodeUtf16WithBom(string value, bool bigEndian)
    {
        var encoding = new UnicodeEncoding(bigEndian, byteOrderMark: true, throwOnInvalidBytes: true);
        byte[] preamble = encoding.GetPreamble();
        byte[] content = encoding.GetBytes(value);
        var result = new byte[preamble.Length + content.Length];
        preamble.CopyTo(result, 0);
        content.CopyTo(result, preamble.Length);
        return result;
    }

    private static string PercentEncode(ReadOnlySpan<byte> value)
    {
        var builder = new StringBuilder(value.Length * 3);
        foreach (byte item in value)
        {
            builder.Append('%');
            builder.Append(item.ToString("X2", CultureInfo.InvariantCulture));
        }

        return builder.ToString();
    }

    /// <summary>
    /// Verifies that compatibility matching removes a consumed trailing line feed before capture and position calculation.
    /// </summary>
    [TestMethod]
    public void ScanTrimsConsumedTrailingLineFeed()
    {
        byte[] input = Encoding.UTF8.GetBytes("PASSWORD=hunter2abcdef\n");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "password",
                "Password",
                "(?i)password=([a-z0-9]{10,})\\n?",
                secretGroup: 1,
                keywords: ["password"]),
        ]));

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)));

        Assert.AreEqual("PASSWORD=hunter2abcdef", finding.Match);
        Assert.AreEqual("hunter2abcdef", finding.Secret);
        Assert.AreEqual(22, finding.EndColumn);
        Assert.AreEqual(1, finding.EndLine);
    }

    /// <summary>
    /// Verifies that an explicitly selected nonparticipating capture remains empty.
    /// </summary>
    [TestMethod]
    public void ScanKeepsNonparticipatingSecretGroupEmpty()
    {
        byte[] input = Encoding.UTF8.GetBytes("key=ABCDEFGHIJKLMNOPQRST");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "optional-group",
                "Optional group",
                "(?:token=([a-z0-9]{10,})|key=[A-Z]{20})",
                secretGroup: 1,
                keywords: ["key"]),
        ]));

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)));

        Assert.AreEqual(string.Empty, finding.Secret);
        Assert.AreEqual("key=ABCDEFGHIJKLMNOPQRST", finding.Match);
    }

    /// <summary>
    /// Verifies that non-ASCII keywords use Unicode-aware case folding.
    /// </summary>
    [TestMethod]
    public void ScanMatchesUnicodeKeywordIgnoringCase()
    {
        byte[] input = Encoding.UTF8.GetBytes("CAFÉ=token-12345");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "unicode-keyword",
                "Unicode keyword",
                "(?i)café=(token-[0-9]+)",
                secretGroup: 1,
                keywords: ["café"]),
        ]));

        Finding finding = Assert.ContainsSingle(SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules)));

        Assert.AreEqual("token-12345", finding.Secret);
    }

    /// <summary>
    /// Verifies that compatibility target-size checks use Gitleaks' integer megabyte window.
    /// </summary>
    [TestMethod]
    public void ScanUsesGitleaksMaxTargetMegabyteWindow()
    {
        byte[] input = GC.AllocateUninitializedArray<byte>(1_400_000);
        input.AsSpan().Fill((byte)'x');
        "token-12345"u8.CopyTo(input.AsSpan(input.Length - 11));
        CompiledRuleSet rules = CompileTokenRule();

        IReadOnlyList<Finding> nativeFindings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            maxDecodeDepth: 0,
            maxTargetBytes: 1_000_000));
        IReadOnlyList<Finding> compatibilityFindings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            maxDecodeDepth: 0,
            maxTargetBytes: 1_000_000,
            useGitleaksMaxTargetSemantics: true));

        Assert.IsEmpty(nativeFindings);
        Assert.HasCount(1, compatibilityFindings);
    }

    private static CompiledRuleSet CompileAwsCredentialPairRule()
    {
        return CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "picket-aws-access-key-pair",
                "Detected an AWS access key ID paired with a secret access key.",
                "(?i)(?:aws[_ -]?access[_ -]?key[_ -]?id|secret[_ -]?access[_ -]?key)",
                entropy: 4.25,
                keywords: ["akia", "aws_secret_access_key"]),
        ]));
    }

    private static CompiledRuleSet CompileGenericApiKeyRule()
    {
        RuleSet sourceRules = GitleaksConfigLoader.FromToml(
            """
            [[rules]]
            id = "generic-api-key"
            description = "Generic API Key"
            regex = '''(?i)[\w.-]{0,50}?(?:access|auth|(?-i:[Aa]pi|API)|credential|creds|key|passw(?:or)?d|secret|token)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)[\x60'"\s=]{0,5}([\w.=-]{10,150}|[a-z0-9][a-z0-9+/]{11,}={0,3})(?:[\x60'"\s;]|\\[nr]|$)'''
            entropy = 3.5
            keywords = ["key", "api"]
            """,
            "memory");
        return CompiledRuleSet.Compile(sourceRules);
    }

    private static CompiledRuleSet CompileGenericPrecedenceRules()
    {
        return CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create(
                "generic-oracle-token",
                "Generic token",
                "token\\s*=\\s*(secret-[0-9]{5})",
                secretGroup: 1,
                keywords: ["token"]),
            SecretRule.Create(
                "provider-oracle-token",
                "Provider token",
                "prefix-secret-[0-9]{5}-suffix",
                keywords: ["prefix-secret-"]),
        ]));
    }

    private static RuleSet SelectRules(RuleSet ruleSet, string ruleId)
    {
        var rules = new List<SecretRule>(1);
        for (int i = 0; i < ruleSet.Rules.Count; i++)
        {
            SecretRule rule = ruleSet.Rules[i];
            if (rule.Id.Equals(ruleId, StringComparison.Ordinal))
            {
                rules.Add(rule);
                break;
            }
        }

        Assert.HasCount(1, rules);
        return new RuleSet(rules, ruleSet.Allowlists, ruleSet.RegexesPrevalidated);
    }

    private static List<string> CreateRuleIds(RuleSet ruleSet)
    {
        var ruleIds = new List<string>(ruleSet.Rules.Count);
        for (int i = 0; i < ruleSet.Rules.Count; i++)
        {
            ruleIds.Add(ruleSet.Rules[i].Id);
        }

        return ruleIds;
    }

    private static int CountFindings(IReadOnlyList<Finding> findings, string ruleId)
    {
        int count = 0;
        for (int i = 0; i < findings.Count; i++)
        {
            if (findings[i].RuleID.Equals(ruleId, StringComparison.Ordinal))
            {
                count++;
            }
        }

        return count;
    }

    private static string FindRepositoryRoot()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null)
        {
            if (File.Exists(Path.Combine(directory, "Picket.slnx")))
            {
                return directory;
            }

            directory = Directory.GetParent(directory)?.FullName;
        }

        throw new DirectoryNotFoundException("Could not locate repository root.");
    }

    private static string CreateAwsAccessKeyId()
    {
        return string.Concat("AKIA", "XYZDQCEN4B6JSJQI");
    }

    private static string CreateAwsSecretAccessKey()
    {
        return string.Concat("Tg0pz8Jii8hkLx4+", "PnUisM8GmKs3a2", "DK+9qz/lie");
    }

    private static string CreateGitHubPat()
    {
        return CreateGitHubClassicToken("ghp_");
    }

    private static string CreateGitHubClassicToken(string prefix)
    {
        return string.Concat(prefix, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }

    private static string CreateDatabaseConnectionUrl()
    {
        return "postgresql://app_user:picket-db-password-123@db.internal.local:5432/appdb?sslmode=require";
    }

    private static string CreateSourcegraphAccessToken()
    {
        return new string([
            's', 'g', 'p', '_',
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
            '0', '1', '2', '3', '4', '5', '6', '7']);
    }
}

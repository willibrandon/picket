using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using System.Diagnostics;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests that native scans keep one finding for each secret, reported by the most specific rule.
/// </summary>
[TestClass]
public sealed class NativeFindingPrecedenceTests
{
    private static readonly Lazy<RuleSet> s_nativeRuleSet = new(PicketConfigLoader.LoadDefaultRuleSet);

    /// <summary>
    /// Verifies that a Jira token assigned to a password field is reported by the Atlassian rule, not also by the
    /// generated-password catch-all.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsJiraTokenOnce()
    {
        string token = string.Concat("VDOheDe1sSCe", "GkuTARhkFDE2");
        string input = $"public static final String JIRA_PASSWORD = \"{token}\";\n";

        IReadOnlyList<Finding> findings = ScanNative("Jira.java", input);

        AssertFindings(findings, ("atlassian-api-token", token));
    }

    /// <summary>
    /// Verifies that an AWS access key ID in a Kubernetes Secret is reported by the AWS rule, not also by the Kubernetes
    /// Secret catch-all.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsAwsKeyIdInKubernetesSecretOnce()
    {
        string accessKeyId = CreateAwsAccessKeyId();
        string input = $"apiVersion: v1\nkind: Secret\nmetadata:\n  name: aws\ntype: Opaque\ndata:\n  aws_key_id: {accessKeyId}\n";

        IReadOnlyList<Finding> findings = ScanNative("secret.yaml", input);

        AssertFindings(findings, ("aws-access-token", accessKeyId));
    }

    /// <summary>
    /// Verifies that a service-account private key is reported once, by the service-account rule, although the
    /// Gitleaks private-key rule reads the same key with escaped newlines.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsServiceAccountPrivateKeyOnce()
    {
        string json = CreateServiceAccountJson(out string privateKey);

        IReadOnlyList<Finding> nativeFindings = ScanNative("service-account.json", json);
        IReadOnlyList<Finding> strictFindings = ScanStrict("service-account.json", json);

        AssertFindings(nativeFindings, ("picket-gcp-service-account-key", privateKey));
        AssertFindings(strictFindings, ("private-key", privateKey.TrimEnd('\n').Replace("\n", "\\n", StringComparison.Ordinal)));
    }

    /// <summary>
    /// Verifies that an AWS secret access key is reported once, by the key-pair rule whose match starts on the key ID
    /// line, and not also by the generic rule on the secret's own line.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsAwsKeyPairSecretOnce()
    {
        string accessKeyId = CreateAwsAccessKeyId();
        string secretAccessKey = CreateAwsSecretAccessKey();
        string input = $"[default]\naws_access_key_id = {accessKeyId}\naws_secret_access_key = {secretAccessKey}\n";

        IReadOnlyList<Finding> nativeFindings = ScanNative("credentials", input);
        IReadOnlyList<Finding> strictFindings = ScanStrict("credentials", input);

        AssertFindings(
            nativeFindings,
            ("aws-access-token", accessKeyId),
            ("picket-aws-access-key-pair", secretAccessKey));
        Finding pair = nativeFindings.Single(static finding => finding.RuleID == "picket-aws-access-key-pair");
        Assert.AreEqual(2, pair.StartLine);
        Assert.AreEqual(3, pair.EndLine);
        AssertFindings(
            strictFindings,
            ("aws-access-token", accessKeyId),
            ("generic-api-key", secretAccessKey));
    }

    /// <summary>
    /// Verifies that a base64 value in a Kubernetes Secret is reported once, decoded, although the decode pass and the
    /// generated-password rule also read it.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsKubernetesSecretBase64ValueOnce()
    {
        const string Password = "Xk9mQ2pLm4zR7vB3";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Password));
        string input = $"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ntype: Opaque\ndata:\n  password: {encoded}\n";

        IReadOnlyList<Finding> findings = ScanNative("k8s.yaml", input);

        string[] expectedDecodePath = ["kubernetes-base64"];
        AssertFindings(findings, ("picket-kubernetes-secret", Password));
        CollectionAssert.AreEqual(expectedDecodePath, findings[0].DecodePath.ToArray());
    }

    /// <summary>
    /// Verifies that the rule definition decides whether a rule is a catch-all in native scans, falling back to the
    /// Gitleaks rule ID convention only when the definition does not say, while strict scans always use the rule ID. The
    /// vendor token contains the catch-all secret without being the same secret, so only a catch-all rule defers to the
    /// vendor rule.
    /// </summary>
    /// <param name="catchAllId">The ID of the rule whose secret is part of the vendor token.</param>
    /// <param name="generic">The rule's <c>generic</c> setting, or <see langword="null" /> when it does not say.</param>
    /// <param name="expectedNativeCount">The number of native findings.</param>
    /// <param name="expectedStrictCount">The number of strict findings.</param>
    [TestMethod]
    [DataRow("catch-all-token", true, 1, 2)]
    [DataRow("catch-all-token", null, 2, 2)]
    [DataRow("generic-token", null, 1, 1)]
    [DataRow("generic-token", false, 2, 1)]
    public void NativeScanTakesGenericFromRuleDefinition(
        string catchAllId,
        bool? generic,
        int expectedNativeCount,
        int expectedStrictCount)
    {
        var ruleSet = new RuleSet([
            SecretRule.Create(catchAllId, "Catch-all token", "token\\s*=\\s*\"vtk_([^\"]+)\"", secretGroup: 1, generic: generic),
            SecretRule.Create("vendor-token", "Vendor token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
        ]);
        const string Input = "token = \"vtk_0123456789abcdef\"";

        IReadOnlyList<Finding> nativeFindings = Scan("settings.txt", Input, ruleSet, native: true);
        IReadOnlyList<Finding> strictFindings = Scan("settings.txt", Input, ruleSet, native: false);

        Assert.HasCount(expectedNativeCount, nativeFindings);
        Assert.HasCount(expectedStrictCount, strictFindings);
        Assert.Contains("vendor-token", nativeFindings.Select(static finding => finding.RuleID));
    }

    /// <summary>
    /// Verifies that an Artifactory API key and reference token are reported once each by native scans, by the
    /// Artifactory rules, although the JFrog rules read the same tokens; strict scans report both rules, as Gitleaks
    /// does.
    /// </summary>
    [TestMethod]
    public void NativeDefaultReportsArtifactoryTokensOnce()
    {
        string apiKey = string.Concat("AKCp6hsSDCiugj0RRMnTQAZypzPeGuXryX4C2", "gfcFwsibqCWX1hFZ14T0eiw7IoMZfZdHzWcX");
        string referenceToken = string.Concat("cmVmdVZVtj98N4w8hm1jL3IQeUszgjF7", "BXrIM3GjUgYrW5Tw1fVlLhf5DYddQ8nq");
        string input = $"artifactory_api_key = \"{apiKey}\"\nartifactory_token = \"{referenceToken}\"\n";

        IReadOnlyList<Finding> nativeFindings = ScanNative("settings.cfg", input);
        IReadOnlyList<Finding> strictFindings = ScanStrict("settings.cfg", input);

        AssertFindings(
            nativeFindings,
            ("artifactory-api-key", apiKey),
            ("artifactory-reference-token", referenceToken));
        AssertFindings(
            strictFindings,
            ("artifactory-api-key", apiKey),
            ("artifactory-reference-token", referenceToken),
            ("jfrog-api-key", apiKey),
            ("jfrog-identity-token", referenceToken));
    }

    /// <summary>
    /// Verifies that when two equally ranked rules report the same secret at the same place, native scans keep the
    /// finding from the rule declared first.
    /// </summary>
    /// <param name="firstRuleId">The rule declared first.</param>
    /// <param name="secondRuleId">The rule declared second.</param>
    [TestMethod]
    [DataRow("vendor-token", "partner-token")]
    [DataRow("partner-token", "vendor-token")]
    public void NativeScanBreaksDuplicateTieByRuleOrder(string firstRuleId, string secondRuleId)
    {
        var ruleSet = new RuleSet([
            SecretRule.Create(firstRuleId, "First token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
            SecretRule.Create(secondRuleId, "Second token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
        ]);

        IReadOnlyList<Finding> nativeFindings = Scan("settings.txt", "key = vtk_0123456789abcdef", ruleSet, native: true);
        IReadOnlyList<Finding> strictFindings = Scan("settings.txt", "key = vtk_0123456789abcdef", ruleSet, native: false);

        AssertFindings(nativeFindings, (firstRuleId, "vtk_0123456789abcdef"));
        AssertFindings(
            strictFindings,
            (firstRuleId, "vtk_0123456789abcdef"),
            (secondRuleId, "vtk_0123456789abcdef"));
    }

    /// <summary>
    /// Verifies that native scans decide duplicates by where each secret is in the file, so the same text at another
    /// place on the line is still reported, while strict scans keep the Gitleaks same-line check.
    /// </summary>
    [TestMethod]
    public void NativeScanDecidesDuplicatesBySecretLocation()
    {
        var ruleSet = new RuleSet([
            SecretRule.Create("generic-token", "Generic token", "token\\s*=\\s*\"([^\"]+)\"", secretGroup: 1),
            SecretRule.Create("vendor-token", "Vendor token", "vendor\\s*=\\s*(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
        ]);
        const string Input = "vendor = vtk_0123456789abcdef; token = \"vtk_0123456789abcdef\"";

        IReadOnlyList<Finding> nativeFindings = Scan("settings.txt", Input, ruleSet, native: true);
        IReadOnlyList<Finding> strictFindings = Scan("settings.txt", Input, ruleSet, native: false);

        string[] expectedNativeRules = ["generic-token", "vendor-token"];
        CollectionAssert.AreEquivalent(expectedNativeRules, nativeFindings.Select(static finding => finding.RuleID).ToArray());
        AssertFindings(strictFindings, ("vendor-token", "vtk_0123456789abcdef"));
    }

    /// <summary>
    /// Verifies that a specific finding is kept when another specific rule reports a different secret that contains it,
    /// such as a token inside <c>user:token</c> credentials.
    /// </summary>
    [TestMethod]
    public void NativeScanKeepsSpecificTokenInsideDifferentSecret()
    {
        var ruleSet = new RuleSet([
            SecretRule.Create("vendor-credential", "Vendor credential", "cred=(user:vtk_[a-z0-9]{16})", secretGroup: 1),
            SecretRule.Create("vendor-token", "Vendor token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
        ]);

        IReadOnlyList<Finding> findings = Scan("settings.txt", "cred=user:vtk_0123456789abcdef", ruleSet, native: true);

        AssertFindings(
            findings,
            ("vendor-credential", "user:vtk_0123456789abcdef"),
            ("vendor-token", "vtk_0123456789abcdef"));
    }

    /// <summary>
    /// Verifies that of two rules that rank alike and report the same token, the one whose match is the token itself
    /// wins over one that also matches the text around it, whatever the rule order.
    /// </summary>
    [TestMethod]
    public void NativeScanPrefersRuleMatchingTokenItself()
    {
        string token = string.Concat(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            ".eyJjb25maWRlbmNlIjowLjh9",
            ".kvRPfjAhLhtRTczoRgctVGp7KY1QVH3UBZM-gM0x8ec");
        string input = $"curl -L -H \"Authorization:{token}\" service1.local\n";
        var customRuleSet = new RuleSet([
            SecretRule.Create("keyword-token", "Keyword token", "auth\\s*=\\s*(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
            SecretRule.Create("vendor-token", "Vendor token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
        ]);

        IReadOnlyList<Finding> defaultFindings = ScanNative("curl.sh", input);
        IReadOnlyList<Finding> customFindings = Scan("settings.txt", "auth = vtk_0123456789abcdef", customRuleSet, native: true);

        AssertFindings(defaultFindings, ("jwt", token));
        AssertFindings(customFindings, ("vendor-token", "vtk_0123456789abcdef"));
    }

    /// <summary>
    /// Verifies that of two equally ranked rules that report one secret, one as written and one decoded, the copy as
    /// written wins, whatever the rule order and although the decoded match maps to just the encoded text.
    /// </summary>
    [TestMethod]
    public void NativeScanPrefersCopyAsWrittenAtEqualRank()
    {
        var ruleSet = new RuleSet([
            SecretRule.Create("decoded-token", "Decoded token", "\\b(vtk_[a-z0-9]{16})\\b", secretGroup: 1),
            SecretRule.Create("encoded-token", "Encoded token", "token=\"([A-Za-z0-9+/]{20,}={0,2})\"", secretGroup: 1),
        ]);
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes("vtk_0123456789abcdef"));

        IReadOnlyList<Finding> findings = Scan("settings.txt", $"token=\"{encoded}\"", ruleSet, native: true);

        AssertFindings(findings, ("encoded-token", encoded));
    }

    /// <summary>
    /// Verifies that a rule reporting one secret both as written and through a decoder keeps the copy as written, even
    /// when the decoded copy's source range is wider because a later C# concatenation was folded into it.
    /// </summary>
    [TestMethod]
    public void NativeScanKeepsUndecodedCopyOfSameSecret()
    {
        string input = string.Join(
            '\n',
            "class Pem",
            "{",
            "    string a = @\"",
            "        -----BEGIN PRIVATE KEY-----",
            "        c2xlZXA=",
            "        -----END PRIVATE KEY-----\";",
            "    string b =",
            "        \"-----BEGIN PUBLIC KEY-----\\n\" +",
            "        \"cGVubnk=\\n\" +",
            "        \"-----END PUBLIC KEY-----\";",
            "}",
            string.Empty);

        IReadOnlyList<Finding> findings = ScanNative("Pem.cs", input);

        Finding finding = Assert.ContainsSingle(findings);
        Assert.AreEqual("private-key", finding.RuleID);
        Assert.AreEqual(4, finding.StartLine);
        Assert.IsEmpty(finding.DecodePath);
        StringAssert.EndsWith(finding.Secret, "\"-----BEGIN PUBLIC KEY-----", StringComparison.Ordinal);
    }

    /// <summary>
    /// Verifies that the built-in rule packs mark their catch-all rules as generic and leave rules that recognize a
    /// credential's own format specific.
    /// </summary>
    [TestMethod]
    public void BuiltInRulePacksMarkCatchAllRulesGeneric()
    {
        var generic = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (RuleSet ruleSet in (RuleSet[])[
            PicketConfigLoader.LoadDefaultRuleSet(),
            PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Strict),
            PicketConfigLoader.LoadBuiltInRulePack(PicketRulePackNames.Experimental)])
        {
            foreach (SecretRule rule in ruleSet.Rules)
            {
                generic[rule.Id] = rule.Generic;
            }
        }

        string[] catchAllRules =
        [
            "generic-api-key",
            "picket-experimental-bearer-token",
            "picket-experimental-session-cookie",
            "picket-generated-password",
            "picket-kubernetes-secret",
            "picket-mcp-server-credential",
            "picket-npm-auth-token",
            "picket-npm-basic-auth",
            "picket-strict-generic-password",
            "picket-strict-obfuscated-credential",
        ];
        string[] specificRules =
        [
            "atlassian-api-token",
            "aws-access-token",
            "picket-aws-access-key-pair",
            "picket-database-connection-url",
            "picket-docker-registry-auth",
            "picket-gcp-service-account-key",
            "picket-strict-basic-authorization",
            "picket-strict-connection-string-password",
            "private-key",
        ];
        foreach (string ruleId in catchAllRules)
        {
            Assert.IsTrue(generic[ruleId], ruleId);
        }

        foreach (string ruleId in specificRules)
        {
            Assert.IsFalse(generic[ruleId], ruleId);
        }
    }

    /// <summary>
    /// Verifies that many findings decoded from one encoded blob, which all share the blob's location, are compared
    /// without checking every pair, and that duplicates among them are still dropped.
    /// </summary>
    /// <remarks>
    /// From the review of https://github.com/willibrandon/picket/pull/70, where a 273 KB base64 blob gave 9,999
    /// findings and the duplicate check took 9.6 seconds in a Debug build.
    /// </remarks>
    [TestMethod]
    [DoNotParallelize]
    public void NativePrecedenceComparesManyFindingsAtOneLocationQuickly()
    {
        const int Count = 20_000;
        var blob = new FindingSecretLocation(new SourcePosition(1, 1), new SourcePosition(1, 273_000), isExact: false);
        var findings = new List<Finding>(Count + 2);
        for (int i = 0; i < Count; i++)
        {
            findings.Add(CreateLocatedFinding("vendor-token", CreateBlobSecret(i), blob, decodeSteps: 1));
        }

        // The vendor rule reports one secret twice, and a generic rule reports part of another vendor secret.
        findings.Add(CreateLocatedFinding("vendor-token", CreateBlobSecret(7), blob, decodeSteps: 1));
        findings.Add(CreateLocatedFinding("generic-token", CreateBlobSecret(11)[4..], blob, decodeSteps: 1));
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create("vendor-token", "Vendor token", "vtk_[0-9a-f]{16}"),
            SecretRule.Create("generic-token", "Generic token", "[0-9a-f]{16}", generic: true),
        ]));

        var stopwatch = Stopwatch.StartNew();
        List<Finding> retained = NativeFindingPrecedence.Apply(findings, rules);
        stopwatch.Stop();

        Assert.HasCount(Count, retained);
        CollectionAssert.AreEqual(findings.GetRange(0, Count), retained);
        Assert.IsLessThan(10_000, stopwatch.ElapsedMilliseconds, $"Took {stopwatch.ElapsedMilliseconds} ms.");
    }

    /// <summary>
    /// Verifies that indexing the findings at one location keeps exactly the findings that comparing every pair keeps,
    /// across generated findings that share, nest, and overlap locations and repeat, contain, or differ in secrets.
    /// </summary>
    [TestMethod]
    public void NativePrecedenceIndexKeepsPairwiseResult()
    {
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([
            SecretRule.Create("structured-token", "Structured token", "x", detector: PicketBuiltInDetectorNames.JwkPrivateKey),
            SecretRule.Create("vendor-token", "Vendor token", "x"),
            SecretRule.Create("partner-token", "Partner token", "x"),
            SecretRule.Create("document-secret", "Document secret", "x", detector: PicketBuiltInDetectorNames.KubernetesSecret, generic: true),
            SecretRule.Create("assigned-secret", "Assigned secret", "x", detector: PicketBuiltInDetectorNames.PasswordLiteral, generic: true),
            SecretRule.Create("generic-token", "Generic token", "x", generic: true),
        ]));
        string[] ruleIds = ["structured-token", "vendor-token", "partner-token", "document-secret", "assigned-secret", "generic-token", "unknown-generic-key"];
        var random = new Random(70);
        int indexedDrops = 0;
        for (int trial = 0; trial < 300; trial++)
        {
            List<Finding> findings = CreateRandomFindings(random, ruleIds);

            List<Finding> pairwise = NativeFindingPrecedence.Apply(findings, rules, int.MaxValue);
            List<Finding> indexed = NativeFindingPrecedence.Apply(findings, rules, 0);
            List<Finding> defaultThreshold = NativeFindingPrecedence.Apply(findings, rules);

            CollectionAssert.AreEqual(pairwise, indexed, $"Trial {trial}");
            CollectionAssert.AreEqual(pairwise, defaultThreshold, $"Trial {trial}");
            indexedDrops += findings.Count - indexed.Count;
        }

        Assert.IsGreaterThan(1_000, indexedDrops);
    }

    private static List<Finding> CreateRandomFindings(Random random, string[] ruleIds)
    {
        // A small alphabet makes equal and nested secrets common; escaped newlines and padding exercise the normalized
        // and trimmed comparisons.
        string[] pieces = ["ab", "ba", "a", "b", "abab", "\\n", "\n", " ", "tok_", "4f2a"];
        FindingSecretLocation[] locations =
        [
            new(new SourcePosition(1, 1), new SourcePosition(1, 400), isExact: false),
            new(new SourcePosition(1, 1), new SourcePosition(1, 400), isExact: true),
            new(new SourcePosition(1, 1), new SourcePosition(1, 40), isExact: true),
            new(new SourcePosition(1, 20), new SourcePosition(1, 60), isExact: true),
            new(new SourcePosition(1, 20), new SourcePosition(1, 60), isExact: false),
            new(new SourcePosition(1, 300), new SourcePosition(2, 5), isExact: false),
            new(new SourcePosition(2, 1), new SourcePosition(2, 1), isExact: true),
        ];
        int count = random.Next(2, 90);
        var findings = new List<Finding>(count);
        for (int i = 0; i < count; i++)
        {
            var secret = new StringBuilder();
            int pieceCount = random.Next(0, 6);
            for (int piece = 0; piece < pieceCount; piece++)
            {
                secret.Append(pieces[random.Next(pieces.Length)]);
            }

            // Most findings share the blob location so that groups grow past the index threshold.
            FindingSecretLocation location = random.Next(3) == 0
                ? locations[random.Next(locations.Length)]
                : locations[0];
            findings.Add(CreateLocatedFinding(
                ruleIds[random.Next(ruleIds.Length)],
                secret.ToString(),
                location,
                decodeSteps: random.Next(3),
                file: random.Next(8) == 0 ? "other.txt" : "blob.txt",
                matchStartColumn: random.Next(1, 4)));
        }

        return findings;
    }

    private static string CreateBlobSecret(int index)
    {
        uint mixed = unchecked((uint)index * 2654435761u);
        return $"vtk_{index:x8}{mixed:x8}";
    }

    private static Finding CreateLocatedFinding(
        string ruleId,
        string secret,
        FindingSecretLocation location,
        int decodeSteps,
        string file = "blob.txt",
        int matchStartColumn = 1)
    {
        string[] decodePath = [.. Enumerable.Repeat("base64", decodeSteps)];
        return new Finding(
            ruleId,
            ruleId,
            location.Start.Line,
            location.End.Line,
            matchStartColumn,
            location.End.Column,
            secret,
            secret,
            file,
            string.Empty,
            string.Empty,
            0,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            [],
            string.Empty,
            decodePath: decodePath)
        {
            SecretLocation = location,
        };
    }

    private static IReadOnlyList<Finding> ScanNative(string fileName, string input)
    {
        return Scan(fileName, input, s_nativeRuleSet.Value, native: true);
    }

    private static IReadOnlyList<Finding> ScanStrict(string fileName, string input)
    {
        return Scan(fileName, input, GitleaksConfigLoader.LoadDefaultRuleSet(), native: false);
    }

    private static IReadOnlyList<Finding> Scan(string fileName, string input, RuleSet ruleSet, bool native)
    {
        return SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(input),
            fileName,
            ruleSet,
            enableCSharpStringConcatenation: native)
        {
            EnableNativeDetectors = native,
            EnableNativePredicates = native,
            EnableNativeDecoding = native,
            EnableRandomnessScoring = native,
        });
    }

    private static void AssertFindings(IReadOnlyList<Finding> findings, params (string RuleId, string Secret)[] expected)
    {
        (string RuleId, string Secret)[] actual = [.. findings.Select(static finding => (finding.RuleID, finding.Secret))];
        CollectionAssert.AreEquivalent(expected, actual, string.Join('\n', actual));
    }

    private static string CreateAwsAccessKeyId()
    {
        return string.Concat("AKIA", "XYZDQCEN4B6JSJQI");
    }

    private static string CreateAwsSecretAccessKey()
    {
        return string.Concat("Tg0pz8Jii8hkLx4+", "PnUisM8GmKs3a2", "DK+9qz/lie");
    }

    private static string CreateServiceAccountJson(out string privateKey)
    {
        privateKey = string.Concat(
            "-----BEGIN PRIVATE KEY-----\n",
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7Yz0123456789abcd\n",
            "Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgHA7f9Q2v8Lm4Kx6Np3Rt5Yw7Bc9De1FgHxyzw\n",
            "-----END PRIVATE KEY-----\n");
        string escapedKey = privateKey.Replace("\n", "\\n", StringComparison.Ordinal);
        return string.Concat(
            "{\n",
            "  \"type\": \"service_account\",\n",
            "  \"project_id\": \"picket-prod-123\",\n",
            "  \"private_key_id\": \"0123456789abcdef0123456789abcdef01234567\",\n",
            $"  \"private_key\": \"{escapedKey}\",\n",
            "  \"client_email\": \"scanner-sa@picket-prod-123.iam.gserviceaccount.com\",\n",
            "  \"client_id\": \"123456789012345678901\",\n",
            "  \"token_uri\": \"https://oauth2.googleapis.com/token\"\n",
            "}\n");
    }
}

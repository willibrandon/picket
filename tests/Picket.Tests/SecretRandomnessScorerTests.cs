using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="SecretRandomnessScorer" /> and native score filtering.
/// </summary>
[TestClass]
public sealed class SecretRandomnessScorerTests
{
    private const string EncodedTextSample = "Y29uZmlndXJhdGlvbi1wYXNzd29yZC1wbGFjZWhvbGRlcg==";
    private const string PrefixedRandomSample = "prefix_key_a8F2kL9mQ4xT7vN1zR6pW3cY5uH0jK8sD2qP9bX4nM7wE1tL6rV3cZ0gF5hJ2";
    private const string RandomSample = "a8F2kL9mQ4xT7vN1zR6pW3cY";
    private const string StructuredSample = "password1234567890";

    /// <summary>
    /// Verifies calibrated random and structured fixtures remain on opposite stable thresholds.
    /// </summary>
    [TestMethod]
    public void AssessClassifiesCalibratedFixtures()
    {
        SecretRandomnessAssessment random = SecretRandomnessScorer.Assess(RandomSample);
        SecretRandomnessAssessment structured = SecretRandomnessScorer.Assess(StructuredSample);

        Assert.AreEqual(SecretRandomnessScorer.ModelVersion, random.Model);
        Assert.AreEqual(0.922528, random.Score);
        Assert.AreEqual("likely-random", random.Classification);
        Assert.AreEqual(0.049185, structured.Score);
        Assert.AreEqual("likely-structured", structured.Classification);
        Assert.Contains("placeholder-marker", structured.Signals);
        for (int i = 0; i < 32; i++)
        {
            Assert.AreEqual(random.Score, SecretRandomnessScorer.Assess(RandomSample).Score);
            Assert.AreEqual(structured.Score, SecretRandomnessScorer.Assess(StructuredSample).Score);
        }
    }

    /// <summary>
    /// Verifies bounded Base64 inspection distinguishes encoded human text from generated tokens.
    /// </summary>
    [TestMethod]
    public void AssessRecognizesEncodedPrintableText()
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(EncodedTextSample);

        Assert.AreEqual(0.231669, assessment.Score);
        Assert.AreEqual(1, assessment.Features.EncodedTextSignal);
        Assert.Contains("encoded-printable-text", assessment.Signals);
    }

    /// <summary>
    /// Verifies encoded <c>identity:secret</c> pairs keep their randomness instead of reading as encoded text.
    /// </summary>
    /// <remarks>
    /// Regression coverage for https://github.com/willibrandon/picket/issues/69.
    /// </remarks>
    [TestMethod]
    public void AssessDoesNotTreatEncodedCredentialPairsAsText()
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess("dXNlcjpQNHNzdzByZCE=");

        Assert.AreEqual(0, assessment.Features.EncodedTextSignal);
        Assert.DoesNotContain("encoded-printable-text", assessment.Signals);
        Assert.IsGreaterThanOrEqualTo(0.5, assessment.Score);
    }

    /// <summary>
    /// Verifies single-case generated tokens are scored against their own alphabet.
    /// </summary>
    /// <param name="token">The generated token.</param>
    /// <param name="alphabet">The expected inferred alphabet.</param>
    /// <remarks>
    /// The base32 values are the uppercase tokens reported in https://github.com/willibrandon/picket/issues/69.
    /// </remarks>
    [TestMethod]
    [DataRow("VEC3327ALPIZAE4ZEPLNLPG3F6", "base32")]
    [DataRow("NFBGOK3CHF5ISHIGPXICMJDUXP", "base32")]
    [DataRow("HDFQKGFS7K4KIEKZVAQDICWLCD", "base32")]
    [DataRow("R0KX9TQ8Z1MW4PVJ7YCN2HD6", "uppercase-alphanumeric")]
    [DataRow("k3x9qz7m2v8w4t6r1p5n0b7c9d2f4g6h8j1l3s5y7a9e2u4i6o8", "lowercase-alphanumeric")]
    public void AssessClassifiesSingleCaseGeneratedTokensAsRandom(string token, string alphabet)
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(token);

        Assert.AreEqual(alphabet, assessment.Features.Alphabet);
        Assert.AreEqual("likely-random", assessment.Classification);
    }

    /// <summary>
    /// Verifies that a canonical UUID is sampled as one 32-digit value instead of its longest group.
    /// </summary>
    /// <param name="value">The value containing a UUID.</param>
    /// <param name="sampleOffset">The expected offset of the UUID.</param>
    /// <remarks>
    /// Regression coverage for the <c>pat-na1-</c> tokens in the review of
    /// https://github.com/willibrandon/picket/pull/70, which were scored on their last 12 hexadecimal digits. The
    /// prefixed value is split in source so hosted secret scanning does not read the fabricated UUID as a token.
    /// </remarks>
    [TestMethod]
    [DataRow("pat-" + "na1-3f1c2b9e-7a4d-4e21-9c8b-5d6e7f8a9b0c", 8)]
    [DataRow("{6F9619FF-8B86-4D11-B42D-00C04FC964FF}", 1)]
    [DataRow("c56a4180-65aa-42ec-a945-5fd21dec0538", 0)]
    public void AssessSamplesCanonicalUuidAsOneValue(string value, int sampleOffset)
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(value);

        Assert.AreEqual(sampleOffset, assessment.Features.SampleOffset);
        Assert.AreEqual(32, assessment.Features.SampleLength);
        Assert.AreEqual("hex", assessment.Features.Alphabet);
        Assert.AreEqual("likely-random", assessment.Classification);
    }

    /// <summary>
    /// Verifies that nil, sequential, and patterned UUIDs remain structured.
    /// </summary>
    /// <param name="value">The patterned UUID.</param>
    [TestMethod]
    [DataRow("00000000-0000-0000-0000-000000000001")]
    [DataRow("12345678-1234-1234-1234-123456789012")]
    [DataRow("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")]
    public void AssessClassifiesPatternedUuidsAsStructured(string value)
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(value);

        Assert.AreEqual(32, assessment.Features.SampleLength);
        Assert.AreEqual("likely-structured", assessment.Classification);
    }

    /// <summary>
    /// Verifies that a letter-or-digit segment longer than a UUID is still the sample.
    /// </summary>
    [TestMethod]
    public void AssessPrefersLongerSegmentOverUuid()
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(
            "c56a4180-65aa-42ec-a945-5fd21dec0538_a8F2kL9mQ4xT7vN1zR6pW3cYa8F2kL9mQ4xT7vN1");

        Assert.AreEqual(37, assessment.Features.SampleOffset);
        Assert.AreEqual(40, assessment.Features.SampleLength);
        Assert.AreEqual("alphanumeric", assessment.Features.Alphabet);
    }

    /// <summary>
    /// Verifies that the native <c>generic-api-key</c> rule reports exactly the generated tokens that strict
    /// Gitleaks matching reports.
    /// </summary>
    /// <param name="shape">The generated token shape.</param>
    /// <remarks>
    /// The shapes come from https://github.com/willibrandon/picket/issues/69 and the review of
    /// https://github.com/willibrandon/picket/pull/70. Strict matching applies the Gitleaks regex, entropy, and
    /// allowlists without the randomness threshold, so any difference is a token the native threshold dropped or a
    /// rule difference between the two configurations. <c>scripts/Evaluate-RandomnessShapes.cs</c> runs the same
    /// comparison against a Gitleaks binary.
    /// </remarks>
    [TestMethod]
    [DataRow("base32-26")]
    [DataRow("lower-51")]
    [DataRow("mixed-19")]
    [DataRow("upper-32")]
    [DataRow("basic-credential")]
    [DataRow("uuid")]
    [DataRow("pat-uuid")]
    public void NativeGenericApiKeyReportsGitleaksMatchesForGeneratedTokens(string shape)
    {
        const int TokenCount = 300;
        var builder = new StringBuilder();
        for (int index = 0; index < TokenCount; index++)
        {
            (string key, string token) = CreateGeneratedAssignment(shape, index);
            builder.Append("private const string ").Append(key).Append(" = \"").Append(token).Append("\";\n");
        }

        byte[] input = Encoding.UTF8.GetBytes(builder.ToString());
        HashSet<(int Line, string Secret)> strict = ReadGenericApiKeyFindings(SecretScanner.Scan(new ScanRequest(
            input,
            "Keys.cs",
            CompiledRuleSet.Compile(GitleaksConfigLoader.LoadDefaultRuleSet()),
            maxDecodeDepth: 0)));
        HashSet<(int Line, string Secret)> native = ReadGenericApiKeyFindings(SecretScanner.Scan(new ScanRequest(
            input,
            "Keys.cs",
            CompiledRuleSet.Compile(PicketConfigLoader.LoadDefaultRuleSet()),
            maxDecodeDepth: 0,
            enableCSharpStringConcatenation: true,
            useGitleaksMaxTargetSemantics: false)
        {
            EnableNativeDetectors = true,
            EnableNativePredicates = true,
            EnableRandomnessScoring = true,
        }));

        // The randomness threshold only removes findings, and a calibrated model still misses a few generated
        // tokens that happen to look structured (docs/RANDOMNESS.md). Before the fix, Picket missed 4% to 33% of
        // these shapes.
        Assert.IsGreaterThan(TokenCount * 9 / 10, strict.Count);
        Assert.IsTrue(native.IsSubsetOf(strict), string.Join('\n', native.Except(strict)));
        var missed = new HashSet<(int Line, string Secret)>(strict);
        missed.ExceptWith(native);
        Assert.IsLessThanOrEqualTo(TokenCount / 100, missed.Count, string.Join('\n', missed));
    }

    /// <summary>
    /// Verifies single-case words and identifiers stay below the generic secret threshold.
    /// </summary>
    /// <param name="value">The structured value.</param>
    [TestMethod]
    [DataRow("PRODUCTIONSERVICEACCOUNT")]
    [DataRow("DEVELOPMENTDATABASE2035")]
    [DataRow("productionserviceaccount2031")]
    public void AssessKeepsSingleCaseWordsBelowGenericThreshold(string value)
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(value);

        Assert.IsLessThan(0.5, assessment.Score);
        Assert.Contains("language-like-bigrams", assessment.Signals);
    }

    /// <summary>
    /// Verifies camel-case boundaries do not count as language bigrams.
    /// </summary>
    /// <remarks>
    /// The generated token contains the camel-case boundaries <c>eN</c> and <c>eY</c>. Counted without case, they
    /// matched the common bigrams <c>en</c> and <c>ey</c> and pulled the token below the generic secret threshold.
    /// </remarks>
    [TestMethod]
    public void AssessIgnoresCamelCaseBoundariesInCommonBigrams()
    {
        SecretRandomnessAssessment generated = SecretRandomnessScorer.Assess("C19cPeNKeYKTaKeO7Yc");
        SecretRandomnessAssessment identifier = SecretRandomnessScorer.Assess("NetworkCredentialProvider");

        Assert.IsGreaterThanOrEqualTo(0.5, generated.Score);
        Assert.IsLessThan(0.2, identifier.Score);
        Assert.Contains("language-like-bigrams", identifier.Signals);
    }

    /// <summary>
    /// Verifies provider-style prefixes do not hide the token payload from feature extraction.
    /// </summary>
    [TestMethod]
    public void ExtractFeaturesSelectsLongestTokenSegment()
    {
        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(PrefixedRandomSample);

        Assert.AreEqual(11, assessment.Features.SampleOffset);
        Assert.AreEqual(61, assessment.Features.SampleLength);
        Assert.AreEqual("likely-random", assessment.Classification);
    }

    /// <summary>
    /// Verifies feature extraction remains bounded for arbitrarily long candidate values.
    /// </summary>
    [TestMethod]
    public void ExtractFeaturesBoundsLongCandidateValues()
    {
        string value = string.Concat(new string('A', 4096), new string('9', 4096));

        SecretRandomnessAssessment assessment = SecretRandomnessScorer.Assess(value);
        SecretRandomnessFeatures features = assessment.Features;

        Assert.AreEqual(0, features.SampleOffset);
        Assert.AreEqual(512, features.SampleLength);
        Assert.AreEqual("hex", features.Alphabet);
    }

    /// <summary>
    /// Verifies strict scans do not calculate native randomness metadata.
    /// </summary>
    [TestMethod]
    public void ScanDoesNotScoreCompatibilityRequests()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: 0);
        byte[] input = Encoding.UTF8.GetBytes(string.Concat("key=", RandomSample));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.txt", rules, maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Assert.IsNull(findings[0].Randomness);
    }

    /// <summary>
    /// Verifies native scans attach score metadata without suppressing rules that have no threshold.
    /// </summary>
    [TestMethod]
    public void ScanScoresNativeRequests()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: 0);
        byte[] input = Encoding.UTF8.GetBytes(string.Concat("key=", StructuredSample));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            maxDecodeDepth: 0)
        {
            EnableRandomnessScoring = true,
        });

        Assert.HasCount(1, findings);
        SecretRandomnessAssessment assessment = findings[0].Randomness
            ?? throw new InvalidOperationException("Native finding did not include randomness metadata.");
        Assert.AreEqual("likely-structured", assessment.Classification);
    }

    /// <summary>
    /// Verifies native scans score the matched bytes before report text replaces invalid UTF-8.
    /// </summary>
    [TestMethod]
    public void ScanScoresMatchedBytesBeforeReportDecoding()
    {
        byte[] input =
        [
            (byte)'k',
            (byte)'e',
            (byte)'y',
            (byte)'=',
            0x80,
            0x81,
            0x82,
            0x83,
            0x84,
            0x85,
            0x86,
            0x87,
        ];
        SecretRule rule = SecretRule.Create("byte-token", "Byte token", "key=((?-u:.){8})", secretGroup: 1);
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(input, "secret.bin", rules)
        {
            EnableRandomnessScoring = true,
        });

        Assert.HasCount(1, findings);
        SecretRandomnessAssessment expected = SecretRandomnessScorer.Assess(input.AsSpan(4));
        Assert.AreEqual(expected.Score, findings[0].Randomness?.Score);
        Assert.AreNotEqual(SecretRandomnessScorer.Assess(findings[0].Secret).Score, findings[0].Randomness?.Score);
    }

    /// <summary>
    /// Verifies explicit native rule thresholds suppress structured values and retain random values.
    /// </summary>
    [TestMethod]
    public void ScanAppliesExplicitRandomnessThreshold()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: SecretRandomnessScorer.LikelyRandomThreshold);
        byte[] structuredInput = Encoding.UTF8.GetBytes(string.Concat("key=", StructuredSample));
        byte[] randomInput = Encoding.UTF8.GetBytes(string.Concat("key=", RandomSample));

        IReadOnlyList<Finding> structuredFindings = SecretScanner.Scan(new ScanRequest(
            structuredInput,
            "structured.txt",
            rules,
            maxDecodeDepth: 0)
        {
            EnableRandomnessScoring = true,
        });
        IReadOnlyList<Finding> randomFindings = SecretScanner.Scan(new ScanRequest(
            randomInput,
            "random.txt",
            rules,
            maxDecodeDepth: 0)
        {
            EnableRandomnessScoring = true,
        });

        Assert.IsEmpty(structuredFindings);
        Assert.HasCount(1, randomFindings);
        SecretRandomnessAssessment assessment = randomFindings[0].Randomness
            ?? throw new InvalidOperationException("Native finding did not include randomness metadata.");
        Assert.IsGreaterThanOrEqualTo(SecretRandomnessScorer.LikelyRandomThreshold, assessment.Score);
    }

    /// <summary>
    /// Verifies a finding is retained when its score equals the rule threshold exactly.
    /// </summary>
    [TestMethod]
    public void ScanRetainsScoreEqualToExplicitThreshold()
    {
        double score = SecretRandomnessScorer.Assess(RandomSample).Score;
        CompiledRuleSet rules = CreateRules(randomnessThreshold: score);
        byte[] input = Encoding.UTF8.GetBytes(string.Concat("key=", RandomSample));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "secret.txt",
            rules,
            maxDecodeDepth: 0)
        {
            EnableRandomnessScoring = true,
        });

        Assert.HasCount(1, findings);
        Assert.AreEqual(score, findings[0].Randomness?.Score);
    }

    /// <summary>
    /// Verifies an ellipsis inside raw secret material is not mistaken for a redaction marker.
    /// </summary>
    [TestMethod]
    public void ApplyScoresRawEvidenceContainingEllipsis()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: 0);
        string secret = string.Concat(RandomSample, "...", RandomSample);

        List<Finding> findings = SecretRandomnessFindingProcessor.Apply(
            [CreateFinding(secret, assessment: null)],
            rules);

        Assert.HasCount(1, findings);
        Assert.AreEqual(SecretRandomnessScorer.ModelVersion, findings[0].Randomness?.Model);
    }

    /// <summary>
    /// Verifies report input with raw evidence is rescored when its model identifier is stale.
    /// </summary>
    [TestMethod]
    public void ApplyReplacesStaleAssessmentWhenEvidenceIsAvailable()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: 0);
        SecretRandomnessAssessment current = SecretRandomnessScorer.Assess(RandomSample);
        SecretRandomnessAssessment stale = SecretRandomnessAssessment.Create(
            "picket-random-old",
            0,
            "likely-structured",
            current.Features,
            current.Signals);

        List<Finding> findings = SecretRandomnessFindingProcessor.Apply(
            [CreateFinding(RandomSample, stale)],
            rules);

        Assert.HasCount(1, findings);
        Assert.AreEqual(SecretRandomnessScorer.ModelVersion, findings[0].Randomness?.Model);
        Assert.AreEqual(current.Score, findings[0].Randomness?.Score);
    }

    /// <summary>
    /// Verifies stale assessments without raw evidence cannot suppress a finding.
    /// </summary>
    [TestMethod]
    public void ApplyDoesNotUseStaleAssessmentToSuppressRedactedFinding()
    {
        CompiledRuleSet rules = CreateRules(randomnessThreshold: SecretRandomnessScorer.LikelyRandomThreshold);
        SecretRandomnessAssessment current = SecretRandomnessScorer.Assess(RandomSample);
        SecretRandomnessAssessment stale = SecretRandomnessAssessment.Create(
            "picket-random-old",
            0,
            "likely-structured",
            current.Features,
            current.Signals);

        List<Finding> findings = SecretRandomnessFindingProcessor.Apply(
            [CreateFinding("REDACTED", stale)],
            rules);

        Assert.HasCount(1, findings);
        Assert.AreEqual("picket-random-old", findings[0].Randomness?.Model);
    }

    private static CompiledRuleSet CreateRules(double randomnessThreshold)
    {
        SecretRule rule = SecretRule.Create(
            "random-token",
            "Random token",
            "key=([A-Za-z0-9]+)",
            secretGroup: 1,
            randomnessThreshold: randomnessThreshold);
        return CompiledRuleSet.Compile(new RuleSet([rule]));
    }

    private static Finding CreateFinding(string secret, SecretRandomnessAssessment? assessment)
    {
        return new Finding(
            "random-token",
            "Random token",
            1,
            1,
            1,
            secret.Length,
            secret,
            secret,
            "secret.txt",
            string.Empty,
            string.Empty,
            0,
            string.Empty,
            string.Empty,
            string.Empty,
            string.Empty,
            [],
            "secret.txt:random-token:1",
            secret,
            randomness: assessment);
    }

    private static HashSet<(int Line, string Secret)> ReadGenericApiKeyFindings(IReadOnlyList<Finding> findings)
    {
        var result = new HashSet<(int Line, string Secret)>();
        foreach (Finding finding in findings)
        {
            if (finding.RuleID == "generic-api-key")
            {
                result.Add((finding.StartLine, finding.Secret));
            }
        }

        return result;
    }

    private static (string Key, string Token) CreateGeneratedAssignment(string shape, int index)
    {
        const string MixedAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        return shape switch
        {
            "base32-26" => ("API_KEY", CreateGeneratedToken(shape, index, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 26)),
            "lower-51" => ("CLIENT_SECRET", CreateGeneratedToken(shape, index, "abcdefghijklmnopqrstuvwxyz0123456789", 51)),
            "mixed-19" => ("API_KEY", CreateGeneratedToken(shape, index, MixedAlphabet, 19)),
            "upper-32" => ("API_TOKEN", CreateGeneratedToken(shape, index, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 32)),
            "basic-credential" => ("CREDENTIALS", Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Concat(
                "svc_backup:",
                CreateGeneratedToken(shape, index, MixedAlphabet + "!@#$%^&*", 8 + (index % 9)))))),
            "uuid" => ("API_KEY", CreateGeneratedUuid(shape, index)),
            "pat-uuid" => ("ACCESS_TOKEN", "pat-na1-" + CreateGeneratedUuid(shape, index)),
            _ => throw new ArgumentOutOfRangeException(nameof(shape), shape, null),
        };
    }

    private static string CreateGeneratedToken(string shape, int index, string alphabet, int length)
    {
        var builder = new StringBuilder(length);
        int rejectionLimit = 256 - (256 % alphabet.Length);
        for (int block = 0; builder.Length < length; block++)
        {
            foreach (byte value in CreateGeneratedDigest(shape, index, block))
            {
                if (value < rejectionLimit && builder.Length < length)
                {
                    builder.Append(alphabet[value % alphabet.Length]);
                }
            }
        }

        return builder.ToString();
    }

    private static string CreateGeneratedUuid(string shape, int index)
    {
        byte[] bytes = CreateGeneratedDigest(shape, index, 0)[..16];
        bytes[6] = (byte)((bytes[6] & 0x0f) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3f) | 0x80);
        string hex = Convert.ToHexStringLower(bytes);
        return string.Concat(hex[..8], "-", hex[8..12], "-", hex[12..16], "-", hex[16..20], "-", hex[20..]);
    }

    private static byte[] CreateGeneratedDigest(string shape, int index, int block)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(string.Create(
            CultureInfo.InvariantCulture,
            $"picket-randomness-parity-test:{shape}:{index}:{block}")));
    }
}

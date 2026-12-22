using Picket.Engine;
using Picket.Rules;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests Go regular-expression compatibility at the Scout compilation boundary.
/// </summary>
[TestClass]
public sealed class GitleaksRegexDialectTests
{
    /// <summary>
    /// Verifies Go Perl classes do not adopt Unicode membership outside character classes.
    /// </summary>
    [TestMethod]
    [DataRow(@"\d+", "\u0661")]
    [DataRow(@"\s+", "\u00A0")]
    [DataRow(@"\w+", "\u00E9")]
    public void ScanUsesAsciiPositivePerlClasses(string pattern, string input)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies complementary Go Perl classes match non-ASCII members as whole UTF-8 scalars.
    /// </summary>
    [TestMethod]
    [DataRow(@"\D+", "\u0661")]
    [DataRow(@"\S+", "\u00A0")]
    [DataRow(@"\W+", "\u00E9")]
    public void ScanUsesAsciiComplementaryPerlClasses(string pattern, string input)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        Assert.HasCount(1, findings);
        Assert.AreEqual(input, findings[0].Secret);
    }

    /// <summary>
    /// Verifies Go Perl classes retain their ASCII definitions inside character classes.
    /// </summary>
    [TestMethod]
    [DataRow(@"[\d]+", "\u0661", false)]
    [DataRow(@"[\s]+", "\u00A0", false)]
    [DataRow(@"[\w]+", "\u00E9", false)]
    [DataRow(@"[\D]+", "\u0661", true)]
    [DataRow(@"[\S]+", "\u00A0", true)]
    [DataRow(@"[\W]+", "\u00E9", true)]
    [DataRow(@"[^\D]+", "5", true)]
    [DataRow(@"[^\D]+", "\u0661", false)]
    [DataRow(@"[^\S]+", " ", true)]
    [DataRow(@"[^\S]+", "\u00A0", false)]
    [DataRow(@"[^\W]+", "A", true)]
    [DataRow(@"[^\W]+", "\u00E9", false)]
    public void ScanTranslatesPerlClassesWithinCharacterClasses(string pattern, string input, bool expectedMatch)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        if (expectedMatch)
        {
            Assert.HasCount(1, findings);
            Assert.AreEqual(input, findings[0].Secret);
        }
        else
        {
            Assert.IsEmpty(findings);
        }
    }

    /// <summary>
    /// Verifies Go word boundaries use ASCII word membership around non-ASCII text.
    /// </summary>
    [TestMethod]
    public void ScanUsesAsciiWordBoundaries()
    {
        string nonAsciiWord = "\u00E9";
        Assert.IsEmpty(Scan(string.Concat(@"\b", nonAsciiWord, @"\b"), nonAsciiWord));

        IReadOnlyList<Finding> asciiFindings = Scan(@"\bA\b", "A");
        IReadOnlyList<Finding> nonBoundaryFindings = Scan(string.Concat(@"\B", nonAsciiWord, @"\B"), nonAsciiWord);

        Assert.HasCount(1, asciiFindings);
        Assert.HasCount(1, nonBoundaryFindings);
    }

    /// <summary>
    /// Verifies explicit Unicode properties remain enabled by the dialect translation.
    /// </summary>
    [TestMethod]
    public void ScanPreservesExplicitUnicodeProperties()
    {
        IReadOnlyList<Finding> findings = Scan(@"\p{Greek}+", "\u03B4\u03B5\u03B9");

        Assert.HasCount(1, findings);
        Assert.AreEqual("\u03B4\u03B5\u03B9", findings[0].Secret);
        Assert.AreEqual(1.2924813032150269, findings[0].Entropy);
    }

    /// <summary>
    /// Verifies braced hexadecimal escapes remain part of the Go regex dialect.
    /// </summary>
    [TestMethod]
    public void ScanPreservesBracedHexadecimalEscapes()
    {
        IReadOnlyList<Finding> findings = Scan(@"\x{41}+", "A");

        Assert.HasCount(1, findings);
        Assert.AreEqual("A", findings[0].Secret);
    }

    /// <summary>
    /// Verifies case-insensitive matching retains Unicode simple case folding.
    /// </summary>
    [TestMethod]
    public void ScanPreservesUnicodeCaseFolding()
    {
        IReadOnlyList<Finding> findings = Scan(string.Concat("(?i)", "\u03B4", "+"), "\u0394");

        Assert.HasCount(1, findings);
        Assert.AreEqual("\u0394", findings[0].Secret);
        Assert.AreEqual(0.5, findings[0].Entropy);
    }

    /// <summary>
    /// Verifies rules match what Go's regexp matches where Scout's own parser would read the pattern differently.
    /// </summary>
    /// <remarks>
    /// Expectations are Go 1.24.11's <c>FindStringSubmatch</c> results. They cover Go-only syntax (<c>\Q...\E</c>,
    /// octal escapes, <c>\p{^X}</c>, a repetition after a flag group, a group name that starts with a digit), Go's
    /// literal reading of <c>[a&amp;&amp;b]</c>, <c>[]-a]</c>, and <c>\&lt;</c>, Go's ASCII POSIX classes, Go's
    /// Unicode 15.0 tables, a surrogate escape, <c>\v</c> in a class, and an inline flag after a literal in a group,
    /// which Scout 0.6.1 does not apply to the class that follows.
    /// </remarks>
    /// <param name="pattern">The rule pattern.</param>
    /// <param name="input">The scanned text.</param>
    /// <param name="expectedSecret">The secret Go finds, or <see langword="null" /> when Go finds nothing.</param>
    [TestMethod]
    [DataRow(@"\b(?:PMAK-(?i)[a-f0-9]{4})", "PMAK-AB12", "PMAK-AB12")]
    [DataRow("[[:alpha:]]+", "\u00E9", null)]
    [DataRow(@"\Qa.b\E", "xa.b", "a.b")]
    [DataRow(@"[\101]+", "AAB", "AA")]
    [DataRow(@"\p{^Greek}+", "\u03B1abc", "abc")]
    [DataRow("[a&&b]+", "&&", "&&")]
    [DataRow(@"\p{Lu}", "\u1C89", null)]
    [DataRow(@"x\<", "x<", "x<")]
    [DataRow("a(?i)*b", "aaab", "aaab")]
    [DataRow("(?P<1>t)ok", "tok", "t")]
    [DataRow("[]-a]+", "^_", "^_")]
    [DataRow(@"\x{D800}|z", "z", "z")]
    [DataRow(@"[\v]", "\u000B", "\u000B")]
    public void ScanMatchesGoWhereScoutReadsPatternDifferently(string pattern, string input, string? expectedSecret)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        if (expectedSecret is null)
        {
            Assert.IsEmpty(findings);
        }
        else
        {
            Assert.HasCount(1, findings);
            Assert.AreEqual(expectedSecret, findings[0].Secret);
        }
    }

    /// <summary>
    /// Verifies rules find Go's secret where Scout would match the plain translation differently.
    /// </summary>
    /// <remarks>
    /// Expectations are Go 1.24.11's <c>FindStringSubmatch</c> results. A class above ASCII before a group made Scout
    /// 0.6.1 throw while searching, and Go's loop over <c>a*|b</c> tries <c>b</c> again after <c>a*</c> consumed input,
    /// where Scout's loop leaves.
    /// </remarks>
    /// <param name="pattern">The rule pattern.</param>
    /// <param name="input">The scanned text.</param>
    /// <param name="expectedSecret">The secret Go finds.</param>
    [TestMethod]
    [DataRow(@"\pL([^a])(abc)", "\u00E9xabc", "x")]
    [DataRow(@"\p{Greek}(.)(abc)", "\u03B1yabc", "y")]
    [DataRow("x(a*|b)*", "xaab", "b")]
    [DataRow("x((?:a?|b){2,})", "xaab", "aab")]
    public void ScanFindsGoSecretWhereScoutMatchesTranslationDifferently(string pattern, string input, string expectedSecret)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        Assert.HasCount(1, findings);
        Assert.AreEqual(expectedSecret, findings[0].Secret);
    }

    /// <summary>
    /// Verifies Unicode entropy thresholds reproduce Gitleaks' rune-count and byte-length calculation.
    /// </summary>
    [TestMethod]
    public void ScanUsesGitleaksUnicodeEntropyForThresholds()
    {
        const string secret = "\u00E9";
        SecretRule rule = SecretRule.Create("dialect", "Dialect test", secret, entropy: 0.75);
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            Encoding.UTF8.GetBytes(secret),
            "input.txt",
            rules,
            maxDecodeDepth: 0));

        Assert.IsEmpty(findings);
    }

    /// <summary>
    /// Verifies an escaped backslash before a shorthand letter remains literal.
    /// </summary>
    [TestMethod]
    public void ScanPreservesEscapedShorthandText()
    {
        IReadOnlyList<Finding> findings = Scan(@"\\w", @"\w");

        Assert.HasCount(1, findings);
        Assert.AreEqual(@"\w", findings[0].Secret);
    }

    /// <summary>
    /// Verifies POSIX character classes are not mistaken for nested bracket expressions.
    /// </summary>
    [TestMethod]
    public void ScanPreservesPosixCharacterClasses()
    {
        IReadOnlyList<Finding> findings = Scan("[[:alpha:]]+", "token");

        Assert.HasCount(1, findings);
        Assert.AreEqual("token", findings[0].Secret);
    }

    /// <summary>
    /// Verifies a leading closing bracket remains a literal character-class member.
    /// </summary>
    [TestMethod]
    [DataRow(@"[]\d]", "5", true)]
    [DataRow(@"[]\d]", "]", true)]
    [DataRow(@"[]\d]", "x", false)]
    [DataRow(@"[^]\s]", "x", true)]
    [DataRow(@"[^]\s]", "]", false)]
    [DataRow(@"[^]\s]", " ", false)]
    public void ScanPreservesLeadingClosingBracketInCharacterClass(string pattern, string input, bool expectedMatch)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        if (expectedMatch)
        {
            Assert.HasCount(1, findings);
        }
        else
        {
            Assert.IsEmpty(findings);
        }
    }

    /// <summary>
    /// Verifies brace sequences that are not Go counted repetitions remain literal.
    /// </summary>
    [TestMethod]
    [DataRow(@"a{word}", "a{word}")]
    [DataRow(@"a{01}", "a{01}")]
    [DataRow(@"a{1,01}", "a{1,01}")]
    [DataRow(@"\{2}", "{2}")]
    [DataRow(@"[{]+", "{{")]
    public void ScanPreservesLiteralBraces(string pattern, string input)
    {
        IReadOnlyList<Finding> findings = Scan(pattern, input);

        Assert.HasCount(1, findings);
        Assert.AreEqual(input, findings[0].Secret);
    }

    /// <summary>
    /// Verifies valid Go counted repetitions retain their quantifier semantics.
    /// </summary>
    [TestMethod]
    public void ScanPreservesCountedRepetitions()
    {
        IReadOnlyList<Finding> findings = Scan("a{2,3}", "aaa");

        Assert.HasCount(1, findings);
        Assert.AreEqual("aaa", findings[0].Secret);
    }

    /// <summary>
    /// Verifies the Gitleaks curl allowlist expression preserves GitHub Actions template braces.
    /// </summary>
    [TestMethod]
    public void ScanPreservesGitleaksTemplateBraces()
    {
        const string input = "${{user}}:${{password}}";
        IReadOnlyList<Finding> findings = Scan(@"['""]?\$?{{[^}]+}}['""]?:['""]?\$?{{[^}]+}}['""]?", input);

        Assert.HasCount(1, findings);
        Assert.AreEqual(input, findings[0].Secret);
    }

    /// <summary>
    /// Verifies complementary ASCII classes consume malformed UTF-8 bytes like Go regexp.
    /// </summary>
    /// <remarks>
    /// Gitleaks-compatible findings keep the byte as U+DCFF so reports can write it as Gitleaks does.
    /// </remarks>
    [TestMethod]
    public void ScanComplementaryPerlClassMatchesMalformedUtf8()
    {
        SecretRule rule = SecretRule.Create("dialect", "Dialect test", @"\W");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            new byte[] { 0xFF },
            "input.txt",
            rules,
            maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("\uDCFF", finding.Match);
        Assert.AreEqual("\uDCFF", finding.Secret);
        Assert.AreEqual("\uDCFF", finding.Line);
        Assert.AreEqual(1, finding.StartLine);
        Assert.AreEqual(1, finding.EndLine);
        Assert.AreEqual(1, finding.StartColumn);
        Assert.AreEqual(1, finding.EndColumn);
        Assert.AreEqual(0, finding.Entropy);
    }

    /// <summary>
    /// Verifies malformed UTF-8 matches retain the original line and byte position.
    /// </summary>
    /// <remarks>
    /// Gitleaks 8.30.1 reports 2:2-2:2 with the line <c>a\n\xFFZ</c>: a match that starts on an unterminated final line
    /// takes its line from the start of the input.
    /// </remarks>
    [TestMethod]
    public void ScanMapsMalformedUtf8MatchToOriginalPosition()
    {
        const string replacement = "\uFFFD";
        SecretRule rule = SecretRule.Create("dialect", "Dialect test", replacement);
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));
        byte[] input = [(byte)'a', (byte)'\n', 0xFF, (byte)'Z'];

        IReadOnlyList<Finding> findings = SecretScanner.Scan(new ScanRequest(
            input,
            "input.txt",
            rules,
            maxDecodeDepth: 0));

        Assert.HasCount(1, findings);
        Finding finding = findings[0];
        Assert.AreEqual("\uDCFF", finding.Secret);
        Assert.AreEqual("a\n\uDCFFZ", finding.Line);
        Assert.AreEqual(2, finding.StartLine);
        Assert.AreEqual(2, finding.EndLine);
        Assert.AreEqual(2, finding.StartColumn);
        Assert.AreEqual(2, finding.EndColumn);
    }

    /// <summary>
    /// Verifies malformed UTF-8 scans do not allocate an expanded input buffer.
    /// </summary>
    [TestMethod]
    public void ScanAvoidsMalformedUtf8NormalizationBuffers()
    {
        byte[] input = GC.AllocateUninitializedArray<byte>(100_000);
        input.AsSpan().Fill(0xFF);
        SecretRule rule = SecretRule.Create("dialect", "Dialect test", "never-match");
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));
        var request = new ScanRequest(input, "input.txt", rules, maxDecodeDepth: 0);
        Assert.IsEmpty(SecretScanner.Scan(request));

        long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
        for (int iteration = 0; iteration < 8; iteration++)
        {
            Assert.IsEmpty(SecretScanner.Scan(request));
        }

        long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
        Assert.IsLessThan(input.Length, allocated);
    }

    private static IReadOnlyList<Finding> Scan(string pattern, string input)
    {
        SecretRule rule = SecretRule.Create("dialect", "Dialect test", pattern);
        CompiledRuleSet rules = CompiledRuleSet.Compile(new RuleSet([rule]));
        return SecretScanner.Scan(new ScanRequest(Encoding.UTF8.GetBytes(input), "input.txt", rules, maxDecodeDepth: 0));
    }
}

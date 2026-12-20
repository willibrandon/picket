using Picket.Compat;
using Picket.Engine;
using Picket.Rules;
using System.Reflection;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the Go <c>regexp/syntax</c> validator against results captured from Go 1.24.11's <c>regexp.Compile</c> and
/// <c>regexp.MustCompile</c>.
/// </summary>
/// <remarks>
/// Test data writes an invalid UTF-8 byte 0xNN as U+F7NN, because attribute strings cannot hold the lone surrogates
/// that <see cref="GitleaksText" /> uses for such bytes. <see cref="Text" /> converts the data to that convention.
/// </remarks>
[TestClass]
public sealed class GoRegexpSyntaxTests
{
    /// <summary>
    /// Verifies patterns Go rejects report Go's error text, including the part of the pattern Go quotes.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="expected">The text of Go's error.</param>
    [TestMethod]
    [DataRow("(a", "error parsing regexp: missing closing ): `(a`")]
    [DataRow("((a)", "error parsing regexp: missing closing ): `((a)`")]
    [DataRow("(?:a", "error parsing regexp: missing closing ): `(?:a`")]
    [DataRow("(?P<n>a", "error parsing regexp: missing closing ): `(?P<n>a`")]
    [DataRow("a(b|c", "error parsing regexp: missing closing ): `a(b|c`")]
    [DataRow("(?i:a", "error parsing regexp: missing closing ): `(?i:a`")]
    [DataRow("a)", "error parsing regexp: unexpected ): `a)`")]
    [DataRow(")", "error parsing regexp: unexpected ): `)`")]
    [DataRow("(a))", "error parsing regexp: unexpected ): `(a))`")]
    [DataRow("a|)", "error parsing regexp: unexpected ): `a|)`")]
    [DataRow("(?i))", "error parsing regexp: unexpected ): `(?i))`")]
    [DataRow("[a", "error parsing regexp: missing closing ]: `[a`")]
    [DataRow("[^a", "error parsing regexp: missing closing ]: `[^a`")]
    [DataRow("[]", "error parsing regexp: missing closing ]: `[]`")]
    [DataRow("[^]", "error parsing regexp: missing closing ]: `[^]`")]
    [DataRow("[a-", "error parsing regexp: missing closing ]: `[a-`")]
    [DataRow("[[:alpha:]", "error parsing regexp: missing closing ]: `[[:alpha:]`")]
    [DataRow("[\\d", "error parsing regexp: missing closing ]: `[\\d`")]
    [DataRow("x[a-z", "error parsing regexp: missing closing ]: `[a-z`")]
    [DataRow("[z-a]", "error parsing regexp: invalid character class range: `z-a`")]
    [DataRow("[a-\\d]", "error parsing regexp: invalid escape sequence: `\\d`")]
    [DataRow("[b-a]", "error parsing regexp: invalid character class range: `b-a`")]
    [DataRow("[\\x{100}-\\x{41}]", "error parsing regexp: invalid character class range: `\\x{100}-\\x{41}`")]
    [DataRow("\\C", "error parsing regexp: invalid escape sequence: `\\C`")]
    [DataRow("\\q", "error parsing regexp: invalid escape sequence: `\\q`")]
    [DataRow("\\x{110000}", "error parsing regexp: invalid escape sequence: `\\x{110000`")]
    [DataRow("\\xg", "error parsing regexp: invalid escape sequence: `\\xg`")]
    [DataRow("\\8", "error parsing regexp: invalid escape sequence: `\\8`")]
    [DataRow("\\p{Foo}", "error parsing regexp: invalid character class range: `\\p{Foo}`")]
    [DataRow("\\pX", "error parsing regexp: invalid character class range: `\\pX`")]
    [DataRow("\\Z", "error parsing regexp: invalid escape sequence: `\\Z`")]
    [DataRow("\\N", "error parsing regexp: invalid escape sequence: `\\N`")]
    [DataRow("\\p{", "error parsing regexp: invalid character class range: `\\p{`")]
    [DataRow("\\x{", "error parsing regexp: invalid escape sequence: `\\x{`")]
    [DataRow("\\x{41", "error parsing regexp: invalid escape sequence: `\\x{41`")]
    [DataRow("[\\C]", "error parsing regexp: invalid escape sequence: `\\C`")]
    [DataRow("[\\q]", "error parsing regexp: invalid escape sequence: `\\q`")]
    [DataRow("\\P{Greek", "error parsing regexp: invalid character class range: `\\P{Greek`")]
    [DataRow("\\p{IsGreek}", "error parsing regexp: invalid character class range: `\\p{IsGreek}`")]
    [DataRow("(?P<>a)", "error parsing regexp: invalid named capture: `(?P<>`")]
    [DataRow("(?P<n!>a)", "error parsing regexp: invalid named capture: `(?P<n!>`")]
    [DataRow("(?P<n", "error parsing regexp: invalid named capture: `(?P<n`")]
    [DataRow("(?<>a)", "error parsing regexp: invalid named capture: `(?<>`")]
    [DataRow("(?P<a-b>x)", "error parsing regexp: invalid named capture: `(?P<a-b>`")]
    [DataRow("(?P<\u00E9>a)", "error parsing regexp: invalid named capture: `(?P<\u00E9>`")]
    [DataRow("(?", "error parsing regexp: invalid or unsupported Perl syntax: `(?`")]
    [DataRow("(?z)", "error parsing regexp: invalid or unsupported Perl syntax: `(?z`")]
    [DataRow("(?i", "error parsing regexp: invalid or unsupported Perl syntax: `(?i`")]
    [DataRow("(?P=n)", "error parsing regexp: invalid or unsupported Perl syntax: `(?P`")]
    [DataRow("(?<=a)", "error parsing regexp: invalid named capture: `(?<=a)`")]
    [DataRow("(?!a)", "error parsing regexp: invalid or unsupported Perl syntax: `(?!`")]
    [DataRow("(?#c)", "error parsing regexp: invalid or unsupported Perl syntax: `(?#`")]
    [DataRow("(?-)", "error parsing regexp: invalid or unsupported Perl syntax: `(?-)`")]
    [DataRow("(?i-)", "error parsing regexp: invalid or unsupported Perl syntax: `(?i-)`")]
    [DataRow("(?--i)", "error parsing regexp: invalid or unsupported Perl syntax: `(?--`")]
    [DataRow("(?P>a)", "error parsing regexp: invalid or unsupported Perl syntax: `(?P`")]
    [DataRow("(?=a)", "error parsing regexp: invalid or unsupported Perl syntax: `(?=`")]
    [DataRow("(?i-i", "error parsing regexp: invalid or unsupported Perl syntax: `(?i-i`")]
    [DataRow("(?im-s:a", "error parsing regexp: missing closing ): `(?im-s:a`")]
    [DataRow("(?P", "error parsing regexp: invalid or unsupported Perl syntax: `(?P`")]
    [DataRow("(?<!a)", "error parsing regexp: invalid named capture: `(?<!a)`")]
    [DataRow("a**", "error parsing regexp: invalid nested repetition operator: `**`")]
    [DataRow("a+*", "error parsing regexp: invalid nested repetition operator: `+*`")]
    [DataRow("a??*", "error parsing regexp: invalid nested repetition operator: `??*`")]
    [DataRow("a{2}{3}", "error parsing regexp: invalid nested repetition operator: `{2}{3}`")]
    [DataRow("a*{2}", "error parsing regexp: invalid nested repetition operator: `*{2}`")]
    [DataRow("a+?+", "error parsing regexp: invalid nested repetition operator: `+?+`")]
    [DataRow("(?:a*)**", "error parsing regexp: invalid nested repetition operator: `**`")]
    [DataRow("a{1,2}*", "error parsing regexp: invalid nested repetition operator: `{1,2}*`")]
    [DataRow("a{1001}", "error parsing regexp: invalid repeat count: `{1001}`")]
    [DataRow("a{2,1}", "error parsing regexp: invalid repeat count: `{2,1}`")]
    [DataRow("(a{500}){3}", "error parsing regexp: invalid repeat count: `{3}`")]
    [DataRow("((a{10}){10}){11}", "error parsing regexp: invalid repeat count: `{11}`")]
    [DataRow("a{1000,1001}", "error parsing regexp: invalid repeat count: `{1000,1001}`")]
    [DataRow("a{0,1001}", "error parsing regexp: invalid repeat count: `{0,1001}`")]
    [DataRow("(?:a{2}){501}", "error parsing regexp: invalid repeat count: `{501}`")]
    [DataRow("\uF7FF", "error parsing regexp: invalid UTF-8: `\uF7FF`")]
    [DataRow("a\uF7C3", "error parsing regexp: invalid UTF-8: `\uF7C3`")]
    [DataRow("[\uF7FF]", "error parsing regexp: invalid UTF-8: `\uF7FF]`")]
    [DataRow("\\x{41}\uF7E2\uF782", "error parsing regexp: invalid UTF-8: `\uF7E2\uF782`")]
    [DataRow("(?P<\uF7FF>a)", "error parsing regexp: invalid UTF-8: `\uF7FF`")]
    [DataRow("*", "error parsing regexp: missing argument to repetition operator: `*`")]
    [DataRow("+a", "error parsing regexp: missing argument to repetition operator: `+`")]
    [DataRow("a|*", "error parsing regexp: missing argument to repetition operator: `*`")]
    [DataRow("(*)", "error parsing regexp: missing argument to repetition operator: `*`")]
    [DataRow("{2}a", "error parsing regexp: missing argument to repetition operator: `{2}`")]
    [DataRow("(?i)*", "error parsing regexp: missing argument to repetition operator: `*`")]
    [DataRow("a(|*)", "error parsing regexp: missing argument to repetition operator: `*`")]
    [DataRow("??", "error parsing regexp: missing argument to repetition operator: `??`")]
    [DataRow("\\", "error parsing regexp: trailing backslash at end of expression: ``")]
    [DataRow("a\\", "error parsing regexp: trailing backslash at end of expression: ``")]
    [DataRow("[a\\", "error parsing regexp: trailing backslash at end of expression: ``")]
    [DataRow("(?:\\", "error parsing regexp: trailing backslash at end of expression: ``")]
    [DataRow("(?P<\u00E9t\u00E9>a)", "error parsing regexp: invalid named capture: `(?P<\u00E9t\u00E9>`")]
    public void ValidateReportsGoError(string pattern, string expected)
    {
        GoRegexpSyntaxError? error = GoRegexpSyntax.Validate(Text(pattern));

        Assert.IsNotNull(error);
        Assert.AreEqual(Text(expected), error.Message);
        Assert.AreEqual(Text(expected), error.ToString());
        CollectionAssert.AreEqual(GitleaksText.GetBytes(Text(expected)), error.GetMessageBytes());
    }

    /// <summary>
    /// Verifies patterns Go accepts validate and report Go's capture group names.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="numSubexp">The group count Go reports.</param>
    /// <param name="expectedNames">Go's <c>SubexpNames</c>, each quoted with <c>strconv.QuoteToASCII</c>.</param>
    [TestMethod]
    [DataRow("[\\d-z]", 0, "[\"\"]")]
    [DataRow("[\\pL-z]", 0, "[\"\"]")]
    [DataRow("[[:digit:]-z]", 0, "[\"\"]")]
    [DataRow("\\<", 0, "[\"\"]")]
    [DataRow("(?P<n>a)(?P<n>b)", 2, "[\"\" \"n\" \"n\"]")]
    [DataRow("(?P<n>a)(?<n>b)", 2, "[\"\" \"n\" \"n\"]")]
    [DataRow("\\Q\\", 0, "[\"\"]")]
    [DataRow("\\Q*\\E", 0, "[\"\"]")]
    [DataRow("\\Qa.b", 0, "[\"\"]")]
    [DataRow("(?i)abc", 0, "[\"\"]")]
    [DataRow("(?P<name>x)(y)(?<other>z)", 3, "[\"\" \"name\" \"\" \"other\"]")]
    [DataRow("(?U)a+", 0, "[\"\"]")]
    [DataRow("[[:alpha:]]", 0, "[\"\"]")]
    [DataRow("\\p{Greek}", 0, "[\"\"]")]
    [DataRow("\\pL", 0, "[\"\"]")]
    [DataRow("\\PL", 0, "[\"\"]")]
    [DataRow("\\p{^Greek}", 0, "[\"\"]")]
    [DataRow("[\\p{^Greek}]", 0, "[\"\"]")]
    [DataRow("(?)", 0, "[\"\"]")]
    [DataRow("a(?i)*", 0, "[\"\"]")]
    [DataRow("[]a]", 0, "[\"\"]")]
    [DataRow("[^]a]", 0, "[\"\"]")]
    [DataRow("[a-]", 0, "[\"\"]")]
    [DataRow("(?P<1>a)", 1, "[\"\" \"1\"]")]
    [DataRow("(?P<_x9>a)", 1, "[\"\" \"_x9\"]")]
    [DataRow("[a&&b]", 0, "[\"\"]")]
    [DataRow("[a~~b]", 0, "[\"\"]")]
    [DataRow("[!--]", 0, "[\"\"]")]
    [DataRow("[a[b]c]", 0, "[\"\"]")]
    [DataRow("\\x{D800}", 0, "[\"\"]")]
    [DataRow("\\101", 0, "[\"\"]")]
    [DataRow("\\0", 0, "[\"\"]")]
    [DataRow("a{,2}", 0, "[\"\"]")]
    [DataRow("a{01}", 0, "[\"\"]")]
    [DataRow("x{1000}", 0, "[\"\"]")]
    [DataRow("(?i)\\x{212A}", 0, "[\"\"]")]
    [DataRow("(?s-m:.)", 0, "[\"\"]")]
    [DataRow("(?:)", 0, "[\"\"]")]
    [DataRow("a|", 0, "[\"\"]")]
    [DataRow("|", 0, "[\"\"]")]
    [DataRow("^*", 0, "[\"\"]")]
    [DataRow("\\b+", 0, "[\"\"]")]
    [DataRow("(?P<n>a)|(?P<m>b)", 2, "[\"\" \"n\" \"m\"]")]
    [DataRow("[[:^space:][:word:]]", 0, "[\"\"]")]
    [DataRow("\\pN\\p{Nd}\\p{Any}", 0, "[\"\"]")]
    [DataRow("\\z\\A$^", 0, "[\"\"]")]
    [DataRow("a{2}?b{2,}?c{2,3}?", 0, "[\"\"]")]
    public void ValidateAcceptsGoPatterns(string pattern, int numSubexp, string expectedNames)
    {
        Assert.IsNull(GoRegexpSyntax.Validate(Text(pattern)));

        GoRegexp? regexp = GoRegexp.Compile(Text(pattern), out GoRegexpSyntaxError? error);

        Assert.IsNull(error);
        Assert.IsNotNull(regexp);
        Assert.AreEqual(numSubexp, regexp.NumSubexp);
        Assert.AreEqual(expectedNames, FormatNames(regexp.SubexpNames));
    }

    /// <summary>
    /// Verifies the panic text matches <c>regexp.MustCompile</c>, which backquotes the pattern when it can.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="expected">The text of Go's panic.</param>
    [TestMethod]
    [DataRow("(a", "regexp: Compile(`(a`): error parsing regexp: missing closing ): `(a`")]
    [DataRow("a**", "regexp: Compile(`a**`): error parsing regexp: invalid nested repetition operator: `**`")]
    [DataRow("`(", "regexp: Compile(\"`(\"): error parsing regexp: missing closing ): ``(`")]
    [DataRow("a`b(", "regexp: Compile(\"a`b(\"): error parsing regexp: missing closing ): `a`b(`")]
    [DataRow("\uF7FF(", "regexp: Compile(\"\\xff(\"): error parsing regexp: invalid UTF-8: `\uF7FF(`")]
    [DataRow("[z-a]", "regexp: Compile(`[z-a]`): error parsing regexp: invalid character class range: `z-a`")]
    [DataRow("\u0009(", "regexp: Compile(`\u0009(`): error parsing regexp: missing closing ): `\u0009(`")]
    [DataRow("\u00E9(", "regexp: Compile(`\u00E9(`): error parsing regexp: missing closing ): `\u00E9(`")]
    [DataRow("\"(", "regexp: Compile(`\"(`): error parsing regexp: missing closing ): `\"(`")]
    public void PanicMessageMatchesMustCompile(string pattern, string expected)
    {
        GoRegexpSyntaxError? error = GoRegexpSyntax.Validate(Text(pattern));

        Assert.IsNotNull(error);
        Assert.AreEqual(Text(expected), error.PanicMessage);
    }

    /// <summary>
    /// Verifies the byte overload reports invalid UTF-8 with the pattern's original bytes.
    /// </summary>
    [TestMethod]
    public void ValidateBytesKeepsInvalidUtf8InMessage()
    {
        byte[] pattern = [(byte)'a', 0xFF, (byte)'('];

        GoRegexpSyntaxError? error = GoRegexpSyntax.Validate(pattern);

        Assert.IsNotNull(error);
        Assert.AreEqual(GoRegexpErrorCode.InvalidUtf8, error.Code);
        Assert.AreEqual("ff28", Convert.ToHexStringLower(error.Expression));
        Assert.AreEqual(
            Convert.ToHexStringLower("error parsing regexp: invalid UTF-8: `"u8) + "ff2860",
            Convert.ToHexStringLower(error.GetMessageBytes()));
        Assert.AreEqual(
            Convert.ToHexStringLower("regexp: Compile(\"a\\xff(\"): error parsing regexp: invalid UTF-8: `"u8) + "ff2860",
            Convert.ToHexStringLower(error.GetPanicMessageBytes()));
    }

    /// <summary>
    /// Verifies Go's nesting limit: a tree more than 1000 nodes high is rejected, and the error quotes the whole
    /// pattern.
    /// </summary>
    /// <param name="depth">How many groups to nest.</param>
    /// <param name="repeated">Whether each group is starred, which adds a node per level.</param>
    /// <param name="accepted">Whether Go accepts the pattern.</param>
    [TestMethod]
    [DataRow(999, false, true)]
    [DataRow(1000, false, false)]
    [DataRow(1001, false, false)]
    [DataRow(334, true, true)]
    [DataRow(499, true, true)]
    [DataRow(500, true, false)]
    public void ValidateAppliesGoNestingLimit(int depth, bool repeated, bool accepted)
    {
        string pattern = string.Concat(new string('(', depth), "a", string.Concat(Enumerable.Repeat(repeated ? ")*" : ")", depth)));

        GoRegexpSyntaxError? error = GoRegexpSyntax.Validate(pattern);

        if (accepted)
        {
            Assert.IsNull(error);
        }
        else
        {
            Assert.IsNotNull(error);
            Assert.AreEqual("error parsing regexp: expression nests too deeply: `" + pattern + "`", error.Message);
        }
    }

    /// <summary>
    /// Verifies Go's program size estimate rejects large repetitions of large expressions.
    /// </summary>
    /// <param name="atom">The repeated atom.</param>
    /// <param name="count">How many atoms the group holds.</param>
    /// <param name="accepted">Whether Go accepts the pattern.</param>
    [TestMethod]
    [DataRow("a*", 100, true)]
    [DataRow("a*", 1200, false)]
    [DataRow("(a)", 1200, false)]
    public void ValidateAppliesGoSizeLimit(string atom, int count, bool accepted)
    {
        string pattern = string.Concat("(?:", string.Concat(Enumerable.Repeat(atom, count)), "){1000}");

        GoRegexpSyntaxError? error = GoRegexpSyntax.Validate(pattern);

        if (accepted)
        {
            Assert.IsNull(error);
        }
        else
        {
            Assert.IsNotNull(error);
            Assert.AreEqual("error parsing regexp: expression too large: `" + pattern + "`", error.Message);
        }
    }

    /// <summary>
    /// Verifies every regular expression in every built-in rule pack is one Go accepts: rule regexes, rule paths,
    /// and the regexes and paths of rule and global allowlists. Gitleaks compiles each of them with
    /// <c>regexp.MustCompile</c>, so a pack with a pattern Go rejects cannot be loaded by Gitleaks.
    /// </summary>
    /// <param name="rulePack">The built-in rule pack.</param>
    /// <param name="minimumPatterns">A floor on the number of patterns checked, so a loader change cannot empty the test.</param>
    [TestMethod]
    [DataRow(PicketRulePackNames.Gitleaks, 200)]
    [DataRow(PicketRulePackNames.Default, 40)]
    [DataRow(PicketRulePackNames.Strict, 10)]
    [DataRow(PicketRulePackNames.Experimental, 2)]
    public void BuiltInRulePackPatternsAreValidGo(string rulePack, int minimumPatterns)
    {
        RuleSet ruleSet = PicketConfigLoader.LoadBuiltInRulePack(rulePack);
        var patterns = new List<(string Location, string Pattern)>();
        foreach (SecretRule rule in ruleSet.Rules)
        {
            AddPattern(patterns, rule.Id + " regex", rule.Pattern);
            AddPattern(patterns, rule.Id + " path", rule.PathPattern);
            AddAllowlistPatterns(patterns, rule.Id + " allowlist", rule.Allowlists);
        }

        AddAllowlistPatterns(patterns, "global allowlist", ruleSet.Allowlists);
        string[] failures =
        [
            .. patterns
                .Select(static entry => (entry.Location, Error: GoRegexpSyntax.Validate(entry.Pattern)))
                .Where(static entry => entry.Error is not null)
                .Select(static entry => entry.Location + ": " + entry.Error!.Message),
        ];

        Assert.IsGreaterThanOrEqualTo(minimumPatterns, patterns.Count);
        Assert.IsEmpty(failures, string.Join(Environment.NewLine, failures));
    }

    /// <summary>
    /// Verifies <see cref="BuiltInRulePackPatternsAreValidGo" /> covers every built-in rule pack, along with the
    /// native default rule set's global allowlists, which the per-pack selection leaves out.
    /// </summary>
    [TestMethod]
    public void BuiltInRulePackPatternTestCoversEveryPack()
    {
        string[] rulePacks =
        [
            .. typeof(PicketRulePackNames)
                .GetFields(BindingFlags.Public | BindingFlags.Static)
                .Where(static field => field.IsLiteral)
                .Select(static field => (string)field.GetRawConstantValue()!)
                .Order(StringComparer.Ordinal),
        ];
        string[] tested =
        [
            .. typeof(GoRegexpSyntaxTests)
                .GetMethod(nameof(BuiltInRulePackPatternsAreValidGo))!
                .GetCustomAttributes<DataRowAttribute>()
                .Select(static row => (string)row.Data[0]!)
                .Order(StringComparer.Ordinal),
        ];
        RuleSet defaultRuleSet = PicketConfigLoader.LoadDefaultRuleSet();
        var patterns = new List<(string Location, string Pattern)>();
        AddAllowlistPatterns(patterns, "global allowlist", defaultRuleSet.Allowlists);

        CollectionAssert.AreEqual(rulePacks, tested);
        Assert.IsNotEmpty(patterns);
        foreach ((string location, string pattern) in patterns)
        {
            Assert.IsNull(GoRegexpSyntax.Validate(pattern), location + ": " + pattern);
        }
    }

    private static void AddAllowlistPatterns(
        List<(string Location, string Pattern)> patterns,
        string location,
        IReadOnlyList<SecretAllowlist> allowlists)
    {
        foreach (SecretAllowlist allowlist in allowlists)
        {
            foreach (string pattern in allowlist.RegexPatterns)
            {
                AddPattern(patterns, location + " regex", pattern);
            }

            foreach (string pattern in allowlist.PathPatterns)
            {
                AddPattern(patterns, location + " path", pattern);
            }
        }
    }

    private static void AddPattern(List<(string Location, string Pattern)> patterns, string location, string pattern)
    {
        if (pattern.Length != 0)
        {
            patterns.Add((location, pattern));
        }
    }

    private static string Text(string data) => GoRegexpTestData.Text(data);

    private static string FormatNames(IReadOnlyList<string> names) =>
        "[" + string.Join(' ', names.Select(name => Encoding.ASCII.GetString(GoStrconv.QuoteToAscii(Encoding.UTF8.GetBytes(name))))) + "]";
}

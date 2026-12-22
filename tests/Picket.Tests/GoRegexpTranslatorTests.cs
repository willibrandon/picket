using Picket.Engine;

namespace Picket.Tests;

/// <summary>
/// Tests how <see cref="GoRegexpTranslator" /> spells Go parse trees for Scout.
/// </summary>
[TestClass]
public sealed class GoRegexpTranslatorTests
{
    /// <summary>
    /// Verifies runes above ASCII are written as themselves, never as <c>\x{...}</c> escapes.
    /// </summary>
    /// <remarks>
    /// Scout 0.6.1 compiles some ASCII-only programs from a pattern whose text is ASCII without decoding its escapes,
    /// and an escaped rune above ASCII makes that compilation throw when the regex is first searched.
    /// </remarks>
    /// <param name="pattern">The Go pattern.</param>
    [TestMethod]
    [DataRow(@"\pL([^a])(abc)")]
    [DataRow(@"\p{Greek}(.)(abc)")]
    [DataRow(@"[^\x{0}-\x{2f}]([^a])(abc)")]
    [DataRow(@"\x{E9}\x{10FFFF}")]
    [DataRow(@"[^\x00-\x{10FFFF}]")]
    [DataRow(@"(?i)\x{3C3}")]
    public void TranslateWritesRunesAboveAsciiAsThemselves(string pattern)
    {
        string translated = Translate(pattern);

        Assert.DoesNotContain(@"\x{", translated);
    }

    /// <summary>
    /// Verifies a class that holds U+FFFD is written with U+FFFD as a separate branch.
    /// </summary>
    /// <remarks>
    /// Go reads each byte of malformed UTF-8 as U+FFFD. Scout 0.6.1 does so only when some atom needs U+FFFD, and a
    /// class of runes written as themselves does not count, so <c>[\u00E9-\uFFFD]</c> alone misses malformed bytes.
    /// </remarks>
    /// <param name="pattern">The Go pattern.</param>
    /// <param name="expected">The translation.</param>
    [TestMethod]
    [DataRow(@"[\x{E9}-\x{FFFD}]", "(?:[\u00E9-\uD7FF\uE000-\uFFFC]|\uFFFD)")]
    [DataRow(@"[\x{3A3}\x{FFFD}]", "(?:[\u03A3]|\uFFFD)")]
    [DataRow(@"\x{FFFD}|\x{17F}", "(?:[\u017F]|\uFFFD)")]
    [DataRow(@"[\x{FFFD}]", "\uFFFD")]
    [DataRow(@"[^\x{FFFD}]", "[^\uFFFD]")]
    public void TranslateWritesReplacementRuneOutsideClasses(string pattern, string expected)
    {
        Assert.AreEqual(expected, Translate(pattern));
    }

    /// <summary>
    /// Verifies case-insensitive k and s are written as classes that hold their fold orbits beyond ASCII.
    /// </summary>
    /// <remarks>
    /// Go folds k to U+212A KELVIN SIGN and s to U+017F LATIN SMALL LETTER LONG S. Some of Scout 0.6.1's
    /// case-insensitive literal searches miss those runes, so the translator does not leave them to <c>(?i)</c>.
    /// </remarks>
    /// <param name="pattern">The Go pattern.</param>
    /// <param name="expected">The translation.</param>
    [TestMethod]
    [DataRow("(?i)key", "[Kk\u212A](?i:EY)")]
    [DataRow("(?i)secret", "[Ss\u017F](?i:ECRET)")]
    [DataRow("(?i)x-k", "(?i:X-)[Kk\u212A]")]
    [DataRow("(?i)[j-l]", "[J-Lj-l\u212A]")]
    public void TranslateWritesFoldOrbitsOfKAndS(string pattern, string expected)
    {
        Assert.AreEqual(expected, Translate(pattern));
    }

    /// <summary>
    /// Verifies nested repetitions are collapsed as Go's <c>Simplify</c> collapses them.
    /// </summary>
    [TestMethod]
    public void TranslateCollapsesNestedRepetitions()
    {
        string pattern = "a*";
        for (int i = 0; i < 100; i++)
        {
            pattern = "(?:" + pattern + ")*";
        }

        Assert.AreEqual("tok_a*", Translate("tok_" + pattern));
        Assert.AreEqual("a+", Translate("(?:(?:a+)+)+"));
        Assert.AreEqual("a+?", Translate("(?:a+?)+?"));
        Assert.AreEqual("(?:a+?)+", Translate("(?:a+?)+"));
        Assert.AreEqual("a?", Translate("a{0,1}"));
        Assert.AreEqual("(?:)", Translate("a{0}"));
    }

    /// <summary>
    /// Verifies nested repetitions of groups keep Scout's program small.
    /// </summary>
    /// <remarks>
    /// Scout copies the body of <c>x+</c>, so writing every <c>(x)*</c> as <c>(?:(x)+)?</c> doubled Scout's program
    /// at each level; twenty levels overflowed the stack while matching. The translator stops writing that shape once
    /// a pattern has spent its size allowance.
    /// </remarks>
    [TestMethod]
    public void TranslateBoundsNestedGroupRepetitions()
    {
        string pattern = "a*";
        for (int i = 0; i < 200; i++)
        {
            pattern = "(" + pattern + ")*";
        }

        string translated = Translate("tok_" + pattern);

        Assert.IsLessThan(16, translated.Count(static c => c == '+'));
        Assert.IsLessThan(1_000, translated.Length);
    }

    /// <summary>
    /// Verifies a loop whose body can match empty before it can consume is written so that Scout's loop never runs an
    /// empty iteration, and its groups are mapped back to Go's.
    /// </summary>
    [TestMethod]
    public void TranslateWritesLoopsOverEmptyFirstBodies()
    {
        GoRegexpNode root = Parse("(a*|b)*");

        string translated = GoRegexpTranslator.Translate(root, out GoRegexpGroupMap? groups);

        Assert.AreEqual("(a+)(?:(a+)|(b))*|((?:))|(b)(?:(a+)|(b))*|(?:)", translated);
        Assert.IsNotNull(groups);
        Assert.AreEqual(2, groups.GroupCount);
    }

    /// <summary>
    /// Verifies loops whose plain Scout form already matches as Go's does keep that form.
    /// </summary>
    /// <param name="pattern">The Go pattern.</param>
    /// <param name="expected">The translation.</param>
    [TestMethod]
    [DataRow("(?:a|)*", "(?:a|(?:))*")]
    [DataRow("(?:a*|b)*?", "(?:a*|b)*?")]
    [DataRow("(a|)*", "(?:(a|(?:))+)?")]
    [DataRow("[a-z]+", "[a-z]+")]
    public void TranslateKeepsLoopsScoutMatchesAsGo(string pattern, string expected)
    {
        Assert.AreEqual(expected, Translate(pattern));
    }

    private static string Translate(string pattern) => GoRegexpTranslator.Translate(Parse(pattern));

    private static GoRegexpNode Parse(string pattern)
    {
        Assert.IsTrue(
            GoRegexpParser.TryParse(GitleaksText.GetBytes(pattern), out GoRegexpNode? root, out _, out GoRegexpSyntaxError? error),
            error?.Message);
        return root;
    }
}

using Picket.Engine;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the Go <c>regexp.Regexp</c> wrapper against results captured from Go 1.24.11.
/// </summary>
/// <remarks>
/// Strings follow the <see cref="GitleaksText" /> convention for invalid UTF-8 bytes once <see cref="Text" /> converts
/// them: test data writes an invalid byte 0xNN as U+F7NN, because attribute strings cannot hold lone surrogates. Lists
/// are written as Go would print them with each element quoted by <c>strconv.QuoteToASCII</c>, and
/// <c>nil</c> for a nil slice. Many cases are patterns whose text Scout's parser reads differently from Go: the
/// wrapper must match what Go matches.
/// </remarks>
[TestClass]
public sealed class GoRegexpTests
{
    /// <summary>
    /// Verifies <c>MatchString</c>, <c>FindString</c>, and <c>FindStringSubmatch</c> match Go.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="input">The input.</param>
    /// <param name="expectedMatch">Go's <c>MatchString</c> result.</param>
    /// <param name="expectedFind">Go's <c>FindString</c> result.</param>
    /// <param name="expectedSubmatch">Go's <c>FindStringSubmatch</c> result.</param>
    [TestMethod]
    [DataRow("a+", "baaac", true, "aaa", "[\"aaa\"]")]
    [DataRow("(a)(b)?", "ac", true, "a", "[\"a\" \"a\" \"\"]")]
    [DataRow("(?P<x>\\d+)-(\\d+)", "id 12-345 x", true, "12-345", "[\"12-345\" \"12\" \"345\"]")]
    [DataRow("(?i)secret", "my SeCrEt", true, "SeCrEt", "[\"SeCrEt\"]")]
    [DataRow("x*", "abc", true, "", "[\"\"]")]
    [DataRow("^$", "", true, "", "[\"\"]")]
    [DataRow("(?m)^b", "a\u000Ab", true, "b", "[\"b\"]")]
    [DataRow("(?s)a.b", "a\u000Ab", true, "a\u000Ab", "[\"a\\nb\"]")]
    [DataRow("a.b", "a\u000Ab", false, "", "nil")]
    [DataRow("\\Qa.b\\E+", "a.bbb axb", true, "a.bbb", "[\"a.bbb\"]")]
    [DataRow("[\\101-\\103]+", "xABCD", true, "ABC", "[\"ABC\"]")]
    [DataRow("\\0\\141", "\u0000a", true, "\u0000a", "[\"\\x00a\"]")]
    [DataRow("\\p{^Greek}+", "\u03B1abc", true, "abc", "[\"abc\"]")]
    [DataRow("[\\p{^Greek}]+", "\u03B1abc", true, "abc", "[\"abc\"]")]
    [DataRow("[[:alpha:]]+", "\u00E9t\u00E9 abc", true, "t", "[\"t\"]")]
    [DataRow("[[:^alpha:]]+", "ab\u00E9\u00E9cd", true, "\u00E9\u00E9", "[\"\\u00e9\\u00e9\"]")]
    [DataRow("[[:word:]]+", "\u00E9_x1", true, "_x1", "[\"_x1\"]")]
    [DataRow("[]-a]+", "x^_`]a-", true, "^_`]a", "[\"^_`]a\"]")]
    [DataRow("[a&&b]+", "x&&a", true, "&&a", "[\"&&a\"]")]
    [DataRow("[a~~b]+", "x~~a", true, "~~a", "[\"~~a\"]")]
    [DataRow("[!--]+", "a!+-b", true, "!+-", "[\"!+-\"]")]
    [DataRow("[a[b]c]", "xbc]", true, "bc]", "[\"bc]\"]")]
    [DataRow("(?)x", "ax", true, "x", "[\"x\"]")]
    [DataRow("(?P<1>a)(?P<2a>b)", "ab", true, "ab", "[\"ab\" \"a\" \"b\"]")]
    [DataRow("a(?i)*b", "aaab", true, "aaab", "[\"aaab\"]")]
    [DataRow("\\x{D800}|z", "az", true, "z", "[\"z\"]")]
    [DataRow("[\\x{D7FF}-\\x{E000}]", "\uD7FF", true, "\uD7FF", "[\"\\ud7ff\"]")]
    [DataRow("\\b(PMAK-(?i)[a-f0-9]{4}\\-[a-f0-9]{3})", "PMAK-AB12-CDE", true, "PMAK-AB12-CDE", "[\"PMAK-AB12-CDE\" \"PMAK-AB12-CDE\"]")]
    [DataRow("\\b(s-s4t2(?:ud|af)-(?i)[abcdef0123456789]{4})(?:[\\x60\\'\"\\s;]|$)", "s-s4t2ud-ABCD;", true, "s-s4t2ud-ABCD;", "[\"s-s4t2ud-ABCD;\" \"s-s4t2ud-ABCD\"]")]
    [DataRow("(?i)k", "\u212A", true, "\u212A", "[\"\\u212a\"]")]
    [DataRow("(?i)s", "\u017F", true, "\u017F", "[\"\\u017f\"]")]
    [DataRow("(?i)\u03C3+", "\u03A3\u03C3\u03C2", true, "\u03A3\u03C3\u03C2", "[\"\\u03a3\\u03c3\\u03c2\"]")]
    [DataRow("(?i)stra\u00DFe", "STRASSE STRA\u00DFE", true, "STRA\u00DFE", "[\"STRA\\u00dfE\"]")]
    [DataRow("(?i)[k]", "\u212A", true, "\u212A", "[\"\\u212a\"]")]
    [DataRow("(?i)[^k]", "\u212A\u00E9", true, "\u00E9", "[\"\\u00e9\"]")]
    [DataRow("(?i)\\p{Lu}+", "abc", true, "abc", "[\"abc\"]")]
    [DataRow("(?i)\\p{Lt}", "\u01C4", true, "\u01C4", "[\"\\u01c4\"]")]
    [DataRow("(?i)[^\\p{Lu}]", "A1", true, "1", "[\"1\"]")]
    [DataRow("(?i)\\x{130}", "i\u0130", true, "\u0130", "[\"\\u0130\"]")]
    [DataRow("(?i)\u01C5", "\u01C6", true, "\u01C6", "[\"\\u01c6\"]")]
    [DataRow("\\p{Lu}", "\u1C89A", true, "A", "[\"A\"]")]
    [DataRow("\\p{Cyrillic}", "\u1C89\u0416", true, "\u0416", "[\"\\u0416\"]")]
    [DataRow("\\p{Greek}+", "\u03B4\u03B5", true, "\u03B4\u03B5", "[\"\\u03b4\\u03b5\"]")]
    [DataRow("\\p{Han}", "\u4E2D", true, "\u4E2D", "[\"\\u4e2d\"]")]
    [DataRow("\\pL+", "a\u00E9\u4E2D1", true, "a\u00E9\u4E2D", "[\"a\\u00e9\\u4e2d\"]")]
    [DataRow("\\p{Common}+", "1+\u20AC", true, "1+\u20AC", "[\"1+\\u20ac\"]")]
    [DataRow("\\w+", "\u00E9abc", true, "abc", "[\"abc\"]")]
    [DataRow("\\d+", "\u0661\u06623", true, "3", "[\"3\"]")]
    [DataRow("\\s+", "\u00A0 \u0009", true, " \u0009", "[\" \\t\"]")]
    [DataRow("\\bx\\b", "\u00E9x\u00E9", true, "x", "[\"x\"]")]
    [DataRow("\\Bx\\B", "\u00E9x\u00E9", false, "", "nil")]
    [DataRow(".", "\uF7FF", true, "\uF7FF", "[\"\\xff\"]")]
    [DataRow("[^a]", "\uF7FFa", true, "\uF7FF", "[\"\\xff\"]")]
    [DataRow("\\x{FFFD}", "a\uF7FF", true, "\uF7FF", "[\"\\xff\"]")]
    [DataRow("a.c", "a\uF7C3c", true, "a\uF7C3c", "[\"a\\xc3c\"]")]
    [DataRow("(?s).+", "\uF7E2\uF782x", true, "\uF7E2\uF782x", "[\"\\xe2\\x82x\"]")]
    [DataRow("\\W", "\uF7FF", true, "\uF7FF", "[\"\\xff\"]")]
    [DataRow("[\\x{80}-\\x{10FFFF}]+", "a\u00E9\uF7FFb", true, "\u00E9\uF7FF", "[\"\\u00e9\\xff\"]")]
    [DataRow("(a*)*", "b", true, "", "[\"\" \"\"]")]
    [DataRow("(|a)*", "aa", true, "", "[\"\" \"\"]")]
    [DataRow("(a|)+", "aab", true, "aa", "[\"aa\" \"a\"]")]
    [DataRow("(a?)*?b", "ab", true, "ab", "[\"ab\" \"a\"]")]
    [DataRow("$", "a\u000A", true, "", "[\"\"]")]
    [DataRow("(?m)$", "a\u000Ab", true, "", "[\"\"]")]
    [DataRow("\\Aa", "ba", false, "", "nil")]
    [DataRow("a\\z", "a\u000A", false, "", "nil")]
    [DataRow("a+?", "aaa", true, "a", "[\"a\"]")]
    [DataRow("(?U)a+", "aaa", true, "a", "[\"a\"]")]
    [DataRow("(?U)a+?", "aaa", true, "aaa", "[\"aaa\"]")]
    [DataRow("a{2,}?", "aaaa", true, "aa", "[\"aa\"]")]
    [DataRow("<.*?>", "<a><b>", true, "<a>", "[\"<a>\"]")]
    [DataRow("\\pL([^a])(abc)", "\u00E9xabc", true, "\u00E9xabc", "[\"\\u00e9xabc\" \"x\" \"abc\"]")]
    [DataRow("\\p{Greek}(.)(abc)", "\u03B1yabc", true, "\u03B1yabc", "[\"\\u03b1yabc\" \"y\" \"abc\"]")]
    [DataRow("[^\\x{0}-\\x{2f}]([^a])(abc)", "\u00E9xabc", true, "\u00E9xabc", "[\"\\u00e9xabc\" \"x\" \"abc\"]")]
    [DataRow("(\\x{17F}|\\x{FFFD})", "a\uF7FF", true, "\uF7FF", "[\"\\xff\" \"\\xff\"]")]
    [DataRow("( |\\x{3A3}|\\x{FFFD})", "\uF7FFa", true, "\uF7FF", "[\"\\xff\" \"\\xff\"]")]
    [DataRow("[\\x{E9}-\\x{FFFD}]x", "\uF7C3x", true, "\uF7C3x", "[\"\\xc3x\"]")]
    [DataRow("(\\x{FFFD}|\\x{3C3})([^a])(abc)", "q\uF7FFxabc", true, "\uF7FFxabc", "[\"\\xffxabc\" \"\\xff\" \"x\" \"abc\"]")]
    public void FindMatchesGo(string pattern, string input, bool expectedMatch, string expectedFind, string expectedSubmatch)
    {
        GoRegexp regexp = Compile(pattern);
        input = Text(input);
        expectedFind = Text(expectedFind);
        byte[] bytes = GitleaksText.GetBytes(input);

        Assert.AreEqual(expectedMatch, regexp.MatchString(bytes));
        Assert.AreEqual(expectedMatch, regexp.MatchString(input));
        Assert.AreEqual(expectedFind, GitleaksText.Decode(regexp.FindString(bytes)));
        Assert.AreEqual(expectedFind, regexp.FindString(input));
        Assert.AreEqual(expectedSubmatch, FormatList(regexp.FindStringSubmatch(bytes)));
    }

    /// <summary>
    /// Verifies <c>FindAllString</c> and <c>FindAllStringSubmatchIndex</c> step over empty matches as Go does.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="input">The input.</param>
    /// <param name="n">The match limit; negative means all.</param>
    /// <param name="expectedAll">Go's <c>FindAllString</c> result.</param>
    /// <param name="expectedIndexes">Go's <c>FindAllStringSubmatchIndex</c> result.</param>
    [TestMethod]
    [DataRow("a*", "baaac", -1, "[\"\" \"aaa\" \"\"]", "[[0 0] [1 4] [5 5]]")]
    [DataRow("a*", "baaac", 2, "[\"\" \"aaa\"]", "[[0 0] [1 4]]")]
    [DataRow("", "abc", -1, "[\"\" \"\" \"\" \"\"]", "[[0 0] [1 1] [2 2] [3 3]]")]
    [DataRow("", "\u00E9\uF7FF", -1, "[\"\" \"\" \"\"]", "[[0 0] [2 2] [3 3]]")]
    [DataRow("x*", "\u00E9", -1, "[\"\" \"\"]", "[[0 0] [2 2]]")]
    [DataRow("a|b", "abab", 0, "nil", "nil")]
    [DataRow("(a)|(b)", "ab", -1, "[\"a\" \"b\"]", "[[0 1 0 1 -1 -1] [1 2 -1 -1 1 2]]")]
    [DataRow("\\b", "ab cd", -1, "[\"\" \"\" \"\" \"\"]", "[[0 0] [2 2] [3 3] [5 5]]")]
    [DataRow("(?i)k", "kK\u212A", -1, "[\"k\" \"K\" \"\\u212a\"]", "[[0 1] [1 2] [2 5]]")]
    [DataRow("(a*)*", "aab", -1, "[\"aa\" \"\"]", "[[0 2 0 2] [3 3 3 3]]")]
    [DataRow("(^)*", "-", -1, "[\"\" \"\"]", "[[0 0 0 0] [1 1 -1 -1]]")]
    [DataRow("a??", "aa", -1, "[\"\" \"\" \"\"]", "[[0 0] [1 1] [2 2]]")]
    [DataRow("[\\d]+", "1\u06612", -1, "[\"1\" \"2\"]", "[[0 1] [3 4]]")]
    [DataRow(".", "a\uF7FF\u00E9", -1, "[\"a\" \"\\xff\" \"\\u00e9\"]", "[[0 1] [1 2] [2 4]]")]
    [DataRow("\\B", "\u00E9a", -1, "[\"\"]", "[[0 0]]")]
    [DataRow("(?m)^", "a\u000Ab\u000A", -1, "[\"\" \"\" \"\"]", "[[0 0] [2 2] [4 4]]")]
    [DataRow("(?m)$", "a\u000Ab\u000A", -1, "[\"\" \"\" \"\"]", "[[1 1] [3 3] [4 4]]")]
    [DataRow("(x)?y", "yxy", -1, "[\"y\" \"xy\"]", "[[0 1 -1 -1] [1 3 1 2]]")]
    [DataRow("\\pL", "a1\u00E9", 1, "[\"a\"]", "[[0 1]]")]
    [DataRow("a+", "aXaaXaaa", 3, "[\"a\" \"aa\" \"aaa\"]", "[[0 1] [2 4] [5 8]]")]
    public void FindAllMatchesGo(string pattern, string input, int n, string expectedAll, string expectedIndexes)
    {
        GoRegexp regexp = Compile(pattern);
        byte[] bytes = GitleaksText.GetBytes(Text(input));

        Assert.AreEqual(expectedAll, FormatList(regexp.FindAllString(bytes, n)));
        Assert.AreEqual(expectedIndexes, FormatIndexes(regexp.FindAllStringSubmatchIndex(bytes, n)));
    }

    /// <summary>
    /// Verifies loops over a body that can match empty find what Go finds.
    /// </summary>
    /// <remarks>
    /// Go's loop drops an iteration that returns to it without consuming input, so after an iteration that consumed,
    /// a loop over <c>a*|b</c> still tries <c>b</c> before it leaves. Expectations are Go 1.24.11's
    /// <c>FindAllString</c> and <c>FindAllStringSubmatchIndex</c> results.
    /// </remarks>
    /// <param name="pattern">The pattern.</param>
    /// <param name="input">The input.</param>
    /// <param name="expectedAll">Go's <c>FindAllString</c> result.</param>
    /// <param name="expectedIndexes">Go's <c>FindAllStringSubmatchIndex</c> result.</param>
    [TestMethod]
    [DataRow("(a*|b)*", "aab", "[\"aab\"]", "[[0 3 2 3]]")]
    [DataRow("(?:a*|b)*", "aab", "[\"aab\"]", "[[0 3]]")]
    [DataRow("((a*)|b)*", "aab", "[\"aab\"]", "[[0 3 2 3 0 2]]")]
    [DataRow("(a*|b)+", "aab", "[\"aab\"]", "[[0 3 2 3]]")]
    [DataRow("(?:[a-z]*|[0-9])+", "ab12", "[\"ab12\"]", "[[0 4]]")]
    [DataRow("(?:b||a)*", "ba", "[\"ba\"]", "[[0 2]]")]
    [DataRow("(a?|b)*", "ab", "[\"ab\"]", "[[0 2 1 2]]")]
    [DataRow("(?:a?|b){2,}", "aab", "[\"aab\"]", "[[0 3]]")]
    [DataRow("x(a*|b)*", "xaab", "[\"xaab\"]", "[[0 4 3 4]]")]
    [DataRow("(?:(b*)|a)+?b", "ab", "[\"ab\"]", "[[0 2 -1 -1]]")]
    [DataRow("((b*)|(a*)){2,}?$", "bba", "[\"bba\"]", "[[0 3 2 3 0 2 2 3]]")]
    [DataRow("(?:(b*)|a+)*?$", "aa", "[\"aa\"]", "[[0 2 -1 -1]]")]
    [DataRow("((b*)|\u212A)*?a", "kax\u212Aa", "[\"a\" \"\\u212aa\"]", "[[1 2 -1 -1 -1 -1] [3 7 3 6 -1 -1]]")]
    [DataRow("(a*)*", "b", "[\"\" \"\"]", "[[0 0 0 0] [1 1 1 1]]")]
    [DataRow("(?:a*|b){2,}c", "aabc", "[\"aabc\"]", "[[0 4]]")]
    [DataRow("(a*|b)*?c", "aabc", "[\"aabc\"]", "[[0 4 2 3]]")]
    [DataRow("(?:x(a*|b))*", "xaxbxa", "[\"xax\" \"xa\"]", "[[0 3 3 3] [4 6 5 6]]")]
    [DataRow("(a*|b){0,3}", "aabb", "[\"aa\" \"\" \"\"]", "[[0 2 2 2] [3 3 3 3] [4 4 4 4]]")]
    [DataRow("(a??|b)+?c", "abc", "[\"abc\"]", "[[0 3 1 2]]")]
    public void FindAllMatchesGoForLoopsOverEmptyBodies(string pattern, string input, string expectedAll, string expectedIndexes)
    {
        GoRegexp regexp = Compile(pattern);
        byte[] bytes = GitleaksText.GetBytes(Text(input));

        Assert.AreEqual(expectedAll, FormatList(regexp.FindAllString(bytes, -1)));
        Assert.AreEqual(expectedIndexes, FormatIndexes(regexp.FindAllStringSubmatchIndex(bytes, -1)));
    }

    /// <summary>
    /// Verifies <c>ReplaceAllString</c> expands templates as Go's <c>Expand</c> does and
    /// <c>ReplaceAllLiteralString</c> does not.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="input">The input.</param>
    /// <param name="replacement">The replacement template.</param>
    /// <param name="expected">Go's <c>ReplaceAllString</c> result.</param>
    /// <param name="expectedLiteral">Go's <c>ReplaceAllLiteralString</c> result.</param>
    [TestMethod]
    [DataRow("a(x*)b", "-ab-axxb-", "${1}W", "-W-xxW-", "-${1}W-${1}W-")]
    [DataRow("a(x*)b", "-ab-axxb-", "$1W", "---", "-$1W-$1W-")]
    [DataRow("a(x*)b", "-ab-axxb-", "$$", "-$-$-", "-$$-$$-")]
    [DataRow("a(x*)b", "-ab-axxb-", "$", "-$-$-", "-$-$-")]
    [DataRow("(?P<word>\\w+)", "hi there", "<$word>", "<hi> <there>", "<$word> <$word>")]
    [DataRow("(?P<word>\\w+)", "hi there", "${word}!", "hi! there!", "${word}! ${word}!")]
    [DataRow("(\\w)(\\w)", "abcd", "$2$1", "badc", "$2$1$2$1")]
    [DataRow("(\\w)", "ab", "$10", "", "$10$10")]
    [DataRow("(\\w)", "ab", "${1", "${1${1", "${1${1")]
    [DataRow("(\\w)", "ab", "${}", "${}${}", "${}${}")]
    [DataRow("(\\w)", "ab", "$01", "", "$01$01")]
    [DataRow("(\\w)", "ab", "$_", "", "$_$_")]
    [DataRow("(\\w)", "ab", "$\u00E9", "", "$\u00E9$\u00E9")]
    [DataRow("x*", "abc", "-", "-a-b-c-", "-a-b-c-")]
    [DataRow("a*", "baaac", "<$0>", "<>b<aaa>c<>", "<$0>b<$0>c<$0>")]
    [DataRow("", "\u00E9", "|", "|\u00E9|", "|\u00E9|")]
    [DataRow("b*", "abc", "X", "XaXcX", "XaXcX")]
    [DataRow("(?P<n>a)", "aa", "$n$nx", "aa", "$n$nx$n$nx")]
    [DataRow("(a)|b", "ab", "[$1]", "[a][]", "[$1][$1]")]
    [DataRow("\\b", "ab cd", "|", "|ab| |cd|", "|ab| |cd|")]
    public void ReplaceAllMatchesGo(string pattern, string input, string replacement, string expected, string expectedLiteral)
    {
        GoRegexp regexp = Compile(pattern);
        input = Text(input);
        replacement = Text(replacement);
        expected = Text(expected);
        expectedLiteral = Text(expectedLiteral);

        Assert.AreEqual(expected, regexp.ReplaceAllString(input, replacement));
        Assert.AreEqual(expectedLiteral, regexp.ReplaceAllLiteralString(input, replacement));
        Assert.AreEqual(
            expected,
            GitleaksText.Decode(regexp.ReplaceAllString(GitleaksText.GetBytes(input), GitleaksText.GetBytes(replacement))));
    }

    /// <summary>
    /// Verifies <c>Split</c> matches Go, including its special cases for empty input and empty matches.
    /// </summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="input">The input.</param>
    /// <param name="n">The piece limit; negative means all.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow("a", "banana", -1, "[\"b\" \"n\" \"n\" \"\"]")]
    [DataRow("a", "banana", 2, "[\"b\" \"nana\"]")]
    [DataRow("a", "banana", 0, "nil")]
    [DataRow("", "abc", -1, "[\"a\" \"b\" \"c\"]")]
    [DataRow("x*", "axbxxc", -1, "[\"a\" \"b\" \"c\"]")]
    [DataRow("a", "", -1, "[\"\"]")]
    [DataRow("", "", -1, "[]")]
    [DataRow("z+", "abc", -1, "[\"abc\"]")]
    [DataRow("\\s+", " a  b ", -1, "[\"\" \"a\" \"b\" \"\"]")]
    [DataRow("(,)", "a,b,c", 2, "[\"a\" \"b,c\"]")]
    [DataRow("b*", "abbc", -1, "[\"a\" \"c\"]")]
    [DataRow(".", "\u00E9\uF7FF", -1, "[\"\" \"\" \"\"]")]
    public void SplitMatchesGo(string pattern, string input, int n, string expected)
    {
        GoRegexp regexp = Compile(pattern);
        input = Text(input);

        Assert.AreEqual(expected, FormatList(regexp.Split(GitleaksText.GetBytes(input), n)));
        string[]? pieces = regexp.Split(input, n);
        Assert.AreEqual(expected, FormatList(pieces?.Select(GitleaksText.GetBytes).ToArray()));
    }

    /// <summary>
    /// Verifies <c>QuoteMeta</c> escapes exactly Go's metacharacters and leaves other bytes alone.
    /// </summary>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow("1.5-2.0?", "1\\.5-2\\.0\\?")]
    [DataRow("\\.+*?()|[]{}^$", "\\\\\\.\\+\\*\\?\\(\\)\\|\\[\\]\\{\\}\\^\\$")]
    [DataRow("plain", "plain")]
    [DataRow("\u00E9\uF7FF", "\u00E9\uF7FF")]
    [DataRow("", "")]
    [DataRow("a\\b", "a\\\\b")]
    public void QuoteMetaMatchesGo(string input, string expected)
    {
        input = Text(input);
        expected = Text(expected);
        Assert.AreEqual(expected, GoRegexp.QuoteMeta(input));
        Assert.AreEqual(expected, GitleaksText.Decode(GoRegexp.QuoteMeta(GitleaksText.GetBytes(input))));
        if (!GitleaksText.ContainsEscapedBytes(input))
        {
            Assert.IsTrue(Compile(GoRegexp.QuoteMeta(input)).MatchString(input));
        }
    }

    /// <summary>
    /// Verifies compilation follows Go's parser: Go's errors for patterns Go rejects, and Go's reading of patterns that
    /// Scout's parser would read differently.
    /// </summary>
    [TestMethod]
    public void CompileFollowsGoParser()
    {
        // Go reads \< as a literal; Scout's own parser reads it as a word boundary.
        GoRegexp? literal = GoRegexp.Compile(@"\<", out GoRegexpSyntaxError? accepted);
        Assert.IsNull(accepted);
        Assert.IsNotNull(literal);
        Assert.AreEqual("<", literal.FindString("a<b"));

        Assert.IsNull(GoRegexp.Compile("a(", out GoRegexpSyntaxError? error));
        Assert.IsNotNull(error);
        Assert.AreEqual("error parsing regexp: missing closing ): `a(`", error.Message);
        Assert.IsFalse(GoRegexp.MatchString("[z-a]", "a", out GoRegexpSyntaxError? rangeError));
        Assert.IsNotNull(rangeError);
        Assert.AreEqual("error parsing regexp: invalid character class range: `z-a`", rangeError.Message);
        Assert.IsTrue(GoRegexp.MatchString(@"\Qa.b\E", "xa.b", out GoRegexpSyntaxError? noError));
        Assert.IsNull(noError);
    }

    /// <summary>
    /// Verifies the index methods report byte offsets, counting each invalid UTF-8 byte as one rune.
    /// </summary>
    [TestMethod]
    public void IndexesAreByteOffsets()
    {
        GoRegexp regexp = Compile("(.)(b)?");
        byte[] input = [0xC3, 0xA9, 0xFF, (byte)'b'];

        Assert.AreEqual("[[0 2]]", FormatIndexes([regexp.FindStringIndex(input)!]));
        Assert.AreEqual("[[0 2 0 2 -1 -1]]", FormatIndexes([regexp.FindStringSubmatchIndex(input)!]));
        Assert.AreEqual("[[0 2] [2 4]]", FormatIndexes(regexp.FindAllStringIndex(input, -1)));
        Assert.IsNull(regexp.FindStringIndex([]));
    }

    /// <summary>
    /// Verifies the deepest pattern Go accepts compiles and matches on a 1 MB stack, the main thread's default on
    /// Windows.
    /// </summary>
    /// <remarks>
    /// Scout 0.6.1's parser recurses once per group and overflowed a 1 MB stack at about 980 nested groups.
    /// </remarks>
    [TestMethod]
    public void CompileHandlesGoNestingLimitOnSmallStack()
    {
        string pattern = new string('(', 999) + "a" + new string(')', 999);
        int[]? indexes = null;
        Exception? failure = null;
        var thread = new Thread(
            () =>
            {
                try
                {
                    indexes = Compile(pattern).FindStringIndex("xa"u8);
                }
                catch (Exception exception)
                {
                    failure = exception;
                }
            },
            1 << 20);
        thread.Start();
        thread.Join();

        Assert.IsNull(failure);
        Assert.AreEqual("[[1 2]]", FormatIndexes([indexes!]));
    }

    /// <summary>
    /// Verifies the compiled regex keeps the source pattern and Go's group names.
    /// </summary>
    [TestMethod]
    public void CompileKeepsExpressionAndNames()
    {
        GoRegexp regexp = Compile("(?P<user>\\w+)@(\\w+)(?<tld>\\.com)?");

        Assert.AreEqual("(?P<user>\\w+)@(\\w+)(?<tld>\\.com)?", Encoding.UTF8.GetString(regexp.Expression));
        Assert.AreEqual(3, regexp.NumSubexp);
        Assert.AreEqual(",user,,tld", string.Join(',', regexp.SubexpNames));
        Assert.AreEqual("[\"me@host\" \"me\" \"host\" \"\"]", FormatList(regexp.FindStringSubmatch("me@host"u8)));
    }

    private static string Text(string data) => GoRegexpTestData.Text(data);

    private static GoRegexp Compile(string pattern)
    {
        GoRegexp? regexp = GoRegexp.Compile(Text(pattern), out GoRegexpSyntaxError? error);
        Assert.IsNull(error, error?.Message);
        Assert.IsNotNull(regexp);
        return regexp;
    }

    private static string FormatList(byte[][]? items) =>
        items is null ? "nil" : "[" + string.Join(' ', items.Select(item => Encoding.ASCII.GetString(GoStrconv.QuoteToAscii(item)))) + "]";

    private static string FormatIndexes(int[][]? items) =>
        items is null ? "nil" : "[" + string.Join(' ', items.Select(item => "[" + string.Join(' ', item) + "]")) + "]";
}

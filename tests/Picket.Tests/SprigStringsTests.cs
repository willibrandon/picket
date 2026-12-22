using Picket.Report;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests Sprig v3.3.0's string template functions, and the goutils v1.1.1 and xstrings v1.5.0 functions behind
/// them, against expectations captured from Gitleaks' Go dependency versions.
/// </summary>
[TestClass]
public sealed class SprigStringsTests
{
    private static readonly byte[] s_alphaNumeric = Encoding.ASCII.GetBytes("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    private static readonly byte[] s_alphabetic = Encoding.ASCII.GetBytes("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    private static readonly byte[] s_numeric = Encoding.ASCII.GetBytes("0123456789");

    /// <summary>
    /// Verifies <c>substr</c> and the Go runtime panics it raises for out-of-range bounds.
    /// </summary>
    /// <param name="start">The start offset.</param>
    /// <param name="end">The end offset.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result, or its panic text.</param>
    /// <param name="panics">Whether Go panics.</param>
    [TestMethod]
    [DataRow(0L, 3L, "hello", "hel", false)]
    [DataRow(1L, 3L, "hello", "el", false)]
    [DataRow(-1L, 2L, "hello", "he", false)]
    [DataRow(2L, -1L, "hello", "llo", false)]
    [DataRow(2L, 99L, "hello", "llo", false)]
    [DataRow(5L, 5L, "hello", "", false)]
    [DataRow(-1L, 10L, "hello", "runtime error: slice bounds out of range [:10] with length 5", true)]
    [DataRow(-1L, -1L, "hello", "runtime error: slice bounds out of range [:-1]", true)]
    [DataRow(6L, -1L, "hello", "runtime error: slice bounds out of range [6:5]", true)]
    [DataRow(3L, 2L, "hello", "runtime error: slice bounds out of range [3:2]", true)]
    [DataRow(9223372036854775807L, 3L, "hello", "runtime error: slice bounds out of range [9223372036854775807:3]", true)]
    [DataRow(-5L, 0L, "hello", "", false)]
    public void SubstrMatchesGo(long start, long end, string input, string expected, bool panics)
    {
        byte[] value = Encoding.UTF8.GetBytes(input);
        if (panics)
        {
            SprigGoPanicException exception = Assert.ThrowsExactly<SprigGoPanicException>(() => SprigStrings.Substr(start, end, value));
            Assert.AreEqual(expected, exception.Message);
            Assert.IsTrue(exception.IsRuntimeError);
            return;
        }

        Assert.AreEqual(expected, Encoding.UTF8.GetString(SprigStrings.Substr(start, end, value)));
    }

    /// <summary>
    /// Verifies <c>trunc</c>, which counts bytes and keeps the end for a negative count.
    /// </summary>
    /// <param name="count">The count.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow(3L, "hello", "hel")]
    [DataRow(0L, "hello", "")]
    [DataRow(-2L, "hello", "lo")]
    [DataRow(-10L, "hello", "hello")]
    [DataRow(10L, "hello", "hello")]
    [DataRow(-9223372036854775808L, "hello", "hello")]
    public void TruncMatchesGo(long count, string input, string expected)
    {
        Assert.AreEqual(expected, Encoding.UTF8.GetString(SprigStrings.Trunc(count, Encoding.UTF8.GetBytes(input))));
    }

    /// <summary>
    /// Verifies <c>abbrev</c>.
    /// </summary>
    /// <param name="width">The maximum width.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow(3L, "Now is the time for all good men", "Now is the time for all good men")]
    [DataRow(4L, "Now is the time for all good men", "N...")]
    [DataRow(5L, "Now is the time for all good men", "No...")]
    [DataRow(10L, "Now is the time for all good men", "Now is ...")]
    [DataRow(26L, "Now is the time for all good men", "Now is the time for all...")]
    public void AbbrevMatchesGo(long width, string input, string expected)
    {
        Assert.AreEqual(expected, Encoding.UTF8.GetString(SprigStrings.Abbrev(width, Encoding.UTF8.GetBytes(input))));
    }

    /// <summary>
    /// Verifies <c>abbrevboth</c>.
    /// </summary>
    /// <param name="left">The left offset.</param>
    /// <param name="right">The maximum width.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow(5L, 10L, "abcdefghijklmnopqrstuvwxyz", "...fghi...")]
    [DataRow(1L, 6L, "abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz")]
    [DataRow(0L, 4L, "abcdefghijklmnopqrstuvwxyz", "a...")]
    [DataRow(20L, 10L, "abcdefghijklmnopqrstuvwxyz", "...tuvwxyz")]
    [DataRow(-3L, 8L, "abcdefghijklmnopqrstuvwxyz", "abcde...")]
    [DataRow(100L, 9L, "abcdefghijklmnopqrstuvwxyz", "...uvwxyz")]
    public void AbbrevBothMatchesGo(long left, long right, string input, string expected)
    {
        Assert.AreEqual(expected, Encoding.UTF8.GetString(SprigStrings.AbbrevBoth(left, right, Encoding.UTF8.GetBytes(input))));
    }

    /// <summary>
    /// Verifies goutils' <c>AbbreviateFull</c> error texts, which Sprig discards.
    /// </summary>
    /// <param name="offset">The left offset.</param>
    /// <param name="width">The maximum width.</param>
    /// <param name="expected">Go's result.</param>
    /// <param name="expectedError">Go's error text, or <c>&lt;nil&gt;</c>.</param>
    [TestMethod]
    [DataRow(0L, 3L, "", "stringutils illegal argument: Minimum abbreviation width is 4")]
    [DataRow(5L, 6L, "", "stringutils illegal argument: Minimum abbreviation width with offset is 7")]
    [DataRow(10L, 7L, "...k...", "<nil>")]
    public void AbbreviateFullErrorsMatchGo(long offset, long width, string expected, string expectedError)
    {
        byte[] actual = SprigGoutils.AbbreviateFull("abcdefghijklmnopqrstuvwxyz"u8, offset, width, out string? error);

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
        Assert.AreEqual(expectedError, error ?? "<nil>");
    }

    /// <summary>
    /// Verifies the single-string Sprig functions. <c>nospace</c> and <c>initials</c> read bytes as Latin-1 code
    /// points, so non-ASCII text is re-encoded when white space is removed.
    /// </summary>
    /// <param name="function">The Sprig function name.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow("nospace", "a b\tc\nd", "abcd")]
    [DataRow("nospace", "\u00E9 t\u00E9", "\u00C3\u00A9t\u00C3\u00A9")]
    [DataRow("nospace", "\u00E9t\u00E9", "\u00E9t\u00E9")]
    [DataRow("nospace", "voil\u00E0 ok", "voil\u00C3ok")]
    [DataRow("initials", "John Doe Foo", "JDF")]
    [DataRow("initials", "\u00E9t\u00E9 hiver", "\u00C3h")]
    [DataRow("initials", " a  b ", "ab")]
    [DataRow("untitle", "Hello World", "hello world")]
    [DataRow("untitle", "\u00C9T\u00C9 \u01C5X", "\u00E9T\u00C9 \u01C6X")]
    [DataRow("swapcase", "Hello World", "hELLO wORLD")]
    [DataRow("swapcase", "\u01C5 \u01C6ab \u0130i", "\u01C6 \u01C5AB iI")]
    [DataRow("swapcase", "aBc dEF 1x", "AbC Def 1X")]
    [DataRow("snakecase", "HTTPServer", "http_server")]
    [DataRow("snakecase", "Bld4Floor3rd", "bld4_floor_3rd")]
    [DataRow("snakecase", "http2xx", "http_2xx")]
    [DataRow("snakecase", "HTTP20xOK", "http_20x_ok")]
    [DataRow("snakecase", "Duration2m3s", "duration_2m3s")]
    [DataRow("snakecase", "GO PATH-x", "go_path_x")]
    [DataRow("snakecase", "__a__", "__a__")]
    [DataRow("snakecase", "\u00C9t\u00E9Chaud", "\u00E9t\u00E9_chaud")]
    [DataRow("kebabcase", "FirstName", "first-name")]
    [DataRow("kebabcase", "NoHTTPS", "no-https")]
    [DataRow("kebabcase", "a.b,c", "a.b,c")]
    [DataRow("camelcase", "some_words", "SomeWords")]
    [DataRow("camelcase", "_complex__case_", "_Complex_Case_")]
    [DataRow("camelcase", "GOLANG_IS_GREAT", "GolangIsGreat")]
    [DataRow("camelcase", "__", "___")]
    [DataRow("camelcase", "x", "X")]
    [DataRow("camelcase", "\u00E9t\u00E9-hiver", "\u00C9t\u00E9Hiver")]
    public void StringFunctionsMatchGo(string function, string input, string expected)
    {
        byte[] actual = Call(function, Encoding.UTF8.GetBytes(input));

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
    }

    /// <summary>
    /// Verifies how the single-string Sprig functions treat bytes that are not valid UTF-8.
    /// </summary>
    /// <param name="function">The Sprig function name.</param>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="expectedHex">Go's result bytes in hex.</param>
    [TestMethod]
    [DataRow("nospace", "61ff622063", "61c3bf6263")]
    [DataRow("initials", "ff2061", "c3bf61")]
    [DataRow("swapcase", "61ff42", "41efbfbd62")]
    [DataRow("snakecase", "4142ff43", "6162efbfbd63")]
    [DataRow("snakecase", "6162ff4364", "61625fefbfbd6364")]
    [DataRow("camelcase", "615fff62", "41efbfbd62")]
    [DataRow("kebabcase", "ff4162", "efbfbd6162")]
    [DataRow("untitle", "ff412042", "efbfbd412062")]
    public void StringFunctionsHandleInvalidUtf8LikeGo(string function, string inputHex, string expectedHex)
    {
        byte[] actual = Call(function, Convert.FromHexString(inputHex));

        Assert.AreEqual(expectedHex, Convert.ToHexStringLower(actual));
    }

    /// <summary>
    /// Verifies <c>wrap</c>, which keeps long words, and <c>wrapWith</c>, which breaks them.
    /// </summary>
    /// <param name="length">The wrap column.</param>
    /// <param name="input">The input.</param>
    /// <param name="expectedWrap">Go's <c>wrap</c> result.</param>
    /// <param name="expectedWrapWith">Go's <c>wrapWith</c> result with <c>&lt;br&gt;</c>.</param>
    [TestMethod]
    [DataRow(10L, "The quick brown fox jumps over", "The quick\nbrown fox\njumps over", "The quick<br>brown fox<br>jumps over")]
    [DataRow(5L, "abcdefghij klm", "abcdefghij\nklm", "abcde<br>fghij<br>klm")]
    [DataRow(0L, "a b c", "a\nb\nc", "a<br>b<br>c")]
    [DataRow(3L, "  leading spaces here", "leading\nspaces\nhere", "lea<br>din<br>g<br>spa<br>ces<br>her<br>e")]
    [DataRow(7L, "http://example.com/x y", "http://example.com/x\ny", "http://<br>example<br>.com/x<br>y")]
    public void WrapMatchesGo(long length, string input, string expectedWrap, string expectedWrapWith)
    {
        byte[] value = Encoding.UTF8.GetBytes(input);

        Assert.AreEqual(expectedWrap, Encoding.UTF8.GetString(SprigStrings.Wrap(length, value)));
        Assert.AreEqual(expectedWrapWith, Encoding.UTF8.GetString(SprigStrings.WrapWith(length, "<br>"u8, value)));
    }

    /// <summary>
    /// Verifies <c>indent</c> and <c>nindent</c>, including the panic for a negative count.
    /// </summary>
    /// <param name="spaces">The number of spaces.</param>
    /// <param name="input">The input.</param>
    /// <param name="expectedIndent">Go's <c>indent</c> result, or its panic text.</param>
    /// <param name="expectedNindent">Go's <c>nindent</c> result, or its panic text.</param>
    /// <param name="panics">Whether Go panics.</param>
    [TestMethod]
    [DataRow(2L, "a\nb", "  a\n  b", "\n  a\n  b", false)]
    [DataRow(0L, "a\nb\n", "a\nb\n", "\na\nb\n", false)]
    [DataRow(4L, "", "    ", "\n    ", false)]
    [DataRow(-1L, "x", "strings: negative Repeat count", "strings: negative Repeat count", true)]
    public void IndentMatchesGo(long spaces, string input, string expectedIndent, string expectedNindent, bool panics)
    {
        byte[] value = Encoding.UTF8.GetBytes(input);
        if (panics)
        {
            SprigGoPanicException indent = Assert.ThrowsExactly<SprigGoPanicException>(() => SprigStrings.Indent(spaces, value));
            SprigGoPanicException nindent = Assert.ThrowsExactly<SprigGoPanicException>(() => SprigStrings.Nindent(spaces, value));
            Assert.AreEqual(expectedIndent, indent.Message);
            Assert.AreEqual(expectedNindent, nindent.Message);
            Assert.IsFalse(indent.IsRuntimeError);
            return;
        }

        Assert.AreEqual(expectedIndent, Encoding.UTF8.GetString(SprigStrings.Indent(spaces, value)));
        Assert.AreEqual(expectedNindent, Encoding.UTF8.GetString(SprigStrings.Nindent(spaces, value)));
    }

    /// <summary>
    /// Verifies <c>replace</c>, whose arguments put the source string last.
    /// </summary>
    /// <param name="oldValue">The text to replace.</param>
    /// <param name="newValue">The replacement.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow(" ", "-", "a b c", "a-b-c")]
    [DataRow("", "|", "ab", "|a|b|")]
    [DataRow("oo", "0", "fooo", "f0o")]
    public void ReplaceMatchesGo(string oldValue, string newValue, string input, string expected)
    {
        byte[] actual = SprigStrings.Replace(Encoding.UTF8.GetBytes(oldValue), Encoding.UTF8.GetBytes(newValue), Encoding.UTF8.GetBytes(input));

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
    }

    /// <summary>
    /// Verifies <c>plural</c> chooses the singular text only for a count of exactly 1.
    /// </summary>
    /// <param name="count">The count.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow(1L, "one")]
    [DataRow(0L, "many")]
    [DataRow(2L, "many")]
    [DataRow(-1L, "many")]
    public void PluralMatchesGo(long count, string expected)
    {
        Assert.AreEqual(expected, Encoding.UTF8.GetString(SprigStrings.Plural("one"u8, "many"u8, count)));
    }

    /// <summary>
    /// Verifies the parts of <c>splitn</c>, which Sprig returns as a map keyed <c>_0</c>, <c>_1</c>, and so on.
    /// </summary>
    /// <param name="separator">The separator.</param>
    /// <param name="count">The part limit.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's map values in key order, as <c>COUNT:PART|PART</c>.</param>
    [TestMethod]
    [DataRow("$", 2L, "foo$bar$baz", "2:foo|bar$baz")]
    [DataRow("$", 0L, "foo$bar", "0:")]
    [DataRow("", 2L, "abc", "2:a|bc")]
    [DataRow("$", -1L, "a$b$c", "3:a|b|c")]
    public void SplitNMatchesGo(string separator, long count, string input, string expected)
    {
        byte[][] parts = SprigStrings.SplitN(Encoding.UTF8.GetBytes(separator), count, Encoding.UTF8.GetBytes(input));

        Assert.AreEqual(expected, parts.Length + ":" + string.Join("|", parts.Select(part => Encoding.UTF8.GetString(part))));
    }

    /// <summary>
    /// Verifies goutils' random string errors, which Sprig discards by returning an empty string.
    /// </summary>
    /// <param name="count">The requested length.</param>
    /// <param name="expected">Go's result.</param>
    /// <param name="expectedError">Go's error text, or <c>&lt;nil&gt;</c>.</param>
    [TestMethod]
    [DataRow(-1L, "", "randomstringutils illegal argument: Requested random string length -1 is less than 0.")]
    [DataRow(0L, "", "<nil>")]
    public void RandomStringErrorsMatchGo(long count, string expected, string expectedError)
    {
        byte[] actual = SprigGoutils.CryptoRandomAlphaNumeric(count, out string? error);

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
        Assert.AreEqual(expectedError, error ?? "<nil>");
        Assert.IsEmpty(SprigStrings.RandAlphaNum(count));
        Assert.IsEmpty(SprigStrings.RandAlpha(count));
        Assert.IsEmpty(SprigStrings.RandAscii(count));
        Assert.IsEmpty(SprigStrings.RandNumeric(count));
    }

    /// <summary>
    /// Verifies the random string functions return the requested length from goutils' character sets: ASCII
    /// letters and digits, letters, digits, and printable ASCII from space through tilde.
    /// </summary>
    [TestMethod]
    public void RandomStringsUseGoutilsCharacterSets()
    {
        HashSet<byte> alphaNumeric = [];
        HashSet<byte> alphabetic = [];
        HashSet<byte> numeric = [];
        HashSet<byte> ascii = [];
        for (int iteration = 0; iteration < 200; iteration++)
        {
            alphaNumeric.UnionWith(AssertLength(SprigStrings.RandAlphaNum(64), 64));
            alphabetic.UnionWith(AssertLength(SprigStrings.RandAlpha(64), 64));
            numeric.UnionWith(AssertLength(SprigStrings.RandNumeric(64), 64));
            ascii.UnionWith(AssertLength(SprigStrings.RandAscii(64), 64));
        }

        Assert.IsTrue(alphaNumeric.SetEquals(s_alphaNumeric));
        Assert.IsTrue(alphabetic.SetEquals(s_alphabetic));
        Assert.IsTrue(numeric.SetEquals(s_numeric));
        Assert.IsTrue(ascii.SetEquals(Enumerable.Range(0x20, 0x5F).Select(value => (byte)value)));
        Assert.HasCount(1, SprigStrings.RandAlpha(1));
    }

    /// <summary>
    /// Verifies a random string too large for Go's runtime raises Go's allocation panic.
    /// </summary>
    [TestMethod]
    public void RandomStringLargerThanGoAllocationLimitPanics()
    {
        SprigGoPanicException exception = Assert.ThrowsExactly<SprigGoPanicException>(() => SprigStrings.RandAlphaNum(1L << 47));

        Assert.AreEqual("runtime error: makeslice: len out of range", exception.Message);
    }

    /// <summary>
    /// Verifies <c>shuffle</c> permutes runes and writes U+FFFD for invalid bytes.
    /// </summary>
    [TestMethod]
    public void ShufflePermutesRunes()
    {
        byte[] input = [.. "a\u00e9\u65e5"u8, 0xFF, .. "bb"u8];
        int[] expected = [.. GoStrings.ToRunes([.. "a\u00e9\u65e5\ufffdbb"u8]).Order()];

        for (int iteration = 0; iteration < 20; iteration++)
        {
            int[] actual = [.. GoStrings.ToRunes(SprigStrings.Shuffle(input)).Order()];
            CollectionAssert.AreEqual(expected, actual);
        }

        Assert.IsEmpty(SprigStrings.Shuffle([]));
    }

    /// <summary>
    /// Verifies <c>uuidv4</c> returns lower-case version 4, RFC 4122 variant UUIDs.
    /// </summary>
    [TestMethod]
    public void Uuidv4ReturnsVersion4Uuids()
    {
        HashSet<string> seen = [];
        for (int iteration = 0; iteration < 200; iteration++)
        {
            string uuid = Encoding.ASCII.GetString(SprigStrings.Uuidv4());
            Assert.HasCount(36, uuid);
            Assert.AreEqual('4', uuid[14]);
            Assert.Contains(uuid[19], "89ab");
            for (int index = 0; index < uuid.Length; index++)
            {
                if (index is 8 or 13 or 18 or 23)
                {
                    Assert.AreEqual('-', uuid[index]);
                }
                else
                {
                    Assert.Contains(uuid[index], "0123456789abcdef");
                }
            }

            Assert.IsTrue(seen.Add(uuid));
        }
    }

    private static byte[] AssertLength(byte[] value, int length)
    {
        Assert.HasCount(length, value);
        return value;
    }

    private static byte[] Call(string function, byte[] value)
    {
        return function switch
        {
            "nospace" => SprigStrings.Nospace(value),
            "initials" => SprigStrings.Initials(value),
            "untitle" => SprigStrings.Untitle(value),
            "swapcase" => SprigStrings.SwapCase(value),
            "snakecase" => SprigStrings.SnakeCase(value),
            "kebabcase" => SprigStrings.KebabCase(value),
            "camelcase" => SprigStrings.CamelCase(value),
            _ => throw new ArgumentOutOfRangeException(nameof(function), function, "Unknown Sprig function."),
        };
    }
}

using Picket.Engine;
using Picket.Report;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the Go <c>strings</c>, <c>path</c>, and <c>path/filepath</c> functions Sprig templates use against
/// expectations captured from Go 1.24.11.
/// </summary>
[TestClass]
public sealed class GoStringsTests
{
    /// <summary>
    /// Verifies upper, lower, and title case mapping, including Turkish, Greek, Georgian, Cherokee, and digraph
    /// letters whose mappings differ from .NET's culture-invariant casing.
    /// </summary>
    /// <param name="function">The Go function: upper, lower, or title.</param>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow("upper", "hello, World 42", "HELLO, WORLD 42")]
    [DataRow("upper", "stra\u00DFe", "STRA\u00DFE")]
    [DataRow("upper", "\u00FF\u00E9", "\u0178\u00C9")]
    [DataRow("upper", "i\u0131\u0130", "II\u0130")]
    [DataRow("upper", "\u03C3\u03C2\u03A3", "\u03A3\u03A3\u03A3")]
    [DataRow("upper", "\u0390", "\u0390")]
    [DataRow("upper", "\u10D0\u10D1", "\u1C90\u1C91")]
    [DataRow("upper", "\u01C6\u01C5\u01C4", "\u01C4\u01C4\u01C4")]
    [DataRow("upper", "\uAB70\u13F8", "\u13A0\u13F0")]
    [DataRow("upper", "\u0345", "\u0399")]
    [DataRow("upper", "\u017F\u212A", "S\u212A")]
    [DataRow("upper", "\U00010428\U0001E922", "\U00010400\U0001E900")]
    [DataRow("lower", "HELLO, World 42", "hello, world 42")]
    [DataRow("lower", "\u0130STANBUL", "istanbul")]
    [DataRow("lower", "\u03A3\u0391\u03A3", "\u03C3\u03B1\u03C3")]
    [DataRow("lower", "\u1C90\u1C91", "\u10D0\u10D1")]
    [DataRow("lower", "\u01C4\u01C5\u01C6", "\u01C6\u01C6\u01C6")]
    [DataRow("lower", "\u13A0\u13F0", "\uAB70\u13F8")]
    [DataRow("lower", "\u212A\u2126\u1E9E", "k\u03C9\u00DF")]
    [DataRow("lower", "\U00010400", "\U00010428")]
    [DataRow("title", "hello wORLD", "Hello WORLD")]
    [DataRow("title", "\u01C6ungla \u01C9ubljana", "\u01C5ungla \u01C8ubljana")]
    [DataRow("title", "o'neil mc-donald", "O'Neil Mc-Donald")]
    [DataRow("title", "snake_case words", "Snake_case Words")]
    [DataRow("title", "\u00E9t\u00E9 \u00E0 paris", "\u00C9t\u00E9 \u00C0 Paris")]
    [DataRow("title", "\u0661\u0662x y", "\u0661\u0662x Y")]
    [DataRow("title", "e\u0301cole", "E\u0301cole")]
    [DataRow("title", "\u10D0\u10D1 \u10D2", "\u10D0\u10D1 \u10D2")]
    [DataRow("title", "\u00DF\u00E9", "\u00DF\u00E9")]
    [DataRow("title", "a.b,c;d", "A.B,C;D")]
    [DataRow("title", "x\u00A0y\u3000z", "X\u00A0Y\u3000Z")]
    [DataRow("title", "1st 2nd", "1st 2nd")]
    public void CaseMappingMatchesGo(string function, string input, string expected)
    {
        byte[] actual = MapCase(function, Encoding.UTF8.GetBytes(input));

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
    }

    /// <summary>
    /// Verifies that case mapping writes U+FFFD for each byte that is not valid UTF-8, as <c>strings.Map</c> does.
    /// </summary>
    /// <param name="function">The Go function: upper, lower, or title.</param>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="expectedHex">Go's result bytes in hex.</param>
    [TestMethod]
    [DataRow("upper", "61ff62", "41efbfbd42")]
    [DataRow("lower", "c08041", "efbfbdefbfbd61")]
    [DataRow("title", "ff6162206364", "efbfbd6162204364")]
    [DataRow("upper", "efbfbdeda080", "efbfbdefbfbdefbfbdefbfbd")]
    [DataRow("lower", "e282", "efbfbdefbfbd")]
    [DataRow("title", "61f490808062", "41efbfbdefbfbdefbfbdefbfbd62")]
    public void CaseMappingReplacesInvalidUtf8LikeGo(string function, string inputHex, string expectedHex)
    {
        byte[] actual = MapCase(function, Convert.FromHexString(inputHex));

        Assert.AreEqual(expectedHex, Convert.ToHexStringLower(actual));
    }

    /// <summary>
    /// Verifies <c>strings.TrimSpace</c> trims Unicode white space and keeps invalid bytes.
    /// </summary>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="expectedHex">Go's result bytes in hex.</param>
    [TestMethod]
    [DataRow("20090a20612062200d0b0c", "612062")]
    [DataRow("c2a0e3808078e280a8c285", "78")]
    [DataRow("ff20ff", "ff20ff")]
    [DataRow("20c2a020", "")]
    [DataRow("e1a08e78e2808b", "e1a08e78e2808b")]
    [DataRow("", "")]
    [DataRow("e38080", "")]
    public void TrimSpaceMatchesGo(string inputHex, string expectedHex)
    {
        byte[] actual = GoStrings.TrimSpace(Convert.FromHexString(inputHex));

        Assert.AreEqual(expectedHex, Convert.ToHexStringLower(actual));
    }

    /// <summary>
    /// Verifies <c>strings.Trim</c>, including a cutset with invalid UTF-8, which trims invalid bytes and U+FFFD.
    /// </summary>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="cutsetHex">The cutset bytes in hex.</param>
    /// <param name="expectedHex">Go's result bytes in hex.</param>
    [TestMethod]
    [DataRow("787868697878", "78", "6869")]
    [DataRow("6162636261", "6162", "63")]
    [DataRow("c3a974c3a9c3a9", "c3a9", "74")]
    [DataRow("ff61ff", "ff", "61")]
    [DataRow("efbfbd6162fe", "c3", "6162")]
    [DataRow("ff6162", "61efbfbd", "62")]
    [DataRow("2020782020", "", "2020782020")]
    [DataRow("", "78", "")]
    [DataRow("cf83cf8278cea3", "cea3cf83cf82", "78")]
    public void TrimMatchesGo(string inputHex, string cutsetHex, string expectedHex)
    {
        byte[] actual = GoStrings.Trim(Convert.FromHexString(inputHex), Convert.FromHexString(cutsetHex));

        Assert.AreEqual(expectedHex, Convert.ToHexStringLower(actual));
    }

    /// <summary>
    /// Verifies <c>strings.Repeat</c> results and the panics Go raises for negative counts, overflow, and
    /// allocations larger than Go's runtime allows.
    /// </summary>
    /// <param name="input">The string to repeat.</param>
    /// <param name="count">The repeat count.</param>
    /// <param name="expected">Go's result, or its panic text.</param>
    /// <param name="panics">Whether Go panics.</param>
    [TestMethod]
    [DataRow("ab", 3L, "ababab", false)]
    [DataRow("-", 5L, "-----", false)]
    [DataRow("", 9223372036854775807L, "", false)]
    [DataRow("x", 0L, "", false)]
    [DataRow("x", -1L, "strings: negative Repeat count", true)]
    [DataRow("ab", 4611686018427387904L, "strings: Repeat output length overflow", true)]
    [DataRow("a", 562949953421312L, "runtime error: makeslice: len out of range", true)]
    [DataRow("\u00E9", 2L, "\u00E9\u00E9", false)]
    public void RepeatMatchesGo(string input, long count, string expected, bool panics)
    {
        byte[] value = Encoding.UTF8.GetBytes(input);
        if (panics)
        {
            SprigGoPanicException exception = Assert.ThrowsExactly<SprigGoPanicException>(() => GoStrings.Repeat(value, count));
            Assert.AreEqual(expected, exception.Message);
            return;
        }

        Assert.AreEqual(expected, Encoding.UTF8.GetString(GoStrings.Repeat(value, count)));
    }

    /// <summary>
    /// Verifies <c>strings.Replace</c>, including an empty old string that matches around each rune and each
    /// invalid byte.
    /// </summary>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="oldHex">The text to replace in hex.</param>
    /// <param name="newHex">The replacement in hex.</param>
    /// <param name="limit">The replacement limit.</param>
    /// <param name="expectedHex">Go's result bytes in hex.</param>
    [TestMethod]
    [DataRow("61616161", "61", "62", -1L, "62626262")]
    [DataRow("61616161", "6161", "62", -1L, "6262")]
    [DataRow("61616161", "61", "62", 2L, "62626161")]
    [DataRow("61ff62", "", "2d", -1L, "2d612dff2d622d")]
    [DataRow("c3a9c3a8", "", "2e", 2L, "2ec3a92ec3a8")]
    [DataRow("616263", "", "", -1L, "616263")]
    [DataRow("616263", "78", "79", -1L, "616263")]
    [DataRow("616263", "62", "62", -1L, "616263")]
    [DataRow("ffff", "ff", "efbfbd", -1L, "efbfbdefbfbd")]
    [DataRow("", "", "78", -1L, "78")]
    public void ReplaceMatchesGo(string inputHex, string oldHex, string newHex, long limit, string expectedHex)
    {
        byte[] actual = GoStrings.Replace(
            Convert.FromHexString(inputHex),
            Convert.FromHexString(oldHex),
            Convert.FromHexString(newHex),
            limit);

        Assert.AreEqual(expectedHex, Convert.ToHexStringLower(actual));
    }

    /// <summary>
    /// Verifies <c>strings.SplitN</c> and <c>strings.Split</c>.
    /// </summary>
    /// <param name="input">The input.</param>
    /// <param name="separator">The separator.</param>
    /// <param name="limit">The part limit; -1 is <c>strings.Split</c>.</param>
    /// <param name="expected">Go's part count and parts, as <c>COUNT:PART|PART</c>.</param>
    [TestMethod]
    [DataRow("a,b,c", ",", -1L, "3:a|b|c")]
    [DataRow("a,b,c", ",", 2L, "2:a|b,c")]
    [DataRow("a,b,c", ",", 0L, "0:")]
    [DataRow("abc", "", -1L, "3:a|b|c")]
    [DataRow("\u00E9t\u00E9", "", 2L, "2:\u00E9|t\u00E9")]
    [DataRow("", ",", -1L, "1:")]
    [DataRow("", "", -1L, "0:")]
    [DataRow(",a,", ",", -1L, "3:|a|")]
    [DataRow("a  b", " ", -1L, "3:a||b")]
    [DataRow("a--b--c", "--", 10L, "3:a|b|c")]
    public void SplitNMatchesGo(string input, string separator, long limit, string expected)
    {
        byte[] value = Encoding.UTF8.GetBytes(input);
        byte[] separatorBytes = Encoding.UTF8.GetBytes(separator);

        Assert.AreEqual(expected, FormatList(GoStrings.SplitN(value, separatorBytes, limit)));
        if (limit < 0)
        {
            Assert.AreEqual(expected, FormatList(GoStrings.Split(value, separatorBytes)));
        }
    }

    /// <summary>
    /// Verifies <c>strings.Fields</c> splits on Unicode white space but not on U+180E or U+200B.
    /// </summary>
    /// <param name="input">The input.</param>
    /// <param name="expected">Go's field count and fields, as <c>COUNT:FIELD|FIELD</c>.</param>
    [TestMethod]
    [DataRow("  a b\tc\n", "3:a|b|c")]
    [DataRow("", "0:")]
    [DataRow("   ", "0:")]
    [DataRow("x\u00A0y\u3000z\u2028w", "4:x|y|z|w")]
    [DataRow("a\u180Eb", "1:a\u180Eb")]
    [DataRow("\u0085a\u0085", "1:a")]
    public void FieldsMatchesGo(string input, string expected)
    {
        Assert.AreEqual(expected, FormatList(GoStrings.Fields(Encoding.UTF8.GetBytes(input))));
    }

    /// <summary>
    /// Verifies the byte-oriented substring predicates and prefix and suffix trimming.
    /// </summary>
    /// <param name="inputHex">The input bytes in hex.</param>
    /// <param name="substringHex">The substring, prefix, or suffix in hex.</param>
    /// <param name="contains">Go's <c>strings.Contains</c>.</param>
    /// <param name="hasPrefix">Go's <c>strings.HasPrefix</c>.</param>
    /// <param name="hasSuffix">Go's <c>strings.HasSuffix</c>.</param>
    /// <param name="trimPrefixHex">Go's <c>strings.TrimPrefix</c> in hex.</param>
    /// <param name="trimSuffixHex">Go's <c>strings.TrimSuffix</c> in hex.</param>
    [TestMethod]
    [DataRow("", "", true, true, true, "", "")]
    [DataRow("616263", "", true, true, true, "616263", "616263")]
    [DataRow("616263", "6162", true, true, false, "63", "616263")]
    [DataRow("616263", "6263", true, false, true, "616263", "61")]
    [DataRow("616263", "616263", true, true, true, "", "")]
    [DataRow("616263", "61626364", false, false, false, "616263", "616263")]
    [DataRow("61ff62", "ff", true, false, false, "61ff62", "61ff62")]
    [DataRow("61ff62", "efbfbd", false, false, false, "61ff62", "61ff62")]
    [DataRow("c3a974c3a9", "c3", true, true, false, "a974c3a9", "c3a974c3a9")]
    [DataRow("c3a974c3a9", "a9", true, false, true, "c3a974c3a9", "c3a974c3")]
    public void SubstringFunctionsMatchGo(
        string inputHex,
        string substringHex,
        bool contains,
        bool hasPrefix,
        bool hasSuffix,
        string trimPrefixHex,
        string trimSuffixHex)
    {
        byte[] value = Convert.FromHexString(inputHex);
        byte[] substring = Convert.FromHexString(substringHex);

        Assert.AreEqual(contains, GoStrings.Contains(value, substring));
        Assert.AreEqual(hasPrefix, GoStrings.HasPrefix(value, substring));
        Assert.AreEqual(hasSuffix, GoStrings.HasSuffix(value, substring));
        Assert.AreEqual(trimPrefixHex, Convert.ToHexStringLower(GoStrings.TrimPrefix(value, substring)));
        Assert.AreEqual(trimSuffixHex, Convert.ToHexStringLower(GoStrings.TrimSuffix(value, substring)));
    }

    /// <summary>
    /// Verifies <c>strings.Join</c>.
    /// </summary>
    /// <param name="elements">The elements, as <c>COUNT:ELEMENT|ELEMENT</c>.</param>
    /// <param name="separator">The separator.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [DataRow("0:", ",", "")]
    [DataRow("1:a", ",", "a")]
    [DataRow("3:a|b|c", ", ", "a, b, c")]
    [DataRow("2:|", "-", "-")]
    [DataRow("2:x|y", "", "xy")]
    public void JoinMatchesGo(string elements, string separator, string expected)
    {
        byte[] actual = GoStrings.Join(ParseList(elements), Encoding.UTF8.GetBytes(separator));

        Assert.AreEqual(expected, Encoding.UTF8.GetString(actual));
    }

    /// <summary>
    /// Verifies the <c>path</c> package functions Sprig exposes as base, dir, clean, ext, and isAbs.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="expectedBase">Go's <c>path.Base</c>.</param>
    /// <param name="expectedDir">Go's <c>path.Dir</c>.</param>
    /// <param name="expectedClean">Go's <c>path.Clean</c>.</param>
    /// <param name="expectedExt">Go's <c>path.Ext</c>.</param>
    /// <param name="expectedIsAbs">Go's <c>path.IsAbs</c>.</param>
    [TestMethod]
    [DataRow("", ".", ".", ".", "", false)]
    [DataRow(".", ".", ".", ".", ".", false)]
    [DataRow("/", "/", "/", "/", "", true)]
    [DataRow("//", "/", "/", "/", "", true)]
    [DataRow("a/b/", "b", "a/b", "a/b", "", false)]
    [DataRow("/a/b/../c", "c", "/a", "/a/c", "", true)]
    [DataRow("a/../../b", "b", "..", "../b", "", false)]
    [DataRow("../..//x", "x", "../..", "../../x", "", false)]
    [DataRow("a/./b/.", ".", "a/b", "a/b", ".", false)]
    [DataRow("x.tar.gz", "x.tar.gz", ".", "x.tar.gz", ".gz", false)]
    [DataRow("a.b/c", "c", "a.b", "a.b/c", "", false)]
    [DataRow(".hidden", ".hidden", ".", ".hidden", ".hidden", false)]
    [DataRow("a\\b", "a\\b", ".", "a\\b", "", false)]
    public void PathFunctionsMatchGo(
        string path,
        string expectedBase,
        string expectedDir,
        string expectedClean,
        string expectedExt,
        bool expectedIsAbs)
    {
        byte[] value = Encoding.UTF8.GetBytes(path);

        Assert.AreEqual(expectedBase, Encoding.UTF8.GetString(GoStringsPath.Base(value)));
        Assert.AreEqual(expectedDir, Encoding.UTF8.GetString(GoStringsPath.Dir(value)));
        Assert.AreEqual(expectedClean, Encoding.UTF8.GetString(GoStringsPath.Clean(value)));
        Assert.AreEqual(expectedExt, Encoding.UTF8.GetString(GoStringsPath.Ext(value)));
        Assert.AreEqual(expectedIsAbs, GoStringsPath.IsAbs(value));
    }

    /// <summary>
    /// Verifies the <c>path/filepath</c> functions Sprig exposes as osBase, osDir, osClean, osExt, and osIsAbs with
    /// Go's Unix semantics, captured from a linux/amd64 build.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="expectedBase">Go's <c>filepath.Base</c>.</param>
    /// <param name="expectedDir">Go's <c>filepath.Dir</c>.</param>
    /// <param name="expectedClean">Go's <c>filepath.Clean</c>.</param>
    /// <param name="expectedExt">Go's <c>filepath.Ext</c>.</param>
    /// <param name="expectedIsAbs">Go's <c>filepath.IsAbs</c>.</param>
    [TestMethod]
    [DataRow("", ".", ".", ".", "", false)]
    [DataRow("a/b/", "b", "a/b", "a/b", "", false)]
    [DataRow("c:", "c:", ".", "c:", "", false)]
    [DataRow("c:\\a\\..\\b", "c:\\a\\..\\b", ".", "c:\\a\\..\\b", ".\\b", false)]
    [DataRow("C:\\", "C:\\", ".", "C:\\", "", false)]
    [DataRow("c:a\\b", "c:a\\b", ".", "c:a\\b", "", false)]
    [DataRow("\\\\host\\share", "\\\\host\\share", ".", "\\\\host\\share", "", false)]
    [DataRow("\\\\host\\share\\x\\..\\..", "\\\\host\\share\\x\\..\\..", ".", "\\\\host\\share\\x\\..\\..", ".", false)]
    [DataRow("//host/share/x", "x", "/host/share", "/host/share/x", "", true)]
    [DataRow("\\\\?\\c:\\x\\..", "\\\\?\\c:\\x\\..", ".", "\\\\?\\c:\\x\\..", ".", false)]
    [DataRow("\\\\.\\UNC\\host\\share\\x", "\\\\.\\UNC\\host\\share\\x", ".", "\\\\.\\UNC\\host\\share\\x", ".\\UNC\\host\\share\\x", false)]
    [DataRow("\\??\\c:\\x", "\\??\\c:\\x", ".", "\\??\\c:\\x", "", false)]
    [DataRow("\\a\\..\\??\\c:\\x", "\\a\\..\\??\\c:\\x", ".", "\\a\\..\\??\\c:\\x", ".\\??\\c:\\x", false)]
    [DataRow("a/../c:", "c:", ".", "c:", "", false)]
    [DataRow("a\\b.txt", "a\\b.txt", ".", "a\\b.txt", ".txt", false)]
    [DataRow("\\\\.\\COM1", "\\\\.\\COM1", ".", "\\\\.\\COM1", ".\\COM1", false)]
    [DataRow("/a/b", "b", "/a", "/a/b", "", true)]
    [DataRow("x/c:/../y", "y", "x", "x/y", "", false)]
    [DataRow("\\\\.", "\\\\.", ".", "\\\\.", ".", false)]
    [DataRow("ab:c", "ab:c", ".", "ab:c", "", false)]
    public void UnixFilepathFunctionsMatchGo(
        string path,
        string expectedBase,
        string expectedDir,
        string expectedClean,
        string expectedExt,
        bool expectedIsAbs)
    {
        AssertFilepath(windows: false, path, expectedBase, expectedDir, expectedClean, expectedExt, expectedIsAbs);
    }

    /// <summary>
    /// Verifies the <c>path/filepath</c> functions with Go's Windows semantics, captured from a windows/amd64
    /// build: drive letters, UNC shares, device prefixes, and the <c>.\</c> and <c>\.</c> prefixes Clean adds so
    /// a relative or rooted path does not become a drive or device path.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="expectedBase">Go's <c>filepath.Base</c>.</param>
    /// <param name="expectedDir">Go's <c>filepath.Dir</c>.</param>
    /// <param name="expectedClean">Go's <c>filepath.Clean</c>.</param>
    /// <param name="expectedExt">Go's <c>filepath.Ext</c>.</param>
    /// <param name="expectedIsAbs">Go's <c>filepath.IsAbs</c>.</param>
    [TestMethod]
    [DataRow("", ".", ".", ".", "", false)]
    [DataRow("a/b/", "b", "a\\b", "a\\b", "", false)]
    [DataRow("c:", "\\", "c:.", "c:.", "", false)]
    [DataRow("c:\\a\\..\\b", "b", "c:\\", "c:\\b", "", true)]
    [DataRow("C:\\", "\\", "C:\\", "C:\\", "", true)]
    [DataRow("c:a\\b", "b", "c:a", "c:a\\b", "", false)]
    [DataRow("\\\\host\\share", "\\", "\\\\host\\share", "\\\\host\\share", "", true)]
    [DataRow("\\\\host\\share\\x\\..\\..", "..", "\\\\host\\share\\", "\\\\host\\share\\", ".", true)]
    [DataRow("//host/share/x", "x", "\\\\host\\share\\", "\\\\host\\share\\x", "", true)]
    [DataRow("\\\\?\\c:\\x\\..", "..", "\\\\?\\c:\\x", "\\\\?\\c:\\", ".", true)]
    [DataRow("\\\\.\\UNC\\host\\share\\x", "x", "\\\\.\\UNC\\host\\share\\", "\\\\.\\UNC\\host\\share\\x", "", true)]
    [DataRow("\\??\\c:\\x", "x", "\\??\\c:\\", "\\??\\c:\\x", "", true)]
    [DataRow("\\a\\..\\??\\c:\\x", "x", "\\.\\??\\c:", "\\.\\??\\c:\\x", "", false)]
    [DataRow("a/../c:", "c:", ".", ".\\c:", "", false)]
    [DataRow("a\\b.txt", "b.txt", "a", "a\\b.txt", ".txt", false)]
    [DataRow("\\\\.\\COM1", "\\", "\\\\.\\COM1", "\\\\.\\COM1", "", true)]
    [DataRow("/a/b", "b", "\\a", "\\a\\b", "", false)]
    [DataRow("x/c:/../y", "y", "x", "x\\y", "", false)]
    [DataRow("\\\\.", "\\", "\\\\.", "\\\\.", ".", true)]
    [DataRow("ab:c", "ab:c", ".", "ab:c", "", false)]
    public void WindowsFilepathFunctionsMatchGo(
        string path,
        string expectedBase,
        string expectedDir,
        string expectedClean,
        string expectedExt,
        bool expectedIsAbs)
    {
        AssertFilepath(windows: true, path, expectedBase, expectedDir, expectedClean, expectedExt, expectedIsAbs);
    }

    /// <summary>
    /// Verifies the filepath overloads without an explicit mode follow the operating system, as Go's build does.
    /// </summary>
    [TestMethod]
    public void FilepathFollowsCurrentOperatingSystem()
    {
        byte[] path = Encoding.UTF8.GetBytes("a\\b/c");
        bool windows = OperatingSystem.IsWindows();

        Assert.AreEqual(windows, GoStringsFilepath.UsesWindowsSemantics);
        Assert.AreEqual(
            Encoding.UTF8.GetString(GoStringsFilepath.Clean(path, windows)),
            Encoding.UTF8.GetString(GoStringsFilepath.Clean(path)));
        Assert.AreEqual(
            Encoding.UTF8.GetString(GoStringsFilepath.Base(path, windows)),
            Encoding.UTF8.GetString(GoStringsFilepath.Base(path)));
    }

    private static void AssertFilepath(
        bool windows,
        string path,
        string expectedBase,
        string expectedDir,
        string expectedClean,
        string expectedExt,
        bool expectedIsAbs)
    {
        byte[] value = Encoding.UTF8.GetBytes(path);

        Assert.AreEqual(expectedBase, Encoding.UTF8.GetString(GoStringsFilepath.Base(value, windows)));
        Assert.AreEqual(expectedDir, Encoding.UTF8.GetString(GoStringsFilepath.Dir(value, windows)));
        Assert.AreEqual(expectedClean, Encoding.UTF8.GetString(GoStringsFilepath.Clean(value, windows)));
        Assert.AreEqual(expectedExt, Encoding.UTF8.GetString(GoStringsFilepath.Ext(value, windows)));
        Assert.AreEqual(expectedIsAbs, GoStringsFilepath.IsAbs(value, windows));
    }

    private static byte[] MapCase(string function, byte[] value)
    {
        return function switch
        {
            "upper" => GoStrings.ToUpper(value),
            "lower" => GoStrings.ToLower(value),
            "title" => GoStrings.Title(value),
            _ => throw new ArgumentOutOfRangeException(nameof(function), function, "Unknown case mapping."),
        };
    }

    private static string FormatList(byte[][] parts)
    {
        return parts.Length + ":" + string.Join("|", parts.Select(part => Encoding.UTF8.GetString(part)));
    }

    private static byte[][] ParseList(string value)
    {
        int colon = value.IndexOf(':', StringComparison.Ordinal);
        int count = int.Parse(value.AsSpan(0, colon), System.Globalization.CultureInfo.InvariantCulture);
        return count == 0 ? [] : [.. value[(colon + 1)..].Split('|').Select(Encoding.UTF8.GetBytes)];
    }
}

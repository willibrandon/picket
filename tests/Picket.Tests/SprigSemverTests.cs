using Picket.Report;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests the Masterminds semver v3.3.0 versions and constraints behind Sprig's <c>semver</c> and
/// <c>semverCompare</c> against expectations captured from Go.
/// </summary>
[TestClass]
public sealed class SprigSemverTests
{
    /// <summary>
    /// Verifies <c>semver.NewVersion</c> parsing and its error texts.
    /// </summary>
    /// <param name="input">The version text.</param>
    /// <param name="expectedString">Go's <c>Version.String</c>.</param>
    /// <param name="expectedOriginal">Go's <c>Version.Original</c>.</param>
    /// <param name="expectedNumbers">Go's major, minor, and patch numbers as <c>MAJOR.MINOR.PATCH</c>.</param>
    /// <param name="expectedPrerelease">Go's <c>Version.Prerelease</c>.</param>
    /// <param name="expectedMetadata">Go's <c>Version.Metadata</c>.</param>
    /// <param name="expectedError">Go's error text, or empty.</param>
    [TestMethod]
    [DataRow("1.2.3", "1.2.3", "1.2.3", "1.2.3", "", "", "")]
    [DataRow("v1.2.3-beta.1+build.5", "1.2.3-beta.1+build.5", "v1.2.3-beta.1+build.5", "1.2.3", "beta.1", "build.5", "")]
    [DataRow("1.2", "1.2.0", "1.2", "1.2.0", "", "", "")]
    [DataRow("v1", "1.0.0", "v1", "1.0.0", "", "", "")]
    [DataRow("01.02.03", "1.2.3", "01.02.03", "1.2.3", "", "", "")]
    [DataRow("1.2.3-alpha", "1.2.3-alpha", "1.2.3-alpha", "1.2.3", "alpha", "", "")]
    [DataRow("18446744073709551615.0.1", "18446744073709551615.0.1", "18446744073709551615.0.1", "18446744073709551615.0.1", "", "", "")]
    [DataRow("1.2.3+20130313144700", "1.2.3+20130313144700", "1.2.3+20130313144700", "1.2.3", "", "20130313144700", "")]
    [DataRow("1.2.3-x-y-z.-", "1.2.3-x-y-z.-", "1.2.3-x-y-z.-", "1.2.3", "x-y-z.-", "", "")]
    [DataRow("", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("v", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("V1.2.3", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow(" 1.2.3", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("1.2.3.4", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("1.2.3-01", "", "", "0.0.0", "", "", "Version segment starts with 0")]
    [DataRow("1.2.3-a..b", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("1.2.3+\u00E9", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    [DataRow("18446744073709551616", "", "", "0.0.0", "", "", "Error parsing version segment: strconv.ParseUint: parsing \"18446744073709551616\": value out of range")]
    [DataRow("1.99999999999999999999", "", "", "0.0.0", "", "", "Error parsing version segment: strconv.ParseUint: parsing \"99999999999999999999\": value out of range")]
    [DataRow("1.2.3-0", "1.2.3-0", "1.2.3-0", "1.2.3", "0", "", "")]
    [DataRow("1.2.3+01", "1.2.3+01", "1.2.3+01", "1.2.3", "", "01", "")]
    [DataRow("1.2.3-", "", "", "0.0.0", "", "", "Invalid Semantic Version")]
    public void NewVersionMatchesGo(
        string input,
        string expectedString,
        string expectedOriginal,
        string expectedNumbers,
        string expectedPrerelease,
        string expectedMetadata,
        string expectedError)
    {
        SprigSemverVersion? version = SprigStrings.Semver(Encoding.UTF8.GetBytes(input), out string? error);
        if (expectedError.Length > 0)
        {
            Assert.IsNull(version);
            Assert.AreEqual(expectedError, error);
            return;
        }

        Assert.IsNotNull(version);
        Assert.IsNull(error);
        Assert.AreEqual(expectedString, Text(version.ToGoString()));
        Assert.AreEqual(expectedString, version.ToString());
        Assert.AreEqual(expectedOriginal, Text(version.Original()));
        Assert.AreEqual(expectedNumbers, string.Join('.', version.Major(), version.Minor(), version.Patch()));
        Assert.AreEqual(expectedPrerelease, Text(version.Prerelease()));
        Assert.AreEqual(expectedMetadata, Text(version.Metadata()));
        Assert.AreEqual("\"" + expectedString + "\"", Text(version.MarshalJSON()));
        Assert.AreEqual(expectedString, Text(version.MarshalText()));
        Assert.AreEqual(expectedString, Text(version.Value()));
    }

    /// <summary>
    /// Verifies <c>IncMajor</c>, <c>IncMinor</c>, and <c>IncPatch</c>, which keep a leading <c>v</c> in
    /// <c>Original</c> and leave the receiver unchanged.
    /// </summary>
    /// <param name="input">The version text.</param>
    /// <param name="expectedMajor">Go's IncMajor String and Original.</param>
    /// <param name="expectedMinor">Go's IncMinor String and Original.</param>
    /// <param name="expectedPatch">Go's IncPatch String and Original.</param>
    [TestMethod]
    [DataRow("1.2.3", "2.0.0 2.0.0", "1.3.0 1.3.0", "1.2.4 1.2.4")]
    [DataRow("v1.2.3-beta+meta", "2.0.0 v2.0.0", "1.3.0 v1.3.0", "1.2.3 v1.2.3")]
    [DataRow("1.2.3+meta", "2.0.0 2.0.0", "1.3.0 1.3.0", "1.2.4 1.2.4")]
    [DataRow("v0.0.0", "1.0.0 v1.0.0", "0.1.0 v0.1.0", "0.0.1 v0.0.1")]
    [DataRow("1.2.3-0", "2.0.0 2.0.0", "1.3.0 1.3.0", "1.2.3 1.2.3")]
    public void IncrementsMatchGo(string input, string expectedMajor, string expectedMinor, string expectedPatch)
    {
        SprigSemverVersion version = Parse(input);
        string before = Describe(version);

        Assert.AreEqual(expectedMajor, Describe(version.IncMajor()));
        Assert.AreEqual(expectedMinor, Describe(version.IncMinor()));
        Assert.AreEqual(expectedPatch, Describe(version.IncPatch()));
        Assert.AreEqual(before, Describe(version));
    }

    /// <summary>
    /// Verifies <c>SetPrerelease</c> and <c>SetMetadata</c> and their validation errors.
    /// </summary>
    /// <param name="input">The version text.</param>
    /// <param name="part">pre or meta.</param>
    /// <param name="value">The new pre-release or metadata.</param>
    /// <param name="expected">Go's returned String and Original.</param>
    /// <param name="expectedError">Go's error text, or <c>&lt;nil&gt;</c>.</param>
    [TestMethod]
    [DataRow("v1.2.3", "pre", "alpha.1", "1.2.3-alpha.1 v1.2.3-alpha.1", "<nil>")]
    [DataRow("1.2.3-old", "pre", "", "1.2.3 1.2.3", "<nil>")]
    [DataRow("1.2.3", "pre", "01", "1.2.3 1.2.3", "Version segment starts with 0")]
    [DataRow("1.2.3", "pre", "a..b", "1.2.3-a..b 1.2.3-a..b", "<nil>")]
    [DataRow("1.2.3", "pre", "a+b", "1.2.3 1.2.3", "Invalid Prerelease string")]
    [DataRow("1.2.3", "meta", "build.7", "1.2.3+build.7 1.2.3+build.7", "<nil>")]
    [DataRow("v1.2.3+x", "meta", "", "1.2.3 v1.2.3", "<nil>")]
    [DataRow("1.2.3", "meta", "a_b", "1.2.3 1.2.3", "Invalid Metadata string")]
    [DataRow("1.2.3", "meta", "a..b", "1.2.3+a..b 1.2.3+a..b", "<nil>")]
    [DataRow("1.2.3", "meta", "001", "1.2.3+001 1.2.3+001", "<nil>")]
    public void SetPartsMatchGo(string input, string part, string value, string expected, string expectedError)
    {
        SprigSemverVersion version = Parse(input);
        byte[] bytes = Encoding.UTF8.GetBytes(value);
        string? error;
        SprigSemverVersion next = part == "pre" ? version.SetPrerelease(bytes, out error) : version.SetMetadata(bytes, out error);

        Assert.AreEqual(expected, Describe(next));
        Assert.AreEqual(expectedError, error ?? "<nil>");
    }

    /// <summary>
    /// Verifies <c>Compare</c> and the comparison helpers, including numeric versus alphanumeric pre-release parts
    /// and numbers too large for <c>uint64</c>, which compare as text.
    /// </summary>
    /// <param name="left">The first version.</param>
    /// <param name="right">The second version.</param>
    /// <param name="expected">Go's <c>Compare</c> result.</param>
    /// <param name="expectedEqual">Go's <c>Equal</c> result.</param>
    [TestMethod]
    [DataRow("1.2.3", "1.2.4", -1, false)]
    [DataRow("1.2.3", "1.2.3+meta", 0, true)]
    [DataRow("1.2.3-alpha", "1.2.3", -1, false)]
    [DataRow("1.0.0-alpha", "1.0.0-alpha.1", -1, false)]
    [DataRow("1.0.0-alpha.1", "1.0.0-alpha.beta", -1, false)]
    [DataRow("1.0.0-beta.2", "1.0.0-beta.11", -1, false)]
    [DataRow("1.0.0-rc.1", "1.0.0-beta.11", 1, false)]
    [DataRow("2.0.0", "10.0.0", -1, false)]
    [DataRow("1.0.0-99999999999999999999", "1.0.0-1", 1, false)]
    [DataRow("1.0.0-a-b", "1.0.0-a", 1, false)]
    [DataRow("v1.2", "1.2.0", 0, true)]
    [DataRow("1.0.0-B", "1.0.0-a", -1, false)]
    public void CompareMatchesGo(string left, string right, int expected, bool expectedEqual)
    {
        SprigSemverVersion first = Parse(left);
        SprigSemverVersion second = Parse(right);

        Assert.AreEqual(expected, first.Compare(second));
        Assert.AreEqual(-expected, second.Compare(first));
        Assert.AreEqual(expectedEqual, first.Equal(second));
        Assert.AreEqual(expected < 0, first.LessThan(second));
        Assert.AreEqual(expected <= 0, first.LessThanEqual(second));
        Assert.AreEqual(expected > 0, first.GreaterThan(second));
        Assert.AreEqual(expected >= 0, first.GreaterThanEqual(second));
    }

    /// <summary>
    /// Verifies <c>semver.NewConstraint</c>, its range rewriting, <c>Constraints.String</c>, and its error texts.
    /// </summary>
    /// <param name="input">The constraint text.</param>
    /// <param name="expectedString">Go's <c>Constraints.String</c>, or empty on error.</param>
    /// <param name="expectedError">Go's error text, or empty.</param>
    [TestMethod]
    [DataRow(">=1.2.3, <2", ">=1.2.3 <2", "")]
    [DataRow("1.2 - 1.4.5", ">=1.2 <=1.4.5", "")]
    [DataRow("1.2.3 - 2.3.4 || 5.0", ">=1.2.3 <=2.3.4 || 5.0", "")]
    [DataRow("~1.2.x", "~1.2.x", "")]
    [DataRow("^0.2", "^0.2", "")]
    [DataRow("!=1.x", "!=1.x", "")]
    [DataRow("=>1.0 =<2.0", "=>1.0 =<2.0", "")]
    [DataRow("*", "*", "")]
    [DataRow("", "", "improper constraint: ")]
    [DataRow("1.2.3 - 2.3.4 - 3.4.5", "", "improper constraint: >= 1.2.3, <= 2.3.4 - 3.4.5")]
    [DataRow(">1,", "", "improper constraint: >1,")]
    [DataRow(",>1", "", "improper constraint: ,>1")]
    [DataRow(">1 ||", "", "improper constraint: ")]
    [DataRow("==1.0", "", "improper constraint: ==1.0")]
    [DataRow(">=1.2.3-01", "", "constraint Parser Error")]
    [DataRow("1|2", "", "constraint Parser Error")]
    [DataRow("\u22651.0", "", "improper constraint: \u22651.0")]
    [DataRow(">=1.0\t<2", ">=1.0 <2", "")]
    [DataRow("v1.2.x+meta", "v1.2.x+meta", "")]
    [DataRow("1.0 -2.0", "", "improper constraint: 1.0 -2.0")]
    public void NewConstraintMatchesGo(string input, string expectedString, string expectedError)
    {
        SprigSemverConstraints? constraints = SprigSemverConstraints.NewConstraint(Encoding.UTF8.GetBytes(input), out byte[]? error);
        if (expectedError.Length > 0)
        {
            Assert.IsNull(constraints);
            Assert.AreEqual(expectedError, Text(error!));
            return;
        }

        Assert.IsNotNull(constraints);
        Assert.IsNull(error);
        Assert.AreEqual(expectedString, Text(constraints.ToGoString()));
    }

    /// <summary>
    /// Verifies <c>semverCompare</c>, including wildcards, tilde and caret ranges, pre-release handling, and errors.
    /// </summary>
    /// <param name="constraint">The constraint text.</param>
    /// <param name="version">The version text.</param>
    /// <param name="expected">Go's result.</param>
    /// <param name="expectedError">Go's error text, or <c>&lt;nil&gt;</c>.</param>
    [TestMethod]
    [DataRow(">=1.2.3", "1.2.3", true, "<nil>")]
    [DataRow(">=1.2.3", "1.2.3-alpha", false, "<nil>")]
    [DataRow(">=1.2.3-0", "1.2.3-alpha", true, "<nil>")]
    [DataRow("^1.2", "1.9.9", true, "<nil>")]
    [DataRow("^1.2", "2.0.0", false, "<nil>")]
    [DataRow("^0.2.3", "0.2.9", true, "<nil>")]
    [DataRow("^0.2.3", "0.3.0", false, "<nil>")]
    [DataRow("^0.0.3", "0.0.4", false, "<nil>")]
    [DataRow("^*", "1.0.0", false, "<nil>")]
    [DataRow("~1.2.3", "1.2.9", true, "<nil>")]
    [DataRow("~1.2.3", "1.3.0", false, "<nil>")]
    [DataRow("~1", "1.9.0", true, "<nil>")]
    [DataRow("1.x", "1.5.0", true, "<nil>")]
    [DataRow("!=1.x", "1.5.0", false, "<nil>")]
    [DataRow("!=1.2.x", "1.3.0", true, "<nil>")]
    [DataRow(">1.x", "1.9.9", false, "<nil>")]
    [DataRow(">1.x", "2.0.0", true, "<nil>")]
    [DataRow("<=1.2.x", "1.2.9", true, "<nil>")]
    [DataRow("1.2.3 - 1.4", "1.4.9", true, "<nil>")]
    [DataRow(">1 <2 || 3", "3.0.0", true, "<nil>")]
    [DataRow(">1 <2 || 3", "2.5.0", false, "<nil>")]
    [DataRow("", "1.0.0", false, "improper constraint: ")]
    [DataRow("1.2.3", "bad", false, "Invalid Semantic Version")]
    [DataRow(">a", "1.0.0", false, "improper constraint: >a")]
    [DataRow("=v1.2.3+x", "1.2.3", true, "<nil>")]
    [DataRow("!=1.2.3-alpha", "1.2.3-alpha", false, "<nil>")]
    [DataRow("~0.0.0", "5.0.0", true, "<nil>")]
    [DataRow("^1.x", "1.2.0", true, "<nil>")]
    public void SemverCompareMatchesGo(string constraint, string version, bool expected, string expectedError)
    {
        bool actual = SprigStrings.SemverCompare(Encoding.UTF8.GetBytes(constraint), Encoding.UTF8.GetBytes(version), out byte[]? error);

        Assert.AreEqual(expected, actual);
        Assert.AreEqual(expectedError, error is null ? "<nil>" : Text(error));
    }

    /// <summary>
    /// Verifies a nil <c>*Version</c> argument panics as Go's method call through a nil pointer does, except in
    /// <c>Equal</c>, which Go checks for nil first.
    /// </summary>
    [TestMethod]
    public void NilVersionArgumentPanicsLikeGo()
    {
        SprigSemverVersion version = Parse("1.2.3");

        SprigGoPanicException exception = Assert.ThrowsExactly<SprigGoPanicException>(() => version.Compare(null));
        Assert.AreEqual("runtime error: invalid memory address or nil pointer dereference", exception.Message);
        Assert.ThrowsExactly<SprigGoPanicException>(() => version.LessThan(null));
        Assert.IsFalse(version.Equal(null));
        Assert.IsTrue(version.Equal(version));
    }

    /// <summary>
    /// Verifies <c>Scan</c> replaces the version in place and leaves it unchanged on error.
    /// </summary>
    [TestMethod]
    public void ScanReplacesVersionInPlace()
    {
        SprigSemverVersion version = Parse("v1.2.3");

        Assert.AreEqual("Invalid Semantic Version", version.Scan("bad"u8));
        Assert.AreEqual("1.2.3 v1.2.3", Describe(version));
        Assert.IsNull(version.Scan("v3.1"u8));
        Assert.AreEqual("3.1.0 v3.1", Describe(version));
    }

    private static SprigSemverVersion Parse(string input)
    {
        SprigSemverVersion? version = SprigSemverVersion.NewVersion(Encoding.UTF8.GetBytes(input), out string? error);
        Assert.IsNull(error);
        Assert.IsNotNull(version);
        return version;
    }

    private static string Describe(SprigSemverVersion version)
    {
        return Text(version.ToGoString()) + " " + Text(version.Original());
    }

    private static string Text(byte[] value)
    {
        return Encoding.UTF8.GetString(value);
    }
}

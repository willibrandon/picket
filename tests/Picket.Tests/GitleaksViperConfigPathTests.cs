using Picket.Compat;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GitleaksViperConfigPath" />, with expectations captured from Go 1.24.11 <c>os.ExpandEnv</c>,
/// <c>filepath.Clean</c>, and the <c>%q</c> formatting viper 1.19 uses for <c>ConfigFileNotFoundError</c>.
/// </summary>
[TestClass]
public sealed class GitleaksViperConfigPathTests
{
    private const string VariableName = "PICKET_TEST_VIPER_PATH";

    /// <summary>
    /// Verifies environment expansion matches Go's <c>os.ExpandEnv</c>, including the invalid syntax Go drops.
    /// </summary>
    /// <param name="value">The text to expand.</param>
    /// <param name="expected">Go's result with <c>PICKET_TEST_VIPER_PATH=xx</c> and no other test variable set.</param>
    [TestMethod]
    [DataRow("a$", "a$")]
    [DataRow("$", "$")]
    [DataRow("$PICKET_TEST_VIPER_PATH/b", "xx/b")]
    [DataRow("${PICKET_TEST_VIPER_PATH}y", "xxy")]
    [DataRow("${", "")]
    [DataRow("b${}", "b")]
    [DataRow("c$1", "c")]
    [DataRow("d$$", "d")]
    [DataRow("e${PICKET_TEST_VIPER_PATH", "ePICKET_TEST_VIPER_PATH")]
    [DataRow("$PICKET_TEST_VIPER_PATHz", "")]
    [DataRow("$-x", "x")]
    [DataRow("${*}", "")]
    [DataRow("${PICKET_TEST_VIPER_UNSET}q", "q")]
    [DataRow("$ dollar", "$ dollar")]
    [DataRow("$/a", "$/a")]
    [DataRow("\u00E9$PICKET_TEST_VIPER_PATH\u00E9", "\u00E9xx\u00E9")]
    [DataRow("${a b}", "")]
    public void ExpandEnvironmentMatchesGo(string value, string expected)
    {
        Environment.SetEnvironmentVariable(VariableName, "xx");

        Assert.AreEqual(expected, GitleaksViperConfigPath.ExpandEnvironment(value));
    }

    /// <summary>
    /// Verifies an absolute source is expanded and cleaned as viper's <c>absPathify</c> does.
    /// </summary>
    /// <param name="path">The source.</param>
    /// <param name="expected">Go's result.</param>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    [DataRow("/a/b/../c/", "/a/c")]
    [DataRow("/a//b/./", "/a/b")]
    [DataRow("/$PICKET_TEST_VIPER_PATH/../y", "/y")]
    [DataRow("/$PICKET_TEST_VIPER_PATH/y", "/xx/y")]
    public void AbsPathifyCleansAbsolutePathsAsViperDoes(string path, string expected)
    {
        Environment.SetEnvironmentVariable(VariableName, "xx");

        Assert.AreEqual(expected, GitleaksViperConfigPath.AbsPathify(path));
    }

    /// <summary>
    /// Verifies a relative source is joined to the working directory, as Go's <c>filepath.Abs</c> does.
    /// </summary>
    [TestMethod]
    public void AbsPathifyJoinsRelativePathsToTheWorkingDirectory()
    {
        string expected = Path.Combine(GitleaksViperConfigPath.GetWorkingDirectory(), "sub");

        Assert.AreEqual(expected, GitleaksViperConfigPath.AbsPathify(string.Concat("sub", Path.DirectorySeparatorChar.ToString())));
        Assert.AreEqual(expected, GitleaksViperConfigPath.AbsPathify(string.Concat(".", Path.DirectorySeparatorChar.ToString(), "sub")));
    }

    /// <summary>
    /// Verifies the not-found error quotes the bracketed search path with Go's <c>%q</c>.
    /// </summary>
    [TestMethod]
    public void NotFoundErrorQuotesSearchPathAsGo()
    {
        Assert.AreEqual(
            "Config File \".gitleaks\" Not Found in \"[/a\\\"b\\x01\u00E9\\\\c]\"",
            GitleaksViperConfigPath.NotFoundError("/a\"b\u0001\u00E9\\c"));
    }
}

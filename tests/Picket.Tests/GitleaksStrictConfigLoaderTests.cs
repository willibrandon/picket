using Picket.Compat;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GitleaksStrictConfigLoader" />.
/// </summary>
[TestClass]
public sealed class GitleaksStrictConfigLoaderTests
{
    private const int Depth = 100_000;

    /// <summary>
    /// Verifies a config nested deeper than the reading thread's stack allows ends as Go's fatal stack overflow, which
    /// Gitleaks reaches past its 1 GB goroutine stack, instead of overflowing the process stack.
    /// </summary>
    /// <param name="shape">The nesting: arrays, inline tables, or table header parts.</param>
    [TestMethod]
    [DataRow("arrays")]
    [DataRow("inline-tables")]
    [DataRow("table-header")]
    public void ConfigNestedBeyondTheStackReportsStackOverflow(string shape)
    {
        using TempDirectory root = TempDirectory.Create();
        string configPath = Path.Combine(root.Path, "deep.toml");
        string config = shape switch
        {
            "arrays" => string.Concat("x = ", new string('[', Depth), new string(']', Depth), "\n"),
            "inline-tables" => string.Concat("x = ", string.Concat(Enumerable.Repeat("{a=", Depth)), "1", new string('}', Depth), "\n"),
            _ => string.Concat("[", string.Join('.', Enumerable.Repeat("a", Depth)), "]\nb = 1\n"),
        };
        File.WriteAllText(configPath, config);

        GitleaksStrictConfigResult result = GitleaksStrictConfigLoader.Load(configPath, root.Path, maxStackSize: 1 << 20);

        Assert.IsTrue(result.StackOverflow);
        Assert.IsNull(result.RuleSet);
    }
}

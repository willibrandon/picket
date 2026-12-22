using Picket.Engine;
using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoFmt" />.
/// </summary>
[TestClass]
public sealed class GoFmtTests
{
    /// <summary>
    /// Verifies that formatting a map that contains itself ends with Go's fatal <c>stack overflow</c> where the map is
    /// reached again, without first using up the stack. Go's formatter would print the map again each time until its
    /// stack ran out, and filling a large stack takes .NET minutes.
    /// </summary>
    [TestMethod]
    public void SprintStopsMapThatContainsItselfWithoutExhaustingTheStack()
    {
        GoValue dict = GoValue.FromMap(SprigValues.Dict, GoMap.Create());
        dict.Map.Set(GoValue.FromString("other"), GoValue.FromInterface(SprigValues.Any, GoValue.FromString("x")));
        dict.Map.Set(GoValue.FromString("self"), GoValue.FromInterface(SprigValues.Any, dict));

        string result = GoDeepStack.Run(
            () =>
            {
                try
                {
                    GoFmt.Sprint(GoValue.FromInterface(SprigValues.Any, dict));
                    return "printed";
                }
                catch (GoFatalException exception)
                {
                    return exception.Message;
                }
            },
            () => "stack exhausted",
            1 << 20);

        Assert.AreEqual("stack overflow", result);
    }

    /// <summary>
    /// Verifies that a map printed twice side by side, but not inside itself, prints in full.
    /// </summary>
    [TestMethod]
    public void SprintPrintsMapThatAppearsTwiceOutsideItself()
    {
        GoValue inner = GoValue.FromMap(SprigValues.Dict, GoMap.Create());
        inner.Map.Set(GoValue.FromString("k"), GoValue.FromInterface(SprigValues.Any, GoValue.FromString("v")));
        GoValue outer = GoValue.FromMap(SprigValues.Dict, GoMap.Create());
        outer.Map.Set(GoValue.FromString("a"), GoValue.FromInterface(SprigValues.Any, inner));
        outer.Map.Set(GoValue.FromString("b"), GoValue.FromInterface(SprigValues.Any, inner));

        byte[] result = GoFmt.Sprint(outer);

        Assert.AreEqual("map[a:map[k:v] b:map[k:v]]", GitleaksText.Decode(result));
    }
}

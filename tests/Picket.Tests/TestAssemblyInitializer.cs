using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Sets process-wide state that in-process tests share, before any test runs.
/// </summary>
[TestClass]
public sealed class TestAssemblyInitializer
{
    /// <summary>
    /// Makes Go's <c>time.Local</c> America/Los_Angeles, the zone the template function oracle was captured in, so
    /// tests that replay Go output give the same results on every machine and operating system.
    /// </summary>
    /// <param name="context">The test context.</param>
    [AssemblyInitialize]
    public static void Initialize(TestContext context)
    {
        GoLocation.InitializeLocalForTesting(GoTimeTestZones.Get("la"));
    }
}

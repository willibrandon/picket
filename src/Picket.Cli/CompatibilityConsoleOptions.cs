using System.Diagnostics;

namespace Picket;

internal sealed class CompatibilityConsoleOptions
{
    internal CompatibilityConsoleOptions()
    {
        StartTimestamp = Stopwatch.GetTimestamp();
    }

    internal CompatibilityLogLevel LogLevel { get; set; } = CompatibilityLogLevel.Info;

    internal CompatibilityScanMetrics Metrics { get; } = new();

    internal bool NoBanner { get; set; }

    internal bool NoColor { get; set; }

    internal long StartTimestamp { get; private set; }

    internal bool Verbose { get; set; }

    internal void RestartTiming()
    {
        StartTimestamp = Stopwatch.GetTimestamp();
    }

    // Restarts the scan timer as if it had started the given number of Stopwatch ticks earlier, for work Gitleaks
    // times that Picket runs before the restart.
    internal void RestartTiming(long elapsedTicks)
    {
        StartTimestamp = Stopwatch.GetTimestamp() - elapsedTicks;
    }
}

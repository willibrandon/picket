using Picket.Engine;
using System.Diagnostics;

namespace Picket;

internal sealed class CompatibilityConsoleOptions
{
    private GitleaksLog? _log;

    internal CompatibilityConsoleOptions()
    {
        StartTimestamp = Stopwatch.GetTimestamp();
    }

    internal CompatibilityLogLevel LogLevel { get; set; } = CompatibilityLogLevel.Info;

    /// <summary>
    /// Gets the log that scan components write Gitleaks' debug and trace lines to, or <see langword="null" /> when
    /// <c>--log-level</c> hides them, so scans skip building those lines.
    /// </summary>
    internal GitleaksLog? DebugLog => LogLevel <= CompatibilityLogLevel.Debug ? Log : null;

    /// <summary>
    /// Gets the log that scan components write Gitleaks' lines to at every level.
    /// </summary>
    internal GitleaksLog Log => _log ??= CompatibilityConsoleWriter.CreateLog(this);

    internal CompatibilityScanMetrics Metrics { get; } = new();

    internal bool NoBanner { get; set; }

    /// <summary>
    /// Gets or sets the <c>--no-color</c> flag, which verbose findings follow.
    /// </summary>
    internal bool NoColor { get; set; }

    /// <summary>
    /// Gets a value indicating whether log lines are written without color.
    /// </summary>
    /// <remarks>
    /// Gitleaks' logger keeps color through flag parsing and config loading; <c>Detector</c> rebuilds it without
    /// color when <c>--no-color</c> is set (cmd/root.go). <see cref="ApplyNoColorToLog" /> marks that point.
    /// </remarks>
    internal bool LogNoColor { get; private set; }

    internal long StartTimestamp { get; private set; }

    internal bool Verbose { get; set; }

    /// <summary>
    /// Gets or sets the <c>--redact</c> percentage applied to scanned text in debug and trace fields.
    /// </summary>
    internal int LogRedactionPercent { get; set; }

    /// <summary>
    /// Applies <c>--no-color</c> to later log lines, as Gitleaks' <c>Detector</c> does after the config loads.
    /// </summary>
    internal void ApplyNoColorToLog()
    {
        LogNoColor = NoColor;
    }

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

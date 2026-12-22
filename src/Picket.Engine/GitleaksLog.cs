namespace Picket.Engine;

/// <summary>
/// The log of a strict scan, which writes the lines Gitleaks writes at or above the selected level.
/// </summary>
/// <param name="minimumLevel">The lowest level written, from <c>--log-level</c>.</param>
/// <param name="writer">Writes an enabled line.</param>
internal sealed class GitleaksLog(GitleaksLogLevel minimumLevel, GitleaksLogWriter writer)
{
    /// <summary>
    /// Gets a value indicating whether trace lines are written.
    /// </summary>
    internal bool IsTraceEnabled => minimumLevel <= GitleaksLogLevel.Trace;

    /// <summary>
    /// Gets a value indicating whether debug lines are written.
    /// </summary>
    internal bool IsDebugEnabled => minimumLevel <= GitleaksLogLevel.Debug;

    /// <summary>
    /// Gets the function that redacts scanned text in a field, or <see langword="null" /> to write it as found.
    /// </summary>
    /// <remarks>
    /// Gitleaks writes secrets and decoded text in its debug and trace lines even with <c>--redact</c>; Picket redacts
    /// them as the report does when <c>--redact</c> is set.
    /// </remarks>
    internal Func<string, string>? SecretRedactor { get; init; }

    /// <summary>
    /// Returns scanned text as a log field shows it.
    /// </summary>
    internal string Secret(string value)
    {
        return SecretRedactor is null ? value : SecretRedactor(value);
    }

    /// <summary>
    /// Writes a trace line when trace lines are enabled.
    /// </summary>
    internal void Trace(string message, params ReadOnlySpan<(string Name, string Value)> fields)
    {
        Write(GitleaksLogLevel.Trace, message, fields);
    }

    /// <summary>
    /// Writes a debug line when debug lines are enabled.
    /// </summary>
    internal void Debug(string message, params ReadOnlySpan<(string Name, string Value)> fields)
    {
        Write(GitleaksLogLevel.Debug, message, fields);
    }

    /// <summary>
    /// Writes a line when its level is enabled.
    /// </summary>
    internal void Write(GitleaksLogLevel level, string message, params ReadOnlySpan<(string Name, string Value)> fields)
    {
        if (level >= minimumLevel)
        {
            writer(level, message, fields);
        }
    }
}

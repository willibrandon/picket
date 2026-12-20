namespace Picket.Compat;

/// <summary>
/// Describes a log line Gitleaks writes while it loads a config.
/// </summary>
/// <param name="Level">The level.</param>
/// <param name="Message">The message, which may be empty, as in <c>logging.Fatal().Err(err).Send()</c>.</param>
/// <param name="Fields">The zerolog fields; the writer sorts them as zerolog's console writer does.</param>
internal sealed record GitleaksConfigLogEntry(
    GitleaksConfigLogLevel Level,
    string Message,
    IReadOnlyList<(string Name, string Value)> Fields);

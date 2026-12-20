namespace Picket.Compat;

/// <summary>
/// Holds the state Gitleaks keeps globally while it translates a config and its extensions.
/// </summary>
/// <param name="configFlagValue">The <c>--config</c> value viper binds, or <see langword="null" />.</param>
/// <param name="warnings">The warnings written so far.</param>
internal sealed class TranslateState(string? configFlagValue, List<GitleaksConfigLogEntry> warnings)
{
    /// <summary>Gets the <c>--config</c> value viper binds into every config it reads.</summary>
    internal string? ConfigFlagValue { get; } = configFlagValue;

    /// <summary>Gets the warnings written so far.</summary>
    internal List<GitleaksConfigLogEntry> Warnings { get; } = warnings;

    /// <summary>Gets or sets config.extendDepth, which each extend step increments and nothing resets.</summary>
    internal int ExtendDepth { get; set; }
}

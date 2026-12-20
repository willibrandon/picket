namespace Picket.Compat;

/// <summary>
/// Gitleaks' <c>config.Extend</c> as mapstructure decodes it.
/// </summary>
internal sealed class GitleaksViperExtend
{
    /// <summary>Gets or sets the lowercased table this value was decoded from, if it was decoded from a table.</summary>
    internal GoTomlTable? Raw { get; set; }

    /// <summary>Gets or sets <c>Path</c>.</summary>
    internal string Path { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>URL</c>.</summary>
    internal string URL { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>UseDefault</c>.</summary>
    internal bool UseDefault { get; set; }

    /// <summary>Gets or sets <c>DisabledRules</c>.</summary>
    internal IReadOnlyList<string>? DisabledRules { get; set; }
}

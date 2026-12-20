namespace Picket.Compat;

/// <summary>
/// Gitleaks' <c>viperRuleAllowlist</c> as mapstructure decodes it.
/// </summary>
internal class GitleaksViperRuleAllowlist
{
    /// <summary>
    /// Gets or sets the lowercased table this allowlist was decoded from, or <see langword="null" /> when it was
    /// decoded from a date or time value.
    /// </summary>
    internal GoTomlTable? Raw { get; set; }

    /// <summary>Gets or sets <c>Description</c>.</summary>
    internal string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Condition</c>.</summary>
    internal string Condition { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Commits</c>.</summary>
    internal IReadOnlyList<string>? Commits { get; set; }

    /// <summary>Gets or sets <c>Paths</c>.</summary>
    internal IReadOnlyList<string>? Paths { get; set; }

    /// <summary>Gets or sets <c>RegexTarget</c>.</summary>
    internal string RegexTarget { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Regexes</c>.</summary>
    internal IReadOnlyList<string>? Regexes { get; set; }

    /// <summary>Gets or sets <c>StopWords</c>.</summary>
    internal IReadOnlyList<string>? StopWords { get; set; }
}

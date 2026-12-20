namespace Picket.Compat;

/// <summary>
/// One element of Gitleaks' <c>ViperConfig.Rules</c> as mapstructure decodes it.
/// </summary>
internal sealed class GitleaksViperRule
{
    /// <summary>
    /// Gets or sets the lowercased table this rule was decoded from, or <see langword="null" /> when it was decoded
    /// from a date or time value; callers can read keys Gitleaks ignores from it.
    /// </summary>
    internal GoTomlTable? Raw { get; set; }

    /// <summary>Gets or sets <c>ID</c>.</summary>
    internal string ID { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Description</c>.</summary>
    internal string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Path</c>.</summary>
    internal string Path { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Regex</c>.</summary>
    internal string Regex { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>SecretGroup</c>, a 64-bit Go <c>int</c>.</summary>
    internal long SecretGroup { get; set; }

    /// <summary>Gets or sets <c>Entropy</c>.</summary>
    internal double Entropy { get; set; }

    /// <summary>Gets or sets <c>Keywords</c>.</summary>
    internal IReadOnlyList<string>? Keywords { get; set; }

    /// <summary>Gets or sets <c>Tags</c>.</summary>
    internal IReadOnlyList<string>? Tags { get; set; }

    /// <summary>Gets or sets the deprecated <c>AllowList</c> (<c>[rules.allowlist]</c>).</summary>
    internal GitleaksViperRuleAllowlist? AllowList { get; set; }

    /// <summary>Gets or sets <c>Allowlists</c> (<c>[[rules.allowlists]]</c>).</summary>
    internal IReadOnlyList<GitleaksViperRuleAllowlist>? Allowlists { get; set; }

    /// <summary>Gets or sets <c>Required</c> (<c>[[rules.required]]</c>).</summary>
    internal IReadOnlyList<GitleaksViperRequired>? Required { get; set; }

    /// <summary>Gets or sets <c>SkipReport</c>.</summary>
    internal bool SkipReport { get; set; }
}

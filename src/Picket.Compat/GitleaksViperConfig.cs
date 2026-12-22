namespace Picket.Compat;

/// <summary>
/// Gitleaks' <c>config.ViperConfig</c> as viper 1.19 and mapstructure 1.5 decode it from a TOML document.
/// </summary>
/// <remarks>
/// A <see langword="null" /> list or allowlist is a Go <c>nil</c> slice or pointer: the document had no matching key.
/// An empty list is an empty Go slice. See <c>github.com/zricethezav/gitleaks/v8@v8.30.1/config/config.go</c>.
/// </remarks>
internal sealed class GitleaksViperConfig
{
    /// <summary>Creates a config over the settings it was decoded from.</summary>
    /// <param name="settings">The tree viper's <c>AllSettings</c> returned.</param>
    internal GitleaksViperConfig(GoTomlTable settings)
    {
        Settings = settings;
    }

    /// <summary>
    /// Gets the lowercased settings tree viper's <c>AllSettings</c> returned, which mapstructure decoded; callers can
    /// read keys Gitleaks ignores from it.
    /// </summary>
    internal GoTomlTable Settings { get; }

    /// <summary>Gets or sets <c>Title</c>.</summary>
    internal string Title { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Description</c>.</summary>
    internal string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>Extend</c>, a Go struct value that is never nil.</summary>
    internal GitleaksViperExtend Extend { get; set; } = new();

    /// <summary>Gets or sets <c>Rules</c>.</summary>
    internal IReadOnlyList<GitleaksViperRule>? Rules { get; set; }

    /// <summary>Gets or sets the deprecated <c>AllowList</c> (<c>[allowlist]</c>).</summary>
    internal GitleaksViperGlobalAllowlist? AllowList { get; set; }

    /// <summary>Gets or sets <c>Allowlists</c> (<c>[[allowlists]]</c>).</summary>
    internal IReadOnlyList<GitleaksViperGlobalAllowlist>? Allowlists { get; set; }

    /// <summary>Gets or sets <c>MinVersion</c>.</summary>
    internal string MinVersion { get; set; } = string.Empty;
}

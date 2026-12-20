using Picket.Rules;

namespace Picket.Compat;

/// <summary>
/// Holds one rule as Gitleaks' <c>config.Rule</c> while a config is translated and extended.
/// </summary>
internal sealed class GitleaksTranslatedRule
{
    /// <summary>Gets or sets the rule ID.</summary>
    internal string RuleId { get; set; } = string.Empty;

    /// <summary>Gets or sets the description.</summary>
    internal string Description { get; set; } = string.Empty;

    /// <summary>Gets or sets the regex source, empty when Go's <c>Regex</c> is nil.</summary>
    internal string Regex { get; set; } = string.Empty;

    /// <summary>Gets or sets the regex capture count, as <c>Regexp.NumSubexp</c>.</summary>
    internal int RegexSubexpCount { get; set; }

    /// <summary>Gets or sets the secret group.</summary>
    internal long SecretGroup { get; set; }

    /// <summary>Gets or sets the entropy threshold.</summary>
    internal double Entropy { get; set; }

    /// <summary>Gets or sets the path regex source, empty when Go's <c>Path</c> is nil.</summary>
    internal string Path { get; set; } = string.Empty;

    /// <summary>Gets the lowercased keywords.</summary>
    internal List<string> Keywords { get; init; } = [];

    /// <summary>Gets the tags.</summary>
    internal List<string> Tags { get; init; } = [];

    /// <summary>Gets or sets whether findings are kept only as required-rule evidence.</summary>
    internal bool SkipReport { get; set; }

    /// <summary>Gets the allowlists.</summary>
    internal List<SecretAllowlist> Allowlists { get; init; } = [];

    /// <summary>Gets the required rules.</summary>
    internal List<SecretRequiredRule> RequiredRules { get; init; } = [];
}

using Picket.Rules;

namespace Picket.Compat;

/// <summary>
/// Holds a config as Gitleaks' <c>config.Config</c> while it is translated and extended.
/// </summary>
internal sealed class TranslatedConfig
{
    /// <summary>Gets the rules by ID; a later definition of an ID replaces an earlier one, as in Gitleaks' map.</summary>
    internal Dictionary<string, GitleaksTranslatedRule> Rules { get; } = new(StringComparer.Ordinal);

    /// <summary>Gets the rule IDs in Gitleaks' <c>OrderedRules</c> order, which can repeat an ID.</summary>
    internal List<string> OrderedRules { get; } = [];

    /// <summary>Gets the global allowlists.</summary>
    internal List<SecretAllowlist> Allowlists { get; } = [];
}

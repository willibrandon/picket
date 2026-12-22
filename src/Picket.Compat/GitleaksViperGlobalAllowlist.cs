namespace Picket.Compat;

/// <summary>
/// Gitleaks' <c>viperGlobalAllowlist</c> as mapstructure decodes it: <c>TargetRules</c> plus the squashed
/// <c>viperRuleAllowlist</c> fields.
/// </summary>
internal sealed class GitleaksViperGlobalAllowlist : GitleaksViperRuleAllowlist
{
    /// <summary>Gets or sets <c>TargetRules</c>.</summary>
    internal IReadOnlyList<string>? TargetRules { get; set; }
}

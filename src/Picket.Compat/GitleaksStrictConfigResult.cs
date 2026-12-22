using Picket.Rules;

namespace Picket.Compat;

/// <summary>
/// The outcome of loading a config as Gitleaks 8.30.1 does.
/// </summary>
internal sealed class GitleaksStrictConfigResult
{
    /// <summary>Gets the rules when the config loaded.</summary>
    internal RuleSet? RuleSet { get; init; }

    /// <summary>
    /// Gets the rules Gitleaks reports in SARIF output, in <c>GetOrderedRules</c> order and including repeated IDs.
    /// </summary>
    internal IReadOnlyList<SecretRule> ReportRules { get; init; } = [];

    /// <summary>Gets the warnings Gitleaks writes while loading, in order.</summary>
    internal IReadOnlyList<GitleaksConfigLogEntry> Warnings { get; init; } = [];

    /// <summary>Gets the fatal log line that ends the run, when loading failed with an error.</summary>
    internal GitleaksConfigLogEntry? Fatal { get; init; }

    /// <summary>Gets the Go panic value text, such as a <c>regexp.MustCompile</c> failure, when loading panicked.</summary>
    internal string? Panic { get; init; }

    /// <summary>
    /// Gets a value indicating whether reading the config would overflow Gitleaks' goroutine stack, which ends Gitleaks
    /// with Go's fatal error <c>stack overflow</c>.
    /// </summary>
    internal bool StackOverflow { get; init; }
}

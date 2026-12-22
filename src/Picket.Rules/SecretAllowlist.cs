namespace Picket.Rules;

/// <summary>
/// Describes Gitleaks-compatible allowlist checks for suppressing findings.
/// </summary>
public sealed class SecretAllowlist
{
    /// <summary>
    /// Creates an allowlist. Empty commits and stopwords are dropped.
    /// </summary>
    /// <param name="description">The human-readable allowlist description.</param>
    /// <param name="condition">The condition used to combine configured checks.</param>
    /// <param name="commits">Commit SHA values that are allowed.</param>
    /// <param name="pathPatterns">Path regex patterns that are allowed.</param>
    /// <param name="regexTarget">The finding field tested by regex patterns.</param>
    /// <param name="regexPatterns">Content regex patterns that are allowed.</param>
    /// <param name="stopWords">Case-insensitive stopwords matched against the secret.</param>
    public SecretAllowlist(
        string description = "",
        AllowlistCondition condition = AllowlistCondition.Or,
        IReadOnlyList<string>? commits = null,
        IReadOnlyList<string>? pathPatterns = null,
        AllowlistRegexTarget regexTarget = AllowlistRegexTarget.Secret,
        IReadOnlyList<string>? regexPatterns = null,
        IReadOnlyList<string>? stopWords = null)
        : this(description, condition, commits, pathPatterns, regexTarget, regexPatterns, stopWords, keepEmptyValues: false)
    {
    }

    private SecretAllowlist(
        string description,
        AllowlistCondition condition,
        IReadOnlyList<string>? commits,
        IReadOnlyList<string>? pathPatterns,
        AllowlistRegexTarget regexTarget,
        IReadOnlyList<string>? regexPatterns,
        IReadOnlyList<string>? stopWords,
        bool keepEmptyValues)
    {
        Description = description ?? string.Empty;
        Condition = condition;
        Commits = NormalizeCommits(commits, keepEmptyValues);
        PathPatterns = pathPatterns ?? [];
        RegexTarget = regexTarget;
        RegexPatterns = regexPatterns ?? [];
        StopWords = NormalizeStopWords(stopWords, keepEmptyValues);
    }

    /// <summary>
    /// Gets the human-readable allowlist description.
    /// </summary>
    public string Description { get; }

    /// <summary>
    /// Gets the condition used to combine configured checks.
    /// </summary>
    public AllowlistCondition Condition { get; }

    /// <summary>
    /// Gets commit SHA values that are allowed.
    /// </summary>
    public IReadOnlyList<string> Commits { get; }

    /// <summary>
    /// Gets path regex patterns that are allowed.
    /// </summary>
    public IReadOnlyList<string> PathPatterns { get; }

    /// <summary>
    /// Gets the finding field tested by regex patterns.
    /// </summary>
    public AllowlistRegexTarget RegexTarget { get; }

    /// <summary>
    /// Gets content regex patterns that are allowed.
    /// </summary>
    public IReadOnlyList<string> RegexPatterns { get; }

    /// <summary>
    /// Gets case-insensitive stopwords matched against the secret. An empty stopword matches nothing.
    /// </summary>
    public IReadOnlyList<string> StopWords { get; }

    /// <summary>
    /// Creates an allowlist and validates that it has at least one check.
    /// </summary>
    /// <param name="description">The human-readable allowlist description.</param>
    /// <param name="condition">The condition used to combine configured checks.</param>
    /// <param name="commits">Commit SHA values that are allowed.</param>
    /// <param name="pathPatterns">Path regex patterns that are allowed.</param>
    /// <param name="regexTarget">The finding field tested by regex patterns.</param>
    /// <param name="regexPatterns">Content regex patterns that are allowed.</param>
    /// <param name="stopWords">Case-insensitive stopwords matched against the secret.</param>
    /// <returns>The created allowlist.</returns>
    public static SecretAllowlist Create(
        string description = "",
        AllowlistCondition condition = AllowlistCondition.Or,
        IReadOnlyList<string>? commits = null,
        IReadOnlyList<string>? pathPatterns = null,
        AllowlistRegexTarget regexTarget = AllowlistRegexTarget.Secret,
        IReadOnlyList<string>? regexPatterns = null,
        IReadOnlyList<string>? stopWords = null)
    {
        var allowlist = new SecretAllowlist(
            description,
            condition,
            commits,
            pathPatterns,
            regexTarget,
            regexPatterns,
            stopWords);
        if (!allowlist.HasChecks)
        {
            throw new ArgumentException("Allowlist must contain at least one check.", nameof(commits));
        }

        return allowlist;
    }

    /// <summary>
    /// Creates an allowlist with the values a Gitleaks config gave it, normalized as Gitleaks' <c>Allowlist.Validate</c>
    /// does: commits are trimmed and lowercased, stopwords are lowercased, and both are deduplicated.
    /// </summary>
    /// <param name="description">The human-readable allowlist description.</param>
    /// <param name="condition">The condition used to combine configured checks.</param>
    /// <param name="commits">Commit SHA values that are allowed.</param>
    /// <param name="pathPatterns">Path regex patterns that are allowed.</param>
    /// <param name="regexTarget">The finding field tested by regex patterns.</param>
    /// <param name="regexPatterns">Content regex patterns that are allowed.</param>
    /// <param name="stopWords">Case-insensitive stopwords matched against the secret.</param>
    /// <returns>The allowlist.</returns>
    /// <remarks>
    /// Gitleaks keeps an empty commit or stopword (config/allowlist.go). Neither ever matches, because a finding
    /// always has a commit SHA or none and the stopword trie never reports an empty match, but each still counts as a
    /// configured check, so an <c>AND</c> allowlist that lists one never allows a finding.
    /// </remarks>
    internal static SecretAllowlist CreateGitleaks(
        string description,
        AllowlistCondition condition,
        IReadOnlyList<string> commits,
        IReadOnlyList<string> pathPatterns,
        AllowlistRegexTarget regexTarget,
        IReadOnlyList<string> regexPatterns,
        IReadOnlyList<string> stopWords)
    {
        return new SecretAllowlist(description, condition, commits, pathPatterns, regexTarget, regexPatterns, stopWords, keepEmptyValues: true);
    }

    internal bool HasChecks =>
        Commits.Count != 0 ||
        PathPatterns.Count != 0 ||
        RegexPatterns.Count != 0 ||
        StopWords.Count != 0;

    private static IReadOnlyList<string> NormalizeCommits(IReadOnlyList<string>? commits, bool keepEmptyValues)
    {
        if (commits is null || commits.Count == 0)
        {
            return [];
        }

        var normalized = new HashSet<string>(StringComparer.Ordinal);
        foreach (string commit in commits)
        {
            string value = commit.Trim().ToLowerInvariant();
            if (keepEmptyValues || value.Length != 0)
            {
                normalized.Add(value);
            }
        }

        return [.. normalized];
    }

    private static IReadOnlyList<string> NormalizeStopWords(IReadOnlyList<string>? stopWords, bool keepEmptyValues)
    {
        if (stopWords is null || stopWords.Count == 0)
        {
            return [];
        }

        var normalized = new HashSet<string>(StringComparer.Ordinal);
        foreach (string stopWord in stopWords)
        {
            string value = stopWord.ToLowerInvariant();
            if (keepEmptyValues || value.Length != 0)
            {
                normalized.Add(value);
            }
        }

        return [.. normalized];
    }
}

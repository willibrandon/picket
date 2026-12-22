namespace Picket.Rules;

/// <summary>
/// Describes a Gitleaks-compatible supporting rule required by a primary rule.
/// </summary>
public sealed class SecretRequiredRule
{
    /// <summary>
    /// Creates a supporting rule requirement.
    /// </summary>
    /// <param name="id">The required rule identifier.</param>
    /// <param name="withinLines">The maximum line distance from the primary finding, or <see langword="null" /> for no line constraint.</param>
    /// <param name="withinColumns">The maximum column distance from the primary finding, or <see langword="null" /> for no column constraint.</param>
    /// <exception cref="ArgumentException"><paramref name="id" /> is empty or white space.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A distance is negative.</exception>
    public SecretRequiredRule(string id, int? withinLines = null, int? withinColumns = null)
        : this(id, withinLines, withinColumns, validate: true)
    {
    }

    private SecretRequiredRule(string id, int? withinLines, int? withinColumns, bool validate)
    {
        Id = validate ? RequireText(id) : id;
        WithinLines = validate ? RequireNonNegative(withinLines) : withinLines;
        WithinColumns = validate ? RequireNonNegative(withinColumns) : withinColumns;
    }

    /// <summary>
    /// Gets the required rule identifier.
    /// </summary>
    public string Id { get; }

    /// <summary>
    /// Gets the maximum line distance from the primary finding, or <see langword="null" /> for no line constraint.
    /// </summary>
    public int? WithinLines { get; }

    /// <summary>
    /// Gets the maximum column distance from the primary finding, or <see langword="null" /> for no column constraint.
    /// </summary>
    public int? WithinColumns { get; }

    /// <summary>
    /// Creates a requirement with the values a Gitleaks config gave it, which Gitleaks does not validate.
    /// </summary>
    /// <param name="id">The required rule identifier.</param>
    /// <param name="withinLines">The maximum line distance; a negative distance is never satisfied.</param>
    /// <param name="withinColumns">The maximum column distance; a negative distance is never satisfied.</param>
    /// <returns>The requirement.</returns>
    /// <remarks>
    /// Gitleaks compares the absolute distance with <c>&gt;</c> (detect/detect.go <c>withinProximity</c>), so a
    /// negative <c>withinLines</c> or <c>withinColumns</c> rejects every supporting finding.
    /// </remarks>
    internal static SecretRequiredRule CreateGitleaks(string id, int? withinLines, int? withinColumns)
    {
        ArgumentNullException.ThrowIfNull(id);
        return new SecretRequiredRule(id, withinLines, withinColumns, validate: false);
    }

    private static string RequireText(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        return value;
    }

    private static int? RequireNonNegative(int? value)
    {
        if (value.HasValue)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(value.Value);
        }

        return value;
    }
}

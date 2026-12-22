namespace Picket.Report;

/// <summary>
/// Holds the dynamic value of a Go interface value.
/// </summary>
internal sealed class GoBox(GoValue value)
{
    /// <summary>
    /// Gets the dynamic value, or an invalid value for a nil interface.
    /// </summary>
    public GoValue Value { get; } = value;
}

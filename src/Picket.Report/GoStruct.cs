namespace Picket.Report;

/// <summary>
/// Holds the field values of a Go struct value.
/// </summary>
internal sealed class GoStruct(GoValue[] fields)
{
    /// <summary>
    /// Gets the field values in declaration order.
    /// </summary>
    public GoValue[] Fields { get; } = fields;
}

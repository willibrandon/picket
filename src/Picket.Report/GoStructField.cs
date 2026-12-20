namespace Picket.Report;

/// <summary>
/// Describes one field of a Go struct type.
/// </summary>
internal sealed class GoStructField(string name, GoType type, string? jsonTag = null)
{
    /// <summary>
    /// Gets the field name.
    /// </summary>
    public string Name { get; } = name;

    /// <summary>
    /// Gets the field type.
    /// </summary>
    public GoType Type { get; } = type;

    /// <summary>
    /// Gets a value indicating whether the field is exported.
    /// </summary>
    public bool IsExported { get; } = name.Length > 0 && char.IsAsciiLetterUpper(name[0]);

    /// <summary>Gets the field's json struct tag value, or null when it has none.</summary>
    public string? JsonTag { get; } = jsonTag;
}

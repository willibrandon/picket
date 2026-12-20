namespace Picket.Report;

/// <summary>
/// One entry of the template executor's variable stack.
/// </summary>
internal struct GoTemplateVariable(string name, GoValue value)
{
    /// <summary>Gets the variable name, including the dollar sign.</summary>
    public string Name { get; } = name;

    /// <summary>Gets or sets the variable value.</summary>
    public GoValue Value { get; set; } = value;
}

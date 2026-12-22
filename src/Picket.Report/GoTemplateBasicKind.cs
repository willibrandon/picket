namespace Picket.Report;

/// <summary>
/// Names the basic kinds text/template's comparison functions group values into (funcs.go basicKind).
/// </summary>
internal enum GoTemplateBasicKind
{
    /// <summary>A kind the functions cannot compare.</summary>
    Invalid,

    /// <summary>A boolean.</summary>
    Bool,

    /// <summary>A complex number.</summary>
    Complex,

    /// <summary>A signed integer.</summary>
    Int,

    /// <summary>A floating-point number.</summary>
    Float,

    /// <summary>A string.</summary>
    String,

    /// <summary>An unsigned integer.</summary>
    Uint,
}

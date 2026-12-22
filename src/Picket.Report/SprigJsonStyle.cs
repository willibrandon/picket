namespace Picket.Report;

/// <summary>
/// Selects which encoding/json entry point a Sprig JSON function uses.
/// </summary>
internal enum SprigJsonStyle
{
    /// <summary>json.Marshal.</summary>
    Compact,

    /// <summary>json.MarshalIndent with two-space indentation.</summary>
    Pretty,

    /// <summary>json.Encoder without HTML escaping.</summary>
    Raw,
}

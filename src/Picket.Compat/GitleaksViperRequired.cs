namespace Picket.Compat;

/// <summary>
/// Gitleaks' <c>viperRequired</c> as mapstructure decodes it.
/// </summary>
internal sealed class GitleaksViperRequired
{
    /// <summary>Gets or sets the lowercased table this entry was decoded from, if it was decoded from a table.</summary>
    internal GoTomlTable? Raw { get; set; }

    /// <summary>Gets or sets <c>ID</c>.</summary>
    internal string ID { get; set; } = string.Empty;

    /// <summary>Gets or sets <c>WithinLines</c> (key <c>withinLines</c>), a nil-able 64-bit Go <c>*int</c>.</summary>
    internal long? WithinLines { get; set; }

    /// <summary>Gets or sets <c>WithinColumns</c> (key <c>withinColumns</c>), a nil-able 64-bit Go <c>*int</c>.</summary>
    internal long? WithinColumns { get; set; }
}

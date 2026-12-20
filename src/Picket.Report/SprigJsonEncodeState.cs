namespace Picket.Report;

/// <summary>
/// Tracks encoding/json's pointer depth and cycle set while building nodes.
/// </summary>
internal sealed class SprigJsonEncodeState
{
    /// <summary>Gets or sets Go encodeState.ptrLevel.</summary>
    public int PointerLevel { get; set; }

    /// <summary>Gets or sets the recursion depth for the stack guard.</summary>
    public int Depth { get; set; }

    /// <summary>Gets the containers on the current path once cycle checks start.</summary>
    public HashSet<object> Seen { get; } = new(new GoJsonIdentityComparer());
}

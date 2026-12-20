namespace Picket.Compat;

/// <summary>
/// One node of a parsed go-toml v2 expression.
/// </summary>
/// <remarks>
/// Key parts, strings, and booleans carry decoded bytes in <see cref="Data" />; numbers and date-times carry the raw
/// token bytes, which the decoder converts. Headers and key-value pairs carry their key parts in <see cref="Key" />; a
/// key-value pair carries its value in <see cref="Value" />; arrays and inline tables carry their elements or key-value
/// pairs in <see cref="Children" />.
/// </remarks>
internal sealed class GoTomlNode
{
    private static readonly List<GoTomlNode> s_empty = [];
    private List<GoTomlNode>? _children;

    /// <summary>Creates a node.</summary>
    /// <param name="kind">The node kind.</param>
    /// <param name="data">The node bytes.</param>
    internal GoTomlNode(GoTomlNodeKind kind, byte[] data)
    {
        Kind = kind;
        Data = data;
    }

    /// <summary>Gets the node kind.</summary>
    internal GoTomlNodeKind Kind { get; }

    /// <summary>Gets the node bytes.</summary>
    internal byte[] Data { get; }

    /// <summary>Gets the key parts of a header or key-value pair.</summary>
    internal List<GoTomlNode> Key { get; } = [];

    /// <summary>Gets or sets the value of a key-value pair.</summary>
    internal GoTomlNode? Value { get; set; }

    /// <summary>Gets the elements of an array or the key-value pairs of an inline table.</summary>
    internal List<GoTomlNode> Children => _children ?? s_empty;

    /// <summary>Appends an element or key-value pair.</summary>
    /// <param name="child">The child node.</param>
    internal void AddChild(GoTomlNode child)
    {
        (_children ??= []).Add(child);
    }
}

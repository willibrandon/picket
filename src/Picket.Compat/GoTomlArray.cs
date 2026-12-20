using System.Collections;

namespace Picket.Compat;

/// <summary>
/// A TOML array or array of tables: the <c>[]interface{}</c> go-toml v2 decodes one to.
/// </summary>
/// <remarks>
/// Elements have the value types <see cref="GoTomlTable" /> lists. An array of tables holds one
/// <see cref="GoTomlTable" /> per <c>[[header]]</c>.
/// </remarks>
internal sealed class GoTomlArray : IReadOnlyList<object>
{
    private readonly List<object> _items = [];

    /// <summary>Gets the number of elements.</summary>
    public int Count => _items.Count;

    /// <summary>Gets an element.</summary>
    /// <param name="index">The index.</param>
    public object this[int index] => _items[index];

    /// <summary>Enumerates the elements.</summary>
    /// <returns>The enumerator.</returns>
    public IEnumerator<object> GetEnumerator()
    {
        return _items.GetEnumerator();
    }

    IEnumerator IEnumerable.GetEnumerator()
    {
        return GetEnumerator();
    }

    /// <summary>Appends an element.</summary>
    /// <param name="value">The element.</param>
    internal void Add(object value)
    {
        _items.Add(value);
    }
}

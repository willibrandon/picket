using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Picket.Compat;

/// <summary>
/// A TOML table: the <c>map[string]interface{}</c> go-toml v2 decodes a table to, with keys kept in first-seen order.
/// </summary>
/// <remarks>
/// Values are <see cref="string" />, <see cref="long" />, <see cref="double" />, <see cref="bool" />,
/// <see cref="GoTomlLocalDate" />, <see cref="GoTomlLocalTime" />, <see cref="GoTomlLocalDateTime" />,
/// <see cref="GoTomlDateTime" />, <see cref="GoTomlArray" />, or <see cref="GoTomlTable" />. Go maps have no order;
/// the order here only makes enumeration deterministic.
/// </remarks>
internal sealed class GoTomlTable : IReadOnlyDictionary<string, object>
{
    private readonly List<string> _keys = [];
    private readonly Dictionary<string, object> _values = new(StringComparer.Ordinal);

    /// <summary>Gets the number of keys.</summary>
    public int Count => _keys.Count;

    /// <summary>Gets the keys in first-seen order.</summary>
    public IEnumerable<string> Keys => _keys;

    /// <summary>Gets the values in key order.</summary>
    public IEnumerable<object> Values
    {
        get
        {
            foreach (string key in _keys)
            {
                yield return _values[key];
            }
        }
    }

    /// <summary>Gets the keys in first-seen order.</summary>
    internal IReadOnlyList<string> OrderedKeys => _keys;

    /// <summary>Gets the value for a key.</summary>
    /// <param name="key">The key.</param>
    public object this[string key] => _values[key];

    /// <summary>Returns whether the table has a key.</summary>
    /// <param name="key">The key.</param>
    /// <returns><see langword="true" /> when the key is present.</returns>
    public bool ContainsKey(string key)
    {
        return _values.ContainsKey(key);
    }

    /// <summary>Gets the value for a key.</summary>
    /// <param name="key">The key.</param>
    /// <param name="value">The value.</param>
    /// <returns><see langword="true" /> when the key is present.</returns>
    public bool TryGetValue(string key, [MaybeNullWhen(false)] out object value)
    {
        return _values.TryGetValue(key, out value);
    }

    /// <summary>Enumerates the entries in key order.</summary>
    /// <returns>The enumerator.</returns>
    public IEnumerator<KeyValuePair<string, object>> GetEnumerator()
    {
        foreach (string key in _keys)
        {
            yield return new KeyValuePair<string, object>(key, _values[key]);
        }
    }

    IEnumerator IEnumerable.GetEnumerator()
    {
        return GetEnumerator();
    }

    /// <summary>Sets a value, keeping the key's position when it is already present.</summary>
    /// <param name="key">The key.</param>
    /// <param name="value">The value.</param>
    internal void Set(string key, object value)
    {
        if (!_values.ContainsKey(key))
        {
            _keys.Add(key);
        }

        _values[key] = value;
    }
}

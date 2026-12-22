namespace Picket.Report;

/// <summary>
/// Holds a Go map. Entries keep insertion order; Go's iteration order is random.
/// </summary>
internal sealed class GoMap
{
    private readonly Dictionary<GoValue, int> _index = new(GoValueKeyComparer.Instance);
    private readonly List<KeyValuePair<GoValue, GoValue>?> _entries = [];
    private int _count;

    private GoMap(bool isNil)
    {
        IsNil = isNil;
        Address = isNil ? 0 : GoAddress.Next();
    }

    /// <summary>
    /// Gets the nil map.
    /// </summary>
    public static GoMap Nil { get; } = new(isNil: true);

    /// <summary>
    /// Gets a value indicating whether this is a nil map.
    /// </summary>
    public bool IsNil { get; }

    /// <summary>
    /// Gets the fake address of the map header.
    /// </summary>
    public ulong Address { get; }

    /// <summary>
    /// Gets the number of entries.
    /// </summary>
    public int Count => _count;

    /// <summary>
    /// Creates an empty map.
    /// </summary>
    public static GoMap Create()
    {
        return new GoMap(isNil: false);
    }

    /// <summary>
    /// Looks up a key.
    /// </summary>
    public bool TryGetValue(GoValue key, out GoValue value)
    {
        if (_index.TryGetValue(key.StripFlags(), out int position))
        {
            value = _entries[position]!.Value.Value;
            return true;
        }

        value = default;
        return false;
    }

    /// <summary>
    /// Sets a key. Panics like Go when the map is nil.
    /// </summary>
    public void Set(GoValue key, GoValue value)
    {
        if (IsNil)
        {
            throw new GoCallException("assignment to entry in nil map");
        }

        key = key.StripFlags();
        if (_index.TryGetValue(key, out int position))
        {
            _entries[position] = new KeyValuePair<GoValue, GoValue>(_entries[position]!.Value.Key, value);
            return;
        }

        _index.Add(key, _entries.Count);
        _entries.Add(new KeyValuePair<GoValue, GoValue>(key, value));
        _count++;
    }

    /// <summary>
    /// Removes a key if present.
    /// </summary>
    public void Delete(GoValue key)
    {
        key = key.StripFlags();
        if (_index.Remove(key, out int position))
        {
            _entries[position] = null;
            _count--;
        }
    }

    /// <summary>
    /// Gets the entries in insertion order.
    /// </summary>
    public IEnumerable<KeyValuePair<GoValue, GoValue>> Entries()
    {
        foreach (KeyValuePair<GoValue, GoValue>? entry in _entries)
        {
            if (entry is not null)
            {
                yield return entry.Value;
            }
        }
    }
}

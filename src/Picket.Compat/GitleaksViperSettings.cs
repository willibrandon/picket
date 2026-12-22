using Picket.Engine;
using System.Runtime.InteropServices;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Reproduces what viper 1.19 does to a decoded TOML document between <c>ReadConfig</c> and <c>Unmarshal</c> in
/// Gitleaks: lowercasing keys, then rebuilding the tree with <c>AllSettings</c>.
/// </summary>
/// <remarks>
/// <para>
/// <c>insensitiviseMap</c> lowercases every key with <c>strings.ToLower</c>, recursing into tables and arrays,
/// including arrays of tables. When keys collide after lowercasing, a key that was not already lowercase replaces the
/// lowercase one; viper's result among several such keys depends on Go map order, and this type keeps the last.
/// </para>
/// <para>
/// <c>AllSettings</c> flattens nested tables into dotted key paths (arrays are leaves), looks each path up again with
/// <c>Get</c>, and nests the results by splitting on <c>.</c>. So empty tables disappear, a key containing a dot is
/// re-nested (<c>"a.b" = 1</c> becomes <c>a = { b = 1 }</c>), and the <c>config</c> key that Gitleaks binds to its
/// <c>--config</c> flag is always present: the flag value when the flag was set, otherwise the document's
/// <c>config</c> value, otherwise an empty string. Paths under <c>config.</c> are dropped. Where viper's result depends
/// on Go map order (a dotted key that shadows a table, or a key that is a prefix of another), this type uses document
/// order. See <c>github.com/spf13/viper@v1.19.0/viper.go</c> (<c>AllKeys</c>, <c>flattenAndMergeMap</c>,
/// <c>getSettings</c>, <c>find</c>, <c>searchIndexableWithPathPrefixes</c>) and <c>util.go</c>
/// (<c>insensitiviseMap</c>, <c>deepSearch</c>).
/// </para>
/// </remarks>
internal static class GitleaksViperSettings
{
    /// <summary>The viper key Gitleaks binds to its <c>--config</c> flag.</summary>
    internal const string ConfigFlagKey = "config";

    private const char KeyDelimiter = '.';

    /// <summary>Returns a copy of a document with keys lowercased as viper's <c>insensitiviseMap</c> leaves them.</summary>
    /// <param name="table">The decoded document or table.</param>
    /// <returns>The lowercased copy.</returns>
    internal static GoTomlTable Insensitivise(GoTomlTable table)
    {
        var winners = new Dictionary<string, string>(StringComparer.Ordinal);
        var order = new List<string>();
        foreach (string key in table.OrderedKeys)
        {
            string lower = GitleaksViperText.ToLower(key);
            if (!winners.ContainsKey(lower))
            {
                winners[lower] = key;
                order.Add(lower);
            }
            else if (!string.Equals(key, lower, StringComparison.Ordinal))
            {
                winners[lower] = key;
            }
        }

        var result = new GoTomlTable();
        foreach (string lower in order)
        {
            result.Set(lower, InsensitiviseValue(table[winners[lower]]));
        }

        return result;
    }

    /// <summary>
    /// Builds the map viper's <c>AllSettings</c> returns for a lowercased document, which is what Gitleaks decodes.
    /// </summary>
    /// <param name="config">The lowercased document.</param>
    /// <param name="configFlagValue">The <c>--config</c> flag value when the flag was set, otherwise <see langword="null" />.</param>
    /// <returns>The settings tree; it shares arrays and leaf tables with <paramref name="config" />.</returns>
    /// <exception cref="GitleaksViperPanicException">viper panics while looking up a key.</exception>
    internal static GoTomlTable AllSettings(GoTomlTable config, string? configFlagValue)
    {
        var keys = new List<string>();
        var shadow = new HashSet<string>(StringComparer.Ordinal);
        var shadowLengths = new HashSet<int>();
        AddKey(keys, shadow, shadowLengths, ConfigFlagKey);
        FlattenAndMerge(keys, shadow, shadowLengths, config, []);

        var settings = new GoTomlTable();
        foreach (string key in keys)
        {
            object? value = Get(config, key, configFlagValue);
            if (value is null)
            {
                continue;
            }

            string[] path = key.Split(KeyDelimiter);
            string last = GitleaksViperText.ToLower(path[^1]);
            GoTomlTable deepest = DeepSearch(settings, path.AsSpan(0, path.Length - 1));
            deepest.Set(last, value);
        }

        return settings;
    }

    private static object InsensitiviseValue(object value)
    {
        GitleaksConfigStackGuard.Enter();
        switch (value)
        {
            case GoTomlTable table:
                return Insensitivise(table);
            case GoTomlArray array:
                {
                    var copy = new GoTomlArray();
                    foreach (object element in array)
                    {
                        copy.Add(InsensitiviseValue(element));
                    }

                    return copy;
                }

            default:
                return value;
        }
    }

    private static void AddKey(List<string> keys, HashSet<string> shadow, HashSet<int> shadowLengths, string key)
    {
        if (shadow.Add(key))
        {
            keys.Add(key);
            shadowLengths.Add(key.Length);
        }
    }

    /// <summary>
    /// Ports viper's <c>flattenAndMergeMap</c>, building each dotted key in one shared buffer.
    /// </summary>
    /// <remarks>
    /// viper concatenates a new prefix string at every level of nesting, so a table header with many parts holds
    /// prefixes whose total length grows with the square of the depth. The buffer keeps only the current path, and
    /// <paramref name="shadowLengths" /> skips the shadow lookup when no key has the prefix's length.
    /// </remarks>
    private static void FlattenAndMerge(List<string> keys, HashSet<string> shadow, HashSet<int> shadowLengths, GoTomlTable table, List<char> path)
    {
        GitleaksConfigStackGuard.Enter();
        int prefixLength = path.Count;
        if (prefixLength != 0)
        {
            if (shadowLengths.Contains(prefixLength)
                && shadow.GetAlternateLookup<ReadOnlySpan<char>>().Contains(CollectionsMarshal.AsSpan(path)))
            {
                return;
            }

            path.Add(KeyDelimiter);
        }

        int entryStart = path.Count;
        foreach (KeyValuePair<string, object> entry in table)
        {
            path.AddRange(entry.Key.AsSpan());
            if (entry.Value is GoTomlTable child)
            {
                FlattenAndMerge(keys, shadow, shadowLengths, child, path);
            }
            else
            {
                AddKey(keys, shadow, shadowLengths, GitleaksViperText.ToLower(new string(CollectionsMarshal.AsSpan(path))));
            }

            CollectionsMarshal.SetCount(path, entryStart);
        }

        CollectionsMarshal.SetCount(path, prefixLength);
    }

    private static object? Get(GoTomlTable config, string key, string? configFlagValue)
    {
        string lowerKey = GitleaksViperText.ToLower(key);
        string[] path = lowerKey.Split(KeyDelimiter);
        bool isConfigKey = string.Equals(lowerKey, ConfigFlagKey, StringComparison.Ordinal);
        if (isConfigKey && configFlagValue is not null)
        {
            return configFlagValue;
        }

        if (path.Length > 1 && string.Equals(path[0], ConfigFlagKey, StringComparison.Ordinal))
        {
            return null;
        }

        object? value = SearchWithPathPrefixes(config, path);
        if (value is not null)
        {
            return value;
        }

        return isConfigKey ? string.Empty : null;
    }

    private static object? SearchWithPathPrefixes(object source, ReadOnlySpan<string> path)
    {
        GitleaksConfigStackGuard.Enter();
        if (path.IsEmpty)
        {
            return source;
        }

        for (int length = path.Length; length > 0; length--)
        {
            string prefixKey = GitleaksViperText.ToLower(string.Join(KeyDelimiter, path[..length].ToArray()));
            object? value = source switch
            {
                GoTomlArray array => SearchArray(array, prefixKey, length, path),
                GoTomlTable table => SearchTable(table, prefixKey, length, path),
                _ => null,
            };
            if (value is not null)
            {
                return value;
            }
        }

        return null;
    }

    private static object? SearchArray(GoTomlArray array, string prefixKey, int pathIndex, ReadOnlySpan<string> path)
    {
        if (!GoStrconv.TryAtoi(Encoding.UTF8.GetBytes(prefixKey), out long index, out _) || array.Count <= index)
        {
            return null;
        }

        if (index < 0)
        {
            throw new GitleaksViperPanicException(string.Concat("runtime error: index out of range [", GoStrconv.FormatInt(index), "]"));
        }

        object next = array[(int)index];
        if (pathIndex == path.Length)
        {
            return next;
        }

        return next is GoTomlTable or GoTomlArray ? SearchWithPathPrefixes(next, path[pathIndex..]) : null;
    }

    private static object? SearchTable(GoTomlTable table, string prefixKey, int pathIndex, ReadOnlySpan<string> path)
    {
        if (!table.TryGetValue(prefixKey, out object? next))
        {
            return null;
        }

        if (pathIndex == path.Length)
        {
            return next;
        }

        return next is GoTomlTable or GoTomlArray ? SearchWithPathPrefixes(next, path[pathIndex..]) : null;
    }

    private static GoTomlTable DeepSearch(GoTomlTable table, ReadOnlySpan<string> path)
    {
        foreach (string key in path)
        {
            if (table.TryGetValue(key, out object? existing) && existing is GoTomlTable child)
            {
                table = child;
                continue;
            }

            var created = new GoTomlTable();
            table.Set(key, created);
            table = created;
        }

        return table;
    }
}

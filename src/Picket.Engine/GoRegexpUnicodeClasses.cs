using System.Collections.Concurrent;

namespace Picket.Engine;

/// <summary>
/// Resolves the names Go 1.24's <c>regexp/syntax</c> accepts in <c>\p{...}</c> to range pairs.
/// </summary>
/// <remarks>
/// Go looks a name up case-sensitively: <c>Any</c>, then <c>unicode.Categories</c>, then <c>unicode.Scripts</c>. Under
/// <c>(?i)</c> it adds the case-folded equivalents of a table's runes, but only for the names that have a fold
/// table.
/// </remarks>
internal static class GoRegexpUnicodeClasses
{
    private const string Any = "Any";

    private static readonly string[] s_twoLetterCategories =
    [
        "Cc", "Cf", "Co", "Cs", "Ll", "Lm", "Lo", "Lt", "Lu", "Mc", "Me", "Mn", "Nd", "Nl", "No",
        "Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps", "Sc", "Sk", "Sm", "So", "Zl", "Zp", "Zs",
    ];

    private static readonly int[] s_anyTable = [0, GoUnicode.MaxRune];
    private static readonly ConcurrentDictionary<string, int[]> s_tables = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, int[]> s_foldedTables = new(StringComparer.Ordinal);
    private static readonly Lazy<int[]> s_foldableRunes = new(FindFoldableRunes);

    /// <summary>Returns the clean range pairs of a name, or <see langword="null" /> when Go does not know the name.</summary>
    /// <param name="name">The name.</param>
    /// <returns>The sorted, merged range pairs.</returns>
    internal static int[]? GetTable(string name)
    {
        if (s_tables.TryGetValue(name, out int[]? cached))
        {
            return cached;
        }

        int[]? table = BuildTable(name);
        return table is null ? null : s_tables.GetOrAdd(name, table);
    }

    /// <summary>Reports whether Go adds case-folded equivalents of the name's runes under <c>(?i)</c>.</summary>
    /// <param name="name">A name <see cref="GetTable" /> knows.</param>
    /// <returns>Whether the name has a fold table.</returns>
    internal static bool HasFoldTable(string name)
    {
        return name == Any || GoRegexpUnicodeTables.HasFoldTable(name);
    }

    /// <summary>Returns the clean range pairs of a name with their case-folded equivalents added.</summary>
    /// <param name="name">A name <see cref="HasFoldTable" /> accepts.</param>
    /// <returns>The sorted, merged range pairs, or <see langword="null" /> when Go does not know the name.</returns>
    internal static int[]? GetFoldedTable(string name)
    {
        if (s_foldedTables.TryGetValue(name, out int[]? cached))
        {
            return cached;
        }

        int[]? table = GetTable(name);
        if (table is null)
        {
            return null;
        }

        return s_foldedTables.GetOrAdd(name, AddFoldedRunes(table));
    }

    private static int[]? BuildTable(string name)
    {
        if (name == Any)
        {
            return s_anyTable;
        }

        if (GoRegexpUnicodeTables.TryGetRanges(name, out int offset, out int length))
        {
            return GoRegexpUnicodeTables.Ranges.Slice(offset, length).ToArray();
        }

        if (name is not ("C" or "L" or "M" or "N" or "P" or "S" or "Z"))
        {
            return null;
        }

        // A one-letter category is the union of its two-letter categories.
        var pairs = new List<(int Lo, int Hi)>();
        foreach (string category in s_twoLetterCategories)
        {
            if (category[0] != name[0])
            {
                continue;
            }

            GoRegexpUnicodeTables.TryGetRanges(category, out offset, out length);
            ReadOnlySpan<int> ranges = GoRegexpUnicodeTables.Ranges.Slice(offset, length);
            for (int i = 0; i < ranges.Length; i += 2)
            {
                pairs.Add((ranges[i], ranges[i + 1]));
            }
        }

        return Merge(pairs);
    }

    // Go's fold tables hold exactly the runes outside a table that share a case-folding orbit with a rune inside it.
    private static int[] AddFoldedRunes(int[] table)
    {
        var pairs = new List<(int Lo, int Hi)>(table.Length / 2);
        for (int i = 0; i < table.Length; i += 2)
        {
            pairs.Add((table[i], table[i + 1]));
        }

        foreach (int rune in s_foldableRunes.Value)
        {
            if (Contains(table, rune))
            {
                continue;
            }

            for (int folded = GoUnicode.SimpleFold(rune); folded != rune; folded = GoUnicode.SimpleFold(folded))
            {
                if (Contains(table, folded))
                {
                    pairs.Add((rune, rune));
                    break;
                }
            }
        }

        return Merge(pairs);
    }

    // Go's regexp/syntax checks that every rune with a nontrivial fold lies in 0x41 through 0x1E943.
    private static int[] FindFoldableRunes()
    {
        var runes = new List<int>();
        for (int rune = 0x41; rune <= 0x1E943; rune++)
        {
            if (GoUnicode.SimpleFold(rune) != rune)
            {
                runes.Add(rune);
            }
        }

        return [.. runes];
    }

    private static bool Contains(int[] table, int rune)
    {
        int low = 0;
        int high = (table.Length / 2) - 1;
        while (low <= high)
        {
            int middle = low + ((high - low) / 2);
            if (rune < table[2 * middle])
            {
                high = middle - 1;
            }
            else if (rune > table[(2 * middle) + 1])
            {
                low = middle + 1;
            }
            else
            {
                return true;
            }
        }

        return false;
    }

    private static int[] Merge(List<(int Lo, int Hi)> pairs)
    {
        pairs.Sort(static (x, y) => x.Lo.CompareTo(y.Lo));
        var merged = new List<int>(pairs.Count * 2);
        foreach ((int lo, int hi) in pairs)
        {
            if (merged.Count > 0 && lo <= merged[^1] + 1)
            {
                merged[^1] = Math.Max(merged[^1], hi);
                continue;
            }

            merged.Add(lo);
            merged.Add(hi);
        }

        return [.. merged];
    }
}

using System.Globalization;

namespace Picket.Compat;

/// <summary>
/// Rejects redefined keys and tables the way go-toml v2.2.3's <c>tracker.SeenTracker</c> does, with its error text.
/// </summary>
/// <remarks>
/// The tracker keeps a tree of the keys seen so far with the kind each was first used as. A table header marks the
/// keys that dotted key-value pairs created under the previous table as explicit, an array table header forgets the
/// keys below it, and each inline table is checked on its own. go-toml's message for an array table that conflicts
/// with an earlier key swaps the key and its kind; this tracker keeps that text. See
/// <c>github.com/pelletier/go-toml/v2@v2.2.3/internal/tracker/seen.go</c>.
/// </remarks>
internal sealed class GoTomlSeenTracker
{
    private const int InvalidKind = 0;
    private const int ValueKind = 1;
    private const int TableKind = 2;
    private const int ArrayTableKind = 3;

    private readonly List<string?> _names = [null];
    private readonly List<int> _kinds = [InvalidKind];
    private readonly List<bool> _explicit = [false];
    private readonly List<bool> _keyValue = [false];
    private readonly List<int> _child = [-1];
    private readonly List<int> _next = [-1];
    private int _currentIndex;

    /// <summary>
    /// Checks a top-level expression against the keys seen before it, as <c>SeenTracker.CheckExpression</c> does.
    /// </summary>
    /// <param name="expression">A key-value pair, table header, or array table header.</param>
    /// <exception cref="GoTomlException">The expression redefines a key or table.</exception>
    internal void CheckExpression(GoTomlNode expression)
    {
        switch (expression.Kind)
        {
            case GoTomlNodeKind.KeyValue:
                CheckKeyValue(expression);
                break;
            case GoTomlNodeKind.Table:
                CheckTable(expression, arrayTable: false);
                break;
            case GoTomlNodeKind.ArrayTable:
                CheckTable(expression, arrayTable: true);
                break;
            default:
                throw new InvalidOperationException($"go-toml panics: this should not be a top level node type: {expression.Kind}");
        }
    }

    private static string KindName(int kind)
    {
        return kind switch
        {
            InvalidKind => "invalid",
            ValueKind => "value",
            TableKind => "table",
            _ => "array table",
        };
    }

    private static GoTomlException Error(string format, string first, string second)
    {
        return new GoTomlException(string.Format(CultureInfo.InvariantCulture, format, first, second));
    }

    private int Find(int parentIndex, string name)
    {
        for (int index = _child[parentIndex]; index >= 0; index = _next[index])
        {
            if (string.Equals(_names[index], name, StringComparison.Ordinal))
            {
                return index;
            }
        }

        return -1;
    }

    private void Clear(int index)
    {
        GitleaksConfigStackGuard.Enter();
        if (index >= _names.Count)
        {
            return;
        }

        for (int child = _child[index]; child >= 0;)
        {
            int next = _next[child];
            int free = _next[0];
            _next[0] = child;
            _next[child] = free;
            _names[child] = null;
            Clear(child);
            child = next;
        }

        _child[index] = -1;
    }

    private int Create(int parentIndex, string name, int kind, bool isExplicit, bool keyValue)
    {
        int index;
        if (_next[0] >= 0)
        {
            index = _next[0];
            _next[0] = _next[index];
            _names[index] = name;
            _kinds[index] = kind;
            _explicit[index] = isExplicit;
            _keyValue[index] = keyValue;
            _child[index] = -1;
            _next[index] = _child[parentIndex];
        }
        else
        {
            index = _names.Count;
            _names.Add(name);
            _kinds.Add(kind);
            _explicit.Add(isExplicit);
            _keyValue.Add(keyValue);
            _child.Add(-1);
            _next.Add(_child[parentIndex]);
        }

        _child[parentIndex] = index;
        return index;
    }

    private void SetExplicitFlag(int parentIndex)
    {
        GitleaksConfigStackGuard.Enter();
        for (int index = _child[parentIndex]; index >= 0; index = _next[index])
        {
            if (_keyValue[index])
            {
                _explicit[index] = true;
                _keyValue[index] = false;
            }

            SetExplicitFlag(index);
        }
    }

    private void CheckTable(GoTomlNode node, bool arrayTable)
    {
        if (_currentIndex >= 0)
        {
            SetExplicitFlag(_currentIndex);
        }

        List<GoTomlNode> key = node.Key;
        int parentIndex = 0;
        for (int part = 0; part < key.Count - 1; part++)
        {
            string name = GoTomlParser.KeyText(key[part]);
            int index = Find(parentIndex, name);
            if (index < 0)
            {
                index = Create(parentIndex, name, TableKind, isExplicit: false, keyValue: false);
            }
            else if (_kinds[index] == ValueKind)
            {
                throw Error("toml: expected {0} to be a table, not a {1}", name, KindName(_kinds[index]));
            }

            parentIndex = index;
        }

        string last = GoTomlParser.KeyText(key[^1]);
        int lastIndex = Find(parentIndex, last);
        if (arrayTable)
        {
            if (lastIndex < 0)
            {
                lastIndex = Create(parentIndex, last, ArrayTableKind, isExplicit: true, keyValue: false);
            }
            else
            {
                if (_kinds[lastIndex] != ArrayTableKind)
                {
                    throw Error("toml: key {0} already exists as a {1},  but should be an array table", KindName(_kinds[lastIndex]), last);
                }

                Clear(lastIndex);
            }
        }
        else if (lastIndex >= 0)
        {
            if (_kinds[lastIndex] != TableKind)
            {
                throw Error("toml: key {0} should be a table, not a {1}", last, KindName(_kinds[lastIndex]));
            }

            if (_explicit[lastIndex])
            {
                throw new GoTomlException(string.Concat("toml: table ", last, " already exists"));
            }

            _explicit[lastIndex] = true;
        }
        else
        {
            lastIndex = Create(parentIndex, last, TableKind, isExplicit: true, keyValue: false);
        }

        _currentIndex = lastIndex;
    }

    private void CheckKeyValue(GoTomlNode node)
    {
        int parentIndex = _currentIndex;
        List<GoTomlNode> key = node.Key;
        for (int part = 0; part < key.Count; part++)
        {
            string name = GoTomlParser.KeyText(key[part]);
            int index = Find(parentIndex, name);
            if (index < 0)
            {
                index = Create(parentIndex, name, TableKind, isExplicit: false, keyValue: true);
            }
            else if (part == key.Count - 1)
            {
                throw new GoTomlException(string.Concat("toml: key ", name, " is already defined"));
            }
            else if (_kinds[index] != TableKind)
            {
                throw Error("toml: expected {0} to be a table, not a {1}", name, KindName(_kinds[index]));
            }
            else if (_explicit[index])
            {
                throw new GoTomlException(string.Concat("toml: cannot redefine table ", name, " that has already been explicitly defined"));
            }

            parentIndex = index;
        }

        _kinds[parentIndex] = ValueKind;
        GoTomlNode value = node.Value!;
        if (value.Kind == GoTomlNodeKind.InlineTable)
        {
            CheckInlineTable(value);
        }
        else if (value.Kind == GoTomlNodeKind.Array)
        {
            CheckArray(value);
        }
    }

    private static void CheckArray(GoTomlNode node)
    {
        GitleaksConfigStackGuard.Enter();
        foreach (GoTomlNode child in node.Children)
        {
            if (child.Kind == GoTomlNodeKind.InlineTable)
            {
                CheckInlineTable(child);
            }
            else if (child.Kind == GoTomlNodeKind.Array)
            {
                CheckArray(child);
            }
        }
    }

    private static void CheckInlineTable(GoTomlNode node)
    {
        GitleaksConfigStackGuard.Enter();
        var tracker = new GoTomlSeenTracker();
        foreach (GoTomlNode child in node.Children)
        {
            tracker.CheckKeyValue(child);
        }
    }
}

namespace Picket.Compat;

/// <summary>
/// Builds the <c>map[string]interface{}</c> tree go-toml v2.2.3's decoder builds, one expression at a time.
/// </summary>
/// <remarks>
/// Each expression is checked by <see cref="GoTomlSeenTracker" /> and then decoded before the parser reads the next,
/// which fixes the order in which errors surface. A table header selects the table that later key-value pairs fill,
/// creating missing tables and entering the last element of an array of tables on the way; an array table header
/// appends a new table. A key-value pair replaces the value of its last key part. See
/// <c>github.com/pelletier/go-toml/v2@v2.2.3/unmarshaler.go</c>.
/// </remarks>
internal sealed class GoTomlDocumentBuilder
{
    private readonly GoTomlParser _parser;
    private readonly GoTomlSeenTracker _tracker = new();
    private readonly GoTomlTable _root = new();
    private GoTomlTable _current;

    /// <summary>Creates a builder over a parser.</summary>
    /// <param name="parser">The parser positioned at the start of the document.</param>
    internal GoTomlDocumentBuilder(GoTomlParser parser)
    {
        _parser = parser;
        _current = _root;
    }

    /// <summary>Reads and decodes every expression.</summary>
    /// <returns>The root table.</returns>
    /// <exception cref="GoTomlException">go-toml rejects the document.</exception>
    internal GoTomlTable Build()
    {
        while (_parser.NextExpression() is { } expression)
        {
            _tracker.CheckExpression(expression);
            switch (expression.Kind)
            {
                case GoTomlNodeKind.KeyValue:
                    SetKeyValue(_current, expression);
                    break;
                case GoTomlNodeKind.Table:
                    _current = EnterTable(expression.Key);
                    break;
                default:
                    _current = AppendArrayTable(expression.Key);
                    break;
            }
        }

        return _root;
    }

    private static GoTomlTable LastTable(GoTomlArray array)
    {
        if (array.Count == 0)
        {
            throw GoTomlException.Parser("cannot store a table in a slice");
        }

        return array[^1] as GoTomlTable
            ?? throw new InvalidOperationException("go-toml panics: an array of tables holds a value that is not a table.");
    }

    private static GoTomlTable Descend(GoTomlTable table, string name)
    {
        if (!table.TryGetValue(name, out object? existing))
        {
            var created = new GoTomlTable();
            table.Set(name, created);
            return created;
        }

        return existing switch
        {
            GoTomlTable child => child,
            GoTomlArray array => LastTable(array),
            _ => throw new InvalidOperationException("go-toml panics: unhandled part: a table header enters a value."),
        };
    }

    private static void SetKeyValue(GoTomlTable table, GoTomlNode keyValue)
    {
        List<GoTomlNode> key = keyValue.Key;
        for (int part = 0; part < key.Count - 1; part++)
        {
            string name = GoTomlParser.KeyText(key[part]);
            if (table.TryGetValue(name, out object? existing) && existing is GoTomlTable child)
            {
                table = child;
                continue;
            }

            var created = new GoTomlTable();
            table.Set(name, created);
            table = created;
        }

        string last = GoTomlParser.KeyText(key[^1]);
        object value = DecodeValue(keyValue.Value!);
        table.Set(last, value);
    }

    private static object DecodeValue(GoTomlNode node)
    {
        GitleaksConfigStackGuard.Enter();
        switch (node.Kind)
        {
            case GoTomlNodeKind.InlineTable:
                {
                    var table = new GoTomlTable();
                    foreach (GoTomlNode child in node.Children)
                    {
                        SetKeyValue(table, child);
                    }

                    return table;
                }

            case GoTomlNodeKind.Array:
                {
                    var array = new GoTomlArray();
                    foreach (GoTomlNode child in node.Children)
                    {
                        array.Add(DecodeValue(child));
                    }

                    return array;
                }

            default:
                return GoTomlValueDecoder.DecodeScalar(node);
        }
    }

    private GoTomlTable EnterTable(List<GoTomlNode> key)
    {
        GoTomlTable table = _root;
        foreach (GoTomlNode part in key)
        {
            table = Descend(table, GoTomlParser.KeyText(part));
        }

        return table;
    }

    private GoTomlTable AppendArrayTable(List<GoTomlNode> key)
    {
        GoTomlTable table = _root;
        for (int part = 0; part < key.Count - 1; part++)
        {
            table = Descend(table, GoTomlParser.KeyText(key[part]));
        }

        string last = GoTomlParser.KeyText(key[^1]);
        GoTomlArray array;
        if (table.TryGetValue(last, out object? existing) && existing is GoTomlArray current)
        {
            array = current;
        }
        else if (existing is null)
        {
            array = [];
            table.Set(last, array);
        }
        else
        {
            throw new InvalidOperationException("go-toml rejects an array table over a value; the tracker reports it first.");
        }

        var element = new GoTomlTable();
        array.Add(element);
        return element;
    }
}

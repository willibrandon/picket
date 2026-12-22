using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports Go 1.24's text/template/parse Tree and parser.
/// </summary>
internal sealed class GoTemplateTree
{
    private readonly GoTemplateItem[] _token = new GoTemplateItem[3];
    private Func<string, bool> _hasFunction = static _ => false;
    private GoTemplateLexer? _lex;
    private int _peekCount;
    private List<string> _vars = [];
    private Dictionary<string, GoTemplateTree> _treeSet = [];
    private int _actionLine;
    private int _rangeDepth;

    private GoTemplateTree(byte[] name)
    {
        Name = name;
        ParseName = name;
    }

    /// <summary>Gets the template name.</summary>
    public byte[] Name { get; private set; }

    /// <summary>Gets the top-level template name used in error messages.</summary>
    public byte[] ParseName { get; private set; }

    /// <summary>Gets the root list, or null after a parse error.</summary>
    public GoTemplateNode? Root { get; private set; }

    /// <summary>Gets the full template text.</summary>
    public byte[] TextBytes { get; private set; } = [];

    /// <summary>
    /// Parses template text into named trees, as parse.Parse does.
    /// </summary>
    public static Dictionary<string, GoTemplateTree> Parse(byte[] name, byte[] text, Func<string, bool> hasFunction)
    {
        var treeSet = new Dictionary<string, GoTemplateTree>(StringComparer.Ordinal);
        var tree = new GoTemplateTree(name)
        {
            TextBytes = text,
        };
        try
        {
            tree.ParseName = tree.Name;
            var lexer = new GoTemplateLexer(text);
            tree.StartParse(hasFunction, lexer, treeSet);
            tree.TextBytes = text;
            tree.ParseTop();
            tree.Add();
            tree.StopParse();
        }
        catch (GoTemplateException)
        {
            tree.StopParse();
            throw;
        }

        return treeSet;
    }

    /// <summary>
    /// Reports whether a node tree is empty as parse.IsEmptyTree does.
    /// </summary>
    public static bool IsEmptyTree(GoTemplateNode? node)
    {
        if (node is null)
        {
            return true;
        }

        switch (node.Type)
        {
            case GoTemplateNodeType.Comment:
                return true;
            case GoTemplateNodeType.List:
                foreach (GoTemplateNode child in node.Nodes)
                {
                    if (!IsEmptyTree(child))
                    {
                        return false;
                    }
                }

                return true;
            case GoTemplateNodeType.Text:
                return !HasNonSpace(node.Text);
            default:
                return false;
        }
    }

    /// <summary>
    /// Formats the location and context of a node for execution errors, as
    /// Tree.ErrorContext does.
    /// </summary>
    public static (byte[] Location, byte[] Context) ErrorContext(GoTemplateNode node)
    {
        int pos = node.Pos;
        GoTemplateTree tree = node.Tree;
        ReadOnlySpan<byte> text = tree.TextBytes.AsSpan(0, Math.Min(pos, tree.TextBytes.Length));
        int byteNum = text.LastIndexOf((byte)'\n');
        if (byteNum == -1)
        {
            byteNum = pos;
        }
        else
        {
            byteNum++;
            byteNum = pos - byteNum;
        }

        int lineNum = 1;
        foreach (byte b in text)
        {
            if (b == '\n')
            {
                lineNum++;
            }
        }

        var location = new GoByteBuilder();
        location.Append(tree.ParseName);
        location.Append((byte)':');
        location.AppendAscii(lineNum.ToString(System.Globalization.CultureInfo.InvariantCulture));
        location.Append((byte)':');
        location.AppendAscii(byteNum.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return (location.ToArray(), node.Describe());
    }

    private static bool IsAsciiSpaceOrUnicodeSpace(byte b)
    {
        return b is (byte)' ' or (byte)'\t' or (byte)'\n' or (byte)'\v' or (byte)'\f' or (byte)'\r';
    }

    private static bool HasNonSpace(byte[] text)
    {
        ReadOnlySpan<byte> span = text;
        int i = 0;
        while (i < span.Length)
        {
            int r = GoUtf8.DecodeRune(span[i..], out int width);
            if (!(r < GoUtf8.RuneSelf ? IsAsciiSpaceOrUnicodeSpace((byte)r) : GoUnicode.IsSpace(r)))
            {
                return true;
            }

            i += width;
        }

        return false;
    }

    private void StartParse(Func<string, bool> hasFunction, GoTemplateLexer lex, Dictionary<string, GoTemplateTree> treeSet)
    {
        Root = null;
        _lex = lex;
        _vars = ["$"];
        _hasFunction = hasFunction;
        _treeSet = treeSet;
        lex.BreakOK = !hasFunction("break");
        lex.ContinueOK = !hasFunction("continue");
    }

    private void StopParse()
    {
        _lex = null;
        _vars = [];
        _treeSet = [];
    }

    private GoTemplateItem Next()
    {
        if (_peekCount > 0)
        {
            _peekCount--;
        }
        else
        {
            _token[0] = _lex!.NextItem();
        }

        return _token[_peekCount];
    }

    private void Backup()
    {
        _peekCount++;
    }

    private void Backup2(GoTemplateItem t1)
    {
        _token[1] = t1;
        _peekCount = 2;
    }

    private void Backup3(GoTemplateItem t2, GoTemplateItem t1)
    {
        _token[1] = t1;
        _token[2] = t2;
        _peekCount = 3;
    }

    private GoTemplateItem Peek()
    {
        if (_peekCount > 0)
        {
            return _token[_peekCount - 1];
        }

        _peekCount = 1;
        _token[0] = _lex!.NextItem();
        return _token[0];
    }

    private GoTemplateItem NextNonSpace()
    {
        GoTemplateItem token;
        while (true)
        {
            token = Next();
            if (token.Type != GoTemplateItemType.Space)
            {
                break;
            }
        }

        return token;
    }

    private GoTemplateItem PeekNonSpace()
    {
        GoTemplateItem token = NextNonSpace();
        Backup();
        return token;
    }

    private GoTemplateException Errorf(ReadOnlySpan<byte> message)
    {
        Root = null;
        var builder = new GoByteBuilder();
        builder.AppendAscii("template: ");
        builder.Append(ParseName);
        builder.Append((byte)':');
        builder.AppendAscii(_token[0].Line.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.AppendAscii(": ");
        builder.Append(message);
        return new GoTemplateException(builder.ToArray());
    }

    private GoTemplateException Errorf(string message)
    {
        return Errorf(GitleaksText.GetBytes(message));
    }

    private GoTemplateItem Expect(GoTemplateItemType expected, string context)
    {
        GoTemplateItem token = NextNonSpace();
        if (token.Type != expected)
        {
            throw Unexpected(token, context);
        }

        return token;
    }

    private GoTemplateItem ExpectOneOf(GoTemplateItemType expected1, GoTemplateItemType expected2, string context)
    {
        GoTemplateItem token = NextNonSpace();
        if (token.Type != expected1 && token.Type != expected2)
        {
            throw Unexpected(token, context);
        }

        return token;
    }

    private GoTemplateException Unexpected(GoTemplateItem token, string context)
    {
        if (token.Type == GoTemplateItemType.Error)
        {
            var extra = new GoByteBuilder();
            if (_actionLine != 0 && _actionLine != token.Line)
            {
                extra.AppendAscii(" in action started at ");
                extra.Append(ParseName);
                extra.Append((byte)':');
                extra.AppendAscii(_actionLine.ToString(System.Globalization.CultureInfo.InvariantCulture));
                if (token.Value.AsSpan().EndsWith(" action"u8))
                {
                    byte[] text = extra.ToArray();
                    extra.Clear();
                    extra.Append(text.AsSpan(" in action".Length));
                }
            }

            var message = new GoByteBuilder();
            message.Append(token.Describe());
            message.Append(extra.AsSpan());
            return Errorf(message.AsSpan());
        }

        var builder = new GoByteBuilder();
        builder.AppendAscii("unexpected ");
        builder.Append(token.Describe());
        builder.AppendAscii(" in ");
        builder.AppendAscii(context);
        return Errorf(builder.AsSpan());
    }

    private void Add()
    {
        string key = GitleaksText.Decode(Name);
        if (!_treeSet.TryGetValue(key, out GoTemplateTree? tree) || IsEmptyTree(tree.Root))
        {
            _treeSet[key] = this;
            return;
        }

        if (!IsEmptyTree(Root))
        {
            throw Errorf(GoFmt.Sprintf("template: multiple definition of template %q"u8, GoValue.FromString(Name)));
        }
    }

    private GoTemplateNode NewNode(GoTemplateNodeType type, int pos)
    {
        return new GoTemplateNode(type, pos, this);
    }

    private void ParseTop()
    {
        Root = NewNode(GoTemplateNodeType.List, Peek().Pos);
        while (Peek().Type != GoTemplateItemType.Eof)
        {
            if (Peek().Type == GoTemplateItemType.LeftDelim)
            {
                GoTemplateItem delim = Next();
                if (NextNonSpace().Type == GoTemplateItemType.Define)
                {
                    var newTree = new GoTemplateTree("definition"u8.ToArray())
                    {
                        TextBytes = TextBytes,
                        ParseName = ParseName,
                    };
                    newTree.StartParse(_hasFunction, _lex!, _treeSet);
                    newTree.ParseDefinition();
                    continue;
                }

                Backup2(delim);
            }

            GoTemplateNode node = TextOrAction();
            if (node.Type is GoTemplateNodeType.End or GoTemplateNodeType.Else)
            {
                var builder = new GoByteBuilder();
                builder.AppendAscii("unexpected ");
                builder.Append(node.Describe());
                throw Errorf(builder.AsSpan());
            }

            Root!.Nodes.Add(node);
        }
    }

    private void ParseDefinition()
    {
        const string Context = "define clause";
        GoTemplateItem name = ExpectOneOf(GoTemplateItemType.String, GoTemplateItemType.RawString, Context);
        if (!GoStrconv.TryUnquote(name.Value, out byte[] unquoted))
        {
            throw Errorf("invalid syntax");
        }

        Name = unquoted;
        Expect(GoTemplateItemType.RightDelim, Context);
        (GoTemplateNode list, GoTemplateNode end) = ItemList();
        Root = list;
        if (end.Type != GoTemplateNodeType.End)
        {
            var builder = new GoByteBuilder();
            builder.AppendAscii("unexpected ");
            builder.Append(end.Describe());
            builder.AppendAscii(" in ");
            builder.AppendAscii(Context);
            throw Errorf(builder.AsSpan());
        }

        Add();
        StopParse();
    }

    private (GoTemplateNode List, GoTemplateNode Next) ItemList()
    {
        GoTemplateNode list = NewNode(GoTemplateNodeType.List, PeekNonSpace().Pos);
        while (PeekNonSpace().Type != GoTemplateItemType.Eof)
        {
            GoTemplateNode node = TextOrAction();
            if (node.Type is GoTemplateNodeType.End or GoTemplateNodeType.Else)
            {
                return (list, node);
            }

            list.Nodes.Add(node);
        }

        throw Errorf("unexpected EOF");
    }

    private GoTemplateNode TextOrAction()
    {
        GoTemplateItem token = NextNonSpace();
        switch (token.Type)
        {
            case GoTemplateItemType.Text:
                GoTemplateNode text = NewNode(GoTemplateNodeType.Text, token.Pos);
                text.Text = token.Value;
                return text;
            case GoTemplateItemType.LeftDelim:
                _actionLine = token.Line;
                try
                {
                    return Action();
                }
                finally
                {
                    _actionLine = 0;
                }

            case GoTemplateItemType.Comment:
                GoTemplateNode comment = NewNode(GoTemplateNodeType.Comment, token.Pos);
                comment.Text = token.Value;
                return comment;
            default:
                throw Unexpected(token, "input");
        }
    }

    private GoTemplateNode Action()
    {
        GoTemplateItem token = NextNonSpace();
        switch (token.Type)
        {
            case GoTemplateItemType.Block:
                return BlockControl();
            case GoTemplateItemType.Break:
                return BreakControl(token.Pos, token.Line, GoTemplateNodeType.Break, "{{break}}");
            case GoTemplateItemType.Continue:
                return BreakControl(token.Pos, token.Line, GoTemplateNodeType.Continue, "{{continue}}");
            case GoTemplateItemType.Else:
                return ElseControl();
            case GoTemplateItemType.End:
                return EndControl();
            case GoTemplateItemType.If:
                return BranchControl(GoTemplateNodeType.If, "if");
            case GoTemplateItemType.Range:
                return BranchControl(GoTemplateNodeType.Range, "range");
            case GoTemplateItemType.Template:
                return TemplateControl();
            case GoTemplateItemType.With:
                return BranchControl(GoTemplateNodeType.With, "with");
        }

        Backup();
        GoTemplateItem peek = Peek();
        GoTemplateNode action = NewNode(GoTemplateNodeType.Action, peek.Pos);
        action.Line = peek.Line;
        action.Pipe = Pipeline("command", GoTemplateItemType.RightDelim);
        return action;
    }

    private GoTemplateNode BreakControl(int pos, int line, GoTemplateNodeType type, string context)
    {
        GoTemplateItem token = NextNonSpace();
        if (token.Type != GoTemplateItemType.RightDelim)
        {
            throw Unexpected(token, context);
        }

        if (_rangeDepth == 0)
        {
            throw Errorf(context + " outside {{range}}");
        }

        GoTemplateNode node = NewNode(type, pos);
        node.Line = line;
        return node;
    }

    private GoTemplateNode Pipeline(string context, GoTemplateItemType end)
    {
        GoTemplateItem token = PeekNonSpace();
        GoTemplateNode pipe = NewNode(GoTemplateNodeType.Pipe, token.Pos);
        pipe.Line = token.Line;
        while (true)
        {
            GoTemplateItem v = PeekNonSpace();
            if (v.Type != GoTemplateItemType.Variable)
            {
                break;
            }

            Next();
            GoTemplateItem tokenAfterVariable = Peek();
            GoTemplateItem next = PeekNonSpace();
            if (next.Type is GoTemplateItemType.Assign or GoTemplateItemType.Declare)
            {
                pipe.IsAssign = next.Type == GoTemplateItemType.Assign;
                NextNonSpace();
                pipe.Decl.Add(NewVariable(v.Pos, v.Value));
                _vars.Add(GitleaksText.Decode(v.Value));
                break;
            }

            if (next.Type == GoTemplateItemType.Char && next.Value.AsSpan().SequenceEqual(","u8))
            {
                NextNonSpace();
                pipe.Decl.Add(NewVariable(v.Pos, v.Value));
                _vars.Add(GitleaksText.Decode(v.Value));
                if (string.Equals(context, "range", StringComparison.Ordinal) && pipe.Decl.Count < 2)
                {
                    GoTemplateItemType peekType = PeekNonSpace().Type;
                    if (peekType is GoTemplateItemType.Variable or GoTemplateItemType.RightDelim or GoTemplateItemType.RightParen)
                    {
                        continue;
                    }

                    throw Errorf("range can only initialize variables");
                }

                throw Errorf("too many declarations in " + context);
            }

            if (tokenAfterVariable.Type == GoTemplateItemType.Space)
            {
                Backup3(v, tokenAfterVariable);
            }
            else
            {
                Backup2(v);
            }

            break;
        }

        while (true)
        {
            GoTemplateItem item = NextNonSpace();
            if (item.Type == end)
            {
                CheckPipeline(pipe, context);
                return pipe;
            }

            switch (item.Type)
            {
                case GoTemplateItemType.Bool:
                case GoTemplateItemType.CharConstant:
                case GoTemplateItemType.Complex:
                case GoTemplateItemType.Dot:
                case GoTemplateItemType.Field:
                case GoTemplateItemType.Identifier:
                case GoTemplateItemType.Number:
                case GoTemplateItemType.Nil:
                case GoTemplateItemType.RawString:
                case GoTemplateItemType.String:
                case GoTemplateItemType.Variable:
                case GoTemplateItemType.LeftParen:
                    Backup();
                    pipe.Cmds.Add(Command());
                    break;
                default:
                    throw Unexpected(item, context);
            }
        }
    }

    private void CheckPipeline(GoTemplateNode pipe, string context)
    {
        if (pipe.Cmds.Count == 0)
        {
            throw Errorf("missing value for " + context);
        }

        for (int i = 1; i < pipe.Cmds.Count; i++)
        {
            GoTemplateNodeType type = pipe.Cmds[i].Args[0].Type;
            if (type is GoTemplateNodeType.Bool or GoTemplateNodeType.Dot or GoTemplateNodeType.Nil or GoTemplateNodeType.Number or GoTemplateNodeType.String)
            {
                throw Errorf("non executable command in pipeline stage " + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }
    }

    private GoTemplateNode BranchControl(GoTemplateNodeType type, string context)
    {
        int mark = _vars.Count;
        try
        {
            GoTemplateNode pipe = Pipeline(context, GoTemplateItemType.RightDelim);
            if (type == GoTemplateNodeType.Range)
            {
                _rangeDepth++;
            }

            (GoTemplateNode list, GoTemplateNode next) = ItemList();
            if (type == GoTemplateNodeType.Range)
            {
                _rangeDepth--;
            }

            GoTemplateNode? elseList = null;
            if (next.Type == GoTemplateNodeType.Else)
            {
                if (type == GoTemplateNodeType.If && Peek().Type == GoTemplateItemType.If)
                {
                    Next();
                    elseList = NewNode(GoTemplateNodeType.List, next.Pos);
                    elseList.Nodes.Add(BranchControl(GoTemplateNodeType.If, "if"));
                }
                else if (type == GoTemplateNodeType.With && Peek().Type == GoTemplateItemType.With)
                {
                    Next();
                    elseList = NewNode(GoTemplateNodeType.List, next.Pos);
                    elseList.Nodes.Add(BranchControl(GoTemplateNodeType.With, "with"));
                }
                else
                {
                    (elseList, next) = ItemList();
                    if (next.Type != GoTemplateNodeType.End)
                    {
                        var builder = new GoByteBuilder();
                        builder.AppendAscii("expected end; found ");
                        builder.Append(next.Describe());
                        throw Errorf(builder.AsSpan());
                    }
                }
            }

            GoTemplateNode node = NewNode(type, pipe.Pos);
            node.Line = pipe.Line;
            node.Pipe = pipe;
            node.List = list;
            node.ElseList = elseList;
            return node;
        }
        finally
        {
            if (_vars.Count > mark)
            {
                _vars.RemoveRange(mark, _vars.Count - mark);
            }
        }
    }

    private GoTemplateNode EndControl()
    {
        return NewNode(GoTemplateNodeType.End, Expect(GoTemplateItemType.RightDelim, "end").Pos);
    }

    private GoTemplateNode ElseControl()
    {
        GoTemplateItem peek = PeekNonSpace();
        if (peek.Type is GoTemplateItemType.If or GoTemplateItemType.With)
        {
            GoTemplateNode chained = NewNode(GoTemplateNodeType.Else, peek.Pos);
            chained.Line = peek.Line;
            return chained;
        }

        GoTemplateItem token = Expect(GoTemplateItemType.RightDelim, "else");
        GoTemplateNode node = NewNode(GoTemplateNodeType.Else, token.Pos);
        node.Line = token.Line;
        return node;
    }

    private GoTemplateNode BlockControl()
    {
        const string Context = "block clause";
        GoTemplateItem token = NextNonSpace();
        byte[] name = ParseTemplateName(token, Context);
        GoTemplateNode pipe = Pipeline(Context, GoTemplateItemType.RightDelim);
        var block = new GoTemplateTree(name)
        {
            TextBytes = TextBytes,
            ParseName = ParseName,
        };
        block.StartParse(_hasFunction, _lex!, _treeSet);
        (GoTemplateNode list, GoTemplateNode end) = block.ItemList();
        block.Root = list;
        if (end.Type != GoTemplateNodeType.End)
        {
            var builder = new GoByteBuilder();
            builder.AppendAscii("unexpected ");
            builder.Append(end.Describe());
            builder.AppendAscii(" in ");
            builder.AppendAscii(Context);
            throw Errorf(builder.AsSpan());
        }

        block.Add();
        block.StopParse();
        GoTemplateNode node = NewNode(GoTemplateNodeType.Template, token.Pos);
        node.Line = token.Line;
        node.Name = name;
        node.Pipe = pipe;
        return node;
    }

    private GoTemplateNode TemplateControl()
    {
        const string Context = "template clause";
        GoTemplateItem token = NextNonSpace();
        byte[] name = ParseTemplateName(token, Context);
        GoTemplateNode? pipe = null;
        if (NextNonSpace().Type != GoTemplateItemType.RightDelim)
        {
            Backup();
            pipe = Pipeline(Context, GoTemplateItemType.RightDelim);
        }

        GoTemplateNode node = NewNode(GoTemplateNodeType.Template, token.Pos);
        node.Line = token.Line;
        node.Name = name;
        node.Pipe = pipe;
        return node;
    }

    private byte[] ParseTemplateName(GoTemplateItem token, string context)
    {
        if (token.Type is GoTemplateItemType.String or GoTemplateItemType.RawString)
        {
            if (!GoStrconv.TryUnquote(token.Value, out byte[] name))
            {
                throw Errorf("invalid syntax");
            }

            return name;
        }

        throw Unexpected(token, context);
    }

    private GoTemplateNode Command()
    {
        GoTemplateNode command = NewNode(GoTemplateNodeType.Command, PeekNonSpace().Pos);
        while (true)
        {
            PeekNonSpace();
            GoTemplateNode? operand = Operand();
            if (operand is not null)
            {
                command.Args.Add(operand);
            }

            GoTemplateItem token = Next();
            if (token.Type == GoTemplateItemType.Space)
            {
                continue;
            }

            if (token.Type is GoTemplateItemType.RightDelim or GoTemplateItemType.RightParen)
            {
                Backup();
            }
            else if (token.Type != GoTemplateItemType.Pipe)
            {
                throw Unexpected(token, "operand");
            }

            break;
        }

        if (command.Args.Count == 0)
        {
            throw Errorf("empty command");
        }

        return command;
    }

    private GoTemplateNode? Operand()
    {
        GoTemplateNode? node = Term();
        if (node is null)
        {
            return null;
        }

        if (Peek().Type == GoTemplateItemType.Field)
        {
            GoTemplateNode chain = NewNode(GoTemplateNodeType.Chain, Peek().Pos);
            chain.ChainBase = node;
            while (Peek().Type == GoTemplateItemType.Field)
            {
                byte[] field = Next().Value;
                chain.ChainFields.Add(GitleaksText.Decode(field.AsSpan(1)));
            }

            switch (node.Type)
            {
                case GoTemplateNodeType.Field:
                    return NewField(chain.Pos, chain.Describe());
                case GoTemplateNodeType.Variable:
                    return NewVariable(chain.Pos, chain.Describe());
                case GoTemplateNodeType.Bool:
                case GoTemplateNodeType.String:
                case GoTemplateNodeType.Number:
                case GoTemplateNodeType.Nil:
                case GoTemplateNodeType.Dot:
                    throw Errorf(GoFmt.Sprintf("unexpected . after term %q"u8, GoValue.FromString(node.Describe())));
                default:
                    return chain;
            }
        }

        return node;
    }

    private GoTemplateNode? Term()
    {
        GoTemplateItem token = NextNonSpace();
        switch (token.Type)
        {
            case GoTemplateItemType.Identifier:
                string name = GitleaksText.Decode(token.Value);
                if (!_hasFunction(name))
                {
                    throw Errorf(GoFmt.Sprintf("function %q not defined"u8, GoValue.FromString(token.Value)));
                }

                GoTemplateNode identifier = NewNode(GoTemplateNodeType.Identifier, token.Pos);
                identifier.Ident = [name];
                return identifier;
            case GoTemplateItemType.Dot:
                return NewNode(GoTemplateNodeType.Dot, token.Pos);
            case GoTemplateItemType.Nil:
                return NewNode(GoTemplateNodeType.Nil, token.Pos);
            case GoTemplateItemType.Variable:
                return UseVar(token.Pos, token.Value);
            case GoTemplateItemType.Field:
                return NewField(token.Pos, token.Value);
            case GoTemplateItemType.Bool:
                GoTemplateNode boolean = NewNode(GoTemplateNodeType.Bool, token.Pos);
                boolean.BoolValue = token.Value.AsSpan().SequenceEqual("true"u8);
                return boolean;
            case GoTemplateItemType.CharConstant:
            case GoTemplateItemType.Complex:
            case GoTemplateItemType.Number:
                return NewNumber(token.Pos, token.Value, token.Type);
            case GoTemplateItemType.LeftParen:
                return Pipeline("parenthesized pipeline", GoTemplateItemType.RightParen);
            case GoTemplateItemType.String:
            case GoTemplateItemType.RawString:
                if (!GoStrconv.TryUnquote(token.Value, out byte[] text))
                {
                    throw Errorf("invalid syntax");
                }

                GoTemplateNode node = NewNode(GoTemplateNodeType.String, token.Pos);
                node.Quoted = token.Value;
                node.Text = text;
                return node;
        }

        Backup();
        return null;
    }

    private GoTemplateNode UseVar(int pos, byte[] name)
    {
        GoTemplateNode variable = NewVariable(pos, name);
        foreach (string varName in _vars)
        {
            if (string.Equals(varName, variable.Ident[0], StringComparison.Ordinal))
            {
                return variable;
            }
        }

        throw Errorf(GoFmt.Sprintf("undefined variable %q"u8, GoValue.FromString(variable.Ident[0])));
    }

    private GoTemplateNode NewVariable(int pos, byte[] ident)
    {
        GoTemplateNode node = NewNode(GoTemplateNodeType.Variable, pos);
        node.Ident = GitleaksText.Decode(ident).Split('.');
        return node;
    }

    private GoTemplateNode NewField(int pos, byte[] ident)
    {
        GoTemplateNode node = NewNode(GoTemplateNodeType.Field, pos);
        node.Ident = GitleaksText.Decode(ident.AsSpan(1)).Split('.');
        return node;
    }

    private GoTemplateNode NewNumber(int pos, byte[] text, GoTemplateItemType type)
    {
        GoTemplateNode node = NewNode(GoTemplateNodeType.Number, pos);
        node.Quoted = text;
        if (type == GoTemplateItemType.CharConstant)
        {
            if (!GoStrconv.TryUnquoteChar(text.AsSpan(1), text[0], out int rune, out _, out int consumed))
            {
                throw Errorf("invalid syntax");
            }

            if (!text.AsSpan(1 + consumed).SequenceEqual("'"u8))
            {
                var builder = new GoByteBuilder();
                builder.AppendAscii("malformed character constant: ");
                builder.Append(text);
                throw Errorf(builder.AsSpan());
            }

            node.Int64 = rune;
            node.IsInt = true;
            node.Uint64 = (ulong)rune;
            node.IsUint = true;
            node.Float64 = rune;
            node.IsFloat = true;
            return node;
        }

        if (type == GoTemplateItemType.Complex)
        {
            if (!GoTemplateComplexScanner.TryScan(text, out System.Numerics.Complex complex, out byte[] error))
            {
                throw Errorf(error);
            }

            node.IsComplex = true;
            node.Complex128 = complex;
            SimplifyComplex(node);
            return node;
        }

        if (text.Length > 0 && text[^1] == 'i')
        {
            if (GoStrconv.TryParseFloat(text.AsSpan(0, text.Length - 1), 64, out double imaginary, out _))
            {
                node.IsComplex = true;
                node.Complex128 = new System.Numerics.Complex(0, imaginary);
                SimplifyComplex(node);
                return node;
            }
        }

        bool uintOk = GoStrconv.TryParseUint(text, 0, 64, out ulong u, out _);
        if (uintOk)
        {
            node.IsUint = true;
            node.Uint64 = u;
        }

        if (GoStrconv.TryParseInt(text, 0, 64, out long i, out _))
        {
            node.IsInt = true;
            node.Int64 = i;
            if (i == 0)
            {
                node.IsUint = true;
                node.Uint64 = u;
            }
        }

        if (node.IsInt)
        {
            node.IsFloat = true;
            node.Float64 = node.Int64;
        }
        else if (node.IsUint)
        {
            node.IsFloat = true;
            node.Float64 = node.Uint64;
        }
        else if (GoStrconv.TryParseFloat(text, 64, out double f, out _))
        {
            if (text.AsSpan().IndexOfAny(".eEpP"u8) < 0)
            {
                throw Errorf(GoFmt.Sprintf("integer overflow: %q"u8, GoValue.FromString(text)));
            }

            node.IsFloat = true;
            node.Float64 = f;
            if (!node.IsInt && IsExactInt64(f))
            {
                node.IsInt = true;
                node.Int64 = (long)f;
            }

            if (!node.IsUint && IsExactUint64(f))
            {
                node.IsUint = true;
                node.Uint64 = (ulong)f;
            }
        }

        if (!node.IsInt && !node.IsUint && !node.IsFloat)
        {
            throw Errorf(GoFmt.Sprintf("illegal number syntax: %q"u8, GoValue.FromString(text)));
        }

        return node;
    }

    private static bool IsExactInt64(double f)
    {
        return f >= -9.2233720368547758E18 && f < 9.2233720368547758E18 && Math.Truncate(f) == f;
    }

    private static bool IsExactUint64(double f)
    {
        return f >= 0 && f < 1.8446744073709552E19 && Math.Truncate(f) == f;
    }

    private static void SimplifyComplex(GoTemplateNode node)
    {
        node.IsFloat = node.Complex128.Imaginary == 0;
        if (node.IsFloat)
        {
            node.Float64 = node.Complex128.Real;
            node.IsInt = IsExactInt64(node.Float64);
            if (node.IsInt)
            {
                node.Int64 = (long)node.Float64;
            }

            node.IsUint = IsExactUint64(node.Float64);
            if (node.IsUint)
            {
                node.Uint64 = (ulong)node.Float64;
            }
        }
    }
}

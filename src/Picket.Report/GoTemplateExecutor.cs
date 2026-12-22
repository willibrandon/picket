using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports Go 1.24's text/template execution state.
/// </summary>
internal sealed class GoTemplateExecutor
{
    private const int MaxExecDepth = 100000;

    private readonly GoTemplate _template;
    private readonly GoByteBuilder _output;
    private string _name = string.Empty;
    private GoTemplateNode? _node;
    private List<GoTemplateVariable> _vars = [];
    private int _depth;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoTemplateExecutor"/> class.
    /// </summary>
    public GoTemplateExecutor(GoTemplate template, GoByteBuilder output)
    {
        _template = template;
        _output = output;
    }

    /// <summary>
    /// Executes the named template with data as dot.
    /// </summary>
    public void Run(string name, GoValue data)
    {
        _name = name;
        _vars = [new GoTemplateVariable("$", data)];
        if (!_template.Templates.TryGetValue(name, out GoTemplateTree? tree) || tree.Root is null)
        {
            throw Errorf(GoFmt.Sprintf("%q is an incomplete or empty template"u8, GoValue.FromString(name)));
        }

        Walk(data, tree.Root);
    }

    private static bool CanBeNil(GoType type)
    {
        return type.Kind switch
        {
            GoKind.Chan or GoKind.Func or GoKind.Interface or GoKind.Map or GoKind.Pointer or GoKind.Slice => true,
            GoKind.Struct => ReferenceEquals(type, GoType.ReflectValue),
            _ => false,
        };
    }

    /// <summary>
    /// Mirrors text/template's isTrue.
    /// </summary>
    public static (bool Truth, bool Ok) IsTrue(GoValue value)
    {
        if (!value.IsValid)
        {
            return (false, true);
        }

        switch (value.Kind)
        {
            case GoKind.Array:
            case GoKind.Map:
            case GoKind.Slice:
            case GoKind.String:
                return (value.Len() > 0, true);
            case GoKind.Bool:
                return (value.Bool, true);
            case GoKind.Complex64:
            case GoKind.Complex128:
                return (value.Complex != System.Numerics.Complex.Zero, true);
            case GoKind.Chan:
            case GoKind.Func:
            case GoKind.Pointer:
            case GoKind.Interface:
                return (!value.IsNil, true);
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                return (value.Int != 0, true);
            case GoKind.Float32:
            case GoKind.Float64:
                return (value.Float != 0, true);
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                return (value.Uint != 0, true);
            case GoKind.Struct:
                return (true, true);
            default:
                return (false, false);
        }
    }

    /// <summary>
    /// Mirrors text/template's indirect.
    /// </summary>
    public static (GoValue Value, bool IsNil) Indirect(GoValue value)
    {
        for (; value.Kind is GoKind.Pointer or GoKind.Interface; value = value.Elem())
        {
            if (value.IsNil)
            {
                return (value, true);
            }
        }

        return (value, false);
    }

    /// <summary>
    /// Mirrors text/template's indirectInterface.
    /// </summary>
    public static GoValue IndirectInterface(GoValue value)
    {
        if (value.Kind != GoKind.Interface)
        {
            return value;
        }

        if (value.IsNil)
        {
            return GoValue.Invalid;
        }

        return value.Elem();
    }

    private GoTemplateException Errorf(ReadOnlySpan<byte> message)
    {
        var builder = new GoByteBuilder();
        builder.AppendAscii("template: ");
        if (_node is null)
        {
            builder.AppendText(_name);
            builder.AppendAscii(": ");
        }
        else
        {
            (byte[] location, byte[] context) = GoTemplateTree.ErrorContext(_node);
            builder.Append(location);
            builder.AppendAscii(": executing ");
            builder.Append(GoStrconv.Quote(GitleaksText.GetBytes(_name)));
            builder.AppendAscii(" at <");
            builder.Append(context);
            builder.AppendAscii(">: ");
        }

        builder.Append(message);
        return new GoTemplateException(builder.ToArray());
    }

    private GoTemplateException Errorf(string message)
    {
        return Errorf(GitleaksText.GetBytes(message));
    }

    private void At(GoTemplateNode node)
    {
        _node = node;
    }

    private int Mark()
    {
        return _vars.Count;
    }

    private void Pop(int mark)
    {
        if (_vars.Count > mark)
        {
            _vars.RemoveRange(mark, _vars.Count - mark);
        }
    }

    private void Push(string name, GoValue value)
    {
        _vars.Add(new GoTemplateVariable(name, value));
    }

    private void SetVar(string name, GoValue value)
    {
        for (int i = _vars.Count - 1; i >= 0; i--)
        {
            if (string.Equals(_vars[i].Name, name, StringComparison.Ordinal))
            {
                GoTemplateVariable variable = _vars[i];
                variable.Value = value;
                _vars[i] = variable;
                return;
            }
        }

        throw Errorf("undefined variable: " + name);
    }

    private void SetTopVar(int n, GoValue value)
    {
        GoTemplateVariable variable = _vars[^n];
        variable.Value = value;
        _vars[^n] = variable;
    }

    private GoValue VarValue(string name)
    {
        for (int i = _vars.Count - 1; i >= 0; i--)
        {
            if (string.Equals(_vars[i].Name, name, StringComparison.Ordinal))
            {
                return _vars[i].Value;
            }
        }

        throw Errorf("undefined variable: " + name);
    }

    private GoTemplateWalkResult Walk(GoValue dot, GoTemplateNode node)
    {
        // A template that calls itself inside nested actions can outgrow the goroutine stack before it reaches
        // MaxExecDepth; Go then dies with its fatal stack overflow.
        GoStackGuard.Enter();
        At(node);
        switch (node.Type)
        {
            case GoTemplateNodeType.Action:
                GoValue value = EvalPipeline(dot, node.Pipe);
                if (node.Pipe!.Decl.Count == 0)
                {
                    PrintValue(node, value);
                }

                return GoTemplateWalkResult.None;
            case GoTemplateNodeType.Break:
                return GoTemplateWalkResult.Break;
            case GoTemplateNodeType.Comment:
                return GoTemplateWalkResult.None;
            case GoTemplateNodeType.Continue:
                return GoTemplateWalkResult.Continue;
            case GoTemplateNodeType.If:
            case GoTemplateNodeType.With:
                return WalkIfOrWith(node.Type, dot, node.Pipe!, node.List!, node.ElseList);
            case GoTemplateNodeType.List:
                foreach (GoTemplateNode child in node.Nodes)
                {
                    GoTemplateWalkResult result = Walk(dot, child);
                    if (result != GoTemplateWalkResult.None)
                    {
                        return result;
                    }
                }

                return GoTemplateWalkResult.None;
            case GoTemplateNodeType.Range:
                WalkRange(dot, node);
                return GoTemplateWalkResult.None;
            case GoTemplateNodeType.Template:
                return WalkTemplate(dot, node);
            case GoTemplateNodeType.Text:
                _output.Append(node.Text);
                return GoTemplateWalkResult.None;
            default:
                var builder = new GoByteBuilder();
                builder.AppendAscii("unknown node: ");
                builder.Append(node.Describe());
                throw Errorf(builder.AsSpan());
        }
    }

    private GoTemplateWalkResult WalkIfOrWith(GoTemplateNodeType type, GoValue dot, GoTemplateNode pipe, GoTemplateNode list, GoTemplateNode? elseList)
    {
        int mark = Mark();
        try
        {
            GoValue value = EvalPipeline(dot, pipe);
            (bool truth, bool ok) = IsTrue(IndirectInterface(value));
            if (!ok)
            {
                throw Errorf(Concat("if/with can't use "u8, GoFmt.Sprintf("%v"u8, ReflectValueArg(value))));
            }

            if (truth)
            {
                return Walk(type == GoTemplateNodeType.With ? value : dot, list);
            }

            if (elseList is not null)
            {
                return Walk(dot, elseList);
            }

            return GoTemplateWalkResult.None;
        }
        finally
        {
            Pop(mark);
        }
    }

    private static byte[] Concat(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second)
    {
        var builder = new GoByteBuilder(first.Length + second.Length);
        builder.Append(first);
        builder.Append(second);
        return builder.ToArray();
    }

    /// <summary>
    /// Converts a reflect.Value used as a fmt argument into the value fmt
    /// prints: fmt formats a reflect.Value as the value it holds.
    /// </summary>
    private static GoValue ReflectValueArg(GoValue value)
    {
        return value;
    }

    private void WalkRange(GoValue dot, GoTemplateNode range)
    {
        At(range);
        int outerMark = Mark();
        try
        {
            (GoValue value, _) = Indirect(EvalPipeline(dot, range.Pipe));
            int mark = Mark();
            GoTemplateNode pipe = range.Pipe!;
            bool ran = false;
            bool stop = false;

            void OneIteration(GoValue index, GoValue element)
            {
                if (pipe.Decl.Count > 0)
                {
                    if (pipe.IsAssign)
                    {
                        if (pipe.Decl.Count > 1)
                        {
                            SetVar(pipe.Decl[0].Ident[0], index);
                        }
                        else
                        {
                            SetVar(pipe.Decl[0].Ident[0], element);
                        }
                    }
                    else
                    {
                        SetTopVar(1, element);
                    }
                }

                if (pipe.Decl.Count > 1)
                {
                    if (pipe.IsAssign)
                    {
                        SetVar(pipe.Decl[1].Ident[0], element);
                    }
                    else
                    {
                        SetTopVar(2, index);
                    }
                }

                try
                {
                    GoTemplateWalkResult result = Walk(element, range.List!);
                    if (result == GoTemplateWalkResult.Break)
                    {
                        stop = true;
                    }
                }
                finally
                {
                    Pop(mark);
                }
            }

            switch (value.Kind)
            {
                case GoKind.Int:
                case GoKind.Int8:
                case GoKind.Int16:
                case GoKind.Int32:
                case GoKind.Int64:
                case GoKind.Uint:
                case GoKind.Uint8:
                case GoKind.Uint16:
                case GoKind.Uint32:
                case GoKind.Uint64:
                case GoKind.Uintptr:
                    if (pipe.Decl.Count > 1)
                    {
                        throw Errorf(Concat(GoFmt.Sprintf("can't use %v to iterate over more than one variable"u8, value), []));
                    }

                    bool signed = value.Kind is GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64;
                    if (signed)
                    {
                        for (long i = 0; i < value.Int && !stop; i++)
                        {
                            ran = true;
                            OneIteration(GoValue.Invalid, GoValue.FromInt(value.Type!, i));
                        }
                    }
                    else
                    {
                        for (ulong i = 0; i < value.Uint && !stop; i++)
                        {
                            ran = true;
                            OneIteration(GoValue.Invalid, GoValue.FromUint(value.Type!, i));
                        }
                    }

                    if (ran)
                    {
                        return;
                    }

                    break;
                case GoKind.Array:
                case GoKind.Slice:
                    if (value.Len() == 0)
                    {
                        break;
                    }

                    for (int i = 0; i < value.Len() && !stop; i++)
                    {
                        OneIteration(GoValue.FromInt(i), value.Index(i));
                    }

                    return;
                case GoKind.Map:
                    if (value.Len() == 0)
                    {
                        break;
                    }

                    foreach (KeyValuePair<GoValue, GoValue> entry in GoFmtSort.Sort(value))
                    {
                        if (stop)
                        {
                            break;
                        }

                        OneIteration(entry.Key, entry.Value);
                    }

                    return;
                case GoKind.Chan:
                    if (value.IsNil)
                    {
                        break;
                    }

                    break;
                case GoKind.Invalid:
                    break;
                default:
                    throw Errorf(GoFmt.Sprintf("range can't iterate over %v"u8, value));
            }

            if (range.ElseList is not null)
            {
                Walk(dot, range.ElseList);
            }
        }
        finally
        {
            Pop(outerMark);
        }
    }

    private GoTemplateWalkResult WalkTemplate(GoValue dot, GoTemplateNode node)
    {
        At(node);
        string name = GitleaksText.Decode(node.Name);
        if (!_template.Templates.TryGetValue(name, out GoTemplateTree? tree))
        {
            throw Errorf(GoFmt.Sprintf("template %q not defined"u8, GoValue.FromString(node.Name)));
        }

        if (_depth == MaxExecDepth)
        {
            throw Errorf("exceeded maximum template depth (100000)");
        }

        dot = EvalPipeline(dot, node.Pipe);
        string savedName = _name;
        GoTemplateNode? savedNode = _node;
        List<GoTemplateVariable> savedVars = _vars;
        _depth++;
        _name = name;
        _vars = [new GoTemplateVariable("$", dot)];
        try
        {
            if (tree.Root is not null)
            {
                Walk(dot, tree.Root);
            }
        }
        finally
        {
            _depth--;
            _name = savedName;
            _node = savedNode;
            _vars = savedVars;
        }

        return GoTemplateWalkResult.None;
    }

    private GoValue EvalPipeline(GoValue dot, GoTemplateNode? pipe)
    {
        GoStackGuard.Enter();
        if (pipe is null)
        {
            return GoValue.Invalid;
        }

        At(pipe);
        GoValue value = GoValue.Missing;
        foreach (GoTemplateNode command in pipe.Cmds)
        {
            value = EvalCommand(dot, command, value);
            if (value.Kind == GoKind.Interface && value.Type!.NumMethod() == 0)
            {
                value = value.Elem();
            }
        }

        foreach (GoTemplateNode variable in pipe.Decl)
        {
            if (pipe.IsAssign)
            {
                SetVar(variable.Ident[0], value);
            }
            else
            {
                Push(variable.Ident[0], value);
            }
        }

        return value;
    }

    private void NotAFunction(List<GoTemplateNode> args, GoValue final)
    {
        if (args.Count > 1 || !final.IsMissing)
        {
            var builder = new GoByteBuilder();
            builder.AppendAscii("can't give argument to non-function ");
            builder.Append(args[0].Describe());
            throw Errorf(builder.AsSpan());
        }
    }

    private GoValue EvalCommand(GoValue dot, GoTemplateNode command, GoValue final)
    {
        GoTemplateNode firstWord = command.Args[0];
        switch (firstWord.Type)
        {
            case GoTemplateNodeType.Field:
                return EvalFieldNode(dot, firstWord, command.Args, final);
            case GoTemplateNodeType.Chain:
                return EvalChainNode(dot, firstWord, command.Args, final);
            case GoTemplateNodeType.Identifier:
                return EvalFunction(dot, firstWord, command, command.Args, final);
            case GoTemplateNodeType.Pipe:
                NotAFunction(command.Args, final);
                return EvalPipeline(dot, firstWord);
            case GoTemplateNodeType.Variable:
                return EvalVariableNode(dot, firstWord, command.Args, final);
        }

        At(firstWord);
        NotAFunction(command.Args, final);
        switch (firstWord.Type)
        {
            case GoTemplateNodeType.Bool:
                return GoValue.FromBool(firstWord.BoolValue);
            case GoTemplateNodeType.Dot:
                return dot;
            case GoTemplateNodeType.Nil:
                throw Errorf("nil is not a command");
            case GoTemplateNodeType.Number:
                return IdealConstant(firstWord);
            case GoTemplateNodeType.String:
                return GoValue.FromString(firstWord.Text);
        }

        throw Errorf(GoFmt.Sprintf("can't evaluate command %q"u8, GoValue.FromString(firstWord.Describe())));
    }

    private GoValue IdealConstant(GoTemplateNode constant)
    {
        At(constant);
        byte[] text = constant.Quoted;
        if (constant.IsComplex)
        {
            return GoValue.FromComplex(GoType.Complex128, constant.Complex128);
        }

        if (constant.IsFloat && !IsHexInt(text) && !IsRuneInt(text) && text.AsSpan().IndexOfAny(".eEpP"u8) >= 0)
        {
            return GoValue.FromFloat64(constant.Float64);
        }

        if (constant.IsInt)
        {
            return GoValue.FromInt(constant.Int64);
        }

        if (constant.IsUint)
        {
            throw Errorf(Concat(text, " overflows int"u8));
        }

        return GoValue.Invalid;
    }

    private static bool IsRuneInt(byte[] s)
    {
        return s.Length > 0 && s[0] == '\'';
    }

    private static bool IsHexInt(byte[] s)
    {
        return s.Length > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') && s.AsSpan().IndexOfAny("pP"u8) < 0;
    }

    private GoValue EvalFieldNode(GoValue dot, GoTemplateNode field, List<GoTemplateNode>? args, GoValue final)
    {
        At(field);
        return EvalFieldChain(dot, dot, field, field.Ident, args, final);
    }

    private GoValue EvalChainNode(GoValue dot, GoTemplateNode chain, List<GoTemplateNode>? args, GoValue final)
    {
        At(chain);
        if (chain.ChainFields.Count == 0)
        {
            throw Errorf("internal error: no fields in evalChainNode");
        }

        if (chain.ChainBase!.Type == GoTemplateNodeType.Nil)
        {
            var builder = new GoByteBuilder();
            builder.AppendAscii("indirection through explicit nil in ");
            builder.Append(chain.Describe());
            throw Errorf(builder.AsSpan());
        }

        GoValue pipe = EvalArg(dot, null, chain.ChainBase);
        return EvalFieldChain(dot, pipe, chain, [.. chain.ChainFields], args, final);
    }

    private GoValue EvalVariableNode(GoValue dot, GoTemplateNode variable, List<GoTemplateNode>? args, GoValue final)
    {
        At(variable);
        GoValue value = VarValue(variable.Ident[0]);
        if (variable.Ident.Length == 1)
        {
            NotAFunction(args ?? [variable], final);
            return value;
        }

        return EvalFieldChain(dot, value, variable, variable.Ident[1..], args, final);
    }

    private GoValue EvalFieldChain(GoValue dot, GoValue receiver, GoTemplateNode node, string[] ident, List<GoTemplateNode>? args, GoValue final)
    {
        int n = ident.Length;
        for (int i = 0; i < n - 1; i++)
        {
            receiver = EvalField(dot, ident[i], node, null, GoValue.Missing, receiver);
        }

        return EvalField(dot, ident[n - 1], node, args, final, receiver);
    }

    private GoValue EvalFunction(GoValue dot, GoTemplateNode node, GoTemplateNode command, List<GoTemplateNode>? args, GoValue final)
    {
        At(node);
        string name = node.Ident[0];
        if (!_template.TryFindFunction(name, out GoFunction function, out bool isBuiltin))
        {
            throw Errorf(GoFmt.Sprintf("%q is not a defined function"u8, GoValue.FromString(name)));
        }

        return EvalCall(dot, function.Signature, function.Body, isBuiltin, command, name, args, final);
    }

    private GoValue EvalField(GoValue dot, string fieldName, GoTemplateNode node, List<GoTemplateNode>? args, GoValue final, GoValue receiver)
    {
        if (!receiver.IsValid)
        {
            return GoValue.Invalid;
        }

        GoType type = receiver.Type!;
        (receiver, bool isNil) = Indirect(receiver);
        if (receiver.Kind == GoKind.Interface && isNil)
        {
            throw Errorf("nil pointer evaluating " + type.Name + "." + fieldName);
        }

        GoValue ptr = receiver;
        if (ptr.Kind != GoKind.Interface && ptr.Kind != GoKind.Pointer && ptr.CanAddr)
        {
            ptr = ptr.Addr();
        }

        GoMethod? method = ptr.Type!.MethodByName(fieldName);
        if (method is not null)
        {
            GoValue boundReceiver = ptr;
            return EvalCall(dot, method.Signature, arguments => GoMethodCaller.Call(boundReceiver, method, arguments), isBuiltin: false, node, fieldName, args, final);
        }

        bool hasArgs = (args is not null && args.Count > 1) || !final.IsMissing;
        switch (receiver.Kind)
        {
            case GoKind.Struct:
                int index = receiver.Type!.FieldIndex(fieldName);
                if (index >= 0)
                {
                    GoStructField structField = receiver.Type.Fields[index];
                    if (!structField.IsExported)
                    {
                        throw Errorf(fieldName + " is an unexported field of struct type " + type.Name);
                    }

                    if (hasArgs)
                    {
                        throw Errorf(fieldName + " has arguments but cannot be invoked as function");
                    }

                    return receiver.Field(index);
                }

                break;
            case GoKind.Map:
                if (GoType.String.AssignableTo(receiver.Type!.Key!))
                {
                    if (hasArgs)
                    {
                        throw Errorf(fieldName + " is not a method but has arguments");
                    }

                    GoValue key = GoValue.FromString(fieldName);
                    if (receiver.Type.Key!.Kind == GoKind.Interface)
                    {
                        key = GoValue.FromInterface(receiver.Type.Key, key);
                    }

                    return receiver.MapIndex(key);
                }

                break;
            case GoKind.Pointer:
                GoType elemType = receiver.Type!.Elem!;
                if (elemType.Kind == GoKind.Struct && elemType.FieldIndex(fieldName) < 0)
                {
                    break;
                }

                if (isNil)
                {
                    throw Errorf("nil pointer evaluating " + type.Name + "." + fieldName);
                }

                break;
        }

        throw Errorf("can't evaluate field " + fieldName + " in type " + type.Name);
    }

    private GoValue EvalCall(GoValue dot, GoFuncSignature signature, GoFuncBody body, bool isBuiltin, GoTemplateNode node, string name, List<GoTemplateNode>? args, GoValue final)
    {
        List<GoTemplateNode> callArgs = args is null ? [] : args.GetRange(1, args.Count - 1);
        GoType[] parameters = signature.Parameters;
        int numIn = callArgs.Count;
        if (!final.IsMissing)
        {
            numIn++;
        }

        int numFixed = callArgs.Count;
        if (signature.IsVariadic)
        {
            numFixed = parameters.Length - 1;
            if (numIn < numFixed)
            {
                throw Errorf("wrong number of args for " + name + ": want at least " + (parameters.Length - 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + " got " + callArgs.Count.ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
        }
        else if (numIn != parameters.Length)
        {
            throw Errorf("wrong number of args for " + name + ": want " + parameters.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " got " + numIn.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        GoType[] results = signature.Results;
        if (results.Length != 1 && !(results.Length == 2 && ReferenceEquals(results[1], GoType.Error)))
        {
            if (results.Length == 2)
            {
                throw Errorf("invalid function signature for " + name + ": second return value should be error; is " + results[1].Name);
            }

            throw Errorf("function " + name + " has " + results.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " return values; should be 1 or 2");
        }

        if (isBuiltin && name is "and" or "or")
        {
            GoType argType = parameters[0];
            GoValue v = GoValue.Invalid;
            foreach (GoTemplateNode arg in callArgs)
            {
                v = EvalArg(dot, argType, arg);
                if (GoTemplateBuiltins.Truth(v) == string.Equals(name, "or", StringComparison.Ordinal))
                {
                    return v;
                }
            }

            if (!final.IsMissing)
            {
                v = ValidateType(final, argType);
            }

            return v;
        }

        var argv = new GoValue[numIn];
        var argTypes = new GoType[numIn];
        int i = 0;
        for (; i < numFixed && i < callArgs.Count; i++)
        {
            argTypes[i] = parameters[i];
            argv[i] = EvalArg(dot, parameters[i], callArgs[i]);
        }

        if (signature.IsVariadic)
        {
            GoType argType = parameters[^1].Elem!;
            for (; i < callArgs.Count; i++)
            {
                argTypes[i] = argType;
                argv[i] = EvalArg(dot, argType, callArgs[i]);
            }
        }

        if (!final.IsMissing)
        {
            GoType t = parameters[^1];
            if (signature.IsVariadic)
            {
                t = numIn - 1 < numFixed ? parameters[numIn - 1] : t.Elem!;
            }

            argTypes[i] = t;
            argv[i] = ValidateType(final, t);
        }

        if (isBuiltin && string.Equals(name, "call", StringComparison.Ordinal))
        {
            byte[] calleeName = callArgs.Count == 0 ? GoFmt.Sprint(final) : callArgs[0].Describe();
            At(node);
            return CallBuiltinCall(calleeName, argv);
        }

        for (int index = 0; index < argv.Length; index++)
        {
            argv[index] = ToParameter(argv[index], argTypes[index]);
        }

        GoValue result;
        try
        {
            result = body(argv);
        }
        catch (Exception exception) when (TryGetPanicMessage(exception, out byte[]? message))
        {
            At(node);
            throw Errorf(Concat(Picket.Engine.GitleaksText.GetBytes("error calling " + name + ": "), message));
        }

        if (results[0].Kind == GoKind.Interface && !ReferenceEquals(results[0], GoType.ReflectValue))
        {
            return result.Kind == GoKind.Interface ? result : GoValue.FromInterface(results[0], result);
        }

        return result;
    }

    /// <summary>
    /// Gets the text safeCall reports for an error or panic raised inside a
    /// called function.
    /// </summary>
    private static bool TryGetPanicMessage(Exception exception, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? message)
    {
        message = exception switch
        {
            GoCallException call => call.GoMessage,
            SprigGoPanicException panic => Picket.Engine.GitleaksText.GetBytes(panic.Message),
            GoShopspringDecimalPanicException panic => Picket.Engine.GitleaksText.GetBytes(panic.Message),
            GoTimePanicException panic => Picket.Engine.GitleaksText.GetBytes(panic.Message),
            SprigCryptoException crypto => crypto.GoMessage,
            _ => null,
        };
        return message is not null;
    }

    private static GoValue ToParameter(GoValue value, GoType type)
    {
        if (ReferenceEquals(type, GoType.ReflectValue))
        {
            return value;
        }

        if (type.Kind == GoKind.Interface)
        {
            return value.ToInterface();
        }

        return value.StripFlags();
    }

    private GoValue CallBuiltinCall(byte[] calleeName, GoValue[] argv)
    {
        _ = calleeName;
        GoValue fn = IndirectInterface(argv[0]);
        if (!fn.IsValid)
        {
            throw Errorf("error calling call: call of nil");
        }

        var builder = new GoByteBuilder();
        builder.AppendAscii("error calling call: non-function ");
        builder.Append(calleeName);
        builder.AppendAscii(" of type ");
        builder.AppendText(fn.Type!.Name);
        throw Errorf(builder.AsSpan());
    }

    private GoValue ValidateType(GoValue value, GoType? type)
    {
        if (!value.IsValid)
        {
            if (type is null)
            {
                return GoValue.Invalid;
            }

            if (CanBeNil(type))
            {
                return ReferenceEquals(type, GoType.ReflectValue) ? GoValue.Invalid : GoValue.Zero(type);
            }

            throw Errorf("invalid value; expected " + type.Name);
        }

        if (type is not null && ReferenceEquals(type, GoType.ReflectValue))
        {
            return value;
        }

        if (type is not null && !value.Type!.AssignableTo(type))
        {
            if (value.Kind == GoKind.Interface && !value.IsNil)
            {
                value = value.Elem();
                if (value.Type!.AssignableTo(type))
                {
                    return value;
                }
            }

            if (value.Kind == GoKind.Pointer && value.Type!.Elem!.AssignableTo(type))
            {
                value = value.Elem();
                if (!value.IsValid)
                {
                    throw Errorf("dereference of nil pointer of type " + type.Name);
                }
            }
            else if (value.Type!.PointerTo().AssignableTo(type) && value.CanAddr)
            {
                value = value.Addr();
            }
            else
            {
                throw Errorf("wrong type for value; expected " + type.Name + "; got " + value.Type.Name);
            }
        }

        return value;
    }

    private GoValue EvalArg(GoValue dot, GoType? type, GoTemplateNode node)
    {
        At(node);
        switch (node.Type)
        {
            case GoTemplateNodeType.Dot:
                return ValidateType(dot, type);
            case GoTemplateNodeType.Nil:
                if (type is not null && CanBeNil(type))
                {
                    return ReferenceEquals(type, GoType.ReflectValue) ? GoValue.Invalid : GoValue.Zero(type);
                }

                throw Errorf("cannot assign nil to " + (type?.Name ?? "<nil>"));
            case GoTemplateNodeType.Field:
                return ValidateType(EvalFieldNode(dot, node, [node], GoValue.Missing), type);
            case GoTemplateNodeType.Variable:
                return ValidateType(EvalVariableNode(dot, node, null, GoValue.Missing), type);
            case GoTemplateNodeType.Pipe:
                return ValidateType(EvalPipeline(dot, node), type);
            case GoTemplateNodeType.Identifier:
                return ValidateType(EvalFunction(dot, node, node, null, GoValue.Missing), type);
            case GoTemplateNodeType.Chain:
                return ValidateType(EvalChainNode(dot, node, null, GoValue.Missing), type);
        }

        if (type is null)
        {
            throw new InvalidOperationException("nil type for literal argument");
        }

        switch (type.Kind)
        {
            case GoKind.Bool:
                At(node);
                if (node.Type == GoTemplateNodeType.Bool)
                {
                    return GoValue.FromBool(type, node.BoolValue);
                }

                throw Errorf(Concat("expected bool; found "u8, node.Describe()));
            case GoKind.Complex64:
            case GoKind.Complex128:
                if (node.Type == GoTemplateNodeType.Number && node.IsComplex)
                {
                    return GoValue.FromComplex(type, node.Complex128);
                }

                throw Errorf(Concat("expected complex; found "u8, node.Describe()));
            case GoKind.Float32:
            case GoKind.Float64:
                At(node);
                if (node.Type == GoTemplateNodeType.Number && node.IsFloat)
                {
                    return GoValue.FromFloat(type, node.Float64);
                }

                throw Errorf(Concat("expected float; found "u8, node.Describe()));
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                At(node);
                if (node.Type == GoTemplateNodeType.Number && node.IsInt)
                {
                    return GoValue.FromInt(type, node.Int64);
                }

                throw Errorf(Concat("expected integer; found "u8, node.Describe()));
            case GoKind.Interface:
                if (type.NumMethod() == 0)
                {
                    return EvalEmptyInterface(dot, node);
                }

                break;
            case GoKind.Struct:
                if (ReferenceEquals(type, GoType.ReflectValue))
                {
                    return EvalEmptyInterface(dot, node);
                }

                break;
            case GoKind.String:
                At(node);
                if (node.Type == GoTemplateNodeType.String)
                {
                    return GoValue.FromString(type, node.Text);
                }

                throw Errorf(Concat("expected string; found "u8, node.Describe()));
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                At(node);
                if (node.Type == GoTemplateNodeType.Number && node.IsUint)
                {
                    return GoValue.FromUint(type, node.Uint64);
                }

                throw Errorf(Concat("expected unsigned integer; found "u8, node.Describe()));
        }

        var builder = new GoByteBuilder();
        builder.AppendAscii("can't handle ");
        builder.Append(node.Describe());
        builder.AppendAscii(" for arg of type ");
        builder.AppendText(type.Name);
        throw Errorf(builder.AsSpan());
    }

    private GoValue EvalEmptyInterface(GoValue dot, GoTemplateNode node)
    {
        At(node);
        switch (node.Type)
        {
            case GoTemplateNodeType.Bool:
                return GoValue.FromBool(node.BoolValue);
            case GoTemplateNodeType.Dot:
                return dot;
            case GoTemplateNodeType.Field:
                return EvalFieldNode(dot, node, null, GoValue.Missing);
            case GoTemplateNodeType.Identifier:
                return EvalFunction(dot, node, node, null, GoValue.Missing);
            case GoTemplateNodeType.Nil:
                throw Errorf("evalEmptyInterface: nil (can't happen)");
            case GoTemplateNodeType.Number:
                return IdealConstant(node);
            case GoTemplateNodeType.String:
                return GoValue.FromString(node.Text);
            case GoTemplateNodeType.Variable:
                return EvalVariableNode(dot, node, null, GoValue.Missing);
            case GoTemplateNodeType.Pipe:
                return EvalPipeline(dot, node);
        }

        var builder = new GoByteBuilder();
        builder.AppendAscii("can't handle assignment of ");
        builder.Append(node.Describe());
        builder.AppendAscii(" to empty interface argument");
        throw Errorf(builder.AsSpan());
    }

    private void PrintValue(GoTemplateNode node, GoValue value)
    {
        At(node);
        (GoValue printable, bool ok) = PrintableValue(value);
        if (!ok)
        {
            var builder = new GoByteBuilder();
            builder.AppendAscii("can't print ");
            builder.Append(node.Describe());
            builder.AppendAscii(" of type ");
            builder.AppendText(value.Type!.Name);
            throw Errorf(builder.AsSpan());
        }

        _output.Append(GoFmt.Sprint(printable));
    }

    /// <summary>
    /// Mirrors text/template's printableValue.
    /// </summary>
    public static (GoValue Value, bool Ok) PrintableValue(GoValue value)
    {
        if (value.Kind == GoKind.Pointer)
        {
            (value, _) = Indirect(value);
        }

        if (!value.IsValid)
        {
            return (GoValue.FromString("<no value>"u8.ToArray()), true);
        }

        GoType type = value.Type!;
        if (!type.Implements(GoType.Error) && !type.Implements(GoTemplateBuiltins.StringerType))
        {
            GoType pointer = type.PointerTo();
            if (value.CanAddr && (pointer.Implements(GoType.Error) || pointer.Implements(GoTemplateBuiltins.StringerType)))
            {
                value = value.Addr();
            }
            else if (value.Kind is GoKind.Chan or GoKind.Func)
            {
                return (GoValue.Invalid, false);
            }
        }

        return (value.ToInterface(), true);
    }
}

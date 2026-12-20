using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports text/template's builtin functions.
/// </summary>
internal static class GoTemplateBuiltins
{
    private static readonly GoType s_reflectValues = GoType.SliceOf(GoType.ReflectValue);
    private static readonly GoType s_anys = GoType.SliceOf(GoType.EmptyInterface);

    /// <summary>Gets the fmt.Stringer interface type.</summary>
    public static GoType StringerType { get; } = GoType.CreateInterface("fmt.Stringer", "String");

    /// <summary>Gets the builtin functions by name.</summary>
    public static IReadOnlyDictionary<string, GoFunction> Functions { get; } = CreateFunctions();

    /// <summary>
    /// Mirrors text/template's truth.
    /// </summary>
    public static bool Truth(GoValue value)
    {
        return GoTemplateExecutor.IsTrue(GoTemplateExecutor.IndirectInterface(value)).Truth;
    }

    /// <summary>
    /// Mirrors template.HTMLEscapeString.
    /// </summary>
    public static byte[] HtmlEscape(byte[] s)
    {
        if (s.AsSpan().IndexOfAny("'\"&<>\0"u8) < 0)
        {
            return s;
        }

        var builder = new GoByteBuilder(s.Length + 16);
        foreach (byte c in s)
        {
            switch (c)
            {
                case 0:
                    builder.AppendRune(0xFFFD);
                    break;
                case (byte)'"':
                    builder.AppendAscii("&#34;");
                    break;
                case (byte)'\'':
                    builder.AppendAscii("&#39;");
                    break;
                case (byte)'&':
                    builder.AppendAscii("&amp;");
                    break;
                case (byte)'<':
                    builder.AppendAscii("&lt;");
                    break;
                case (byte)'>':
                    builder.AppendAscii("&gt;");
                    break;
                default:
                    builder.Append(c);
                    break;
            }
        }

        return builder.ToArray();
    }

    /// <summary>
    /// Mirrors template.JSEscapeString.
    /// </summary>
    public static byte[] JsEscape(byte[] s)
    {
        bool special = false;
        for (int i = 0; i < s.Length;)
        {
            int r = GoUtf8.DecodeRune(s.AsSpan(i), out int width);
            if (JsIsSpecial(r))
            {
                special = true;
                break;
            }

            i += width;
        }

        if (!special)
        {
            return s;
        }

        var builder = new GoByteBuilder(s.Length + 16);
        for (int i = 0; i < s.Length; i++)
        {
            byte c = s[i];
            if (!JsIsSpecial(c))
            {
                builder.Append(c);
                continue;
            }

            if (c < GoUtf8.RuneSelf)
            {
                switch (c)
                {
                    case (byte)'\\':
                        builder.AppendAscii("\\\\");
                        break;
                    case (byte)'\'':
                        builder.AppendAscii("\\'");
                        break;
                    case (byte)'"':
                        builder.AppendAscii("\\\"");
                        break;
                    case (byte)'<':
                        builder.AppendAscii("\\u003C");
                        break;
                    case (byte)'>':
                        builder.AppendAscii("\\u003E");
                        break;
                    case (byte)'&':
                        builder.AppendAscii("\\u0026");
                        break;
                    case (byte)'=':
                        builder.AppendAscii("\\u003D");
                        break;
                    default:
                        builder.AppendAscii("\\u00");
                        builder.Append((byte)"0123456789ABCDEF"[c >> 4]);
                        builder.Append((byte)"0123456789ABCDEF"[c & 0x0F]);
                        break;
                }
            }
            else
            {
                int r = GoUtf8.DecodeRune(s.AsSpan(i), out int size);
                if (GoUnicode.IsPrint(r))
                {
                    builder.Append(s.AsSpan(i, size));
                }
                else
                {
                    builder.Append(GoFmt.Sprintf("\\u%04X"u8, GoValue.FromInt(GoType.Int32, r)));
                }

                i += size - 1;
            }
        }

        return builder.ToArray();
    }

    /// <summary>
    /// Mirrors url.QueryEscape.
    /// </summary>
    public static byte[] QueryEscape(byte[] s)
    {
        var builder = new GoByteBuilder(s.Length + 8);
        foreach (byte c in s)
        {
            if (c == ' ')
            {
                builder.Append((byte)'+');
            }
            else if (char.IsAsciiLetterOrDigit((char)c) || c is (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~')
            {
                builder.Append(c);
            }
            else
            {
                builder.Append((byte)'%');
                builder.Append((byte)"0123456789ABCDEF"[c >> 4]);
                builder.Append((byte)"0123456789ABCDEF"[c & 0x0F]);
            }
        }

        return builder.ToArray();
    }

    /// <summary>
    /// Mirrors text/template's evalArgs.
    /// </summary>
    public static byte[] EvalArgs(GoValue[] args)
    {
        if (args.Length == 1 && ReferenceEquals(args[0].Type, GoType.String))
        {
            return args[0].StringBytes;
        }

        var printable = new GoValue[args.Length];
        for (int i = 0; i < args.Length; i++)
        {
            (GoValue value, bool ok) = GoTemplateExecutor.PrintableValue(args[i]);
            printable[i] = ok ? value : args[i];
        }

        return GoFmt.Sprint(printable);
    }

    private static bool JsIsSpecial(int r)
    {
        return r is '\\' or '\'' or '"' or '<' or '>' or '&' or '=' || r < ' ' || r >= GoUtf8.RuneSelf;
    }

    private static Dictionary<string, GoFunction> CreateFunctions()
    {
        var functions = new Dictionary<string, GoFunction>(StringComparer.Ordinal);
        GoType reflectValue = GoType.ReflectValue;
        GoFuncSignature variadicReflect = new([reflectValue, s_reflectValues], isVariadic: true, [reflectValue]);
        GoFuncSignature variadicReflectError = new([reflectValue, s_reflectValues], isVariadic: true, [reflectValue, GoType.Error]);
        GoFuncSignature anysToString = new([s_anys], isVariadic: true, [GoType.String]);
        GoFuncSignature compareTwo = new([reflectValue, reflectValue], isVariadic: false, [GoType.Bool, GoType.Error]);

        Add(functions, "and", variadicReflect, static _ => throw new InvalidOperationException("unreachable"));
        Add(functions, "call", variadicReflect, static _ => throw new InvalidOperationException("unreachable"));
        Add(functions, "html", anysToString, static args => GoValue.FromString(HtmlEscape(EvalArgs(args))));
        Add(functions, "index", variadicReflectError, Index);
        Add(functions, "slice", variadicReflectError, Slice);
        Add(functions, "js", anysToString, static args => GoValue.FromString(JsEscape(EvalArgs(args))));
        Add(functions, "len", new GoFuncSignature([reflectValue], isVariadic: false, [GoType.Int, GoType.Error]), Length);
        Add(functions, "not", new GoFuncSignature([reflectValue], isVariadic: false, [GoType.Bool]), static args => GoValue.FromBool(!Truth(args[0])));
        Add(functions, "or", variadicReflect, static _ => throw new InvalidOperationException("unreachable"));
        Add(functions, "print", anysToString, static args => GoValue.FromString(GoFmt.Sprint(args)));
        Add(functions, "printf", new GoFuncSignature([GoType.String, s_anys], isVariadic: true, [GoType.String]), static args => GoValue.FromString(GoFmt.Sprintf(args[0].StringBytes, args[1..])));
        Add(functions, "println", anysToString, static args => GoValue.FromString(GoFmt.Sprintln(args)));
        Add(functions, "urlquery", anysToString, static args => GoValue.FromString(QueryEscape(EvalArgs(args))));
        Add(functions, "eq", new GoFuncSignature([reflectValue, s_reflectValues], isVariadic: true, [GoType.Bool, GoType.Error]), static args => GoValue.FromBool(Eq(args[0], args[1..])));
        Add(functions, "ge", compareTwo, static args => GoValue.FromBool(!Lt(args[0], args[1])));
        Add(functions, "gt", compareTwo, static args => GoValue.FromBool(!Le(args[0], args[1])));
        Add(functions, "le", compareTwo, static args => GoValue.FromBool(Le(args[0], args[1])));
        Add(functions, "lt", compareTwo, static args => GoValue.FromBool(Lt(args[0], args[1])));
        Add(functions, "ne", compareTwo, static args => GoValue.FromBool(!Eq(args[0], [args[1]])));
        return functions;
    }

    private static void Add(Dictionary<string, GoFunction> functions, string name, GoFuncSignature signature, GoFuncBody body)
    {
        functions.Add(name, new GoFunction(name, signature, body));
    }

    private static int IndexArg(GoValue index, int cap)
    {
        long x;
        switch (index.Kind)
        {
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                x = index.Int;
                break;
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                x = unchecked((long)index.Uint);
                break;
            case GoKind.Invalid:
                throw new GoCallException("cannot index slice/array with nil");
            default:
                throw new GoCallException("cannot index slice/array with type " + index.Type!.Name);
        }

        if (x < 0 || x > cap)
        {
            throw new GoCallException("index out of range: " + x.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        return (int)x;
    }

    private static GoValue PrepareArg(GoValue value, GoType argType)
    {
        if (!value.IsValid)
        {
            if (!(argType.Kind is GoKind.Chan or GoKind.Func or GoKind.Interface or GoKind.Map or GoKind.Pointer or GoKind.Slice))
            {
                throw new GoCallException("value is nil; should be of type " + argType.Name);
            }

            value = GoValue.Zero(argType);
        }

        if (value.Type!.AssignableTo(argType))
        {
            return argType.Kind == GoKind.Interface && value.Kind != GoKind.Interface ? GoValue.FromInterface(argType, value) : value;
        }

        if (IsIntLike(value.Kind) && IsIntLike(argType.Kind))
        {
            return IsSigned(argType.Kind)
                ? GoValue.FromInt(argType, IsSigned(value.Kind) ? value.Int : unchecked((long)value.Uint))
                : GoValue.FromUint(argType, IsSigned(value.Kind) ? unchecked((ulong)value.Int) : value.Uint);
        }

        throw new GoCallException("value has type " + value.Type.Name + "; should be " + argType.Name);
    }

    private static bool IsIntLike(GoKind kind)
    {
        return kind is GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64
            or GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr;
    }

    private static bool IsSigned(GoKind kind)
    {
        return kind is GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64;
    }

    private static GoValue Index(GoValue[] args)
    {
        GoValue item = GoTemplateExecutor.IndirectInterface(args[0]);
        if (!item.IsValid)
        {
            throw new GoCallException("index of untyped nil");
        }

        for (int i = 1; i < args.Length; i++)
        {
            GoValue index = GoTemplateExecutor.IndirectInterface(args[i]);
            (item, bool isNil) = GoTemplateExecutor.Indirect(item);
            if (isNil)
            {
                throw new GoCallException("index of nil pointer");
            }

            switch (item.Kind)
            {
                case GoKind.Array:
                case GoKind.Slice:
                case GoKind.String:
                    int x = IndexArg(index, item.Len());
                    item = item.Index(x);
                    break;
                case GoKind.Map:
                    GoValue key = PrepareArg(index, item.Type!.Key!);
                    GoValue found = item.MapIndex(key);
                    item = found.IsValid ? found : GoValue.Zero(item.Type.Elem!);
                    break;
                default:
                    throw new GoCallException("can't index item of type " + item.Type!.Name);
            }
        }

        return item;
    }

    private static GoValue Slice(GoValue[] args)
    {
        GoValue item = GoTemplateExecutor.IndirectInterface(args[0]);
        if (!item.IsValid)
        {
            throw new GoCallException("slice of untyped nil");
        }

        int count = args.Length - 1;
        if (count > 3)
        {
            throw new GoCallException("too many slice indexes: " + count.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        int cap;
        switch (item.Kind)
        {
            case GoKind.String:
                if (count == 3)
                {
                    throw new GoCallException("cannot 3-index slice a string");
                }

                cap = item.Len();
                break;
            case GoKind.Array:
            case GoKind.Slice:
                cap = item.Cap();
                break;
            default:
                throw new GoCallException("can't slice item of type " + item.Type!.Name);
        }

        int[] idx = [0, item.Len(), 0];
        for (int i = 0; i < count; i++)
        {
            idx[i] = IndexArg(args[i + 1], cap);
        }

        if (idx[0] > idx[1])
        {
            throw new GoCallException("invalid slice index: " + idx[0].ToString(System.Globalization.CultureInfo.InvariantCulture) + " > " + idx[1].ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        if (item.Kind == GoKind.String)
        {
            return GoValue.FromString(item.Type!, item.StringBytes.AsSpan(idx[0], idx[1] - idx[0]).ToArray());
        }

        if (count < 3)
        {
            return GoValue.FromSlice(item.Kind == GoKind.Array ? GoType.SliceOf(item.Type!.Elem!) : item.Type!, item.Slice.Reslice(idx[0], idx[1], item.Cap()));
        }

        if (idx[1] > idx[2])
        {
            throw new GoCallException("invalid slice index: " + idx[1].ToString(System.Globalization.CultureInfo.InvariantCulture) + " > " + idx[2].ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        return GoValue.FromSlice(item.Kind == GoKind.Array ? GoType.SliceOf(item.Type!.Elem!) : item.Type!, item.Slice.Reslice(idx[0], idx[1], idx[2]));
    }

    private static GoValue Length(GoValue[] args)
    {
        (GoValue item, bool isNil) = GoTemplateExecutor.Indirect(args[0]);
        if (isNil)
        {
            throw new GoCallException("len of nil pointer");
        }

        switch (item.Kind)
        {
            case GoKind.Array:
            case GoKind.Chan:
            case GoKind.Map:
            case GoKind.Slice:
            case GoKind.String:
                return GoValue.FromInt(item.Len());
            case GoKind.Invalid:
                throw new GoCallException("reflect: call of reflect.Value.Type on zero Value");
            default:
                throw new GoCallException("len of type " + item.Type!.Name);
        }
    }

    private static GoTemplateBasicKind GetGoTemplateBasicKind(GoValue value)
    {
        return value.Kind switch
        {
            GoKind.Bool => GoTemplateBasicKind.Bool,
            GoKind.Int or GoKind.Int8 or GoKind.Int16 or GoKind.Int32 or GoKind.Int64 => GoTemplateBasicKind.Int,
            GoKind.Uint or GoKind.Uint8 or GoKind.Uint16 or GoKind.Uint32 or GoKind.Uint64 or GoKind.Uintptr => GoTemplateBasicKind.Uint,
            GoKind.Float32 or GoKind.Float64 => GoTemplateBasicKind.Float,
            GoKind.Complex64 or GoKind.Complex128 => GoTemplateBasicKind.Complex,
            GoKind.String => GoTemplateBasicKind.String,
            _ => GoTemplateBasicKind.Invalid,
        };
    }

    private static bool IsNilValue(GoValue value)
    {
        if (!value.IsValid)
        {
            return true;
        }

        return value.Kind is GoKind.Chan or GoKind.Func or GoKind.Interface or GoKind.Map or GoKind.Pointer or GoKind.Slice && value.IsNil;
    }

    private static bool Eq(GoValue arg1, GoValue[] arg2)
    {
        arg1 = GoTemplateExecutor.IndirectInterface(arg1);
        if (arg2.Length == 0)
        {
            throw new GoCallException("missing argument for comparison");
        }

        GoTemplateBasicKind k1 = GetGoTemplateBasicKind(arg1);
        foreach (GoValue raw in arg2)
        {
            GoValue arg = GoTemplateExecutor.IndirectInterface(raw);
            GoTemplateBasicKind k2 = GetGoTemplateBasicKind(arg);
            bool truth = false;
            if (k1 != k2)
            {
                if (k1 == GoTemplateBasicKind.Int && k2 == GoTemplateBasicKind.Uint)
                {
                    truth = arg1.Int >= 0 && (ulong)arg1.Int == arg.Uint;
                }
                else if (k1 == GoTemplateBasicKind.Uint && k2 == GoTemplateBasicKind.Int)
                {
                    truth = arg.Int >= 0 && arg1.Uint == (ulong)arg.Int;
                }
                else if (arg1.IsValid && arg.IsValid)
                {
                    throw new GoCallException("incompatible types for comparison");
                }
            }
            else
            {
                switch (k1)
                {
                    case GoTemplateBasicKind.Bool:
                        truth = arg1.Bool == arg.Bool;
                        break;
                    case GoTemplateBasicKind.Complex:
                        truth = arg1.Complex == arg.Complex;
                        break;
                    case GoTemplateBasicKind.Float:
                        truth = arg1.Float == arg.Float;
                        break;
                    case GoTemplateBasicKind.Int:
                        truth = arg1.Int == arg.Int;
                        break;
                    case GoTemplateBasicKind.String:
                        truth = arg1.StringBytes.AsSpan().SequenceEqual(arg.StringBytes);
                        break;
                    case GoTemplateBasicKind.Uint:
                        truth = arg1.Uint == arg.Uint;
                        break;
                    default:
                        if (!(arg1.Kind == arg.Kind || !arg1.IsValid || !arg.IsValid))
                        {
                            throw new GoCallException(GoFmt.Sprintf("non-comparable types %s: %v, %s: %v"u8, arg1, GoValue.FromString(arg1.Type!.Name), GoValue.FromString(arg.Type!.Name), arg));
                        }

                        if (IsNilValue(arg1) || IsNilValue(arg))
                        {
                            truth = IsNilValue(arg) == IsNilValue(arg1);
                        }
                        else
                        {
                            if (!arg.Type!.IsComparable)
                            {
                                throw new GoCallException(GoFmt.Sprintf("non-comparable type %s: %v"u8, arg, GoValue.FromString(arg.Type.Name)));
                            }

                            truth = GoValueEquality.Equal(arg1, arg);
                        }

                        break;
                }
            }

            if (truth)
            {
                return true;
            }
        }

        return false;
    }

    private static bool Lt(GoValue arg1, GoValue arg2)
    {
        arg1 = GoTemplateExecutor.IndirectInterface(arg1);
        GoTemplateBasicKind k1 = GetGoTemplateBasicKind(arg1);
        if (k1 == GoTemplateBasicKind.Invalid)
        {
            throw new GoCallException("invalid type for comparison");
        }

        arg2 = GoTemplateExecutor.IndirectInterface(arg2);
        GoTemplateBasicKind k2 = GetGoTemplateBasicKind(arg2);
        if (k2 == GoTemplateBasicKind.Invalid)
        {
            throw new GoCallException("invalid type for comparison");
        }

        if (k1 != k2)
        {
            if (k1 == GoTemplateBasicKind.Int && k2 == GoTemplateBasicKind.Uint)
            {
                return arg1.Int < 0 || (ulong)arg1.Int < arg2.Uint;
            }

            if (k1 == GoTemplateBasicKind.Uint && k2 == GoTemplateBasicKind.Int)
            {
                return arg2.Int >= 0 && arg1.Uint < (ulong)arg2.Int;
            }

            throw new GoCallException("incompatible types for comparison");
        }

        return k1 switch
        {
            GoTemplateBasicKind.Bool or GoTemplateBasicKind.Complex => throw new GoCallException("invalid type for comparison"),
            GoTemplateBasicKind.Float => arg1.Float < arg2.Float,
            GoTemplateBasicKind.Int => arg1.Int < arg2.Int,
            GoTemplateBasicKind.String => arg1.StringBytes.AsSpan().SequenceCompareTo(arg2.StringBytes) < 0,
            _ => arg1.Uint < arg2.Uint,
        };
    }

    private static bool Le(GoValue arg1, GoValue arg2)
    {
        if (Lt(arg1, arg2))
        {
            return true;
        }

        return Eq(arg1, [arg2]);
    }
}

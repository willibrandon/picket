using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Implements Go's fmt Sprint, Sprintln, and Sprintf over Go values.
/// </summary>
internal sealed class GoFmt
{
    private const string LowerDigits = "0123456789abcdefx";
    private const string UpperDigits = "0123456789ABCDEFX";

    private static readonly GoType s_byteSlice = GoType.SliceOf(GoType.Uint8);

    private readonly GoByteBuilder _buf = new();
    private GoValue _arg;
    private GoValue _value;
    private bool _reordered;
    private bool _goodArgNum;
    private bool _panicking;
    private bool _erroring;
    private HashSet<GoMap>? _printingMaps;

    private bool _widPresent;
    private bool _precPresent;
    private bool _minus;
    private bool _plus;
    private bool _sharp;
    private bool _space;
    private bool _zero;
    private bool _plusV;
    private bool _sharpV;
    private int _wid;
    private int _prec;

    /// <summary>
    /// Formats like fmt.Sprint.
    /// </summary>
    public static byte[] Sprint(params GoValue[] args)
    {
        var printer = new GoFmt();
        printer.DoPrint(args);
        return printer._buf.ToArray();
    }

    /// <summary>
    /// Formats like fmt.Sprintln.
    /// </summary>
    public static byte[] Sprintln(params GoValue[] args)
    {
        var printer = new GoFmt();
        printer.DoPrintln(args);
        return printer._buf.ToArray();
    }

    /// <summary>
    /// Formats like fmt.Sprintf.
    /// </summary>
    public static byte[] Sprintf(ReadOnlySpan<byte> format, params GoValue[] args)
    {
        var printer = new GoFmt();
        printer.DoPrintf(format, args);
        return printer._buf.ToArray();
    }

    /// <summary>
    /// Formats one value like fmt.Sprintf("%v", value).
    /// </summary>
    public static byte[] FormatValue(GoValue value)
    {
        var printer = new GoFmt();
        printer.PrintArg(value, 'v');
        return printer._buf.ToArray();
    }

    private void ClearFlags()
    {
        _widPresent = false;
        _precPresent = false;
        _minus = false;
        _plus = false;
        _sharp = false;
        _space = false;
        _zero = false;
        _plusV = false;
        _sharpV = false;
        _wid = 0;
        _prec = 0;
    }

    private void DoPrint(GoValue[] args)
    {
        bool prevString = false;
        for (int argNum = 0; argNum < args.Length; argNum++)
        {
            GoValue arg = args[argNum];
            bool isString = arg.IsValid && arg.Kind == GoKind.String;
            if (argNum > 0 && !isString && !prevString)
            {
                _buf.Append((byte)' ');
            }

            PrintArg(arg, 'v');
            prevString = isString;
        }
    }

    private void DoPrintln(GoValue[] args)
    {
        for (int argNum = 0; argNum < args.Length; argNum++)
        {
            if (argNum > 0)
            {
                _buf.Append((byte)' ');
            }

            PrintArg(args[argNum], 'v');
        }

        _buf.Append((byte)'\n');
    }

    private void DoPrintf(ReadOnlySpan<byte> format, GoValue[] args)
    {
        int end = format.Length;
        int argNum = 0;
        bool afterIndex = false;
        _reordered = false;
        int i = 0;
        while (i < end)
        {
            _goodArgNum = true;
            int lasti = i;
            while (i < end && format[i] != '%')
            {
                i++;
            }

            if (i > lasti)
            {
                _buf.Append(format[lasti..i]);
            }

            if (i >= end)
            {
                break;
            }

            i++;
            ClearFlags();
            bool simpleDone = false;
            for (; i < end; i++)
            {
                byte c = format[i];
                if (c == '#')
                {
                    _sharp = true;
                }
                else if (c == '0')
                {
                    _zero = true;
                }
                else if (c == '+')
                {
                    _plus = true;
                }
                else if (c == '-')
                {
                    _minus = true;
                }
                else if (c == ' ')
                {
                    _space = true;
                }
                else
                {
                    if (c >= 'a' && c <= 'z' && argNum < args.Length)
                    {
                        if (c is (byte)'v' or (byte)'w')
                        {
                            _sharpV = _sharp;
                            _sharp = false;
                            _plusV = _plus;
                            _plus = false;
                        }

                        PrintArg(args[argNum], c);
                        argNum++;
                        i++;
                        simpleDone = true;
                    }

                    break;
                }
            }

            if (simpleDone)
            {
                continue;
            }

            (argNum, i, afterIndex) = ArgNumber(argNum, format, i, args.Length);
            if (i < end && format[i] == '*')
            {
                i++;
                (_wid, _widPresent, argNum) = IntFromArg(args, argNum);
                if (!_widPresent)
                {
                    _buf.AppendAscii("%!(BADWIDTH)");
                }

                if (_wid < 0)
                {
                    _wid = -_wid;
                    _minus = true;
                    _zero = false;
                }

                afterIndex = false;
            }
            else
            {
                (_wid, _widPresent, i) = ParseNum(format, i, end);
                if (afterIndex && _widPresent)
                {
                    _goodArgNum = false;
                }
            }

            if (i + 1 < end && format[i] == '.')
            {
                i++;
                if (afterIndex)
                {
                    _goodArgNum = false;
                }

                (argNum, i, afterIndex) = ArgNumber(argNum, format, i, args.Length);
                if (i < end && format[i] == '*')
                {
                    i++;
                    (_prec, _precPresent, argNum) = IntFromArg(args, argNum);
                    if (_prec < 0)
                    {
                        _prec = 0;
                        _precPresent = false;
                    }

                    if (!_precPresent)
                    {
                        _buf.AppendAscii("%!(BADPREC)");
                    }

                    afterIndex = false;
                }
                else
                {
                    (_prec, _precPresent, i) = ParseNum(format, i, end);
                    if (!_precPresent)
                    {
                        _prec = 0;
                        _precPresent = true;
                    }
                }
            }

            if (!afterIndex)
            {
                (argNum, i, afterIndex) = ArgNumber(argNum, format, i, args.Length);
            }

            if (i >= end)
            {
                _buf.AppendAscii("%!(NOVERB)");
                break;
            }

            int verb = format[i];
            int size = 1;
            if (verb >= GoUtf8.RuneSelf)
            {
                verb = GoUtf8.DecodeRune(format[i..], out size);
            }

            i += size;
            if (verb == '%')
            {
                _buf.Append((byte)'%');
            }
            else if (!_goodArgNum)
            {
                BadArgNum(verb);
            }
            else if (argNum >= args.Length)
            {
                MissingArg(verb);
            }
            else
            {
                if (verb is 'v' or 'w')
                {
                    _sharpV = _sharp;
                    _sharp = false;
                    _plusV = _plus;
                    _plus = false;
                }

                PrintArg(args[argNum], verb);
                argNum++;
            }
        }

        if (!_reordered && argNum < args.Length)
        {
            ClearFlags();
            _buf.AppendAscii("%!(EXTRA ");
            for (int index = argNum; index < args.Length; index++)
            {
                if (index > argNum)
                {
                    _buf.AppendAscii(", ");
                }

                GoValue arg = args[index];
                if (!arg.IsValid)
                {
                    _buf.AppendAscii("<nil>");
                }
                else
                {
                    _buf.AppendText(arg.Type!.Name);
                    _buf.Append((byte)'=');
                    PrintArg(arg, 'v');
                }
            }

            _buf.Append((byte)')');
        }
    }

    private static bool TooLarge(int x)
    {
        const int Max = 1000000;
        return x > Max || x < -Max;
    }

    private static (int Num, bool IsNum, int NewI) ParseNum(ReadOnlySpan<byte> s, int start, int end)
    {
        if (start >= end)
        {
            return (0, false, end);
        }

        int num = 0;
        bool isNum = false;
        int newi = start;
        for (; newi < end && s[newi] >= '0' && s[newi] <= '9'; newi++)
        {
            if (TooLarge(num))
            {
                return (0, false, end);
            }

            num = (num * 10) + (s[newi] - '0');
            isNum = true;
        }

        return (num, isNum, newi);
    }

    private static (int Index, int Wid, bool Ok) ParseArgNumber(ReadOnlySpan<byte> format)
    {
        if (format.Length < 3)
        {
            return (0, 1, false);
        }

        for (int i = 1; i < format.Length; i++)
        {
            if (format[i] == ']')
            {
                (int width, bool ok, int newi) = ParseNum(format, 1, i);
                if (!ok || newi != i)
                {
                    return (0, i + 1, false);
                }

                return (width - 1, i + 1, true);
            }
        }

        return (0, 1, false);
    }

    private (int ArgNum, int NewI, bool Found) ArgNumber(int argNum, ReadOnlySpan<byte> format, int i, int numArgs)
    {
        if (format.Length <= i || format[i] != '[')
        {
            return (argNum, i, false);
        }

        _reordered = true;
        (int index, int wid, bool ok) = ParseArgNumber(format[i..]);
        if (ok && index >= 0 && index < numArgs)
        {
            return (index, i + wid, true);
        }

        _goodArgNum = false;
        return (argNum, i + wid, ok);
    }

    private static (int Num, bool IsInt, int NewArgNum) IntFromArg(GoValue[] a, int argNum)
    {
        int newArgNum = argNum;
        long num = 0;
        bool isInt = false;
        if (argNum < a.Length)
        {
            GoValue arg = a[argNum];
            switch (arg.Kind)
            {
                case GoKind.Int:
                case GoKind.Int8:
                case GoKind.Int16:
                case GoKind.Int32:
                case GoKind.Int64:
                    num = arg.Int;
                    isInt = true;
                    break;
                case GoKind.Uint:
                case GoKind.Uint8:
                case GoKind.Uint16:
                case GoKind.Uint32:
                case GoKind.Uint64:
                case GoKind.Uintptr:
                    if ((long)arg.Uint >= 0)
                    {
                        num = (long)arg.Uint;
                        isInt = true;
                    }

                    break;
            }

            newArgNum = argNum + 1;
            if (num > 1000000 || num < -1000000)
            {
                num = 0;
                isInt = false;
            }
        }

        return ((int)num, isInt, newArgNum);
    }

    private void BadArgNum(int verb)
    {
        _buf.AppendAscii("%!");
        _buf.AppendRune(verb);
        _buf.AppendAscii("(BADINDEX)");
    }

    private void MissingArg(int verb)
    {
        _buf.AppendAscii("%!");
        _buf.AppendRune(verb);
        _buf.AppendAscii("(MISSING)");
    }

    private void BadVerb(int verb)
    {
        _erroring = true;
        _buf.AppendAscii("%!");
        _buf.AppendRune(verb);
        _buf.Append((byte)'(');
        if (_arg.IsValid)
        {
            _buf.AppendText(_arg.Type!.Name);
            _buf.Append((byte)'=');
            PrintArg(_arg, 'v');
        }
        else if (_value.IsValid)
        {
            _buf.AppendText(_value.Type!.Name);
            _buf.Append((byte)'=');
            PrintValue(_value, 'v', 0);
        }
        else
        {
            _buf.AppendAscii("<nil>");
        }

        _buf.Append((byte)')');
        _erroring = false;
    }

    private void PrintArg(GoValue arg, int verb)
    {
        _arg = arg;
        _value = default;
        if (!arg.IsValid)
        {
            if (verb is 'T' or 'v')
            {
                PadString("<nil>"u8);
            }
            else
            {
                BadVerb(verb);
            }

            return;
        }

        if (verb == 'T')
        {
            FmtS(GitleaksText.GetBytes(arg.Type!.Name));
            return;
        }

        if (verb == 'p')
        {
            FmtPointer(arg, 'p');
            return;
        }

        GoType type = arg.Type!;
        if (ReferenceEquals(type, GoType.Bool))
        {
            FmtBool(arg.Bool, verb);
        }
        else if (ReferenceEquals(type, GoType.Float32))
        {
            FmtFloat(arg.Float, 32, verb);
        }
        else if (ReferenceEquals(type, GoType.Float64))
        {
            FmtFloat(arg.Float, 64, verb);
        }
        else if (ReferenceEquals(type, GoType.Complex64))
        {
            FmtComplex(arg.Complex, 64, verb);
        }
        else if (ReferenceEquals(type, GoType.Complex128))
        {
            FmtComplex(arg.Complex, 128, verb);
        }
        else if (ReferenceEquals(type, GoType.Int) || ReferenceEquals(type, GoType.Int8) || ReferenceEquals(type, GoType.Int16) || ReferenceEquals(type, GoType.Int32) || ReferenceEquals(type, GoType.Int64))
        {
            FmtIntegerVerb(arg.Uint, signed: true, verb);
        }
        else if (ReferenceEquals(type, GoType.Uint) || ReferenceEquals(type, GoType.Uint8) || ReferenceEquals(type, GoType.Uint16) || ReferenceEquals(type, GoType.Uint32) || ReferenceEquals(type, GoType.Uint64) || ReferenceEquals(type, GoType.Uintptr))
        {
            FmtIntegerVerb(arg.Uint, signed: false, verb);
        }
        else if (ReferenceEquals(type, GoType.String))
        {
            FmtString(arg.StringBytes, verb);
        }
        else if (ReferenceEquals(type, s_byteSlice))
        {
            FmtBytes(arg, BytesOf(arg), verb, "[]byte");
        }
        else if (!HandleMethods(verb))
        {
            PrintValue(arg, verb, 0);
        }
    }

    private static byte[] BytesOf(GoValue slice)
    {
        GoSlice items = slice.Slice;
        var bytes = new byte[items.Length];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)items[i].Uint;
        }

        return bytes;
    }

    private bool HandleMethods(int verb)
    {
        if (_erroring)
        {
            return false;
        }

        GoType type = _arg.Type!;
        if (verb == 'w')
        {
            BadVerb(verb);
            return true;
        }

        if (_sharpV)
        {
            if (type.HasStringMethod("GoString"))
            {
                CallStringMethod("GoString", verb, sharpVText: true);
                return true;
            }

            return false;
        }

        if (verb is 'v' or 's' or 'x' or 'X' or 'q')
        {
            if (type.HasStringMethod("Error"))
            {
                CallStringMethod("Error", verb, sharpVText: false);
                return true;
            }

            if (type.HasStringMethod("String"))
            {
                CallStringMethod("String", verb, sharpVText: false);
                return true;
            }
        }

        return false;
    }

    private void CallStringMethod(string name, int verb, bool sharpVText)
    {
        GoValue arg = _arg;
        byte[] text;
        try
        {
            GoMethodCaller.TryCallStringMethod(arg, name, out text);
        }
        catch (GoCallException exception)
        {
            CatchPanic(arg, verb, name, exception);
            return;
        }

        if (sharpVText)
        {
            FmtS(text);
        }
        else
        {
            FmtString(text, verb);
        }
    }

    private void CatchPanic(GoValue arg, int verb, string method, GoCallException exception)
    {
        if (arg.Kind == GoKind.Pointer && arg.IsNil)
        {
            _buf.AppendAscii("<nil>");
            return;
        }

        if (_panicking)
        {
            throw exception;
        }

        (bool widPresent, bool precPresent, bool minus, bool plus, bool sharp, bool space, bool zero, bool plusV, bool sharpV, int wid, int prec) saved =
            (_widPresent, _precPresent, _minus, _plus, _sharp, _space, _zero, _plusV, _sharpV, _wid, _prec);
        ClearFlags();
        _buf.AppendAscii("%!");
        _buf.AppendRune(verb);
        _buf.AppendAscii("(PANIC=");
        _buf.AppendAscii(method);
        _buf.AppendAscii(" method: ");
        _panicking = true;
        PrintArg(GoValue.FromString(exception.GoMessage), 'v');
        _panicking = false;
        _buf.Append((byte)')');
        (_widPresent, _precPresent, _minus, _plus, _sharp, _space, _zero, _plusV, _sharpV, _wid, _prec) = saved;
    }

    private void PrintValue(GoValue value, int verb, int depth)
    {
        GoStackGuard.Enter();
        if (depth > 0 && value.IsValid && value.CanInterface)
        {
            _arg = value.ToInterface();
            if (_arg.IsValid && HandleMethods(verb))
            {
                return;
            }
        }

        _arg = default;
        _value = value;
        switch (value.Kind)
        {
            case GoKind.Invalid:
                if (depth == 0)
                {
                    _buf.AppendAscii("<invalid reflect.Value>");
                }
                else if (verb == 'v')
                {
                    _buf.AppendAscii("<nil>");
                }
                else
                {
                    BadVerb(verb);
                }

                break;
            case GoKind.Bool:
                FmtBool(value.Bool, verb);
                break;
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                FmtIntegerVerb(value.Uint, signed: true, verb);
                break;
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                FmtIntegerVerb(value.Uint, signed: false, verb);
                break;
            case GoKind.Float32:
                FmtFloat(value.Float, 32, verb);
                break;
            case GoKind.Float64:
                FmtFloat(value.Float, 64, verb);
                break;
            case GoKind.Complex64:
                FmtComplex(value.Complex, 64, verb);
                break;
            case GoKind.Complex128:
                FmtComplex(value.Complex, 128, verb);
                break;
            case GoKind.String:
                FmtString(value.StringBytes, verb);
                break;
            case GoKind.Map:
                PrintMap(value, verb, depth);
                break;
            case GoKind.Struct:
                PrintStruct(value, verb, depth);
                break;
            case GoKind.Interface:
                GoValue inner = value.Elem();
                if (!inner.IsValid)
                {
                    if (_sharpV)
                    {
                        _buf.AppendText(value.Type!.Name);
                        _buf.AppendAscii("(nil)");
                    }
                    else
                    {
                        _buf.AppendAscii("<nil>");
                    }
                }
                else
                {
                    PrintValue(inner, verb, depth + 1);
                }

                break;
            case GoKind.Array:
            case GoKind.Slice:
                PrintSlice(value, verb, depth);
                break;
            case GoKind.Pointer:
                if (depth == 0 && !value.IsNil)
                {
                    GoValue target = value.Elem();
                    if (target.Kind is GoKind.Array or GoKind.Slice or GoKind.Struct or GoKind.Map)
                    {
                        _buf.Append((byte)'&');
                        PrintValue(target, verb, depth + 1);
                        return;
                    }
                }

                FmtPointer(value, verb);
                break;
            case GoKind.Chan:
            case GoKind.Func:
            case GoKind.UnsafePointer:
                FmtPointer(value, verb);
                break;
            default:
                _buf.Append((byte)'?');
                _buf.AppendText(value.Type!.Name);
                _buf.Append((byte)'?');
                break;
        }
    }

    private void PrintMap(GoValue value, int verb, int depth)
    {
        // Go's printValue has no cycle check (fmt/print.go), so a map reached again while it is being printed is
        // printed again in full, the same way each time, until the goroutine stack overflows. Stopping where the map
        // is reached again ends with the same fatal error without first filling the stack.
        GoMap map = value.Map;
        if (!map.IsNil && !(_printingMaps ??= new HashSet<GoMap>(ReferenceEqualityComparer.Instance)).Add(map))
        {
            throw new GoFatalException(GoStackGuard.StackOverflowMessage);
        }

        try
        {
            PrintMapEntries(value, verb, depth);
        }
        finally
        {
            if (!map.IsNil)
            {
                _printingMaps!.Remove(map);
            }
        }
    }

    private void PrintMapEntries(GoValue value, int verb, int depth)
    {
        if (_sharpV)
        {
            _buf.AppendText(value.Type!.Name);
            if (value.IsNil)
            {
                _buf.AppendAscii("(nil)");
                return;
            }

            _buf.Append((byte)'{');
        }
        else
        {
            _buf.AppendAscii("map[");
        }

        bool first = true;
        foreach (KeyValuePair<GoValue, GoValue> entry in GoFmtSort.Sort(value))
        {
            if (!first)
            {
                if (_sharpV)
                {
                    _buf.AppendAscii(", ");
                }
                else
                {
                    _buf.Append((byte)' ');
                }
            }

            first = false;
            PrintValue(entry.Key.WithFlags(value.Flags & GoValueFlags.ReadOnly), verb, depth + 1);
            _buf.Append((byte)':');
            PrintValue(entry.Value.WithFlags(value.Flags & GoValueFlags.ReadOnly), verb, depth + 1);
        }

        _buf.Append(_sharpV ? (byte)'}' : (byte)']');
    }

    private void PrintStruct(GoValue value, int verb, int depth)
    {
        if (_sharpV)
        {
            _buf.AppendText(value.Type!.Name);
        }

        _buf.Append((byte)'{');
        IReadOnlyList<GoStructField> fields = value.Type!.Fields;
        for (int i = 0; i < fields.Count; i++)
        {
            if (i > 0)
            {
                if (_sharpV)
                {
                    _buf.AppendAscii(", ");
                }
                else
                {
                    _buf.Append((byte)' ');
                }
            }

            if (_plusV || _sharpV)
            {
                _buf.AppendText(fields[i].Name);
                _buf.Append((byte)':');
            }

            GoValue field = value.Field(i);
            if (field.Kind == GoKind.Interface && !field.IsNil)
            {
                field = field.Elem();
            }

            PrintValue(field, verb, depth + 1);
        }

        _buf.Append((byte)'}');
    }

    private void PrintSlice(GoValue value, int verb, int depth)
    {
        GoType type = value.Type!;
        if (verb is 's' or 'q' or 'x' or 'X' && type.Elem!.Kind == GoKind.Uint8)
        {
            FmtBytes(value, BytesOf(value), verb, type.Name);
            return;
        }

        if (_sharpV)
        {
            _buf.AppendText(type.Name);
            if (value.Kind == GoKind.Slice && value.IsNil)
            {
                _buf.AppendAscii("(nil)");
                return;
            }

            _buf.Append((byte)'{');
            for (int i = 0; i < value.Len(); i++)
            {
                if (i > 0)
                {
                    _buf.AppendAscii(", ");
                }

                PrintValue(value.Index(i), verb, depth + 1);
            }

            _buf.Append((byte)'}');
        }
        else
        {
            _buf.Append((byte)'[');
            for (int i = 0; i < value.Len(); i++)
            {
                if (i > 0)
                {
                    _buf.Append((byte)' ');
                }

                PrintValue(value.Index(i), verb, depth + 1);
            }

            _buf.Append((byte)']');
        }
    }

    private void FmtBool(bool value, int verb)
    {
        if (verb is 't' or 'v')
        {
            PadString(value ? "true"u8 : "false"u8);
        }
        else
        {
            BadVerb(verb);
        }
    }

    private void Fmt0x64(ulong value, bool leading0x)
    {
        bool sharp = _sharp;
        _sharp = leading0x;
        FmtInteger(value, 16, signed: false, 'v', LowerDigits);
        _sharp = sharp;
    }

    private void FmtIntegerVerb(ulong value, bool signed, int verb)
    {
        switch (verb)
        {
            case 'v':
                if (_sharpV && !signed)
                {
                    Fmt0x64(value, leading0x: true);
                }
                else
                {
                    FmtInteger(value, 10, signed, verb, LowerDigits);
                }

                break;
            case 'd':
                FmtInteger(value, 10, signed, verb, LowerDigits);
                break;
            case 'b':
                FmtInteger(value, 2, signed, verb, LowerDigits);
                break;
            case 'o':
            case 'O':
                FmtInteger(value, 8, signed, verb, LowerDigits);
                break;
            case 'x':
                FmtInteger(value, 16, signed, verb, LowerDigits);
                break;
            case 'X':
                FmtInteger(value, 16, signed, verb, UpperDigits);
                break;
            case 'c':
                FmtC(value);
                break;
            case 'q':
                FmtQc(value);
                break;
            case 'U':
                FmtUnicode(value);
                break;
            default:
                BadVerb(verb);
                break;
        }
    }

    private void FmtFloat(double value, int size, int verb)
    {
        switch (verb)
        {
            case 'v':
                FormatFloat(value, size, 'g', -1);
                break;
            case 'b':
            case 'g':
            case 'G':
            case 'x':
            case 'X':
                FormatFloat(value, size, verb, -1);
                break;
            case 'f':
            case 'e':
            case 'E':
                FormatFloat(value, size, verb, 6);
                break;
            case 'F':
                FormatFloat(value, size, 'f', 6);
                break;
            default:
                BadVerb(verb);
                break;
        }
    }

    private void FmtComplex(System.Numerics.Complex value, int size, int verb)
    {
        switch (verb)
        {
            case 'v':
            case 'b':
            case 'g':
            case 'G':
            case 'x':
            case 'X':
            case 'f':
            case 'F':
            case 'e':
            case 'E':
                bool oldPlus = _plus;
                _buf.Append((byte)'(');
                FmtFloat(value.Real, size / 2, verb);
                _plus = true;
                FmtFloat(value.Imaginary, size / 2, verb);
                _buf.AppendAscii("i)");
                _plus = oldPlus;
                break;
            default:
                BadVerb(verb);
                break;
        }
    }

    private void FmtString(byte[] value, int verb)
    {
        switch (verb)
        {
            case 'v':
                if (_sharpV)
                {
                    FmtQ(value);
                }
                else
                {
                    FmtS(value);
                }

                break;
            case 's':
                FmtS(value);
                break;
            case 'x':
                FmtSbx(value, LowerDigits);
                break;
            case 'X':
                FmtSbx(value, UpperDigits);
                break;
            case 'q':
                FmtQ(value);
                break;
            default:
                BadVerb(verb);
                break;
        }
    }

    private void FmtBytes(GoValue original, byte[] value, int verb, string typeString)
    {
        switch (verb)
        {
            case 'v':
            case 'd':
                if (_sharpV)
                {
                    _buf.AppendText(typeString);
                    if (original.Kind == GoKind.Slice && original.IsNil)
                    {
                        _buf.AppendAscii("(nil)");
                        return;
                    }

                    _buf.Append((byte)'{');
                    for (int i = 0; i < value.Length; i++)
                    {
                        if (i > 0)
                        {
                            _buf.AppendAscii(", ");
                        }

                        Fmt0x64(value[i], leading0x: true);
                    }

                    _buf.Append((byte)'}');
                }
                else
                {
                    _buf.Append((byte)'[');
                    for (int i = 0; i < value.Length; i++)
                    {
                        if (i > 0)
                        {
                            _buf.Append((byte)' ');
                        }

                        FmtInteger(value[i], 10, signed: false, verb, LowerDigits);
                    }

                    _buf.Append((byte)']');
                }

                break;
            case 's':
                FmtS(value);
                break;
            case 'x':
                FmtSbx(value, LowerDigits);
                break;
            case 'X':
                FmtSbx(value, UpperDigits);
                break;
            case 'q':
                FmtQ(value);
                break;
            default:
                PrintValue(original, verb, 0);
                break;
        }
    }

    private void FmtPointer(GoValue value, int verb)
    {
        ulong address;
        switch (value.Kind)
        {
            case GoKind.Chan:
            case GoKind.Func:
            case GoKind.UnsafePointer:
                address = 0;
                break;
            case GoKind.Map:
                address = value.Map.Address;
                break;
            case GoKind.Pointer:
                address = value.Pointer?.Address ?? 0;
                break;
            case GoKind.Slice:
                address = value.IsNil ? 0 : value.Slice.Address;
                break;
            default:
                BadVerb(verb);
                return;
        }

        switch (verb)
        {
            case 'v':
                if (_sharpV)
                {
                    _buf.Append((byte)'(');
                    _buf.AppendText(value.Type!.Name);
                    _buf.AppendAscii(")(");
                    if (address == 0)
                    {
                        _buf.AppendAscii("nil");
                    }
                    else
                    {
                        Fmt0x64(address, leading0x: true);
                    }

                    _buf.Append((byte)')');
                }
                else if (address == 0)
                {
                    PadString("<nil>"u8);
                }
                else
                {
                    Fmt0x64(address, !_sharp);
                }

                break;
            case 'p':
                Fmt0x64(address, !_sharp);
                break;
            case 'b':
            case 'o':
            case 'd':
            case 'x':
            case 'X':
                FmtIntegerVerb(address, signed: false, verb);
                break;
            default:
                BadVerb(verb);
                break;
        }
    }

    private void WritePadding(int n)
    {
        if (n <= 0)
        {
            return;
        }

        _buf.Append(_zero && !_minus ? (byte)'0' : (byte)' ', n);
    }

    private void Pad(ReadOnlySpan<byte> b)
    {
        if (!_widPresent || _wid == 0)
        {
            _buf.Append(b);
            return;
        }

        int width = _wid - GoUtf8.RuneCount(b);
        if (!_minus)
        {
            WritePadding(width);
            _buf.Append(b);
        }
        else
        {
            _buf.Append(b);
            WritePadding(width);
        }
    }

    private void PadString(ReadOnlySpan<byte> s)
    {
        Pad(s);
    }

    private void FmtUnicode(ulong u)
    {
        int prec = 4;
        if (_precPresent && _prec > 4)
        {
            prec = _prec;
        }

        var digits = new List<byte>();
        ulong value = u;
        while (value >= 16)
        {
            digits.Add((byte)UpperDigits[(int)(value & 0xF)]);
            prec--;
            value >>= 4;
        }

        digits.Add((byte)UpperDigits[(int)value]);
        prec--;
        while (prec > 0)
        {
            digits.Add((byte)'0');
            prec--;
        }

        var output = new GoByteBuilder();
        output.AppendAscii("U+");
        for (int i = digits.Count - 1; i >= 0; i--)
        {
            output.Append(digits[i]);
        }

        if (_sharp && u <= GoUtf8.MaxRune && GoStrconv.IsPrint((int)u))
        {
            output.AppendAscii(" '");
            output.AppendRune((int)u);
            output.Append((byte)'\'');
        }

        bool oldZero = _zero;
        _zero = false;
        Pad(output.AsSpan());
        _zero = oldZero;
    }

    private void FmtInteger(ulong u, int numberBase, bool signed, int verb, string digits)
    {
        bool negative = signed && (long)u < 0;
        if (negative)
        {
            u = unchecked(0 - u);
        }

        int bufferSize = 68;
        if (_widPresent || _precPresent)
        {
            int width = 3 + _wid + _prec;
            if (width > bufferSize)
            {
                bufferSize = width;
            }
        }

        var buf = new byte[bufferSize];
        int prec = 0;
        if (_precPresent)
        {
            prec = _prec;
            if (prec == 0 && u == 0)
            {
                bool oldZero = _zero;
                _zero = false;
                WritePadding(_wid);
                _zero = oldZero;
                return;
            }
        }
        else if (_zero && !_minus && _widPresent)
        {
            prec = _wid;
            if (negative || _plus || _space)
            {
                prec--;
            }
        }

        int i = buf.Length;
        switch (numberBase)
        {
            case 10:
                while (u >= 10)
                {
                    i--;
                    ulong next = u / 10;
                    buf[i] = (byte)('0' + (u - (next * 10)));
                    u = next;
                }

                break;
            case 16:
                while (u >= 16)
                {
                    i--;
                    buf[i] = (byte)digits[(int)(u & 0xF)];
                    u >>= 4;
                }

                break;
            case 8:
                while (u >= 8)
                {
                    i--;
                    buf[i] = (byte)('0' + (u & 7));
                    u >>= 3;
                }

                break;
            case 2:
                while (u >= 2)
                {
                    i--;
                    buf[i] = (byte)('0' + (u & 1));
                    u >>= 1;
                }

                break;
        }

        i--;
        buf[i] = (byte)digits[(int)u];
        while (i > 0 && prec > buf.Length - i)
        {
            i--;
            buf[i] = (byte)'0';
        }

        if (_sharp)
        {
            switch (numberBase)
            {
                case 2:
                    i--;
                    buf[i] = (byte)'b';
                    i--;
                    buf[i] = (byte)'0';
                    break;
                case 8:
                    if (buf[i] != '0')
                    {
                        i--;
                        buf[i] = (byte)'0';
                    }

                    break;
                case 16:
                    i--;
                    buf[i] = (byte)digits[16];
                    i--;
                    buf[i] = (byte)'0';
                    break;
            }
        }

        if (verb == 'O')
        {
            i--;
            buf[i] = (byte)'o';
            i--;
            buf[i] = (byte)'0';
        }

        if (negative)
        {
            i--;
            buf[i] = (byte)'-';
        }
        else if (_plus)
        {
            i--;
            buf[i] = (byte)'+';
        }
        else if (_space)
        {
            i--;
            buf[i] = (byte)' ';
        }

        bool savedZero = _zero;
        _zero = false;
        Pad(buf.AsSpan(i));
        _zero = savedZero;
    }

    private ReadOnlySpan<byte> Truncate(ReadOnlySpan<byte> b)
    {
        if (_precPresent)
        {
            int n = _prec;
            for (int i = 0; i < b.Length;)
            {
                n--;
                if (n < 0)
                {
                    return b[..i];
                }

                int width = 1;
                if (b[i] >= GoUtf8.RuneSelf)
                {
                    GoUtf8.DecodeRune(b[i..], out width);
                }

                i += width;
            }
        }

        return b;
    }

    private void FmtS(ReadOnlySpan<byte> s)
    {
        Pad(Truncate(s));
    }

    private void FmtSbx(ReadOnlySpan<byte> s, string digits)
    {
        int length = s.Length;
        if (_precPresent && _prec < length)
        {
            length = _prec;
        }

        int width = 2 * length;
        if (width > 0)
        {
            if (_space)
            {
                if (_sharp)
                {
                    width *= 2;
                }

                width += length - 1;
            }
            else if (_sharp)
            {
                width += 2;
            }
        }
        else
        {
            if (_widPresent)
            {
                WritePadding(_wid);
            }

            return;
        }

        if (_widPresent && _wid > width && !_minus)
        {
            WritePadding(_wid - width);
        }

        if (_sharp)
        {
            _buf.Append((byte)'0');
            _buf.Append((byte)digits[16]);
        }

        for (int i = 0; i < length; i++)
        {
            if (_space && i > 0)
            {
                _buf.Append((byte)' ');
                if (_sharp)
                {
                    _buf.Append((byte)'0');
                    _buf.Append((byte)digits[16]);
                }
            }

            byte c = s[i];
            _buf.Append((byte)digits[c >> 4]);
            _buf.Append((byte)digits[c & 0xF]);
        }

        if (_widPresent && _wid > width && _minus)
        {
            WritePadding(_wid - width);
        }
    }

    private void FmtQ(ReadOnlySpan<byte> s)
    {
        s = Truncate(s);
        if (_sharp && GoStrconv.CanBackquote(s))
        {
            var quoted = new GoByteBuilder(s.Length + 2);
            quoted.Append((byte)'`');
            quoted.Append(s);
            quoted.Append((byte)'`');
            PadString(quoted.AsSpan());
            return;
        }

        Pad(_plus ? GoStrconv.QuoteToAscii(s) : GoStrconv.Quote(s));
    }

    private void FmtC(ulong c)
    {
        int r = c > GoUtf8.MaxRune ? GoUtf8.RuneError : (int)c;
        var buffer = new GoByteBuilder(4);
        buffer.AppendRune(r);
        Pad(buffer.AsSpan());
    }

    private void FmtQc(ulong c)
    {
        int r = c > GoUtf8.MaxRune ? GoUtf8.RuneError : (int)c;
        Pad(GoStrconv.QuoteRune(r, _plus, graphicOnly: false));
    }

    private void FormatFloat(double value, int size, int verb, int prec)
    {
        if (_precPresent)
        {
            prec = _prec;
        }

        string text = GoStrconv.FormatFloat(value, (char)verb, prec, size);
        var num = new List<byte>(text.Length + 8);
        if (text[0] is '-' or '+')
        {
            foreach (char ch in text)
            {
                num.Add((byte)ch);
            }
        }
        else
        {
            num.Add((byte)'+');
            foreach (char ch in text)
            {
                num.Add((byte)ch);
            }
        }

        if (_space && num[0] == '+' && !_plus)
        {
            num[0] = (byte)' ';
        }

        if (num[1] is (byte)'I' or (byte)'N')
        {
            bool oldZero = _zero;
            _zero = false;
            if (num[1] == 'N' && !_space && !_plus)
            {
                num.RemoveAt(0);
            }

            Pad([.. num]);
            _zero = oldZero;
            return;
        }

        if (_sharp && verb != 'b')
        {
            int digits = 0;
            if (verb is 'v' or 'g' or 'G' or 'x')
            {
                digits = prec;
                if (digits == -1)
                {
                    digits = 6;
                }
            }

            var tail = new List<byte>();
            bool hasDecimalPoint = false;
            bool sawNonzeroDigit = false;
            for (int i = 1; i < num.Count; i++)
            {
                byte ch = num[i];
                if (ch == '.')
                {
                    hasDecimalPoint = true;
                }
                else if (ch is (byte)'p' or (byte)'P')
                {
                    tail.AddRange(num.GetRange(i, num.Count - i));
                    num.RemoveRange(i, num.Count - i);
                }
                else if (ch is (byte)'e' or (byte)'E' && verb != 'x' && verb != 'X')
                {
                    tail.AddRange(num.GetRange(i, num.Count - i));
                    num.RemoveRange(i, num.Count - i);
                }
                else
                {
                    if (ch != '0')
                    {
                        sawNonzeroDigit = true;
                    }

                    if (sawNonzeroDigit)
                    {
                        digits--;
                    }
                }
            }

            if (!hasDecimalPoint)
            {
                if (num.Count == 2 && num[1] == '0')
                {
                    digits--;
                }

                num.Add((byte)'.');
            }

            while (digits > 0)
            {
                num.Add((byte)'0');
                digits--;
            }

            num.AddRange(tail);
        }

        byte[] bytes = [.. num];
        if (_plus || bytes[0] != '+')
        {
            if (_zero && !_minus && _widPresent && _wid > bytes.Length)
            {
                _buf.Append(bytes[0]);
                WritePadding(_wid - bytes.Length);
                _buf.Append(bytes.AsSpan(1));
                return;
            }

            Pad(bytes);
            return;
        }

        Pad(bytes.AsSpan(1));
    }
}

using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Shared value helpers for the Sprig functions: types, strval, and the
/// spf13/cast conversions Sprig uses.
/// </summary>
internal static class SprigValues
{
    /// <summary>Gets interface{}.</summary>
    public static GoType Any => GoType.EmptyInterface;

    /// <summary>Gets []interface{}.</summary>
    public static GoType Anys { get; } = GoType.SliceOf(GoType.EmptyInterface);

    /// <summary>Gets [][]interface{}.</summary>
    public static GoType AnysList { get; } = GoType.SliceOf(GoType.SliceOf(GoType.EmptyInterface));

    /// <summary>Gets []string.</summary>
    public static GoType Strings { get; } = GoType.SliceOf(GoType.String);

    /// <summary>Gets []int.</summary>
    public static GoType Ints { get; } = GoType.SliceOf(GoType.Int);

    /// <summary>Gets []float64.</summary>
    public static GoType Float64s { get; } = GoType.SliceOf(GoType.Float64);

    /// <summary>Gets []byte.</summary>
    public static GoType Bytes { get; } = GoType.SliceOf(GoType.Uint8);

    /// <summary>Gets map[string]interface{}.</summary>
    public static GoType Dict { get; } = GoType.MapOf(GoType.String, GoType.EmptyInterface);

    /// <summary>Gets []map[string]interface{}.</summary>
    public static GoType Dicts { get; } = GoType.SliceOf(GoType.MapOf(GoType.String, GoType.EmptyInterface));

    /// <summary>Gets map[string]string.</summary>
    public static GoType StringMap { get; } = GoType.MapOf(GoType.String, GoType.String);

    /// <summary>
    /// Creates a function signature.
    /// </summary>
    public static GoFuncSignature Sig(GoType[] parameters, params GoType[] results)
    {
        return new GoFuncSignature(parameters, isVariadic: false, results);
    }

    /// <summary>
    /// Creates a variadic function signature; the last parameter is the slice type.
    /// </summary>
    public static GoFuncSignature Variadic(GoType[] parameters, params GoType[] results)
    {
        return new GoFuncSignature(parameters, isVariadic: true, results);
    }

    /// <summary>Creates a Go string value from bytes.</summary>
    public static GoValue Str(byte[] value) => GoValue.FromString(value);

    /// <summary>Creates a Go string value from text in the GitleaksText convention.</summary>
    public static GoValue Str(string value) => GoValue.FromString(GitleaksText.GetBytes(value));

    /// <summary>Creates a Go int value.</summary>
    public static GoValue Int(long value) => GoValue.FromInt(value);

    /// <summary>Creates a Go int64 value.</summary>
    public static GoValue Int64(long value) => GoValue.FromInt(GoType.Int64, value);

    /// <summary>Creates a Go float64 value.</summary>
    public static GoValue Float(double value) => GoValue.FromFloat64(value);

    /// <summary>Creates a Go bool value.</summary>
    public static GoValue Bool(bool value) => GoValue.FromBool(value);

    /// <summary>
    /// Creates a []interface{} from dynamic values.
    /// </summary>
    public static GoValue AnyList(IReadOnlyList<GoValue> values)
    {
        var elements = new GoValue[values.Count];
        for (int i = 0; i < elements.Length; i++)
        {
            elements[i] = GoValue.FromInterface(GoType.EmptyInterface, values[i]);
        }

        return GoValue.FromSlice(Anys, GoSlice.Create(elements));
    }

    /// <summary>
    /// Creates a []string from byte strings.
    /// </summary>
    public static GoValue StringList(IReadOnlyList<byte[]> values)
    {
        var elements = new GoValue[values.Count];
        for (int i = 0; i < elements.Length; i++)
        {
            elements[i] = GoValue.FromString(values[i]);
        }

        return GoValue.FromSlice(Strings, GoSlice.Create(elements));
    }

    /// <summary>
    /// Reads the elements of a []string value.
    /// </summary>
    public static List<byte[]> ReadStrings(GoValue value)
    {
        var result = new List<byte[]>(value.Len());
        for (int i = 0; i < value.Len(); i++)
        {
            result.Add(value.Index(i).StringBytes);
        }

        return result;
    }

    /// <summary>
    /// Mirrors Sprig's strval.
    /// </summary>
    public static byte[] Strval(GoValue value)
    {
        if (ReferenceEquals(value.Type, GoType.String))
        {
            return value.StringBytes;
        }

        if (ReferenceEquals(value.Type, Bytes))
        {
            return ByteSlice(value);
        }

        if (value.IsValid)
        {
            if (GoMethodCaller.TryCallStringMethod(value, "Error", out byte[] error))
            {
                return error;
            }

            if (GoMethodCaller.TryCallStringMethod(value, "String", out byte[] text))
            {
                return text;
            }
        }

        return GoFmt.Sprintf("%v"u8, value);
    }

    /// <summary>
    /// Mirrors Sprig's strslice. A []string argument is returned as is, so
    /// callers that sort it change the caller's slice, as Sprig does.
    /// </summary>
    public static GoValue StrSlice(GoValue value)
    {
        if (ReferenceEquals(value.Type, Strings))
        {
            return value;
        }

        if (value.IsValid && value.Kind is GoKind.Slice or GoKind.Array)
        {
            var items = new List<byte[]>(value.Len());
            for (int i = 0; i < value.Len(); i++)
            {
                GoValue element = value.Index(i).ToInterface();
                if (element.IsValid)
                {
                    items.Add(Strval(element));
                }
            }

            return StringList(items);
        }

        return value.IsValid ? StringList([Strval(value)]) : StringList([]);
    }

    /// <summary>
    /// Reads a []byte value.
    /// </summary>
    public static byte[] ByteSlice(GoValue value)
    {
        var bytes = new byte[value.Len()];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)value.Index(i).Uint;
        }

        return bytes;
    }

    /// <summary>
    /// Mirrors cast's indirect: follows non-nil pointers.
    /// </summary>
    public static GoValue CastIndirect(GoValue value)
    {
        if (!value.IsValid || value.Kind != GoKind.Pointer)
        {
            return value;
        }

        while (value.Kind == GoKind.Pointer && !value.IsNil)
        {
            value = value.Elem();
        }

        return value.StripFlags();
    }

    /// <summary>
    /// Mirrors cast.ToInt64.
    /// </summary>
    public static long ToInt64(GoValue value)
    {
        value = CastIndirect(value);
        if (!value.IsValid)
        {
            return 0;
        }

        GoType type = value.Type!;
        if (ReferenceEquals(type, GoType.Int) || IsMonthOrWeekday(type))
        {
            return value.Int;
        }

        if (ReferenceEquals(type, GoType.Int64) || ReferenceEquals(type, GoType.Int32) || ReferenceEquals(type, GoType.Int16) || ReferenceEquals(type, GoType.Int8))
        {
            return value.Int;
        }

        if (ReferenceEquals(type, GoType.Uint) || ReferenceEquals(type, GoType.Uint64) || ReferenceEquals(type, GoType.Uint32) || ReferenceEquals(type, GoType.Uint16) || ReferenceEquals(type, GoType.Uint8))
        {
            return unchecked((long)value.Uint);
        }

        if (ReferenceEquals(type, GoType.Float64) || ReferenceEquals(type, GoType.Float32))
        {
            return GoConvert.Float64ToInt64(value.Float);
        }

        if (ReferenceEquals(type, GoType.String))
        {
            byte[] text = TrimZeroDecimal(value.StringBytes);
            return GoStrconv.TryParseInt(text, 0, 0, out long parsed, out _) ? parsed : 0;
        }

        if (ReferenceEquals(type, GoType.Bool))
        {
            return value.Bool ? 1 : 0;
        }

        return 0;
    }

    /// <summary>
    /// Mirrors cast.ToInt.
    /// </summary>
    public static long ToInt(GoValue value)
    {
        return ToInt64(value);
    }

    /// <summary>
    /// Mirrors cast.ToFloat64.
    /// </summary>
    public static double ToFloat64(GoValue value)
    {
        value = CastIndirect(value);
        if (!value.IsValid)
        {
            return 0;
        }

        GoType type = value.Type!;
        if (ReferenceEquals(type, GoType.Int) || IsMonthOrWeekday(type))
        {
            return value.Int;
        }

        if (ReferenceEquals(type, GoType.Float64) || ReferenceEquals(type, GoType.Float32))
        {
            return value.Float;
        }

        if (ReferenceEquals(type, GoType.Int64) || ReferenceEquals(type, GoType.Int32) || ReferenceEquals(type, GoType.Int16) || ReferenceEquals(type, GoType.Int8))
        {
            return value.Int;
        }

        if (ReferenceEquals(type, GoType.Uint) || ReferenceEquals(type, GoType.Uint64) || ReferenceEquals(type, GoType.Uint32) || ReferenceEquals(type, GoType.Uint16) || ReferenceEquals(type, GoType.Uint8))
        {
            return value.Uint;
        }

        if (ReferenceEquals(type, GoType.String))
        {
            return GoStrconv.TryParseFloat(value.StringBytes, 64, out double parsed, out _) ? parsed : 0;
        }

        if (ReferenceEquals(type, GoType.Bool))
        {
            return value.Bool ? 1 : 0;
        }

        return 0;
    }

    /// <summary>
    /// Mirrors Sprig's empty.
    /// </summary>
    public static bool Empty(GoValue value)
    {
        if (!value.IsValid)
        {
            return true;
        }

        switch (value.Kind)
        {
            case GoKind.Array:
            case GoKind.Slice:
            case GoKind.Map:
            case GoKind.String:
                return value.Len() == 0;
            case GoKind.Bool:
                return !value.Bool;
            case GoKind.Complex64:
            case GoKind.Complex128:
                return value.Complex == System.Numerics.Complex.Zero;
            case GoKind.Int:
            case GoKind.Int8:
            case GoKind.Int16:
            case GoKind.Int32:
            case GoKind.Int64:
                return value.Int == 0;
            case GoKind.Uint:
            case GoKind.Uint8:
            case GoKind.Uint16:
            case GoKind.Uint32:
            case GoKind.Uint64:
            case GoKind.Uintptr:
                return value.Uint == 0;
            case GoKind.Float32:
            case GoKind.Float64:
                return value.Float == 0;
            case GoKind.Struct:
                return false;
            default:
                return value.IsNil;
        }
    }

    /// <summary>
    /// Gets reflect.TypeOf(v).Kind() for an interface{} argument, panicking
    /// with Go's nil dereference error for nil as Sprig's list functions do.
    /// </summary>
    public static GoKind KindOrPanic(GoValue value)
    {
        if (!value.IsValid)
        {
            throw new GoCallException(GoMethodCaller.NilDereference);
        }

        return value.Kind;
    }

    /// <summary>
    /// Asserts an interface{} value is map[string]interface{} as Go's type assertion does.
    /// </summary>
    public static GoValue AssertDict(GoValue value)
    {
        if (ReferenceEquals(value.Type, Dict))
        {
            return value;
        }

        string actual = value.IsValid ? value.Type!.Name : "nil";
        throw new GoCallException("interface conversion: interface {} is " + actual + ", not map[string]interface {}");
    }

    /// <summary>
    /// Asserts an interface{} value is string as Go's type assertion does.
    /// </summary>
    public static byte[] AssertString(GoValue value)
    {
        if (ReferenceEquals(value.Type, GoType.String))
        {
            return value.StringBytes;
        }

        string actual = value.IsValid ? value.Type!.Name : "nil";
        throw new GoCallException("interface conversion: interface {} is " + actual + ", not string");
    }

    private static bool IsMonthOrWeekday(GoType type)
    {
        return string.Equals(type.Name, "time.Month", StringComparison.Ordinal) || string.Equals(type.Name, "time.Weekday", StringComparison.Ordinal);
    }

    private static byte[] TrimZeroDecimal(byte[] s)
    {
        bool foundZero = false;
        for (int i = s.Length; i > 0; i--)
        {
            switch (s[i - 1])
            {
                case (byte)'.':
                    if (foundZero)
                    {
                        return s.AsSpan(0, i - 1).ToArray();
                    }

                    break;
                case (byte)'0':
                    foundZero = true;
                    break;
                default:
                    return s;
            }
        }

        return s;
    }
}

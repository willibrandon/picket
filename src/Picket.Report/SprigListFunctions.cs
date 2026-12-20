using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's list.go functions.
/// </summary>
internal static class SprigListFunctions
{
    /// <summary>
    /// Adds the list functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType any = SprigValues.Any;
        GoType anys = SprigValues.Anys;
        GoFuncSignature listOf = SprigValues.Variadic([anys], anys);
        SprigFunctions.Add(functions, "list", listOf, static args => SprigValues.AnyList(args));
        SprigFunctions.Add(functions, "tuple", listOf, static args => SprigValues.AnyList(args));
        GoFuncSignature push = SprigValues.Sig([any, any], anys);
        GoFuncSignature mustPush = SprigValues.Sig([any, any], anys, GoType.Error);
        SprigFunctions.Add(functions, "append", push, static args => Panicking(MustPush(args[0], args[1], prepend: false)));
        SprigFunctions.Add(functions, "push", push, static args => Panicking(MustPush(args[0], args[1], prepend: false)));
        SprigFunctions.Add(functions, "mustAppend", mustPush, static args => Panicking(MustPush(args[0], args[1], prepend: false)));
        SprigFunctions.Add(functions, "mustPush", mustPush, static args => Panicking(MustPush(args[0], args[1], prepend: false)));
        SprigFunctions.Add(functions, "prepend", push, static args => Panicking(MustPush(args[0], args[1], prepend: true)));
        SprigFunctions.Add(functions, "mustPrepend", mustPush, static args => Panicking(MustPush(args[0], args[1], prepend: true)));
        SprigFunctions.Add(functions, "chunk", SprigValues.Sig([GoType.Int, any], SprigValues.AnysList), static args => Panicking(MustChunk(args[0].Int, args[1])));
        SprigFunctions.Add(functions, "mustChunk", SprigValues.Sig([GoType.Int, any], SprigValues.AnysList, GoType.Error), static args => Panicking(MustChunk(args[0].Int, args[1])));
        GoFuncSignature pick = SprigValues.Sig([any], any);
        GoFuncSignature mustPick = SprigValues.Sig([any], any, GoType.Error);
        SprigFunctions.Add(functions, "last", pick, static args => Panicking(MustEnd(args[0], "last")));
        SprigFunctions.Add(functions, "mustLast", mustPick, static args => Panicking(MustEnd(args[0], "last")));
        SprigFunctions.Add(functions, "first", pick, static args => Panicking(MustEnd(args[0], "first")));
        SprigFunctions.Add(functions, "mustFirst", mustPick, static args => Panicking(MustEnd(args[0], "first")));
        GoFuncSignature part = SprigValues.Sig([any], anys);
        GoFuncSignature mustPart = SprigValues.Sig([any], anys, GoType.Error);
        SprigFunctions.Add(functions, "rest", part, static args => Panicking(MustPart(args[0], "rest")));
        SprigFunctions.Add(functions, "mustRest", mustPart, static args => Panicking(MustPart(args[0], "rest")));
        SprigFunctions.Add(functions, "initial", part, static args => Panicking(MustPart(args[0], "initial")));
        SprigFunctions.Add(functions, "mustInitial", mustPart, static args => Panicking(MustPart(args[0], "initial")));
        SprigFunctions.Add(functions, "reverse", part, static args => Panicking(MustPart(args[0], "reverse")));
        SprigFunctions.Add(functions, "mustReverse", mustPart, static args => Panicking(MustPart(args[0], "reverse")));
        SprigFunctions.Add(functions, "compact", part, static args => Panicking(MustPart(args[0], "compact")));
        SprigFunctions.Add(functions, "mustCompact", mustPart, static args => Panicking(MustPart(args[0], "compact")));
        SprigFunctions.Add(functions, "uniq", part, static args => Panicking(MustPart(args[0], "uniq")));
        SprigFunctions.Add(functions, "mustUniq", mustPart, static args => Panicking(MustPart(args[0], "uniq")));
        SprigFunctions.Add(functions, "sortAlpha", SprigValues.Sig([any], SprigValues.Strings), static args => SortAlpha(args[0]));
        GoFuncSignature without = SprigValues.Variadic([any, anys], anys);
        SprigFunctions.Add(functions, "without", without, static args => Panicking(MustWithout(args[0], args[1..])));
        SprigFunctions.Add(functions, "mustWithout", SprigValues.Variadic([any, anys], anys, GoType.Error), static args => Panicking(MustWithout(args[0], args[1..])));
        SprigFunctions.Add(functions, "has", SprigValues.Sig([any, any], GoType.Bool), static args => Panicking(MustHas(args[0], args[1])));
        SprigFunctions.Add(functions, "mustHas", SprigValues.Sig([any, any], GoType.Bool, GoType.Error), static args => Panicking(MustHas(args[0], args[1])));
        SprigFunctions.Add(functions, "slice", SprigValues.Variadic([any, anys], any), static args => Panicking(MustSlice(args[0], args[1..])));
        SprigFunctions.Add(functions, "mustSlice", SprigValues.Variadic([any, anys], any, GoType.Error), static args => Panicking(MustSlice(args[0], args[1..])));
        SprigFunctions.Add(functions, "concat", SprigValues.Variadic([anys], any), Concat);
    }

    private static GoValue Panicking((GoValue Value, byte[]? Error) result)
    {
        if (result.Error is not null)
        {
            throw new GoCallException(result.Error);
        }

        return result.Value;
    }

    private static bool IsList(GoKind kind) => kind is GoKind.Slice or GoKind.Array;

    private static byte[] KindError(string prefix, GoKind kind, string suffix = "")
    {
        return GitleaksText.GetBytes(prefix + GoType.KindToString(kind) + suffix);
    }

    private static List<GoValue> Elements(GoValue list)
    {
        int length = list.Len();
        var elements = new List<GoValue>(length);
        for (int i = 0; i < length; i++)
        {
            elements.Add(list.Index(i).ToInterface());
        }

        return elements;
    }

    private static (GoValue, byte[]?) MustPush(GoValue list, GoValue value, bool prepend)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError(prepend ? "Cannot prepend on type " : "Cannot push on type ", kind));
        }

        List<GoValue> elements = Elements(list);
        if (prepend)
        {
            elements.Insert(0, value);
        }
        else
        {
            elements.Add(value);
        }

        return (SprigValues.AnyList(elements), null);
    }

    private static (GoValue, byte[]?) MustChunk(long size, GoValue list)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError("Cannot chunk type ", kind));
        }

        int length = list.Len();
        long count = GoConvert.Float64ToInt64(Math.Floor((double)(length - 1) / size) + 1);
        if (count < 0 || count > int.MaxValue)
        {
            throw new GoCallException("runtime error: makeslice: len out of range");
        }

        var chunks = new GoValue[count];
        for (long i = 0; i < count; i++)
        {
            long chunkLength = size;
            if (i == count - 1)
            {
                chunkLength = GoConvert.Float64ToInt64(Math.Floor((double)length % size));
                if (chunkLength == 0)
                {
                    chunkLength = size;
                }
            }

            if (chunkLength < 0 || chunkLength > int.MaxValue)
            {
                throw new GoCallException("runtime error: makeslice: len out of range");
            }

            var chunk = new GoValue[chunkLength];
            for (long j = 0; j < chunkLength; j++)
            {
                long index = (i * size) + j;
                if (index < 0 || index >= length)
                {
                    throw new GoCallException(kind == GoKind.Array ? "reflect: array index out of range" : "reflect: slice index out of range");
                }

                chunk[j] = GoValue.FromInterface(SprigValues.Any, list.Index((int)index).ToInterface());
            }

            chunks[i] = GoValue.FromSlice(SprigValues.Anys, GoSlice.Create(chunk));
        }

        return (GoValue.FromSlice(SprigValues.AnysList, GoSlice.Create(chunks)), null);
    }

    private static (GoValue, byte[]?) MustEnd(GoValue list, string which)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError("Cannot find " + which + " on type ", kind));
        }

        int length = list.Len();
        if (length == 0)
        {
            return (GoValue.Invalid, null);
        }

        return (list.Index(string.Equals(which, "first", StringComparison.Ordinal) ? 0 : length - 1).ToInterface(), null);
    }

    private static (GoValue, byte[]?) MustPart(GoValue list, string which)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            string prefix = which switch
            {
                "compact" => "Cannot compact on type ",
                _ => "Cannot find " + which + " on type ",
            };
            return (GoValue.Invalid, KindError(prefix, kind));
        }

        List<GoValue> elements = Elements(list);
        switch (which)
        {
            case "rest":
            case "initial":
                if (elements.Count == 0)
                {
                    return (GoValue.FromSlice(SprigValues.Anys, GoSlice.Nil), null);
                }

                elements.RemoveAt(string.Equals(which, "rest", StringComparison.Ordinal) ? 0 : elements.Count - 1);
                return (SprigValues.AnyList(elements), null);
            case "reverse":
                elements.Reverse();
                return (SprigValues.AnyList(elements), null);
            case "compact":
                return (SprigValues.AnyList(elements.FindAll(static item => !SprigValues.Empty(item))), null);
            default:
                var unique = new List<GoValue>();
                foreach (GoValue item in elements)
                {
                    if (!InList(unique, item))
                    {
                        unique.Add(item);
                    }
                }

                return (SprigValues.AnyList(unique), null);
        }
    }

    private static bool InList(IEnumerable<GoValue> haystack, GoValue needle)
    {
        foreach (GoValue item in haystack)
        {
            if (GoValueEquality.DeepEqual(needle, item))
            {
                return true;
            }
        }

        return false;
    }

    private static (GoValue, byte[]?) MustWithout(GoValue list, GoValue[] omit)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError("Cannot find without on type ", kind));
        }

        var result = new List<GoValue>();
        foreach (GoValue item in Elements(list))
        {
            if (!InList(omit, item))
            {
                result.Add(item);
            }
        }

        return (SprigValues.AnyList(result), null);
    }

    private static (GoValue, byte[]?) MustHas(GoValue needle, GoValue haystack)
    {
        if (!haystack.IsValid)
        {
            return (GoValue.FromBool(false), null);
        }

        GoKind kind = haystack.Kind;
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError("Cannot find has on type ", kind));
        }

        return (GoValue.FromBool(InList(Elements(haystack), needle)), null);
    }

    private static (GoValue, byte[]?) MustSlice(GoValue list, GoValue[] indices)
    {
        GoKind kind = SprigValues.KindOrPanic(list);
        if (!IsList(kind))
        {
            return (GoValue.Invalid, KindError("list should be type of slice or array but ", kind));
        }

        int length = list.Len();
        if (length == 0)
        {
            return (GoValue.Invalid, null);
        }

        long start = indices.Length > 0 ? SprigValues.ToInt(indices[0]) : 0;
        long end = indices.Length < 2 ? length : SprigValues.ToInt(indices[1]);
        if (kind == GoKind.Array)
        {
            throw new GoCallException("reflect.Value.Slice: slice of unaddressable array");
        }

        if (start < 0 || end < start || end > list.Cap())
        {
            throw new GoCallException("reflect.Value.Slice: slice index out of bounds");
        }

        return (GoValue.FromSlice(list.Type!, list.Slice.Reslice((int)start, (int)end, list.Cap())), null);
    }

    private static GoValue Concat(GoValue[] lists)
    {
        List<GoValue>? result = null;
        foreach (GoValue list in lists)
        {
            GoKind kind = SprigValues.KindOrPanic(list);
            if (!IsList(kind))
            {
                throw new GoCallException("Cannot concat type " + GoType.KindToString(kind) + " as list");
            }

            for (int i = 0; i < list.Len(); i++)
            {
                result ??= [];
                result.Add(list.Index(i).ToInterface());
            }
        }

        return result is null ? GoValue.FromSlice(SprigValues.Anys, GoSlice.Nil) : SprigValues.AnyList(result);
    }

    private static GoValue SortAlpha(GoValue list)
    {
        GoValue indirect = list;
        if (indirect.IsValid && indirect.Kind == GoKind.Pointer)
        {
            indirect = indirect.IsNil ? GoValue.Invalid : indirect.Elem();
        }

        if (indirect.IsValid && IsList(indirect.Kind))
        {
            GoValue strings = SprigValues.StrSlice(list);
            GoSlice slice = strings.Slice;
            var items = new byte[slice.Length][];
            for (int i = 0; i < items.Length; i++)
            {
                items[i] = slice[i].StringBytes;
            }

            Array.Sort(items, static (a, b) => a.AsSpan().SequenceCompareTo(b));
            for (int i = 0; i < items.Length; i++)
            {
                slice.Set(i, GoValue.FromString(items[i]));
            }

            return strings;
        }

        return SprigValues.StringList([SprigValues.Strval(list)]);
    }
}

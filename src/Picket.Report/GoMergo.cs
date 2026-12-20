namespace Picket.Report;

/// <summary>
/// Ports dario.cat/mergo v1.0.1's Merge and MergeWithOverwrite for the
/// map[string]interface{} destinations Sprig passes.
/// </summary>
internal static class GoMergo
{
    private static readonly byte[] s_differentTypes = "src and dst must be of same type"u8.ToArray();

    /// <summary>
    /// Merges src into dst. dst is replaced when it was a nil map. Returns
    /// mergo's error text, or null.
    /// </summary>
    public static byte[]? Merge(ref GoValue dst, GoValue src, bool overwrite)
    {
        GoValue current = dst.WithFlags(GoValueFlags.Addressable);
        var location = new GoMergoLocation(value => current = value.StripFlags().WithFlags(GoValueFlags.Addressable), identity: new object());
        var visited = new HashSet<(object, GoType)>();
        byte[]? error = DeepMerge(() => current, location, src, visited, 0, overwrite);
        dst = current.StripFlags();
        return error;
    }

    private static byte[]? DeepMerge(Func<GoValue> read, GoMergoLocation? location, GoValue src, HashSet<(object, GoType)> visited, int depth, bool overwrite)
    {
        GoStackGuard.Enter(depth);
        if (!src.IsValid)
        {
            return null;
        }

        GoValue dst = read();
        if (location is not null && dst.IsValid)
        {
            if (!visited.Add((location.Identity, dst.Type!)))
            {
                return null;
            }
        }

        switch (dst.Kind)
        {
            case GoKind.Struct:
                return MergeStruct(dst, location, src, visited, depth, overwrite);
            case GoKind.Map:
                return MergeMap(read, location, src, visited, depth, overwrite);
            case GoKind.Slice:
                if (location is null)
                {
                    return null;
                }

                if (!IsEmptyValue(src) && (overwrite || IsEmptyValue(dst)))
                {
                    location.Set(dst, src);
                }

                return null;
            case GoKind.Pointer:
            case GoKind.Interface:
                return MergePointer(dst, location, src, visited, depth, overwrite);
            default:
                if ((IsEmptyValue(dst) || overwrite) && !IsEmptyValue(src) && location is not null)
                {
                    location.Set(dst, src);
                }

                return null;
        }
    }

    private static byte[]? MergeStruct(GoValue dst, GoMergoLocation? location, GoValue src, HashSet<(object, GoType)> visited, int depth, bool overwrite)
    {
        IReadOnlyList<GoStructField> fields = dst.Type!.Fields;
        GoStruct? holder = dst.Struct;
        bool mergeable = false;
        foreach (GoStructField field in fields)
        {
            mergeable |= field.IsExported;
        }

        mergeable &= holder is not null;

        if (!mergeable)
        {
            if (location is not null && overwrite && !IsEmptyValue(src))
            {
                location.Set(dst, src);
            }

            return null;
        }

        for (int i = 0; i < fields.Count; i++)
        {
            if (src.Kind != GoKind.Struct)
            {
                throw new GoCallException("reflect: call of reflect.Value.Field on " + src.KindDescription() + " Value");
            }

            if (i >= src.Type!.Fields.Count)
            {
                throw new GoCallException("reflect: Field index out of range");
            }

            int index = i;
            GoMergoLocation? fieldLocation = location is not null && fields[i].IsExported
                ? new GoMergoLocation(value => holder!.Fields[index] = GoMergoLocation.Copy(value), identity: holder!, index)
                : null;
            byte[]? error = DeepMerge(() => FieldOf(dst, holder!, index, location is not null), fieldLocation, src.Field(i), visited, depth + 1, overwrite);
            if (error is not null)
            {
                return error;
            }
        }

        return null;
    }

    private static GoValue FieldOf(GoValue owner, GoStruct holder, int index, bool addressable)
    {
        GoValue field = owner.Type!.Fields[index].IsExported ? holder.Fields[index] : holder.Fields[index].WithFlags(GoValueFlags.ReadOnly);
        return addressable ? field.WithFlags(GoValueFlags.Addressable) : field;
    }

    private static byte[]? MergeMap(Func<GoValue> read, GoMergoLocation? location, GoValue src, HashSet<(object, GoType)> visited, int depth, bool overwrite)
    {
        GoValue dst = read();
        if (dst.IsNil && !ReflectIsNil(src))
        {
            if (location is null)
            {
                return null;
            }

            location.Set(dst, GoValue.FromMap(dst.Type!, GoMap.Create()));
            dst = read();
        }

        if (src.Kind != GoKind.Map)
        {
            if (overwrite && location is not null)
            {
                location.Set(dst, src);
            }

            return null;
        }

        var keys = new List<GoValue>();
        foreach (KeyValuePair<GoValue, GoValue> entry in src.Map.Entries())
        {
            keys.Add(entry.Key);
        }

        foreach (GoValue key in keys)
        {
            GoValue srcElement = src.MapIndex(key);
            if (!srcElement.IsValid)
            {
                continue;
            }

            GoValue dstElement = dst.MapIndex(key);
            if (srcElement.Kind is GoKind.Chan or GoKind.Func or GoKind.Map or GoKind.Interface or GoKind.Slice && srcElement.IsNil)
            {
                if (overwrite)
                {
                    SetMapIndex(dst, key, srcElement);
                }

                continue;
            }

            if (!srcElement.CanInterface)
            {
                continue;
            }

            GoValue srcDynamic = srcElement.ToInterface();
            GoKind srcKind = srcDynamic.Kind;
            switch (srcKind)
            {
                case GoKind.Struct:
                case GoKind.Pointer:
                case GoKind.Map:
                    GoValue dstMapElement = dstElement.IsValid ? dstElement.ToInterface() : GoValue.Invalid;
                    byte[]? error = DeepMerge(() => dstMapElement, null, srcDynamic, visited, depth + 1, overwrite);
                    if (error is not null)
                    {
                        return error;
                    }

                    break;
                case GoKind.Slice:
                    GoValue dstSlice;
                    if (!dstElement.IsValid || ReflectIsNil(dstElement))
                    {
                        dstSlice = GoValue.FromSlice(srcDynamic.Type!, GoSlice.Create(new GoValue[srcDynamic.Len()], 0));
                    }
                    else
                    {
                        dstSlice = dstElement.ToInterface();
                    }

                    if (!IsEmptyValue(src) && (overwrite || IsEmptyValue(dst)))
                    {
                        dstSlice = srcDynamic;
                    }

                    SetMapIndex(dst, key, dstSlice);
                    break;
            }

            if (dstElement.IsValid && !IsEmptyValue(dstElement))
            {
                if (srcKind == GoKind.Slice)
                {
                    continue;
                }

                if (srcKind == GoKind.Map && dstElement.ToInterface().Kind == GoKind.Map)
                {
                    continue;
                }
            }

            if ((srcElement.Kind != GoKind.Pointer && overwrite) || !dstElement.IsValid || IsEmptyValue(dstElement))
            {
                SetMapIndex(dst, key, srcElement);
            }
        }

        return null;
    }

    private static byte[]? MergePointer(GoValue dst, GoMergoLocation? location, GoValue src, HashSet<(object, GoType)> visited, int depth, bool overwrite)
    {
        if (IsReflectNilValue(src))
        {
            return null;
        }

        if (src.Kind != GoKind.Interface)
        {
            if (dst.IsNil || (src.Kind != GoKind.Pointer && overwrite))
            {
                if (location is not null && (overwrite || IsEmptyValue(dst)))
                {
                    location.Set(dst, src);
                }
            }
            else if (src.Kind == GoKind.Pointer)
            {
                return MergeElem(dst, src.Elem(), visited, depth, overwrite);
            }
            else if (ReferenceEquals(dst.Elem().Type, src.Type))
            {
                return MergeElem(dst, src, visited, depth, overwrite);
            }
            else
            {
                return s_differentTypes;
            }

            return null;
        }

        if (dst.IsNil || overwrite)
        {
            if (location is not null && (overwrite || IsEmptyValue(dst)))
            {
                location.Set(dst, src);
            }

            return null;
        }

        if (dst.Elem().Kind == src.Elem().Kind)
        {
            return MergeElem(dst, src.Elem(), visited, depth, overwrite);
        }

        return null;
    }

    private static byte[]? MergeElem(GoValue dst, GoValue src, HashSet<(object, GoType)> visited, int depth, bool overwrite)
    {
        if (dst.Kind == GoKind.Pointer)
        {
            GoPointer pointer = dst.Pointer!;
            var elemLocation = new GoMergoLocation(pointer.Assign, identity: pointer);
            return DeepMerge(() => pointer.Target, elemLocation, src, visited, depth + 1, overwrite);
        }

        GoValue elem = dst.Elem();
        return DeepMerge(() => elem, null, src, visited, depth + 1, overwrite);
    }

    private static void SetMapIndex(GoValue map, GoValue key, GoValue value)
    {
        GoType elemType = map.Type!.Elem!;
        if (elemType.Kind == GoKind.Interface)
        {
            if (!value.Type!.AssignableTo(elemType))
            {
                throw new GoCallException("reflect.Value.SetMapIndex: value of type " + value.Type.Name + " is not assignable to type " + elemType.Name);
            }

            value = value.Kind == GoKind.Interface ? GoValue.FromInterface(elemType, value.ToInterface()) : GoValue.FromInterface(elemType, value);
        }
        else if (!ReferenceEquals(value.Type, elemType))
        {
            throw new GoCallException("reflect.Value.SetMapIndex: value of type " + value.Type!.Name + " is not assignable to type " + elemType.Name);
        }

        map.Map.Set(key, value.StripFlags());
    }

    /// <summary>
    /// Mirrors mergo's isEmptyValue with dereferencing on.
    /// </summary>
    private static bool IsEmptyValue(GoValue value)
    {
        switch (value.Kind)
        {
            case GoKind.Array:
            case GoKind.Map:
            case GoKind.Slice:
            case GoKind.String:
                return value.Len() == 0;
            case GoKind.Bool:
                return !value.Bool;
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
            case GoKind.Interface:
            case GoKind.Pointer:
                return value.IsNil || IsEmptyValue(value.Elem());
            case GoKind.Func:
                return value.IsNil;
            case GoKind.Invalid:
                return true;
            default:
                return false;
        }
    }

    private static bool IsReflectNilValue(GoValue value)
    {
        return value.Kind is GoKind.Interface or GoKind.Slice or GoKind.Chan or GoKind.Func or GoKind.Map or GoKind.Pointer && value.IsNil;
    }

    /// <summary>
    /// Mirrors reflect.Value.IsNil, which panics for kinds that cannot be nil.
    /// </summary>
    private static bool ReflectIsNil(GoValue value)
    {
        if (value.Kind is GoKind.Interface or GoKind.Slice or GoKind.Chan or GoKind.Func or GoKind.Map or GoKind.Pointer or GoKind.UnsafePointer)
        {
            return value.IsNil;
        }

        throw new GoCallException("reflect: call of reflect.Value.IsNil on " + value.KindDescription() + " Value");
    }
}

namespace Picket.Report;

/// <summary>
/// Ports mitchellh/copystructure v1.2.0's Copy as Sprig's deepCopy uses it:
/// a deep copy that leaves unexported struct fields zero and copies
/// time.Time as is.
/// </summary>
internal static class GoCopyStructure
{
    /// <summary>
    /// Copies a dynamic value. A nil argument panics as copystructure does.
    /// </summary>
    public static GoValue Copy(GoValue value)
    {
        if (!value.IsValid)
        {
            throw new GoCallException("reflect: call of reflect.Value.Type on zero Value");
        }

        return CopyValue(value.ToInterface(), 0);
    }

    private static GoValue CopyValue(GoValue value, int depth)
    {
        GoStackGuard.Enter(depth);
        if (!value.IsValid)
        {
            return value;
        }

        GoType type = value.Type!;
        switch (value.Kind)
        {
            case GoKind.Interface:
                return value.IsNil ? GoValue.Zero(type) : GoValue.FromInterface(type, CopyValue(value.ToInterface(), depth + 1));
            case GoKind.Pointer:
                if (value.IsNil)
                {
                    return GoValue.Zero(type);
                }

                return GoValue.FromPointer(type, new GoPointer(CopyValue(value.Elem().StripFlags(), depth + 1)));
            case GoKind.Slice:
                if (value.IsNil)
                {
                    return GoValue.Zero(type);
                }

                GoSlice slice = value.Slice;
                var backing = new GoValue[slice.Capacity];
                for (int i = 0; i < backing.Length; i++)
                {
                    backing[i] = i < slice.Length ? CopyElement(slice[i], type.Elem!, depth) : GoValue.Zero(type.Elem!);
                }

                return GoValue.FromSlice(type, GoSlice.Create(backing, slice.Length));
            case GoKind.Array:
                GoSlice array = value.Slice;
                var elements = new GoValue[array.Length];
                for (int i = 0; i < elements.Length; i++)
                {
                    elements[i] = CopyElement(array[i], type.Elem!, depth);
                }

                return GoValue.FromSlice(type, GoSlice.Create(elements));
            case GoKind.Map:
                if (value.IsNil)
                {
                    return GoValue.Zero(type);
                }

                GoMap copy = GoMap.Create();
                foreach (KeyValuePair<GoValue, GoValue> entry in value.Map.Entries())
                {
                    copy.Set(CopyElement(entry.Key, type.Key!, depth), CopyElement(entry.Value, type.Elem!, depth));
                }

                return GoValue.FromMap(type, copy);
            case GoKind.Struct:
                if (string.Equals(type.Name, "time.Time", StringComparison.Ordinal) || value.Payload is not GoStruct holder)
                {
                    return string.Equals(type.Name, "time.Time", StringComparison.Ordinal) ? value.StripFlags() : GoValue.Zero(type);
                }

                var fields = new GoValue[type.Fields.Count];
                for (int i = 0; i < fields.Length; i++)
                {
                    GoType fieldType = type.Fields[i].Type;
                    fields[i] = type.Fields[i].IsExported ? CopyElement(holder.Fields[i], fieldType, depth) : GoValue.Zero(fieldType);
                }

                return GoValue.FromStruct(type, fields);
            default:
                return value.StripFlags();
        }
    }

    private static GoValue CopyElement(GoValue element, GoType staticType, int depth)
    {
        if (staticType.Kind == GoKind.Interface)
        {
            GoValue dynamic = element.ToInterface();
            return dynamic.IsValid ? GoValue.FromInterface(staticType, CopyValue(dynamic, depth + 1)) : GoValue.Zero(staticType);
        }

        return CopyValue(element.StripFlags(), depth + 1);
    }
}

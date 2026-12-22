namespace Picket.Report;

/// <summary>
/// Implements Go's == on interface values and reflect.DeepEqual.
/// </summary>
internal static class GoValueEquality
{
    /// <summary>
    /// Compares two values as Go compares two interface{} values with ==.
    /// Throws Go's runtime error for uncomparable dynamic types.
    /// </summary>
    public static bool Equal(GoValue left, GoValue right)
    {
        left = left.ToInterface();
        right = right.ToInterface();
        if (!left.IsValid || !right.IsValid)
        {
            return left.IsValid == right.IsValid;
        }

        if (!ReferenceEquals(left.Type, right.Type))
        {
            return false;
        }

        return EqualSameType(left, right);
    }

    /// <summary>
    /// Implements reflect.DeepEqual over two interface{} values.
    /// </summary>
    public static bool DeepEqual(GoValue left, GoValue right)
    {
        left = left.ToInterface();
        right = right.ToInterface();
        if (!left.IsValid || !right.IsValid)
        {
            return left.IsValid == right.IsValid;
        }

        if (!ReferenceEquals(left.Type, right.Type))
        {
            return false;
        }

        return DeepValueEqual(left, right, depth: 0);
    }

    private static bool EqualSameType(GoValue left, GoValue right)
    {
        GoType type = left.Type!;
        switch (type.Kind)
        {
            case GoKind.Bool:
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
                return left.Int == right.Int && OpaqueEqual(left, right);
            case GoKind.Float32:
            case GoKind.Float64:
                return left.Float == right.Float;
            case GoKind.Complex64:
            case GoKind.Complex128:
                return left.Complex == right.Complex;
            case GoKind.String:
                return left.StringBytes.AsSpan().SequenceEqual(right.StringBytes);
            case GoKind.Pointer:
                return ReferenceEquals(left.Pointer, right.Pointer);
            case GoKind.Chan:
            case GoKind.UnsafePointer:
                return ReferenceEquals(left.Payload, right.Payload);
            case GoKind.Interface:
                return Equal(left.Elem(), right.Elem());
            case GoKind.Array:
                for (int i = 0; i < left.Len(); i++)
                {
                    if (!EqualElement(left.Index(i), right.Index(i)))
                    {
                        return false;
                    }
                }

                return true;
            case GoKind.Struct:
                if (left.Struct is null || right.Struct is null)
                {
                    return Equals(left.Payload, right.Payload);
                }

                for (int i = 0; i < type.Fields.Count; i++)
                {
                    if (!EqualElement(left.Field(i), right.Field(i)))
                    {
                        return false;
                    }
                }

                return true;
            default:
                throw new GoCallException("runtime error: comparing uncomparable type " + type.Name);
        }
    }

    private static bool EqualElement(GoValue left, GoValue right)
    {
        if (left.Kind == GoKind.Interface)
        {
            return Equal(left, right);
        }

        return EqualSameType(left, right);
    }

    private static bool OpaqueEqual(GoValue left, GoValue right)
    {
        return Equals(left.Payload, right.Payload);
    }

    private static bool DeepValueEqual(GoValue left, GoValue right, int depth)
    {
        if (!left.IsValid || !right.IsValid)
        {
            return left.IsValid == right.IsValid;
        }

        if (!ReferenceEquals(left.Type, right.Type))
        {
            return false;
        }

        if (depth > 10000)
        {
            return true;
        }

        switch (left.Kind)
        {
            case GoKind.Array:
                for (int i = 0; i < left.Len(); i++)
                {
                    if (!DeepValueEqual(left.Index(i), right.Index(i), depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            case GoKind.Slice:
                if (left.IsNil != right.IsNil || left.Len() != right.Len())
                {
                    return false;
                }

                if (ReferenceEquals(left.Slice.Backing, right.Slice.Backing) && left.Slice.Offset == right.Slice.Offset)
                {
                    return true;
                }

                for (int i = 0; i < left.Len(); i++)
                {
                    if (!DeepValueEqual(left.Index(i), right.Index(i), depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            case GoKind.Interface:
                if (left.IsNil || right.IsNil)
                {
                    return left.IsNil == right.IsNil;
                }

                return DeepValueEqual(left.Elem(), right.Elem(), depth + 1);
            case GoKind.Pointer:
                if (ReferenceEquals(left.Pointer, right.Pointer))
                {
                    return true;
                }

                return DeepValueEqual(left.Elem(), right.Elem(), depth + 1);
            case GoKind.Struct:
                if (left.Struct is null || right.Struct is null)
                {
                    return Equals(left.Payload, right.Payload);
                }

                for (int i = 0; i < left.Type!.Fields.Count; i++)
                {
                    if (!DeepValueEqual(left.Field(i), right.Field(i), depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            case GoKind.Map:
                if (left.IsNil != right.IsNil || left.Len() != right.Len())
                {
                    return false;
                }

                if (ReferenceEquals(left.Map, right.Map))
                {
                    return true;
                }

                foreach (KeyValuePair<GoValue, GoValue> entry in left.Map.Entries())
                {
                    GoValue other = right.MapIndex(entry.Key);
                    if (!other.IsValid || !DeepValueEqual(entry.Value, other, depth + 1))
                    {
                        return false;
                    }
                }

                return true;
            case GoKind.Func:
                return left.IsNil && right.IsNil;
            default:
                return EqualSameType(left, right);
        }
    }
}

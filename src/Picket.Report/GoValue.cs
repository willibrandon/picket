using System.Numerics;

namespace Picket.Report;

/// <summary>
/// Mirrors reflect.Value for the template engine: a typed Go value plus the
/// addressability and read-only flags reflect tracks.
/// </summary>
internal readonly struct GoValue
{
    private readonly GoType? _type;
    private readonly object? _ref;
    private readonly long _bits;
    private readonly GoValueFlags _flags;

    private GoValue(GoType type, object? reference, long bits, GoValueFlags flags = GoValueFlags.None)
    {
        _type = type;
        _ref = reference;
        _bits = bits;
        _flags = flags;
    }

    /// <summary>Gets the invalid (zero) value.</summary>
    public static GoValue Invalid => default;

    /// <summary>Gets text/template's missing value marker.</summary>
    public static GoValue Missing { get; } = new(GoType.MissingValue, new GoStruct([]), 0);

    /// <summary>Gets the type, or null for the invalid value.</summary>
    public GoType? Type => _type;

    /// <summary>Gets the kind.</summary>
    public GoKind Kind => _type?.Kind ?? GoKind.Invalid;

    /// <summary>Gets a value indicating whether the value is valid.</summary>
    public bool IsValid => _type is not null;

    /// <summary>Gets a value indicating whether the value is addressable.</summary>
    public bool CanAddr => (_flags & GoValueFlags.Addressable) != 0;

    /// <summary>Gets a value indicating whether Interface() may be called.</summary>
    public bool CanInterface => (_flags & GoValueFlags.ReadOnly) == 0;

    /// <summary>Gets the flags.</summary>
    public GoValueFlags Flags => _flags;

    /// <summary>Gets a value indicating whether this is the missing value marker.</summary>
    public bool IsMissing => ReferenceEquals(_type, GoType.MissingValue);

    /// <summary>Gets the bool payload.</summary>
    public bool Bool => _bits != 0;

    /// <summary>Gets the signed integer payload.</summary>
    public long Int => _bits;

    /// <summary>Gets the unsigned integer payload.</summary>
    public ulong Uint => unchecked((ulong)_bits);

    /// <summary>Gets the float payload.</summary>
    public double Float => BitConverter.Int64BitsToDouble(_bits);

    /// <summary>Gets the complex payload.</summary>
    public Complex Complex => _ref is Complex value ? value : default;

    /// <summary>Gets the string payload as Go bytes.</summary>
    public byte[] StringBytes => (byte[])_ref!;

    /// <summary>Gets the slice or array payload.</summary>
    public GoSlice Slice => (GoSlice)_ref!;

    /// <summary>Gets the map payload.</summary>
    public GoMap Map => (GoMap)_ref!;

    /// <summary>Gets the struct payload.</summary>
    public GoStruct? Struct => _ref as GoStruct;

    /// <summary>Gets the pointer payload, or null for a nil pointer.</summary>
    public GoPointer? Pointer => _ref as GoPointer;

    /// <summary>Gets the raw payload for opaque named types such as time.Time.</summary>
    public object? Payload => _ref;

    /// <summary>
    /// Gets a value indicating whether a pointer, map, slice, interface, func, or chan is nil.
    /// </summary>
    public bool IsNil
    {
        get
        {
            return Kind switch
            {
                GoKind.Pointer or GoKind.Func or GoKind.Chan or GoKind.UnsafePointer => _ref is null,
                GoKind.Map => Map.IsNil,
                GoKind.Slice => Slice.IsNil,
                GoKind.Interface => _ref is null,
                _ => throw new GoCallException("reflect: call of reflect.Value.IsNil on " + KindDescription() + " Value"),
            };
        }
    }

    /// <summary>Creates a bool value.</summary>
    public static GoValue FromBool(bool value) => new(GoType.Bool, null, value ? 1 : 0);

    /// <summary>Creates a bool value of a named bool type.</summary>
    public static GoValue FromBool(GoType type, bool value) => new(type, null, value ? 1 : 0);

    /// <summary>Creates a Go int value.</summary>
    public static GoValue FromInt(long value) => new(GoType.Int, null, value);

    /// <summary>Creates a signed integer value, truncated to the type's size.</summary>
    public static GoValue FromInt(GoType type, long value)
    {
        long bits = type.Kind switch
        {
            GoKind.Int8 => (sbyte)value,
            GoKind.Int16 => (short)value,
            GoKind.Int32 => (int)value,
            _ => value,
        };
        return new GoValue(type, null, bits);
    }

    /// <summary>Creates an unsigned integer value, truncated to the type's size.</summary>
    public static GoValue FromUint(GoType type, ulong value)
    {
        ulong bits = type.Kind switch
        {
            GoKind.Uint8 => (byte)value,
            GoKind.Uint16 => (ushort)value,
            GoKind.Uint32 => (uint)value,
            _ => value,
        };
        return new GoValue(type, null, unchecked((long)bits));
    }

    /// <summary>Creates a float64 value.</summary>
    public static GoValue FromFloat64(double value) => new(GoType.Float64, null, BitConverter.DoubleToInt64Bits(value));

    /// <summary>Creates a float value, rounding to float32 when the type is float32.</summary>
    public static GoValue FromFloat(GoType type, double value)
    {
        if (type.Kind == GoKind.Float32)
        {
            value = (float)value;
        }

        return new GoValue(type, null, BitConverter.DoubleToInt64Bits(value));
    }

    /// <summary>Creates a complex value.</summary>
    public static GoValue FromComplex(GoType type, Complex value)
    {
        if (type.Kind == GoKind.Complex64)
        {
            value = new Complex((float)value.Real, (float)value.Imaginary);
        }

        return new GoValue(type, value, 0);
    }

    /// <summary>Creates a Go string value.</summary>
    public static GoValue FromString(byte[] value) => new(GoType.String, value, 0);

    /// <summary>Creates a Go string value from .NET text in the GitleaksText convention.</summary>
    public static GoValue FromString(string value) => new(GoType.String, Picket.Engine.GitleaksText.GetBytes(value), 0);

    /// <summary>Creates a value of a named string type.</summary>
    public static GoValue FromString(GoType type, byte[] value) => new(type, value, 0);

    /// <summary>Creates a slice or array value.</summary>
    public static GoValue FromSlice(GoType type, GoSlice value) => new(type, value, 0);

    /// <summary>Creates a slice value from elements.</summary>
    public static GoValue FromElements(GoType sliceType, params GoValue[] elements) => new(sliceType, GoSlice.Create(elements), 0);

    /// <summary>Creates a map value.</summary>
    public static GoValue FromMap(GoType type, GoMap value) => new(type, value, 0);

    /// <summary>Creates a struct value.</summary>
    public static GoValue FromStruct(GoType type, params GoValue[] fields) => new(type, new GoStruct(fields), 0);

    /// <summary>Creates a pointer value; a null target makes a nil pointer.</summary>
    public static GoValue FromPointer(GoType pointerType, GoPointer? pointer) => new(pointerType, pointer, 0);

    /// <summary>Creates a pointer to a new copy of the value.</summary>
    public static GoValue PointerTo(GoValue target) => new(target.Type!.PointerTo(), new GoPointer(target), 0);

    /// <summary>Creates an interface value holding a dynamic value.</summary>
    public static GoValue FromInterface(GoType interfaceType, GoValue dynamic)
    {
        return new GoValue(interfaceType, dynamic.IsValid ? new GoBox(dynamic.StripFlags()) : null, 0);
    }

    /// <summary>Creates a value of an opaque named type backed by a .NET object.</summary>
    public static GoValue FromOpaque(GoType type, object payload) => new(type, payload, 0);

    /// <summary>Creates a value of a named integer type that also carries a payload.</summary>
    public static GoValue FromOpaque(GoType type, object? payload, long bits) => new(type, payload, bits);

    /// <summary>
    /// Returns the zero value of a type.
    /// </summary>
    public static GoValue Zero(GoType type)
    {
        switch (type.Kind)
        {
            case GoKind.String:
                return new GoValue(type, Array.Empty<byte>(), 0);
            case GoKind.Float32:
            case GoKind.Float64:
                return new GoValue(type, null, 0);
            case GoKind.Complex64:
            case GoKind.Complex128:
                return new GoValue(type, default(Complex), 0);
            case GoKind.Slice:
                return new GoValue(type, GoSlice.Nil, 0);
            case GoKind.Array:
                var elements = new GoValue[type.ArrayLength];
                for (int i = 0; i < elements.Length; i++)
                {
                    elements[i] = Zero(type.Elem!);
                }

                return new GoValue(type, GoSlice.Create(elements), 0);
            case GoKind.Map:
                return new GoValue(type, GoMap.Nil, 0);
            case GoKind.Struct:
                if (GoOpaqueZero.TryGet(type, out GoValue opaque))
                {
                    return opaque;
                }

                var fields = new GoValue[type.Fields.Count];
                for (int i = 0; i < fields.Length; i++)
                {
                    fields[i] = Zero(type.Fields[i].Type);
                }

                return new GoValue(type, new GoStruct(fields), 0);
            default:
                return new GoValue(type, null, 0);
        }
    }

    /// <summary>Returns the value with additional flags.</summary>
    public GoValue WithFlags(GoValueFlags flags) => _type is null ? this : new GoValue(_type, _ref, _bits, _flags | flags);

    /// <summary>Returns the value without flags, as reflect's Interface() round trip does.</summary>
    public GoValue StripFlags() => _flags == GoValueFlags.None || _type is null ? this : new GoValue(_type, _ref, _bits);

    /// <summary>
    /// Returns the dynamic value an interface{} holding this value would carry:
    /// the inner value of an interface, otherwise the value itself.
    /// </summary>
    public GoValue ToInterface()
    {
        if (Kind == GoKind.Interface)
        {
            return _ref is GoBox box ? box.Value : Invalid;
        }

        return StripFlags();
    }

    /// <summary>
    /// Mirrors reflect.Value.Elem for pointers and interfaces.
    /// </summary>
    public GoValue Elem()
    {
        switch (Kind)
        {
            case GoKind.Interface:
                return _ref is GoBox box ? box.Value.WithFlags(_flags & GoValueFlags.ReadOnly) : Invalid;
            case GoKind.Pointer:
                return _ref is GoPointer pointer ? pointer.Target.WithFlags(_flags & GoValueFlags.ReadOnly) : Invalid;
            default:
                throw new GoCallException("reflect: call of reflect.Value.Elem on " + KindDescription() + " Value");
        }
    }

    /// <summary>
    /// Mirrors reflect.Value.Addr for an addressable value.
    /// </summary>
    public GoValue Addr()
    {
        GoPointer pointer = GoPointer.FindOwner(this) ?? new GoPointer(this);
        return new GoValue(_type!.PointerTo(), pointer, 0, _flags & GoValueFlags.ReadOnly);
    }

    /// <summary>
    /// Mirrors reflect.Value.Len.
    /// </summary>
    public int Len()
    {
        return Kind switch
        {
            GoKind.String => StringBytes.Length,
            GoKind.Slice or GoKind.Array => Slice.Length,
            GoKind.Map => Map.Count,
            GoKind.Chan => 0,
            _ => throw new GoCallException("reflect: call of reflect.Value.Len on " + KindDescription() + " Value"),
        };
    }

    /// <summary>
    /// Mirrors reflect.Value.Cap.
    /// </summary>
    public int Cap()
    {
        return Kind switch
        {
            GoKind.Slice or GoKind.Array => Slice.Capacity,
            _ => throw new GoCallException("reflect: call of reflect.Value.Cap on " + KindDescription() + " Value"),
        };
    }

    /// <summary>
    /// Mirrors reflect.Value.Index.
    /// </summary>
    public GoValue Index(int index)
    {
        switch (Kind)
        {
            case GoKind.Slice:
                if ((uint)index >= (uint)Slice.Length)
                {
                    throw new GoCallException("reflect: slice index out of range");
                }

                return Slice[index].WithFlags(GoValueFlags.Addressable | (_flags & GoValueFlags.ReadOnly));
            case GoKind.Array:
                if ((uint)index >= (uint)Slice.Length)
                {
                    throw new GoCallException("reflect: array index out of range");
                }

                return Slice[index].WithFlags(_flags);
            case GoKind.String:
                if ((uint)index >= (uint)StringBytes.Length)
                {
                    throw new GoCallException("reflect: string index out of range");
                }

                return new GoValue(GoType.Uint8, null, StringBytes[index], _flags & GoValueFlags.ReadOnly);
            default:
                throw new GoCallException("reflect: call of reflect.Value.Index on " + KindDescription() + " Value");
        }
    }

    /// <summary>
    /// Mirrors reflect.Value.Field.
    /// </summary>
    public GoValue Field(int index)
    {
        GoStructField field = _type!.Fields[index];
        GoValueFlags flags = _flags;
        if (!field.IsExported)
        {
            flags |= GoValueFlags.ReadOnly;
        }

        GoValue value = Struct is { } fields ? fields.Fields[index] : Zero(field.Type);
        return value.StripFlags().WithFlags(flags);
    }

    /// <summary>
    /// Mirrors reflect.Value.MapIndex.
    /// </summary>
    public GoValue MapIndex(GoValue key)
    {
        if (Map.TryGetValue(key, out GoValue value))
        {
            return value.WithFlags(_flags & GoValueFlags.ReadOnly);
        }

        return Invalid;
    }

    /// <summary>
    /// Gets the Go string payload as .NET text in the GitleaksText convention.
    /// </summary>
    public string GetText()
    {
        return Picket.Engine.GitleaksText.Decode(StringBytes);
    }

    /// <summary>
    /// Describes the kind as reflect does in panic messages.
    /// </summary>
    public string KindDescription()
    {
        return _type is null ? "zero" : GoType.KindToString(Kind);
    }

    /// <inheritdoc />
    public override string ToString()
    {
        return _type is null ? "<invalid>" : _type.Name;
    }
}

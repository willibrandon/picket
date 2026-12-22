namespace Picket.Report;

/// <summary>
/// Describes a Go type well enough to reproduce reflect, text/template, and
/// fmt behavior for the values a Gitleaks report template can reach.
/// </summary>
internal sealed class GoType
{
    private static readonly Dictionary<(GoType Key, GoType Elem), GoType> s_maps = [];
    private static readonly Dictionary<(int Length, GoType Elem), GoType> s_arrays = [];
    private static readonly Lock s_gate = new();

    private readonly List<GoMethod> _methods = [];
    private GoType? _pointer;
    private GoType? _slice;
    private GoStructField[] _fields = [];
    private string[] _interfaceMethods = [];

    private GoType(GoKind kind, string name, bool isNamed, GoType? elem = null, GoType? key = null, int length = 0)
    {
        Kind = kind;
        Name = name;
        IsNamed = isNamed;
        Elem = elem;
        Key = key;
        ArrayLength = length;
    }

    /// <summary>Gets the bool type.</summary>
    public static GoType Bool { get; } = new(GoKind.Bool, "bool", isNamed: true);

    /// <summary>Gets the int type.</summary>
    public static GoType Int { get; } = new(GoKind.Int, "int", isNamed: true);

    /// <summary>Gets the int8 type.</summary>
    public static GoType Int8 { get; } = new(GoKind.Int8, "int8", isNamed: true);

    /// <summary>Gets the int16 type.</summary>
    public static GoType Int16 { get; } = new(GoKind.Int16, "int16", isNamed: true);

    /// <summary>Gets the int32 type.</summary>
    public static GoType Int32 { get; } = new(GoKind.Int32, "int32", isNamed: true);

    /// <summary>Gets the int64 type.</summary>
    public static GoType Int64 { get; } = new(GoKind.Int64, "int64", isNamed: true);

    /// <summary>Gets the uint type.</summary>
    public static GoType Uint { get; } = new(GoKind.Uint, "uint", isNamed: true);

    /// <summary>Gets the uint8 type.</summary>
    public static GoType Uint8 { get; } = new(GoKind.Uint8, "uint8", isNamed: true);

    /// <summary>Gets the uint16 type.</summary>
    public static GoType Uint16 { get; } = new(GoKind.Uint16, "uint16", isNamed: true);

    /// <summary>Gets the uint32 type.</summary>
    public static GoType Uint32 { get; } = new(GoKind.Uint32, "uint32", isNamed: true);

    /// <summary>Gets the uint64 type.</summary>
    public static GoType Uint64 { get; } = new(GoKind.Uint64, "uint64", isNamed: true);

    /// <summary>Gets the uintptr type.</summary>
    public static GoType Uintptr { get; } = new(GoKind.Uintptr, "uintptr", isNamed: true);

    /// <summary>Gets the float32 type.</summary>
    public static GoType Float32 { get; } = new(GoKind.Float32, "float32", isNamed: true);

    /// <summary>Gets the float64 type.</summary>
    public static GoType Float64 { get; } = new(GoKind.Float64, "float64", isNamed: true);

    /// <summary>Gets the complex64 type.</summary>
    public static GoType Complex64 { get; } = new(GoKind.Complex64, "complex64", isNamed: true);

    /// <summary>Gets the complex128 type.</summary>
    public static GoType Complex128 { get; } = new(GoKind.Complex128, "complex128", isNamed: true);

    /// <summary>Gets the string type.</summary>
    public static GoType String { get; } = new(GoKind.String, "string", isNamed: true);

    /// <summary>Gets the empty interface type.</summary>
    public static GoType EmptyInterface { get; } = new(GoKind.Interface, "interface {}", isNamed: false);

    /// <summary>Gets the error interface type.</summary>
    public static GoType Error { get; } = CreateInterface("error", "Error");

    /// <summary>Gets the reflect.Value type used by builtin template functions.</summary>
    public static GoType ReflectValue { get; } = new(GoKind.Struct, "reflect.Value", isNamed: true);

    /// <summary>Gets text/template's missing value marker type.</summary>
    public static GoType MissingValue { get; } = new(GoKind.Struct, "template.missingValType", isNamed: true);

    /// <summary>Gets the type kind.</summary>
    public GoKind Kind { get; }

    /// <summary>Gets the reflect String() form of the type.</summary>
    public string Name { get; }

    /// <summary>Gets a value indicating whether the type is a defined (named) type.</summary>
    public bool IsNamed { get; }

    /// <summary>Gets the element type of a slice, array, pointer, map, or channel.</summary>
    public GoType? Elem { get; }

    /// <summary>Gets the key type of a map.</summary>
    public GoType? Key { get; }

    /// <summary>Gets the length of an array type.</summary>
    public int ArrayLength { get; }

    /// <summary>Gets the fields of a struct type.</summary>
    public IReadOnlyList<GoStructField> Fields => _fields;

    /// <summary>Gets the signature of a func type.</summary>
    public GoFuncSignature? Signature { get; private init; }

    /// <summary>Gets the declared methods of a named type.</summary>
    public IReadOnlyList<GoMethod> DeclaredMethods => _methods;

    /// <summary>Gets the method names of an interface type.</summary>
    public IReadOnlyList<string> InterfaceMethods => _interfaceMethods;

    /// <summary>Gets reflect's Kind().String() spelling.</summary>
    public string KindName => KindToString(Kind);

    /// <summary>
    /// Gets a value indicating whether values of this type can be compared with ==.
    /// </summary>
    public bool IsComparable
    {
        get
        {
            switch (Kind)
            {
                case GoKind.Slice:
                case GoKind.Map:
                case GoKind.Func:
                    return false;
                case GoKind.Array:
                    return Elem!.IsComparable;
                case GoKind.Struct:
                    foreach (GoStructField item in _fields)
                    {
                        if (!item.Type.IsComparable)
                        {
                            return false;
                        }
                    }

                    return true;
                default:
                    return true;
            }
        }
    }

    /// <summary>
    /// Gets Go's reflect Kind.String() text for a kind.
    /// </summary>
    public static string KindToString(GoKind kind)
    {
        return kind switch
        {
            GoKind.Invalid => "invalid",
            GoKind.Bool => "bool",
            GoKind.Int => "int",
            GoKind.Int8 => "int8",
            GoKind.Int16 => "int16",
            GoKind.Int32 => "int32",
            GoKind.Int64 => "int64",
            GoKind.Uint => "uint",
            GoKind.Uint8 => "uint8",
            GoKind.Uint16 => "uint16",
            GoKind.Uint32 => "uint32",
            GoKind.Uint64 => "uint64",
            GoKind.Uintptr => "uintptr",
            GoKind.Float32 => "float32",
            GoKind.Float64 => "float64",
            GoKind.Complex64 => "complex64",
            GoKind.Complex128 => "complex128",
            GoKind.Array => "array",
            GoKind.Chan => "chan",
            GoKind.Func => "func",
            GoKind.Interface => "interface",
            GoKind.Map => "map",
            GoKind.Pointer => "ptr",
            GoKind.Slice => "slice",
            GoKind.String => "string",
            GoKind.Struct => "struct",
            GoKind.UnsafePointer => "unsafe.Pointer",
            _ => "kind" + ((int)kind).ToString(System.Globalization.CultureInfo.InvariantCulture),
        };
    }

    /// <summary>
    /// Creates a named type with a basic underlying kind, such as time.Duration.
    /// </summary>
    public static GoType CreateNamed(string name, GoKind kind)
    {
        return new GoType(kind, name, isNamed: true);
    }

    /// <summary>
    /// Creates a named struct type. Fields may be set later to allow recursive types.
    /// </summary>
    public static GoType CreateStruct(string name, params GoStructField[] fields)
    {
        var type = new GoType(GoKind.Struct, name, isNamed: true)
        {
            _fields = fields,
        };
        return type;
    }

    /// <summary>
    /// Creates a named interface type with the given method names.
    /// </summary>
    public static GoType CreateInterface(string name, params string[] methods)
    {
        return new GoType(GoKind.Interface, name, isNamed: true)
        {
            _interfaceMethods = methods,
        };
    }

    /// <summary>
    /// Creates a func type with the given signature.
    /// </summary>
    public static GoType CreateFunc(GoFuncSignature signature)
    {
        return new GoType(GoKind.Func, "func" + signature.Describe(), isNamed: false)
        {
            Signature = signature,
        };
    }

    /// <summary>
    /// Gets the slice type with this element type.
    /// </summary>
    public static GoType SliceOf(GoType elem)
    {
        lock (s_gate)
        {
            return elem._slice ??= new GoType(GoKind.Slice, "[]" + elem.Name, isNamed: false, elem);
        }
    }

    /// <summary>
    /// Gets the map type with these key and element types.
    /// </summary>
    public static GoType MapOf(GoType key, GoType elem)
    {
        lock (s_gate)
        {
            if (!s_maps.TryGetValue((key, elem), out GoType? type))
            {
                type = new GoType(GoKind.Map, "map[" + key.Name + "]" + elem.Name, isNamed: false, elem, key);
                s_maps.Add((key, elem), type);
            }

            return type;
        }
    }

    /// <summary>
    /// Gets the array type with this length and element type.
    /// </summary>
    public static GoType ArrayOf(int length, GoType elem)
    {
        lock (s_gate)
        {
            if (!s_arrays.TryGetValue((length, elem), out GoType? type))
            {
                type = new GoType(GoKind.Array, "[" + length.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]" + elem.Name, isNamed: false, elem, length: length);
                s_arrays.Add((length, elem), type);
            }

            return type;
        }
    }

    /// <summary>
    /// Sets the fields of a struct type created with <see cref="CreateStruct"/>.
    /// </summary>
    public void SetFields(params GoStructField[] fields)
    {
        _fields = fields;
    }

    /// <summary>
    /// Adds a method to a named type.
    /// </summary>
    public void AddMethod(GoMethod method)
    {
        _methods.Add(method);
    }

    /// <summary>
    /// Gets the pointer type to this type.
    /// </summary>
    public GoType PointerTo()
    {
        lock (s_gate)
        {
            return _pointer ??= new GoType(GoKind.Pointer, "*" + Name, isNamed: false, this);
        }
    }

    /// <summary>
    /// Finds a struct field by name.
    /// </summary>
    public int FieldIndex(string name)
    {
        for (int i = 0; i < _fields.Length; i++)
        {
            if (string.Equals(_fields[i].Name, name, StringComparison.Ordinal))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>
    /// Finds a method in this type's method set, as reflect's MethodByName does.
    /// </summary>
    public GoMethod? MethodByName(string name)
    {
        if (Kind == GoKind.Interface)
        {
            return null;
        }

        if (Kind == GoKind.Pointer)
        {
            if (Elem!.Kind is GoKind.Pointer or GoKind.Interface)
            {
                return null;
            }

            foreach (GoMethod method in Elem._methods)
            {
                if (string.Equals(method.Name, name, StringComparison.Ordinal))
                {
                    return method;
                }
            }

            return null;
        }

        foreach (GoMethod method in _methods)
        {
            if (!method.PointerReceiver && string.Equals(method.Name, name, StringComparison.Ordinal))
            {
                return method;
            }
        }

        return null;
    }

    /// <summary>
    /// Gets the number of exported methods in the method set, or the number of
    /// interface methods for an interface type.
    /// </summary>
    public int NumMethod()
    {
        if (Kind == GoKind.Interface)
        {
            return _interfaceMethods.Length;
        }

        int count = 0;
        if (Kind == GoKind.Pointer)
        {
            if (Elem!.Kind is GoKind.Pointer or GoKind.Interface)
            {
                return 0;
            }

            return Elem._methods.Count;
        }

        foreach (GoMethod method in _methods)
        {
            if (!method.PointerReceiver)
            {
                count++;
            }
        }

        return count;
    }

    /// <summary>
    /// Reports whether this type has a method with no parameters and one string result.
    /// </summary>
    public bool HasStringMethod(string name)
    {
        GoMethod? method = MethodByName(name);
        return method is not null
            && method.Signature.Parameters.Length == 0
            && method.Signature.Results.Length == 1
            && ReferenceEquals(method.Signature.Results[0], String);
    }

    /// <summary>
    /// Reports whether this type implements the interface type.
    /// </summary>
    public bool Implements(GoType interfaceType)
    {
        if (Kind == GoKind.Interface)
        {
            foreach (string name in interfaceType._interfaceMethods)
            {
                if (Array.IndexOf(_interfaceMethods, name) < 0)
                {
                    return false;
                }
            }

            return true;
        }

        foreach (string name in interfaceType._interfaceMethods)
        {
            if (!HasStringMethod(name))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Reports whether a value of this type is assignable to the target type.
    /// </summary>
    public bool AssignableTo(GoType target)
    {
        if (ReferenceEquals(this, target))
        {
            return true;
        }

        if (target.Kind == GoKind.Interface)
        {
            return Implements(target);
        }

        return false;
    }

    /// <inheritdoc />
    public override string ToString()
    {
        return Name;
    }
}

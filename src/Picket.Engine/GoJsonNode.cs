namespace Picket.Engine;

/// <summary>
/// An immutable Go value as <c>encoding/json</c> sees it: the result of <c>json.Unmarshal</c> into an
/// <c>interface{}</c>, and the input of <see cref="GoJsonEncoder" />.
/// </summary>
/// <remarks>
/// <para>
/// Decoding produces only <see cref="GoJsonKind.Null" />, <see cref="GoJsonKind.Bool" />,
/// <see cref="GoJsonKind.Float64" />, <see cref="GoJsonKind.String" />, <see cref="GoJsonKind.Array" />, and
/// <see cref="GoJsonKind.Object" /> nodes. A decoded object stands for a Go <c>map[string]interface{}</c>: its members
/// are unique and sorted by key bytes, the order in which Go encodes a map.
/// </para>
/// <para>
/// An object node built for encoding keeps its members in the order given. Callers encoding a Go map sort its keys
/// by bytes first; callers encoding a struct list its fields in declaration order after applying the struct's own
/// <c>omitempty</c> and <c>json:"-"</c> rules.
/// </para>
/// </remarks>
internal sealed class GoJsonNode
{
    private readonly long _integer;
    private readonly double _float;

    private GoJsonNode(
        GoJsonKind kind,
        long integer = 0,
        double floating = 0,
        byte[]? data = null,
        IReadOnlyList<GoJsonNode>? elements = null,
        IReadOnlyList<GoJsonMember>? members = null,
        string? typeName = null,
        string? marshalError = null)
    {
        Kind = kind;
        _integer = integer;
        _float = floating;
        Data = data;
        Elements = elements;
        Members = members;
        TypeName = typeName;
        MarshalError = marshalError;
    }

    /// <summary>Gets the nil value.</summary>
    internal static GoJsonNode Null { get; } = new(GoJsonKind.Null);

    /// <summary>Gets <c>true</c>.</summary>
    internal static GoJsonNode True { get; } = new(GoJsonKind.Bool, integer: 1);

    /// <summary>Gets <c>false</c>.</summary>
    internal static GoJsonNode False { get; } = new(GoJsonKind.Bool);

    /// <summary>Gets the kind of value.</summary>
    internal GoJsonKind Kind { get; }

    /// <summary>
    /// Gets whether the node encodes as <c>null</c>: a nil value, or a nil <c>[]byte</c>, slice, or map.
    /// </summary>
    internal bool IsNil => Kind switch
    {
        GoJsonKind.Null => true,
        GoJsonKind.Bytes => Data is null,
        GoJsonKind.Array => Elements is null,
        GoJsonKind.Object => Members is null,
        _ => false,
    };

    /// <summary>Gets the value of a <see cref="GoJsonKind.Bool" /> node.</summary>
    internal bool BoolValue => Kind == GoJsonKind.Bool && _integer != 0;

    /// <summary>Gets the value of an <see cref="GoJsonKind.Int64" /> node.</summary>
    internal long Int64Value => Kind == GoJsonKind.Int64 ? _integer : 0;

    /// <summary>Gets the value of a <see cref="GoJsonKind.UInt64" /> node.</summary>
    internal ulong UInt64Value => Kind == GoJsonKind.UInt64 ? unchecked((ulong)_integer) : 0;

    /// <summary>Gets the value of a <see cref="GoJsonKind.Float32" /> or <see cref="GoJsonKind.Float64" /> node.</summary>
    internal double FloatValue => Kind is GoJsonKind.Float32 or GoJsonKind.Float64 ? _float : 0;

    /// <summary>
    /// Gets the bytes of a <see cref="GoJsonKind.String" /> node, the value of a <see cref="GoJsonKind.Bytes" /> node
    /// (<see langword="null" /> when nil), or the output of a <see cref="GoJsonKind.MarshalJson" /> node.
    /// </summary>
    internal byte[]? Data { get; }

    /// <summary>Gets the elements of an <see cref="GoJsonKind.Array" /> node, or <see langword="null" /> when nil.</summary>
    internal IReadOnlyList<GoJsonNode>? Elements { get; }

    /// <summary>Gets the members of an <see cref="GoJsonKind.Object" /> node, or <see langword="null" /> when nil.</summary>
    internal IReadOnlyList<GoJsonMember>? Members { get; }

    /// <summary>
    /// Gets the Go type name of a <see cref="GoJsonKind.MarshalJson" /> or <see cref="GoJsonKind.Unsupported" /> node,
    /// as <c>reflect.Type.String</c> writes it, such as <c>main.T</c> or <c>chan int</c>.
    /// </summary>
    internal string? TypeName { get; }

    /// <summary>Gets the error a <see cref="GoJsonKind.MarshalJson" /> node's method returned, if any.</summary>
    internal string? MarshalError { get; }

    /// <summary>Creates a <c>bool</c>.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromBool(bool value)
    {
        return value ? True : False;
    }

    /// <summary>Creates a signed integer.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromInt64(long value)
    {
        return new GoJsonNode(GoJsonKind.Int64, integer: value);
    }

    /// <summary>Creates an unsigned integer.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromUInt64(ulong value)
    {
        return new GoJsonNode(GoJsonKind.UInt64, integer: unchecked((long)value));
    }

    /// <summary>Creates a <c>float32</c>.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromFloat32(float value)
    {
        return new GoJsonNode(GoJsonKind.Float32, floating: value);
    }

    /// <summary>Creates a <c>float64</c>.</summary>
    /// <param name="value">The value.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromFloat64(double value)
    {
        return new GoJsonNode(GoJsonKind.Float64, floating: value);
    }

    /// <summary>Creates a string from its bytes, which need not be valid UTF-8.</summary>
    /// <param name="value">The bytes; the node keeps the array.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromString(byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new GoJsonNode(GoJsonKind.String, data: value);
    }

    /// <summary>Creates a string from text, keeping escaped source bytes (see <see cref="GitleaksText" />).</summary>
    /// <param name="value">The text.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new GoJsonNode(GoJsonKind.String, data: GitleaksText.GetBytes(value));
    }

    /// <summary>Creates a <c>[]byte</c>.</summary>
    /// <param name="value">The bytes, or <see langword="null" /> for a nil slice; the node keeps the array.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromBytes(byte[]? value)
    {
        return new GoJsonNode(GoJsonKind.Bytes, data: value);
    }

    /// <summary>Creates a slice or array.</summary>
    /// <param name="elements">The elements, or <see langword="null" /> for a nil slice; the node keeps the list.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromArray(IReadOnlyList<GoJsonNode>? elements)
    {
        return new GoJsonNode(GoJsonKind.Array, elements: elements);
    }

    /// <summary>Creates a map or struct whose members encode in the given order.</summary>
    /// <param name="members">The members, or <see langword="null" /> for a nil map; the node keeps the list.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromObject(IReadOnlyList<GoJsonMember>? members)
    {
        return new GoJsonNode(GoJsonKind.Object, members: members);
    }

    /// <summary>Creates a value whose <c>MarshalJSON</c> method returned <paramref name="json" />.</summary>
    /// <param name="typeName">The Go type name used in error messages.</param>
    /// <param name="json">The method's output, which Go validates and compacts.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromMarshalJson(string typeName, byte[] json)
    {
        ArgumentNullException.ThrowIfNull(typeName);
        ArgumentNullException.ThrowIfNull(json);
        return new GoJsonNode(GoJsonKind.MarshalJson, data: json, typeName: typeName);
    }

    /// <summary>Creates a value whose <c>MarshalJSON</c> method returned an error.</summary>
    /// <param name="typeName">The Go type name used in the error message.</param>
    /// <param name="message">The method's error text.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromMarshalJsonError(string typeName, string message)
    {
        ArgumentNullException.ThrowIfNull(typeName);
        ArgumentNullException.ThrowIfNull(message);
        return new GoJsonNode(GoJsonKind.MarshalJson, typeName: typeName, marshalError: message);
    }

    /// <summary>Creates a value of a type Go cannot encode.</summary>
    /// <param name="typeName">The Go type name, such as <c>chan int</c>, <c>func()</c>, or <c>complex128</c>.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromUnsupportedType(string typeName)
    {
        ArgumentNullException.ThrowIfNull(typeName);
        return new GoJsonNode(GoJsonKind.Unsupported, typeName: typeName);
    }

    /// <summary>
    /// Creates a node Go's encoder rejects with <c>UnsupportedValueError</c>, such as a cycle.
    /// </summary>
    /// <param name="description">The text after <c>json: unsupported value: </c>.</param>
    /// <returns>The node.</returns>
    internal static GoJsonNode FromUnsupportedValue(string description)
    {
        ArgumentNullException.ThrowIfNull(description);
        return new GoJsonNode(GoJsonKind.UnsupportedValue, typeName: description);
    }

    /// <summary>
    /// Finds an object member by key; with repeated keys the last one wins, as in a Go map.
    /// </summary>
    /// <param name="key">The key bytes.</param>
    /// <param name="value">The member value.</param>
    /// <returns><see langword="true" /> when the node is an object with the key.</returns>
    internal bool TryGetMember(ReadOnlySpan<byte> key, out GoJsonNode value)
    {
        if (Members is { } members)
        {
            for (int index = members.Count - 1; index >= 0; index--)
            {
                if (key.SequenceEqual(members[index].Key))
                {
                    value = members[index].Value;
                    return true;
                }
            }
        }

        value = Null;
        return false;
    }
}

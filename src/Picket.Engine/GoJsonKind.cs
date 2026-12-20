namespace Picket.Engine;

/// <summary>
/// The kind of a <see cref="GoJsonNode" />, named for the Go value it stands for.
/// </summary>
internal enum GoJsonKind
{
    /// <summary>A nil interface or pointer, encoded as <c>null</c>.</summary>
    Null,

    /// <summary>A <c>bool</c>.</summary>
    Bool,

    /// <summary>A signed integer such as <c>int</c> or <c>int64</c>.</summary>
    Int64,

    /// <summary>An unsigned integer such as <c>uint</c> or <c>uint64</c>.</summary>
    UInt64,

    /// <summary>A <c>float32</c>.</summary>
    Float32,

    /// <summary>A <c>float64</c>; JSON numbers decode to this kind.</summary>
    Float64,

    /// <summary>A <c>string</c>, held as its bytes.</summary>
    String,

    /// <summary>A <c>[]byte</c>, encoded as base64.</summary>
    Bytes,

    /// <summary>A slice or array; JSON arrays decode to this kind.</summary>
    Array,

    /// <summary>A map or struct; JSON objects decode to this kind.</summary>
    Object,

    /// <summary>A value whose <c>MarshalJSON</c> method supplied its encoding or an error.</summary>
    MarshalJson,

    /// <summary>A value of a type Go cannot encode, such as a channel or function.</summary>
    Unsupported,

    /// <summary>A value Go's encoder rejects, such as a cycle; the type name holds the description.</summary>
    UnsupportedValue,
}

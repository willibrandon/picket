namespace Picket.Engine;

/// <summary>
/// The result of feeding one byte to a <see cref="GoJsonScanner" />, matching the opcodes of Go's JSON scanner.
/// </summary>
/// <remarks>The order matters: every value from <see cref="SkipSpace" /> on means the byte is not part of a token.</remarks>
internal enum GoJsonScanOp
{
    /// <summary>An uninteresting byte.</summary>
    Continue,

    /// <summary>The first byte of a string, number, or literal name.</summary>
    BeginLiteral,

    /// <summary>The opening brace of an object.</summary>
    BeginObject,

    /// <summary>The colon after an object key.</summary>
    ObjectKey,

    /// <summary>The comma after an object value.</summary>
    ObjectValue,

    /// <summary>The closing brace of an object.</summary>
    EndObject,

    /// <summary>The opening bracket of an array.</summary>
    BeginArray,

    /// <summary>The comma after an array element.</summary>
    ArrayValue,

    /// <summary>The closing bracket of an array.</summary>
    EndArray,

    /// <summary>Insignificant white space.</summary>
    SkipSpace,

    /// <summary>The top-level value ended before this byte.</summary>
    End,

    /// <summary>A syntax error; see <see cref="GoJsonScanner.Error" />.</summary>
    Error,
}

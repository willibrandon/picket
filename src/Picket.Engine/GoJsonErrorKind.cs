namespace Picket.Engine;

/// <summary>
/// The Go error type behind a <see cref="GoJsonError" />.
/// </summary>
internal enum GoJsonErrorKind
{
    /// <summary>A <c>*json.SyntaxError</c>.</summary>
    Syntax,

    /// <summary>A <c>*json.UnmarshalTypeError</c>.</summary>
    UnmarshalType,

    /// <summary>A <c>base64.CorruptInputError</c> from decoding a <c>[]byte</c> field.</summary>
    InvalidBase64,

    /// <summary>A <c>*json.UnsupportedTypeError</c>.</summary>
    UnsupportedType,

    /// <summary>A <c>*json.UnsupportedValueError</c>.</summary>
    UnsupportedValue,

    /// <summary>A <c>*json.MarshalerError</c>.</summary>
    Marshaler,
}

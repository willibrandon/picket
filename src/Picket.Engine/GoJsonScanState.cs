namespace Picket.Engine;

/// <summary>
/// The states of <see cref="GoJsonScanner" />, one for each state function of Go's JSON scanner.
/// </summary>
internal enum GoJsonScanState
{
    /// <summary>After <c>[</c>.</summary>
    BeginValueOrEmpty,

    /// <summary>At the start of a value.</summary>
    BeginValue,

    /// <summary>After <c>{</c>.</summary>
    BeginStringOrEmpty,

    /// <summary>After a comma in an object.</summary>
    BeginString,

    /// <summary>After a complete value.</summary>
    EndValue,

    /// <summary>After the top-level value.</summary>
    EndTop,

    /// <summary>Inside a string.</summary>
    InString,

    /// <summary>After a backslash in a string.</summary>
    InStringEsc,

    /// <summary>After <c>\u</c>.</summary>
    InStringEscU,

    /// <summary>After <c>\u</c> and one hex digit.</summary>
    InStringEscU1,

    /// <summary>After <c>\u</c> and two hex digits.</summary>
    InStringEscU12,

    /// <summary>After <c>\u</c> and three hex digits.</summary>
    InStringEscU123,

    /// <summary>After a leading minus sign.</summary>
    Neg,

    /// <summary>After a non-zero integer digit.</summary>
    Digit1,

    /// <summary>After a leading zero.</summary>
    Digit0,

    /// <summary>After a decimal point.</summary>
    Dot,

    /// <summary>After a decimal point and a digit.</summary>
    Dot0,

    /// <summary>After an exponent mark.</summary>
    E,

    /// <summary>After an exponent sign.</summary>
    ESign,

    /// <summary>After an exponent digit.</summary>
    E0,

    /// <summary>After <c>t</c>.</summary>
    T,

    /// <summary>After <c>tr</c>.</summary>
    Tr,

    /// <summary>After <c>tru</c>.</summary>
    Tru,

    /// <summary>After <c>f</c>.</summary>
    F,

    /// <summary>After <c>fa</c>.</summary>
    Fa,

    /// <summary>After <c>fal</c>.</summary>
    Fal,

    /// <summary>After <c>fals</c>.</summary>
    Fals,

    /// <summary>After <c>n</c>.</summary>
    N,

    /// <summary>After <c>nu</c>.</summary>
    Nu,

    /// <summary>After <c>nul</c>.</summary>
    Nul,

    /// <summary>After a syntax error.</summary>
    Error,
}

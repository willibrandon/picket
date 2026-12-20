using System.Text;

namespace Picket.Engine;

/// <summary>
/// The JSON syntax state machine of Go's <c>encoding/json</c>, fed one byte at a time.
/// </summary>
/// <remarks>
/// Go validates a whole document with this machine before it decodes anything, and it compacts and indents JSON with
/// it, so its error texts and the byte each error is reported at are part of Go's observable behavior.
/// </remarks>
internal sealed class GoJsonScanner
{
    /// <summary>The deepest nesting of arrays and objects Go accepts.</summary>
    internal const int MaxNestingDepth = 10000;

    private const int ParseObjectKey = 0;
    private const int ParseObjectValue = 1;
    private const int ParseArrayValue = 2;

    private GoJsonScanState _step;
    private bool _endTop;
    private int[] _parseState = new int[16];
    private int _depth;

    /// <summary>
    /// Creates a scanner ready for the start of a value.
    /// </summary>
    internal GoJsonScanner()
    {
        Reset();
    }

    /// <summary>Gets the syntax error, once a step has returned <see cref="GoJsonScanOp.Error" />.</summary>
    internal GoJsonError? Error { get; private set; }

    /// <summary>
    /// Gets or sets the byte count reported as the offset of a syntax error. Callers advance it themselves, as Go does.
    /// </summary>
    internal long Bytes { get; set; }

    /// <summary>
    /// Reports whether the bytes are one valid JSON value, as Go's <c>json.Valid</c> does.
    /// </summary>
    /// <param name="data">The document.</param>
    /// <returns><see langword="true" /> when the document is valid.</returns>
    internal static bool Valid(ReadOnlySpan<byte> data)
    {
        return CheckValid(data) is null;
    }

    /// <summary>
    /// Validates a document as Go does before unmarshaling it.
    /// </summary>
    /// <param name="data">The document.</param>
    /// <returns>The syntax error, or <see langword="null" /> when the document is valid.</returns>
    internal static GoJsonError? CheckValid(ReadOnlySpan<byte> data)
    {
        var scanner = new GoJsonScanner();
        foreach (byte value in data)
        {
            scanner.Bytes++;
            if (scanner.Step(value) == GoJsonScanOp.Error)
            {
                return scanner.Error;
            }
        }

        return scanner.Eof() == GoJsonScanOp.Error ? scanner.Error : null;
    }

    /// <summary>
    /// Prepares the scanner for a new value without resetting <see cref="Bytes" />.
    /// </summary>
    internal void Reset()
    {
        _step = GoJsonScanState.BeginValue;
        _depth = 0;
        Error = null;
        _endTop = false;
    }

    /// <summary>
    /// Tells the scanner the input has ended.
    /// </summary>
    /// <returns><see cref="GoJsonScanOp.End" /> or <see cref="GoJsonScanOp.Error" />.</returns>
    internal GoJsonScanOp Eof()
    {
        if (Error is not null)
        {
            return GoJsonScanOp.Error;
        }

        if (_endTop)
        {
            return GoJsonScanOp.End;
        }

        // Go ends a pending number or literal by feeding a space, which can itself be the reported error.
        Step((byte)' ');
        if (_endTop)
        {
            return GoJsonScanOp.End;
        }

        Error ??= new GoJsonError(GoJsonErrorKind.Syntax, "unexpected end of JSON input", Bytes);
        return GoJsonScanOp.Error;
    }

    /// <summary>
    /// Feeds one byte to the scanner.
    /// </summary>
    /// <param name="value">The byte.</param>
    /// <returns>The opcode describing the byte.</returns>
    internal GoJsonScanOp Step(byte value)
    {
        return _step switch
        {
            GoJsonScanState.BeginValueOrEmpty => StateBeginValueOrEmpty(value),
            GoJsonScanState.BeginValue => StateBeginValue(value),
            GoJsonScanState.BeginStringOrEmpty => StateBeginStringOrEmpty(value),
            GoJsonScanState.BeginString => StateBeginString(value),
            GoJsonScanState.EndValue => StateEndValue(value),
            GoJsonScanState.EndTop => StateEndTop(value),
            GoJsonScanState.InString => StateInString(value),
            GoJsonScanState.InStringEsc => StateInStringEsc(value),
            GoJsonScanState.InStringEscU => StateInStringHex(value, GoJsonScanState.InStringEscU1),
            GoJsonScanState.InStringEscU1 => StateInStringHex(value, GoJsonScanState.InStringEscU12),
            GoJsonScanState.InStringEscU12 => StateInStringHex(value, GoJsonScanState.InStringEscU123),
            GoJsonScanState.InStringEscU123 => StateInStringHex(value, GoJsonScanState.InString),
            GoJsonScanState.Neg => StateNeg(value),
            GoJsonScanState.Digit1 => StateDigit1(value),
            GoJsonScanState.Digit0 => StateDigit0(value),
            GoJsonScanState.Dot => StateDot(value),
            GoJsonScanState.Dot0 => StateDot0(value),
            GoJsonScanState.E => StateE(value),
            GoJsonScanState.ESign => StateESign(value),
            GoJsonScanState.E0 => StateE0(value),
            GoJsonScanState.T => StateLiteral(value, (byte)'r', GoJsonScanState.Tr, "in literal true (expecting 'r')"),
            GoJsonScanState.Tr => StateLiteral(value, (byte)'u', GoJsonScanState.Tru, "in literal true (expecting 'u')"),
            GoJsonScanState.Tru => StateLiteral(value, (byte)'e', GoJsonScanState.EndValue, "in literal true (expecting 'e')"),
            GoJsonScanState.F => StateLiteral(value, (byte)'a', GoJsonScanState.Fa, "in literal false (expecting 'a')"),
            GoJsonScanState.Fa => StateLiteral(value, (byte)'l', GoJsonScanState.Fal, "in literal false (expecting 'l')"),
            GoJsonScanState.Fal => StateLiteral(value, (byte)'s', GoJsonScanState.Fals, "in literal false (expecting 's')"),
            GoJsonScanState.Fals => StateLiteral(value, (byte)'e', GoJsonScanState.EndValue, "in literal false (expecting 'e')"),
            GoJsonScanState.N => StateLiteral(value, (byte)'u', GoJsonScanState.Nu, "in literal null (expecting 'u')"),
            GoJsonScanState.Nu => StateLiteral(value, (byte)'l', GoJsonScanState.Nul, "in literal null (expecting 'l')"),
            GoJsonScanState.Nul => StateLiteral(value, (byte)'l', GoJsonScanState.EndValue, "in literal null (expecting 'l')"),
            _ => GoJsonScanOp.Error,
        };
    }

    /// <summary>
    /// Reports whether a byte is JSON white space.
    /// </summary>
    /// <param name="value">The byte.</param>
    /// <returns><see langword="true" /> for space, tab, carriage return, and line feed.</returns>
    internal static bool IsSpace(byte value)
    {
        return value is (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n';
    }

    /// <summary>
    /// Formats a byte the way Go's scanner quotes it in error messages: as the rune with the byte's value.
    /// </summary>
    /// <param name="value">The byte.</param>
    /// <returns>The quoted character, such as <c>'x'</c> or <c>'\x00'</c>.</returns>
    internal static string QuoteChar(byte value)
    {
        if (value == '\'')
        {
            return "'\\''";
        }

        if (value == '"')
        {
            return "'\"'";
        }

        Span<byte> rune = stackalloc byte[GoUtf8.UtfMax];
        int length = GoUtf8.EncodeRune(rune, value);
        byte[] quoted = GoStrconv.Quote(rune[..length]);
        return string.Concat("'", Encoding.UTF8.GetString(quoted, 1, quoted.Length - 2), "'");
    }

    private GoJsonScanOp SetError(byte value, string context)
    {
        _step = GoJsonScanState.Error;
        Error = new GoJsonError(GoJsonErrorKind.Syntax, string.Concat("invalid character ", QuoteChar(value), " ", context), Bytes);
        return GoJsonScanOp.Error;
    }

    private GoJsonScanOp PushParseState(byte value, int state, GoJsonScanOp success)
    {
        if (_depth == _parseState.Length)
        {
            Array.Resize(ref _parseState, _parseState.Length * 2);
        }

        _parseState[_depth++] = state;
        return _depth <= MaxNestingDepth ? success : SetError(value, "exceeded max depth");
    }

    private void PopParseState()
    {
        _depth--;
        if (_depth == 0)
        {
            _step = GoJsonScanState.EndTop;
            _endTop = true;
        }
        else
        {
            _step = GoJsonScanState.EndValue;
        }
    }

    private GoJsonScanOp StateBeginValueOrEmpty(byte value)
    {
        if (IsSpace(value))
        {
            return GoJsonScanOp.SkipSpace;
        }

        return value == ']' ? StateEndValue(value) : StateBeginValue(value);
    }

    private GoJsonScanOp StateBeginValue(byte value)
    {
        if (IsSpace(value))
        {
            return GoJsonScanOp.SkipSpace;
        }

        switch (value)
        {
            case (byte)'{':
                _step = GoJsonScanState.BeginStringOrEmpty;
                return PushParseState(value, ParseObjectKey, GoJsonScanOp.BeginObject);
            case (byte)'[':
                _step = GoJsonScanState.BeginValueOrEmpty;
                return PushParseState(value, ParseArrayValue, GoJsonScanOp.BeginArray);
            case (byte)'"':
                _step = GoJsonScanState.InString;
                return GoJsonScanOp.BeginLiteral;
            case (byte)'-':
                _step = GoJsonScanState.Neg;
                return GoJsonScanOp.BeginLiteral;
            case (byte)'0':
                _step = GoJsonScanState.Digit0;
                return GoJsonScanOp.BeginLiteral;
            case (byte)'t':
                _step = GoJsonScanState.T;
                return GoJsonScanOp.BeginLiteral;
            case (byte)'f':
                _step = GoJsonScanState.F;
                return GoJsonScanOp.BeginLiteral;
            case (byte)'n':
                _step = GoJsonScanState.N;
                return GoJsonScanOp.BeginLiteral;
            case >= (byte)'1' and <= (byte)'9':
                _step = GoJsonScanState.Digit1;
                return GoJsonScanOp.BeginLiteral;
            default:
                return SetError(value, "looking for beginning of value");
        }
    }

    private GoJsonScanOp StateBeginStringOrEmpty(byte value)
    {
        if (IsSpace(value))
        {
            return GoJsonScanOp.SkipSpace;
        }

        if (value == '}')
        {
            _parseState[_depth - 1] = ParseObjectValue;
            return StateEndValue(value);
        }

        return StateBeginString(value);
    }

    private GoJsonScanOp StateBeginString(byte value)
    {
        if (IsSpace(value))
        {
            return GoJsonScanOp.SkipSpace;
        }

        if (value == '"')
        {
            _step = GoJsonScanState.InString;
            return GoJsonScanOp.BeginLiteral;
        }

        return SetError(value, "looking for beginning of object key string");
    }

    private GoJsonScanOp StateEndValue(byte value)
    {
        if (_depth == 0)
        {
            _step = GoJsonScanState.EndTop;
            _endTop = true;
            return StateEndTop(value);
        }

        if (IsSpace(value))
        {
            _step = GoJsonScanState.EndValue;
            return GoJsonScanOp.SkipSpace;
        }

        switch (_parseState[_depth - 1])
        {
            case ParseObjectKey:
                if (value == ':')
                {
                    _parseState[_depth - 1] = ParseObjectValue;
                    _step = GoJsonScanState.BeginValue;
                    return GoJsonScanOp.ObjectKey;
                }

                return SetError(value, "after object key");
            case ParseObjectValue:
                if (value == ',')
                {
                    _parseState[_depth - 1] = ParseObjectKey;
                    _step = GoJsonScanState.BeginString;
                    return GoJsonScanOp.ObjectValue;
                }

                if (value == '}')
                {
                    PopParseState();
                    return GoJsonScanOp.EndObject;
                }

                return SetError(value, "after object key:value pair");
            case ParseArrayValue:
                if (value == ',')
                {
                    _step = GoJsonScanState.BeginValue;
                    return GoJsonScanOp.ArrayValue;
                }

                if (value == ']')
                {
                    PopParseState();
                    return GoJsonScanOp.EndArray;
                }

                return SetError(value, "after array element");
            default:
                return SetError(value, string.Empty);
        }
    }

    private GoJsonScanOp StateEndTop(byte value)
    {
        if (!IsSpace(value))
        {
            // Go records the error now and reports it from the next step.
            SetError(value, "after top-level value");
        }

        return GoJsonScanOp.End;
    }

    private GoJsonScanOp StateInString(byte value)
    {
        if (value == '"')
        {
            _step = GoJsonScanState.EndValue;
            return GoJsonScanOp.Continue;
        }

        if (value == '\\')
        {
            _step = GoJsonScanState.InStringEsc;
            return GoJsonScanOp.Continue;
        }

        return value < 0x20 ? SetError(value, "in string literal") : GoJsonScanOp.Continue;
    }

    private GoJsonScanOp StateInStringEsc(byte value)
    {
        switch (value)
        {
            case (byte)'b' or (byte)'f' or (byte)'n' or (byte)'r' or (byte)'t' or (byte)'\\' or (byte)'/' or (byte)'"':
                _step = GoJsonScanState.InString;
                return GoJsonScanOp.Continue;
            case (byte)'u':
                _step = GoJsonScanState.InStringEscU;
                return GoJsonScanOp.Continue;
            default:
                return SetError(value, "in string escape code");
        }
    }

    private GoJsonScanOp StateInStringHex(byte value, GoJsonScanState next)
    {
        if (value is (>= (byte)'0' and <= (byte)'9') or (>= (byte)'a' and <= (byte)'f') or (>= (byte)'A' and <= (byte)'F'))
        {
            _step = next;
            return GoJsonScanOp.Continue;
        }

        return SetError(value, "in \\u hexadecimal character escape");
    }

    private GoJsonScanOp StateNeg(byte value)
    {
        if (value == '0')
        {
            _step = GoJsonScanState.Digit0;
            return GoJsonScanOp.Continue;
        }

        if (value is >= (byte)'1' and <= (byte)'9')
        {
            _step = GoJsonScanState.Digit1;
            return GoJsonScanOp.Continue;
        }

        return SetError(value, "in numeric literal");
    }

    private GoJsonScanOp StateDigit1(byte value)
    {
        if (value is >= (byte)'0' and <= (byte)'9')
        {
            _step = GoJsonScanState.Digit1;
            return GoJsonScanOp.Continue;
        }

        return StateDigit0(value);
    }

    private GoJsonScanOp StateDigit0(byte value)
    {
        if (value == '.')
        {
            _step = GoJsonScanState.Dot;
            return GoJsonScanOp.Continue;
        }

        if (value is (byte)'e' or (byte)'E')
        {
            _step = GoJsonScanState.E;
            return GoJsonScanOp.Continue;
        }

        return StateEndValue(value);
    }

    private GoJsonScanOp StateDot(byte value)
    {
        if (value is >= (byte)'0' and <= (byte)'9')
        {
            _step = GoJsonScanState.Dot0;
            return GoJsonScanOp.Continue;
        }

        return SetError(value, "after decimal point in numeric literal");
    }

    private GoJsonScanOp StateDot0(byte value)
    {
        if (value is >= (byte)'0' and <= (byte)'9')
        {
            return GoJsonScanOp.Continue;
        }

        if (value is (byte)'e' or (byte)'E')
        {
            _step = GoJsonScanState.E;
            return GoJsonScanOp.Continue;
        }

        return StateEndValue(value);
    }

    private GoJsonScanOp StateE(byte value)
    {
        if (value is (byte)'+' or (byte)'-')
        {
            _step = GoJsonScanState.ESign;
            return GoJsonScanOp.Continue;
        }

        return StateESign(value);
    }

    private GoJsonScanOp StateESign(byte value)
    {
        if (value is >= (byte)'0' and <= (byte)'9')
        {
            _step = GoJsonScanState.E0;
            return GoJsonScanOp.Continue;
        }

        return SetError(value, "in exponent of numeric literal");
    }

    private GoJsonScanOp StateE0(byte value)
    {
        return value is >= (byte)'0' and <= (byte)'9' ? GoJsonScanOp.Continue : StateEndValue(value);
    }

    private GoJsonScanOp StateLiteral(byte value, byte expected, GoJsonScanState next, string context)
    {
        if (value == expected)
        {
            _step = next;
            return GoJsonScanOp.Continue;
        }

        return SetError(value, context);
    }
}

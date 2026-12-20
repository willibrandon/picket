using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports Go 1.24's text/template/parse lexer over template bytes.
/// </summary>
internal sealed class GoTemplateLexer
{
    private const int Eof = -1;

    private static readonly byte[] s_leftDelim = "{{"u8.ToArray();
    private static readonly byte[] s_rightDelim = "}}"u8.ToArray();
    private static readonly byte[] s_leftComment = "/*"u8.ToArray();
    private static readonly byte[] s_rightComment = "*/"u8.ToArray();

    private byte[] _input;
    private int _pos;
    private int _start;
    private bool _atEof;
    private int _parenDepth;
    private int _line = 1;
    private int _startLine = 1;
    private GoTemplateItem _item;
    private bool _insideAction;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoTemplateLexer"/> class.
    /// </summary>
    public GoTemplateLexer(byte[] input)
    {
        _input = input;
    }

    /// <summary>Gets or sets a value indicating whether break is a keyword.</summary>
    public bool BreakOK { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether continue is a keyword.</summary>
    public bool ContinueOK { get; set; } = true;

    /// <summary>
    /// Returns the next item.
    /// </summary>
    public GoTemplateItem NextItem()
    {
        _item = new GoTemplateItem(GoTemplateItemType.Eof, _pos, "EOF"u8.ToArray(), _startLine);
        GoTemplateLexerState state = _insideAction ? GoTemplateLexerState.InsideAction : GoTemplateLexerState.Text;
        while (state != GoTemplateLexerState.Done)
        {
            state = state switch
            {
                GoTemplateLexerState.Text => LexText(),
                GoTemplateLexerState.LeftDelim => LexLeftDelim(),
                GoTemplateLexerState.Comment => LexComment(),
                GoTemplateLexerState.RightDelim => LexRightDelim(),
                GoTemplateLexerState.InsideAction => LexInsideAction(),
                GoTemplateLexerState.Space => LexSpace(),
                GoTemplateLexerState.Identifier => LexIdentifier(),
                GoTemplateLexerState.Field => LexFieldOrVariable(GoTemplateItemType.Field),
                GoTemplateLexerState.Variable => LexVariable(),
                GoTemplateLexerState.Char => LexChar(),
                GoTemplateLexerState.Number => LexNumber(),
                GoTemplateLexerState.Quote => LexQuote(),
                GoTemplateLexerState.RawQuote => LexRawQuote(),
                _ => GoTemplateLexerState.Done,
            };
        }

        return _item;
    }

    private static bool IsSpace(int r)
    {
        return r is ' ' or '\t' or '\r' or '\n';
    }

    private static bool IsAlphaNumeric(int r)
    {
        return r == '_' || (r >= 0 && (GoUnicode.IsLetter(r) || GoUnicode.IsDigit(r)));
    }

    private static bool HasLeftTrimMarker(ReadOnlySpan<byte> s)
    {
        return s.Length >= 2 && s[0] == '-' && IsSpace(s[1]);
    }

    private static bool HasRightTrimMarker(ReadOnlySpan<byte> s)
    {
        return s.Length >= 2 && IsSpace(s[0]) && s[1] == '-';
    }

    private static int CountNewlines(ReadOnlySpan<byte> s)
    {
        int count = 0;
        foreach (byte b in s)
        {
            if (b == '\n')
            {
                count++;
            }
        }

        return count;
    }

    private static int RightTrimLength(ReadOnlySpan<byte> s)
    {
        int end = s.Length;
        while (end > 0 && IsSpace(s[end - 1]))
        {
            end--;
        }

        return s.Length - end;
    }

    private static int LeftTrimLength(ReadOnlySpan<byte> s)
    {
        int start = 0;
        while (start < s.Length && IsSpace(s[start]))
        {
            start++;
        }

        return start;
    }

    private int Next()
    {
        if (_pos >= _input.Length)
        {
            _atEof = true;
            return Eof;
        }

        int r = GoUtf8.DecodeRune(_input.AsSpan(_pos), out int width);
        _pos += width;
        if (r == '\n')
        {
            _line++;
        }

        return r;
    }

    private int Peek()
    {
        int r = Next();
        Backup();
        return r;
    }

    private void Backup()
    {
        if (!_atEof && _pos > 0)
        {
            int r = GoUtf8.DecodeLastRune(_input.AsSpan(0, _pos), out int width);
            _pos -= width;
            if (r == '\n')
            {
                _line--;
            }
        }
    }

    private GoTemplateItem ThisItem(GoTemplateItemType type)
    {
        var item = new GoTemplateItem(type, _start, _input.AsSpan(_start, _pos - _start).ToArray(), _startLine);
        _start = _pos;
        _startLine = _line;
        return item;
    }

    private GoTemplateLexerState Emit(GoTemplateItemType type)
    {
        return EmitItem(ThisItem(type));
    }

    private GoTemplateLexerState EmitItem(GoTemplateItem item)
    {
        _item = item;
        return GoTemplateLexerState.Done;
    }

    private void Ignore()
    {
        _line += CountNewlines(_input.AsSpan(_start, _pos - _start));
        _start = _pos;
        _startLine = _line;
    }

    private bool Accept(string valid)
    {
        int r = Next();
        if (r >= 0 && valid.Contains((char)r, StringComparison.Ordinal) && r < 128)
        {
            return true;
        }

        Backup();
        return false;
    }

    private void AcceptRun(string valid)
    {
        while (true)
        {
            int r = Next();
            if (!(r >= 0 && r < 128 && valid.Contains((char)r, StringComparison.Ordinal)))
            {
                break;
            }
        }

        Backup();
    }

    private GoTemplateLexerState Errorf(byte[] message)
    {
        _item = new GoTemplateItem(GoTemplateItemType.Error, _start, message, _startLine);
        _start = 0;
        _pos = 0;
        _input = [];
        return GoTemplateLexerState.Done;
    }

    private GoTemplateLexerState Errorf(string message)
    {
        return Errorf(GitleaksText.GetBytes(message));
    }

    private GoTemplateLexerState LexText()
    {
        int x = _input.AsSpan(_pos).IndexOf(s_leftDelim);
        if (x >= 0)
        {
            if (x > 0)
            {
                _pos += x;
                int trimLength = 0;
                int delimEnd = _pos + s_leftDelim.Length;
                if (HasLeftTrimMarker(_input.AsSpan(delimEnd)))
                {
                    trimLength = RightTrimLength(_input.AsSpan(_start, _pos - _start));
                }

                _pos -= trimLength;
                _line += CountNewlines(_input.AsSpan(_start, _pos - _start));
                GoTemplateItem item = ThisItem(GoTemplateItemType.Text);
                _pos += trimLength;
                Ignore();
                if (item.Value.Length > 0)
                {
                    return EmitItem(item);
                }
            }

            return GoTemplateLexerState.LeftDelim;
        }

        _pos = _input.Length;
        if (_pos > _start)
        {
            _line += CountNewlines(_input.AsSpan(_start, _pos - _start));
            return Emit(GoTemplateItemType.Text);
        }

        return Emit(GoTemplateItemType.Eof);
    }

    private (bool Delim, bool TrimSpaces) AtRightDelim()
    {
        ReadOnlySpan<byte> rest = _input.AsSpan(_pos);
        if (HasRightTrimMarker(rest) && rest[2..].StartsWith(s_rightDelim))
        {
            return (true, true);
        }

        if (rest.StartsWith(s_rightDelim))
        {
            return (true, false);
        }

        return (false, false);
    }

    private GoTemplateLexerState LexLeftDelim()
    {
        _pos += s_leftDelim.Length;
        bool trimSpace = HasLeftTrimMarker(_input.AsSpan(_pos));
        int afterMarker = trimSpace ? 2 : 0;
        if (_input.AsSpan(_pos + afterMarker).StartsWith(s_leftComment))
        {
            _pos += afterMarker;
            Ignore();
            return GoTemplateLexerState.Comment;
        }

        GoTemplateItem item = ThisItem(GoTemplateItemType.LeftDelim);
        _insideAction = true;
        _pos += afterMarker;
        Ignore();
        _parenDepth = 0;
        return EmitItem(item);
    }

    private GoTemplateLexerState LexComment()
    {
        _pos += s_leftComment.Length;
        int x = _input.AsSpan(_pos).IndexOf(s_rightComment);
        if (x < 0)
        {
            return Errorf("unclosed comment");
        }

        _pos += x + s_rightComment.Length;
        (bool delim, bool trimSpace) = AtRightDelim();
        if (!delim)
        {
            return Errorf("comment ends before closing delimiter");
        }

        _line += CountNewlines(_input.AsSpan(_start, _pos - _start));
        _ = ThisItem(GoTemplateItemType.Comment);
        if (trimSpace)
        {
            _pos += 2;
        }

        _pos += s_rightDelim.Length;
        if (trimSpace)
        {
            _pos += LeftTrimLength(_input.AsSpan(_pos));
        }

        Ignore();
        return GoTemplateLexerState.Text;
    }

    private GoTemplateLexerState LexRightDelim()
    {
        (_, bool trimSpace) = AtRightDelim();
        if (trimSpace)
        {
            _pos += 2;
            Ignore();
        }

        _pos += s_rightDelim.Length;
        GoTemplateItem item = ThisItem(GoTemplateItemType.RightDelim);
        if (trimSpace)
        {
            _pos += LeftTrimLength(_input.AsSpan(_pos));
            Ignore();
        }

        _insideAction = false;
        return EmitItem(item);
    }

    private GoTemplateLexerState LexInsideAction()
    {
        (bool delim, _) = AtRightDelim();
        if (delim)
        {
            if (_parenDepth == 0)
            {
                return GoTemplateLexerState.RightDelim;
            }

            return Errorf("unclosed left paren");
        }

        int r = Next();
        if (r == Eof)
        {
            return Errorf("unclosed action");
        }

        if (IsSpace(r))
        {
            Backup();
            return GoTemplateLexerState.Space;
        }

        switch (r)
        {
            case '=':
                return Emit(GoTemplateItemType.Assign);
            case ':':
                if (Next() != '=')
                {
                    return Errorf("expected :=");
                }

                return Emit(GoTemplateItemType.Declare);
            case '|':
                return Emit(GoTemplateItemType.Pipe);
            case '"':
                return GoTemplateLexerState.Quote;
            case '`':
                return GoTemplateLexerState.RawQuote;
            case '$':
                return GoTemplateLexerState.Variable;
            case '\'':
                return GoTemplateLexerState.Char;
            case '.':
                if (_pos < _input.Length)
                {
                    byte c = _input[_pos];
                    if (c < '0' || c > '9')
                    {
                        return GoTemplateLexerState.Field;
                    }
                }

                Backup();
                return GoTemplateLexerState.Number;
        }

        if (r == '+' || r == '-' || (r >= '0' && r <= '9'))
        {
            Backup();
            return GoTemplateLexerState.Number;
        }

        if (IsAlphaNumeric(r))
        {
            Backup();
            return GoTemplateLexerState.Identifier;
        }

        if (r == '(')
        {
            _parenDepth++;
            return Emit(GoTemplateItemType.LeftParen);
        }

        if (r == ')')
        {
            _parenDepth--;
            if (_parenDepth < 0)
            {
                return Errorf("unexpected right paren");
            }

            return Emit(GoTemplateItemType.RightParen);
        }

        if (r <= 0x7F && GoUnicode.IsPrint(r))
        {
            return Emit(GoTemplateItemType.Char);
        }

        return Errorf(GoFmt.Sprintf("unrecognized character in action: %#U"u8, GoValue.FromInt(GoType.Int32, r)));
    }

    private GoTemplateLexerState LexSpace()
    {
        int numSpaces = 0;
        while (true)
        {
            int r = Peek();
            if (!IsSpace(r))
            {
                break;
            }

            Next();
            numSpaces++;
        }

        ReadOnlySpan<byte> rest = _input.AsSpan(_pos - 1);
        if (HasRightTrimMarker(rest) && rest[2..].StartsWith(s_rightDelim))
        {
            Backup();
            if (numSpaces == 1)
            {
                return GoTemplateLexerState.RightDelim;
            }
        }

        return Emit(GoTemplateItemType.Space);
    }

    private GoTemplateLexerState LexIdentifier()
    {
        while (true)
        {
            int r = Next();
            if (IsAlphaNumeric(r))
            {
                continue;
            }

            Backup();
            byte[] word = _input.AsSpan(_start, _pos - _start).ToArray();
            if (!AtTerminator())
            {
                return Errorf(GoFmt.Sprintf("bad character %#U"u8, GoValue.FromInt(GoType.Int32, r)));
            }

            GoTemplateItemType keyword = Keyword(word);
            if (keyword > GoTemplateItemType.Keyword)
            {
                if ((keyword == GoTemplateItemType.Break && !BreakOK) || (keyword == GoTemplateItemType.Continue && !ContinueOK))
                {
                    return Emit(GoTemplateItemType.Identifier);
                }

                return Emit(keyword);
            }

            if (word[0] == '.')
            {
                return Emit(GoTemplateItemType.Field);
            }

            if (word.AsSpan().SequenceEqual("true"u8) || word.AsSpan().SequenceEqual("false"u8))
            {
                return Emit(GoTemplateItemType.Bool);
            }

            return Emit(GoTemplateItemType.Identifier);
        }
    }

    private static GoTemplateItemType Keyword(ReadOnlySpan<byte> word)
    {
        if (word.SequenceEqual("."u8))
        {
            return GoTemplateItemType.Dot;
        }

        if (word.SequenceEqual("block"u8))
        {
            return GoTemplateItemType.Block;
        }

        if (word.SequenceEqual("break"u8))
        {
            return GoTemplateItemType.Break;
        }

        if (word.SequenceEqual("continue"u8))
        {
            return GoTemplateItemType.Continue;
        }

        if (word.SequenceEqual("define"u8))
        {
            return GoTemplateItemType.Define;
        }

        if (word.SequenceEqual("else"u8))
        {
            return GoTemplateItemType.Else;
        }

        if (word.SequenceEqual("end"u8))
        {
            return GoTemplateItemType.End;
        }

        if (word.SequenceEqual("if"u8))
        {
            return GoTemplateItemType.If;
        }

        if (word.SequenceEqual("range"u8))
        {
            return GoTemplateItemType.Range;
        }

        if (word.SequenceEqual("nil"u8))
        {
            return GoTemplateItemType.Nil;
        }

        if (word.SequenceEqual("template"u8))
        {
            return GoTemplateItemType.Template;
        }

        if (word.SequenceEqual("with"u8))
        {
            return GoTemplateItemType.With;
        }

        return GoTemplateItemType.Error;
    }

    private GoTemplateLexerState LexVariable()
    {
        if (AtTerminator())
        {
            return Emit(GoTemplateItemType.Variable);
        }

        return LexFieldOrVariable(GoTemplateItemType.Variable);
    }

    private GoTemplateLexerState LexFieldOrVariable(GoTemplateItemType type)
    {
        if (AtTerminator())
        {
            if (type == GoTemplateItemType.Variable)
            {
                return Emit(GoTemplateItemType.Variable);
            }

            return Emit(GoTemplateItemType.Dot);
        }

        int r;
        while (true)
        {
            r = Next();
            if (!IsAlphaNumeric(r))
            {
                Backup();
                break;
            }
        }

        if (!AtTerminator())
        {
            return Errorf(GoFmt.Sprintf("bad character %#U"u8, GoValue.FromInt(GoType.Int32, r)));
        }

        return Emit(type);
    }

    private bool AtTerminator()
    {
        int r = Peek();
        if (IsSpace(r))
        {
            return true;
        }

        switch (r)
        {
            case Eof:
            case '.':
            case ',':
            case '|':
            case ':':
            case ')':
            case '(':
                return true;
        }

        return _input.AsSpan(_pos).StartsWith(s_rightDelim);
    }

    private GoTemplateLexerState LexChar()
    {
        while (true)
        {
            int r = Next();
            if (r == '\\')
            {
                int escaped = Next();
                if (escaped != Eof && escaped != '\n')
                {
                    continue;
                }

                return Errorf("unterminated character constant");
            }

            if (r is Eof or '\n')
            {
                return Errorf("unterminated character constant");
            }

            if (r == '\'')
            {
                break;
            }
        }

        return Emit(GoTemplateItemType.CharConstant);
    }

    private GoTemplateLexerState LexNumber()
    {
        if (!ScanNumber())
        {
            return Errorf(GoFmt.Sprintf("bad number syntax: %q"u8, GoValue.FromString(_input.AsSpan(_start, _pos - _start).ToArray())));
        }

        int sign = Peek();
        if (sign is '+' or '-')
        {
            if (!ScanNumber() || _input[_pos - 1] != 'i')
            {
                return Errorf(GoFmt.Sprintf("bad number syntax: %q"u8, GoValue.FromString(_input.AsSpan(_start, _pos - _start).ToArray())));
            }

            return Emit(GoTemplateItemType.Complex);
        }

        return Emit(GoTemplateItemType.Number);
    }

    private bool ScanNumber()
    {
        Accept("+-");
        string digits = "0123456789_";
        if (Accept("0"))
        {
            if (Accept("xX"))
            {
                digits = "0123456789abcdefABCDEF_";
            }
            else if (Accept("oO"))
            {
                digits = "01234567_";
            }
            else if (Accept("bB"))
            {
                digits = "01_";
            }
        }

        AcceptRun(digits);
        if (Accept("."))
        {
            AcceptRun(digits);
        }

        if (digits.Length == 11 && Accept("eE"))
        {
            Accept("+-");
            AcceptRun("0123456789_");
        }

        if (digits.Length == 23 && Accept("pP"))
        {
            Accept("+-");
            AcceptRun("0123456789_");
        }

        Accept("i");
        if (IsAlphaNumeric(Peek()))
        {
            Next();
            return false;
        }

        return true;
    }

    private GoTemplateLexerState LexQuote()
    {
        while (true)
        {
            int r = Next();
            if (r == '\\')
            {
                int escaped = Next();
                if (escaped != Eof && escaped != '\n')
                {
                    continue;
                }

                return Errorf("unterminated quoted string");
            }

            if (r is Eof or '\n')
            {
                return Errorf("unterminated quoted string");
            }

            if (r == '"')
            {
                break;
            }
        }

        return Emit(GoTemplateItemType.String);
    }

    private GoTemplateLexerState LexRawQuote()
    {
        while (true)
        {
            int r = Next();
            if (r == Eof)
            {
                return Errorf("unterminated raw quoted string");
            }

            if (r == '`')
            {
                break;
            }
        }

        return Emit(GoTemplateItemType.RawString);
    }
}

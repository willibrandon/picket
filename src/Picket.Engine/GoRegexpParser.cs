using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// Parses a pattern as Go 1.24's <c>regexp/syntax.Parse(expr, syntax.Perl)</c> does, the parse that
/// <c>regexp.Compile</c> runs, so that Picket accepts exactly the patterns Go accepts and reports Go's errors.
/// </summary>
/// <remarks>
/// <para>
/// The parser follows Go's <c>regexp/syntax/parse.go</c> step for step, including the parse tree Go builds. Go's
/// limits depend on that tree: a pattern is too large when its estimated instruction count exceeds Go's budget,
/// nests too deeply when the tree is more than 1000 nodes high, and has an invalid repeat count when nested counted
/// repetitions exceed 1000 copies. Go only starts measuring once it has allocated enough nodes, recycles discarded
/// nodes, and caches sizes by node identity, so the parser does the same. <c>regexp.Compile</c> reports no errors
/// after parsing.
/// </para>
/// <para>
/// <see cref="GoRegexpTranslator" /> turns the tree into an equivalent Scout pattern, so Go's reading of the pattern
/// (its classes, case folding, and Unicode tables) decides what Scout matches.
/// </para>
/// </remarks>
internal sealed class GoRegexpParser
{
    private const int MaxHeight = 1000;
    private const long MaxSize = (128L << 20) / InstSize;
    private const int InstSize = 5 * 8;
    private const int MaxRunes = (128 << 20) / RuneSize;
    private const int RuneSize = 4;
    private const int MinFold = 0x41;
    private const int MaxFold = 0x1E943;
    private const int MaxRune = GoUnicode.MaxRune;

    private static readonly int[] s_digitClass = [0x30, 0x39];
    private static readonly int[] s_spaceClass = [0x9, 0xA, 0xC, 0xD, 0x20, 0x20];
    private static readonly int[] s_wordClass = [0x30, 0x39, 0x41, 0x5A, 0x5F, 0x5F, 0x61, 0x7A];
    private static readonly int[] s_alnumClass = [0x30, 0x39, 0x41, 0x5A, 0x61, 0x7A];
    private static readonly int[] s_alphaClass = [0x41, 0x5A, 0x61, 0x7A];
    private static readonly int[] s_asciiClass = [0x0, 0x7F];
    private static readonly int[] s_blankClass = [0x9, 0x9, 0x20, 0x20];
    private static readonly int[] s_cntrlClass = [0x0, 0x1F, 0x7F, 0x7F];
    private static readonly int[] s_graphClass = [0x21, 0x7E];
    private static readonly int[] s_lowerClass = [0x61, 0x7A];
    private static readonly int[] s_printClass = [0x20, 0x7E];
    private static readonly int[] s_punctClass = [0x21, 0x2F, 0x3A, 0x40, 0x5B, 0x60, 0x7B, 0x7E];
    private static readonly int[] s_posixSpaceClass = [0x9, 0xD, 0x20, 0x20];
    private static readonly int[] s_upperClass = [0x41, 0x5A];
    private static readonly int[] s_xdigitClass = [0x30, 0x39, 0x41, 0x46, 0x61, 0x66];
    private static readonly int[] s_anyClass = [0, MaxRune];

    private readonly byte[] _s;
    private readonly List<GoRegexpNode> _stack = [];
    private readonly List<string> _capNames = [string.Empty];
    private readonly List<int> _tmpClass = [];
    private GoRegexpFlags _flags = GoRegexpFlags.Perl;
    private GoRegexpNode? _free;
    private int _numCap;
    private int _numRegexp;
    private int _numRunes;
    private long _repeats;
    private Dictionary<GoRegexpNode, int>? _height;
    private Dictionary<GoRegexpNode, long>? _size;

    private GoRegexpParser(byte[] pattern)
    {
        _s = pattern;
    }

    /// <summary>
    /// Parses a pattern as <c>regexp.Compile</c> does.
    /// </summary>
    /// <param name="pattern">The pattern bytes, which need not be valid UTF-8.</param>
    /// <param name="subexpNames">
    /// On success, the capture group names indexed by group number as <c>Regexp.SubexpNames</c> returns them: element 0
    /// is the whole match, and unnamed groups are empty.
    /// </param>
    /// <param name="error">On failure, the error <c>regexp.Compile</c> returns.</param>
    /// <returns>Whether Go accepts the pattern.</returns>
    internal static bool TryParse(
        ReadOnlySpan<byte> pattern,
        [NotNullWhen(true)] out string[]? subexpNames,
        [NotNullWhen(false)] out GoRegexpSyntaxError? error) =>
        TryParse(pattern, out _, out subexpNames, out error);

    /// <summary>
    /// Parses a pattern as <c>regexp.Compile</c> does and returns Go's parse tree.
    /// </summary>
    /// <param name="pattern">The pattern bytes, which need not be valid UTF-8.</param>
    /// <param name="root">On success, the root of the tree <c>syntax.Parse</c> returns.</param>
    /// <param name="subexpNames">On success, the capture group names indexed by group number.</param>
    /// <param name="error">On failure, the error <c>regexp.Compile</c> returns.</param>
    /// <returns>Whether Go accepts the pattern.</returns>
    internal static bool TryParse(
        ReadOnlySpan<byte> pattern,
        [NotNullWhen(true)] out GoRegexpNode? root,
        [NotNullWhen(true)] out string[]? subexpNames,
        [NotNullWhen(false)] out GoRegexpSyntaxError? error)
    {
        byte[] bytes = pattern.ToArray();
        var parser = new GoRegexpParser(bytes);
        try
        {
            parser.Parse();
        }
        catch (GoRegexpParseException exception)
        {
            root = null;
            subexpNames = null;
            error = new GoRegexpSyntaxError(exception.Code, exception.Expression, bytes);
            return false;
        }

        root = parser._stack[0];
        subexpNames = [.. parser._capNames];
        error = null;
        return true;
    }

    private void Parse()
    {
        byte[] s = _s;
        int t = 0;
        int lastRepeat = -1;
        while (t < s.Length)
        {
            int repeat = -1;
            switch (s[t])
            {
                case (byte)'(':
                    if ((_flags & GoRegexpFlags.PerlX) != 0 && s.Length - t >= 2 && s[t + 1] == '?')
                    {
                        // Flag changes and non-capturing groups.
                        t = ParsePerlFlags(t);
                        break;
                    }

                    _numCap++;
                    Op(GoRegexpOp.LeftParen)!.Cap = _numCap;
                    _capNames.Add(string.Empty);
                    t++;
                    break;

                case (byte)'|':
                    ParseVerticalBar();
                    t++;
                    break;

                case (byte)')':
                    ParseRightParen();
                    t++;
                    break;

                case (byte)'^':
                    Op((_flags & GoRegexpFlags.OneLine) != 0 ? GoRegexpOp.BeginText : GoRegexpOp.BeginLine);
                    t++;
                    break;

                case (byte)'$':
                    if ((_flags & GoRegexpFlags.OneLine) != 0)
                    {
                        Op(GoRegexpOp.EndText)!.Flags |= GoRegexpFlags.WasDollar;
                    }
                    else
                    {
                        Op(GoRegexpOp.EndLine);
                    }

                    t++;
                    break;

                case (byte)'.':
                    Op((_flags & GoRegexpFlags.DotNL) != 0 ? GoRegexpOp.AnyChar : GoRegexpOp.AnyCharNotNL);
                    t++;
                    break;

                case (byte)'[':
                    t = ParseClass(t);
                    break;

                case (byte)'*':
                case (byte)'+':
                case (byte)'?':
                    {
                        int before = t;
                        GoRegexpOp op = s[t] switch
                        {
                            (byte)'*' => GoRegexpOp.Star,
                            (byte)'+' => GoRegexpOp.Plus,
                            _ => GoRegexpOp.Quest,
                        };
                        t = Repeat(op, 0, 0, before, t + 1, lastRepeat);
                        repeat = before;
                        break;
                    }

                case (byte)'{':
                    {
                        int before = t;
                        if (!TryParseRepeat(t, out int min, out int max, out int after))
                        {
                            // If the repeat cannot be parsed, { is a literal.
                            Literal('{');
                            t++;
                            break;
                        }

                        if (min < 0 || min > 1000 || max > 1000 || (max >= 0 && min > max))
                        {
                            throw Error(GoRegexpErrorCode.InvalidRepeatSize, before, after);
                        }

                        t = Repeat(GoRegexpOp.Repeat, min, max, before, after, lastRepeat);
                        repeat = before;
                        break;
                    }

                case (byte)'\\':
                    t = ParseBackslash(t);
                    break;

                default:
                    Literal(NextRune(ref t, s.Length));
                    break;
            }

            lastRepeat = repeat;
        }

        Concat();
        if (SwapVerticalBar())
        {
            _stack.RemoveAt(_stack.Count - 1);
        }

        Alternate();
        if (_stack.Count != 1)
        {
            throw Error(GoRegexpErrorCode.MissingParen, 0, s.Length);
        }
    }

    private int ParseBackslash(int t)
    {
        byte[] s = _s;
        if ((_flags & GoRegexpFlags.PerlX) != 0 && s.Length - t >= 2)
        {
            switch (s[t + 1])
            {
                case (byte)'A':
                    Op(GoRegexpOp.BeginText);
                    return t + 2;

                case (byte)'b':
                    Op(GoRegexpOp.WordBoundary);
                    return t + 2;

                case (byte)'B':
                    Op(GoRegexpOp.NoWordBoundary);
                    return t + 2;

                case (byte)'C':
                    // Any byte; not supported.
                    throw Error(GoRegexpErrorCode.InvalidEscape, t, t + 2);

                case (byte)'Q':
                    {
                        // \Q ... \E: everything between is literal.
                        int literalStart = t + 2;
                        int literalEnd = s.AsSpan(literalStart).IndexOf("\\E"u8);
                        int next;
                        if (literalEnd < 0)
                        {
                            literalEnd = s.Length;
                            next = s.Length;
                        }
                        else
                        {
                            literalEnd += literalStart;
                            next = literalEnd + 2;
                        }

                        int position = literalStart;
                        while (position < literalEnd)
                        {
                            Literal(NextRune(ref position, literalEnd));
                        }

                        return next;
                    }

                case (byte)'z':
                    Op(GoRegexpOp.EndText);
                    return t + 2;
            }
        }

        GoRegexpNode re = NewRegexp(GoRegexpOp.CharClass);
        re.Flags = _flags;

        // Look for a Unicode character group like \p{Han}.
        if (s.Length - t >= 2 && (s[t + 1] == 'p' || s[t + 1] == 'P') && TryParseUnicodeClass(t, re.Rune, out int unicodeRest))
        {
            Push(re);
            return unicodeRest;
        }

        // Perl character class escape.
        if (TryParsePerlClassEscape(t, re.Rune, out int perlRest))
        {
            Push(re);
            return perlRest;
        }

        Reuse(re);

        // Ordinary single-character escape.
        int c = ParseEscape(ref t);
        Literal(c);
        return t;
    }

    private GoRegexpNode NewRegexp(GoRegexpOp op)
    {
        GoRegexpNode? re = _free;
        if (re is not null)
        {
            _free = re.NextFree;
            re.Reset();
        }
        else
        {
            re = new GoRegexpNode();
            _numRegexp++;
        }

        re.Op = op;
        return re;
    }

    private void Reuse(GoRegexpNode re)
    {
        _height?.Remove(re);
        re.NextFree = _free;
        _free = re;
    }

    private void CheckLimits(GoRegexpNode re)
    {
        if (_numRunes > MaxRunes)
        {
            throw Error(GoRegexpErrorCode.Large, 0, _s.Length);
        }

        CheckSize(re);
        CheckHeight(re);
    }

    private void CheckSize(GoRegexpNode re)
    {
        if (_size is null)
        {
            // Size tracking starts only once the node count times the product of repeat counts could exceed the
            // budget; then every node already on the stack is measured.
            if (_repeats == 0)
            {
                _repeats = 1;
            }

            if (re.Op == GoRegexpOp.Repeat)
            {
                int n = re.Max;
                if (n == -1)
                {
                    n = re.Min;
                }

                if (n <= 0)
                {
                    n = 1;
                }

                if (n > MaxSize / _repeats)
                {
                    _repeats = MaxSize;
                }
                else
                {
                    _repeats *= n;
                }
            }

            if (_numRegexp < MaxSize / _repeats)
            {
                return;
            }

            _size = [];
            foreach (GoRegexpNode stacked in _stack)
            {
                CheckSize(stacked);
            }
        }

        if (CalcSize(re, force: true) > MaxSize)
        {
            throw Error(GoRegexpErrorCode.Large, 0, _s.Length);
        }
    }

    private long CalcSize(GoRegexpNode re, bool force)
    {
        Dictionary<GoRegexpNode, long> sizes = _size!;
        if (!force && sizes.TryGetValue(re, out long cached))
        {
            return cached;
        }

        long size = 0;
        switch (re.Op)
        {
            case GoRegexpOp.Literal:
                size = re.Rune.Count;
                break;

            case GoRegexpOp.Capture:
            case GoRegexpOp.Star:
                // A star can be 1+ or 2+; assume 2 pessimistically.
                size = 2 + CalcSize(re.Sub[0], force: false);
                break;

            case GoRegexpOp.Plus:
            case GoRegexpOp.Quest:
                size = 1 + CalcSize(re.Sub[0], force: false);
                break;

            case GoRegexpOp.Concat:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    size += CalcSize(sub, force: false);
                }

                break;

            case GoRegexpOp.Alternate:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    size += CalcSize(sub, force: false);
                }

                if (re.Sub.Count > 1)
                {
                    size += re.Sub.Count - 1;
                }

                break;

            case GoRegexpOp.Repeat:
                {
                    long sub = CalcSize(re.Sub[0], force: false);
                    if (re.Max == -1)
                    {
                        size = re.Min == 0 ? 2 + sub : 1 + (re.Min * sub);
                        break;
                    }

                    size = (re.Max * sub) + (re.Max - re.Min);
                    break;
                }
        }

        size = Math.Max(1, size);
        sizes[re] = size;
        return size;
    }

    private void CheckHeight(GoRegexpNode re)
    {
        if (_numRegexp < MaxHeight)
        {
            return;
        }

        if (_height is null)
        {
            _height = [];
            foreach (GoRegexpNode stacked in _stack)
            {
                CheckHeight(stacked);
            }
        }

        if (CalcHeight(re, force: true) > MaxHeight)
        {
            throw Error(GoRegexpErrorCode.NestingDepth, 0, _s.Length);
        }
    }

    private int CalcHeight(GoRegexpNode re, bool force)
    {
        Dictionary<GoRegexpNode, int> heights = _height!;
        if (!force && heights.TryGetValue(re, out int cached))
        {
            return cached;
        }

        int height = 1;
        foreach (GoRegexpNode sub in re.Sub)
        {
            int subHeight = CalcHeight(sub, force: false);
            if (height < 1 + subHeight)
            {
                height = 1 + subHeight;
            }
        }

        heights[re] = height;
        return height;
    }

    private GoRegexpNode? Push(GoRegexpNode re)
    {
        _numRunes += re.Rune.Count;
        List<int> runes = re.Rune;
        if (re.Op == GoRegexpOp.CharClass && runes.Count == 2 && runes[0] == runes[1])
        {
            // Single rune.
            if (MaybeConcat(runes[0], _flags & ~GoRegexpFlags.FoldCase))
            {
                return null;
            }

            re.Op = GoRegexpOp.Literal;
            runes.RemoveRange(1, runes.Count - 1);
            re.Flags = _flags & ~GoRegexpFlags.FoldCase;
        }
        else if ((re.Op == GoRegexpOp.CharClass &&
                runes.Count == 4 &&
                runes[0] == runes[1] &&
                runes[2] == runes[3] &&
                GoUnicode.SimpleFold(runes[0]) == runes[2] &&
                GoUnicode.SimpleFold(runes[2]) == runes[0]) ||
            (re.Op == GoRegexpOp.CharClass &&
                runes.Count == 2 &&
                runes[0] + 1 == runes[1] &&
                GoUnicode.SimpleFold(runes[0]) == runes[1] &&
                GoUnicode.SimpleFold(runes[1]) == runes[0]))
        {
            // A case-insensitive rune like [Aa] or [\u0394\u03b4].
            if (MaybeConcat(runes[0], _flags | GoRegexpFlags.FoldCase))
            {
                return null;
            }

            re.Op = GoRegexpOp.Literal;
            runes.RemoveRange(1, runes.Count - 1);
            re.Flags = _flags | GoRegexpFlags.FoldCase;
        }
        else
        {
            // Incremental concatenation.
            MaybeConcat(-1, GoRegexpFlags.None);
        }

        _stack.Add(re);
        CheckLimits(re);
        return re;
    }

    // Merges the top two literals on the stack. When r is a rune, the freed top node is reused to push r.
    private bool MaybeConcat(int r, GoRegexpFlags flags)
    {
        int n = _stack.Count;
        if (n < 2)
        {
            return false;
        }

        GoRegexpNode re1 = _stack[n - 1];
        GoRegexpNode re2 = _stack[n - 2];
        if (re1.Op != GoRegexpOp.Literal ||
            re2.Op != GoRegexpOp.Literal ||
            (re1.Flags & GoRegexpFlags.FoldCase) != (re2.Flags & GoRegexpFlags.FoldCase))
        {
            return false;
        }

        re2.Rune.AddRange(re1.Rune);
        if (r >= 0)
        {
            re1.Rune.Clear();
            re1.Rune.Add(r);
            re1.Flags = flags;
            return true;
        }

        _stack.RemoveAt(n - 1);
        Reuse(re1);
        return false;
    }

    private void Literal(int r)
    {
        GoRegexpNode re = NewRegexp(GoRegexpOp.Literal);
        re.Flags = _flags;
        if ((_flags & GoRegexpFlags.FoldCase) != 0)
        {
            r = MinFoldRune(r);
        }

        re.Rune.Add(r);
        Push(re);
    }

    private static int MinFoldRune(int r)
    {
        if (r < MinFold || r > MaxFold)
        {
            return r;
        }

        int min = r;
        int start = r;
        for (r = GoUnicode.SimpleFold(r); r != start; r = GoUnicode.SimpleFold(r))
        {
            min = Math.Min(min, r);
        }

        return min;
    }

    private GoRegexpNode? Op(GoRegexpOp op)
    {
        GoRegexpNode re = NewRegexp(op);
        re.Flags = _flags;
        return Push(re);
    }

    private int Repeat(GoRegexpOp op, int min, int max, int before, int after, int lastRepeat)
    {
        GoRegexpFlags flags = _flags;
        if ((_flags & GoRegexpFlags.PerlX) != 0)
        {
            if (after < _s.Length && _s[after] == '?')
            {
                after++;
                flags ^= GoRegexpFlags.NonGreedy;
            }

            if (lastRepeat >= 0)
            {
                // Perl does not allow stacked repetition operators: a** is a syntax error, and a++ means
                // something else entirely.
                throw Error(GoRegexpErrorCode.InvalidRepeatOp, lastRepeat, after);
            }
        }

        int n = _stack.Count;
        if (n == 0 || _stack[n - 1].Op >= GoRegexpOp.LeftParen)
        {
            throw Error(GoRegexpErrorCode.MissingRepeatArgument, before, after);
        }

        GoRegexpNode sub = _stack[n - 1];
        GoRegexpNode re = NewRegexp(op);
        re.Min = min;
        re.Max = max;
        re.Flags = flags;
        re.Sub.Add(sub);
        _stack[n - 1] = re;
        CheckLimits(re);

        if (op == GoRegexpOp.Repeat && (min >= 2 || max >= 2) && !RepeatIsValid(re, 1000))
        {
            throw Error(GoRegexpErrorCode.InvalidRepeatSize, before, after);
        }

        return after;
    }

    // Reports whether the repetition and its inner repetitions stay within n copies of the innermost expression.
    private static bool RepeatIsValid(GoRegexpNode re, int n)
    {
        if (re.Op == GoRegexpOp.Repeat)
        {
            int m = re.Max;
            if (m == 0)
            {
                return true;
            }

            if (m < 0)
            {
                m = re.Min;
            }

            if (m > n)
            {
                return false;
            }

            if (m > 0)
            {
                n /= m;
            }
        }

        foreach (GoRegexpNode sub in re.Sub)
        {
            if (!RepeatIsValid(sub, n))
            {
                return false;
            }
        }

        return true;
    }

    private GoRegexpNode? Concat()
    {
        MaybeConcat(-1, GoRegexpFlags.None);

        // Scan down to find the pseudo-operator | or (.
        int i = _stack.Count;
        while (i > 0 && _stack[i - 1].Op < GoRegexpOp.LeftParen)
        {
            i--;
        }

        List<GoRegexpNode> subs = _stack.GetRange(i, _stack.Count - i);
        _stack.RemoveRange(i, _stack.Count - i);
        if (subs.Count == 0)
        {
            return Push(NewRegexp(GoRegexpOp.EmptyMatch));
        }

        return Push(Collapse(subs, GoRegexpOp.Concat));
    }

    private GoRegexpNode? Alternate()
    {
        // Scan down to find the pseudo-operator (; there are no | above it.
        int i = _stack.Count;
        while (i > 0 && _stack[i - 1].Op < GoRegexpOp.LeftParen)
        {
            i--;
        }

        List<GoRegexpNode> subs = _stack.GetRange(i, _stack.Count - i);
        _stack.RemoveRange(i, _stack.Count - i);

        // Make sure the top class is clean; the others already are (see SwapVerticalBar).
        if (subs.Count > 0)
        {
            CleanAlt(subs[^1]);
        }

        if (subs.Count == 0)
        {
            return Push(NewRegexp(GoRegexpOp.NoMatch));
        }

        return Push(Collapse(subs, GoRegexpOp.Alternate));
    }

    private static void CleanAlt(GoRegexpNode re)
    {
        if (re.Op != GoRegexpOp.CharClass)
        {
            return;
        }

        CleanClass(re.Rune);
        List<int> runes = re.Rune;
        if (runes.Count == 2 && runes[0] == 0 && runes[1] == MaxRune)
        {
            runes.Clear();
            re.Op = GoRegexpOp.AnyChar;
            return;
        }

        if (runes.Count == 4 && runes[0] == 0 && runes[1] == '\n' - 1 && runes[2] == '\n' + 1 && runes[3] == MaxRune)
        {
            runes.Clear();
            re.Op = GoRegexpOp.AnyCharNotNL;
        }
    }

    // Applies op to subs, hoisting nested nodes of the same op so that no concat holds a concat and no alternation
    // holds an alternation.
    private GoRegexpNode Collapse(List<GoRegexpNode> subs, GoRegexpOp op)
    {
        if (subs.Count == 1)
        {
            return subs[0];
        }

        GoRegexpNode re = NewRegexp(op);
        foreach (GoRegexpNode sub in subs)
        {
            if (sub.Op == op)
            {
                re.Sub.AddRange(sub.Sub);
                Reuse(sub);
            }
            else
            {
                re.Sub.Add(sub);
            }
        }

        if (op == GoRegexpOp.Alternate)
        {
            re.Sub = Factor(re.Sub);
            if (re.Sub.Count == 1)
            {
                GoRegexpNode old = re;
                re = re.Sub[0];
                Reuse(old);
            }
        }

        return re;
    }

    // Factors common prefixes out of an alternation, as Go does: ABC|ABD|AEF|BCX|BCY becomes A(B[CD]|EF)|BC[XY].
    private List<GoRegexpNode> Factor(List<GoRegexpNode> sub)
    {
        if (sub.Count < 2)
        {
            return sub;
        }

        sub = FactorLiteralPrefixes(sub);
        sub = FactorLeadingRegexps(sub);
        sub = CollapseCharClasses(sub);

        // Collapse runs of empty matches into a single empty match.
        var output = new List<GoRegexpNode>(sub.Count);
        for (int i = 0; i < sub.Count; i++)
        {
            if (i + 1 < sub.Count && sub[i].Op == GoRegexpOp.EmptyMatch && sub[i + 1].Op == GoRegexpOp.EmptyMatch)
            {
                continue;
            }

            output.Add(sub[i]);
        }

        return output;
    }

    private List<GoRegexpNode> FactorLiteralPrefixes(List<GoRegexpNode> sub)
    {
        List<int>? str = null;
        int strLength = 0;
        GoRegexpFlags strFlags = GoRegexpFlags.None;
        int start = 0;
        var output = new List<GoRegexpNode>(sub.Count);
        for (int i = 0; i <= sub.Count; i++)
        {
            // Invariant: sub[start..i] all begin with the first strLength runes of str, with strFlags.
            List<int>? istr = null;
            GoRegexpFlags iflags = GoRegexpFlags.None;
            if (i < sub.Count)
            {
                istr = LeadingString(sub[i], out iflags);
                if (iflags == strFlags)
                {
                    int same = 0;
                    int istrLength = istr?.Count ?? 0;
                    while (same < strLength && same < istrLength && str![same] == istr![same])
                    {
                        same++;
                    }

                    if (same > 0)
                    {
                        // Matches at least one rune in the current range; keep going.
                        strLength = same;
                        continue;
                    }
                }
            }

            if (i == start + 1)
            {
                output.Add(sub[start]);
            }
            else if (i > start + 1)
            {
                // Construct the factored form prefix(suffix1|suffix2|...).
                GoRegexpNode prefix = NewRegexp(GoRegexpOp.Literal);
                prefix.Flags = strFlags;
                prefix.Rune.AddRange(CollectionsMarshal.AsSpan(str!)[..strLength]);
                for (int j = start; j < i; j++)
                {
                    sub[j] = RemoveLeadingString(sub[j], strLength);
                    CheckLimits(sub[j]);
                }

                GoRegexpNode suffix = Collapse(sub.GetRange(start, i - start), GoRegexpOp.Alternate);
                GoRegexpNode re = NewRegexp(GoRegexpOp.Concat);
                re.Sub.Add(prefix);
                re.Sub.Add(suffix);
                output.Add(re);
            }

            start = i;
            str = istr;
            strLength = istr?.Count ?? 0;
            strFlags = iflags;
        }

        return output;
    }

    private List<GoRegexpNode> FactorLeadingRegexps(List<GoRegexpNode> sub)
    {
        // Factor out common simple prefixes: just the first piece of each concatenation, and only when it is a
        // character class or a fixed repeat of one, since complex pieces are not safe to factor.
        int start = 0;
        var output = new List<GoRegexpNode>(sub.Count);
        GoRegexpNode? first = null;
        for (int i = 0; i <= sub.Count; i++)
        {
            GoRegexpNode? ifirst = null;
            if (i < sub.Count)
            {
                ifirst = LeadingRegexp(sub[i]);
                if (first is not null &&
                    GoRegexpNode.AreEqual(first, ifirst) &&
                    (IsCharClass(first) ||
                        (first.Op == GoRegexpOp.Repeat && first.Min == first.Max && IsCharClass(first.Sub[0]))))
                {
                    continue;
                }
            }

            if (i == start + 1)
            {
                output.Add(sub[start]);
            }
            else if (i > start + 1)
            {
                GoRegexpNode prefix = first!;
                for (int j = start; j < i; j++)
                {
                    // The prefix came from sub[start], so only the later copies are recycled.
                    sub[j] = RemoveLeadingRegexp(sub[j], reuse: j != start);
                    CheckLimits(sub[j]);
                }

                GoRegexpNode suffix = Collapse(sub.GetRange(start, i - start), GoRegexpOp.Alternate);
                GoRegexpNode re = NewRegexp(GoRegexpOp.Concat);
                re.Sub.Add(prefix);
                re.Sub.Add(suffix);
                output.Add(re);
            }

            start = i;
            first = ifirst;
        }

        return output;
    }

    private List<GoRegexpNode> CollapseCharClasses(List<GoRegexpNode> sub)
    {
        // Collapse runs of single literals and character classes into one character class.
        int start = 0;
        var output = new List<GoRegexpNode>(sub.Count);
        for (int i = 0; i <= sub.Count; i++)
        {
            if (i < sub.Count && IsCharClass(sub[i]))
            {
                continue;
            }

            if (i == start + 1)
            {
                output.Add(sub[start]);
            }
            else if (i > start + 1)
            {
                // Start with the most complex node in the run.
                int max = start;
                for (int j = start + 1; j < i; j++)
                {
                    if (sub[max].Op < sub[j].Op || (sub[max].Op == sub[j].Op && sub[max].Rune.Count < sub[j].Rune.Count))
                    {
                        max = j;
                    }
                }

                (sub[start], sub[max]) = (sub[max], sub[start]);
                for (int j = start + 1; j < i; j++)
                {
                    MergeCharClass(sub[start], sub[j]);
                    Reuse(sub[j]);
                }

                CleanAlt(sub[start]);
                output.Add(sub[start]);
            }

            if (i < sub.Count)
            {
                output.Add(sub[i]);
            }

            start = i + 1;
        }

        return output;
    }

    private static List<int>? LeadingString(GoRegexpNode re, out GoRegexpFlags flags)
    {
        if (re.Op == GoRegexpOp.Concat && re.Sub.Count > 0)
        {
            re = re.Sub[0];
        }

        if (re.Op != GoRegexpOp.Literal)
        {
            flags = GoRegexpFlags.None;
            return null;
        }

        flags = re.Flags & GoRegexpFlags.FoldCase;
        return re.Rune;
    }

    private GoRegexpNode RemoveLeadingString(GoRegexpNode re, int n)
    {
        if (re.Op == GoRegexpOp.Concat && re.Sub.Count > 0)
        {
            // Removing a leading string in a concatenation might simplify the concatenation.
            GoRegexpNode sub = RemoveLeadingString(re.Sub[0], n);
            re.Sub[0] = sub;
            if (sub.Op == GoRegexpOp.EmptyMatch)
            {
                Reuse(sub);
                switch (re.Sub.Count)
                {
                    case 0:
                    case 1:
                        re.Op = GoRegexpOp.EmptyMatch;
                        re.Sub = [];
                        break;

                    case 2:
                        GoRegexpNode old = re;
                        re = re.Sub[1];
                        Reuse(old);
                        break;

                    default:
                        re.Sub.RemoveAt(0);
                        break;
                }
            }

            return re;
        }

        if (re.Op == GoRegexpOp.Literal)
        {
            re.Rune.RemoveRange(0, n);
            if (re.Rune.Count == 0)
            {
                re.Op = GoRegexpOp.EmptyMatch;
            }
        }

        return re;
    }

    private static GoRegexpNode? LeadingRegexp(GoRegexpNode re)
    {
        if (re.Op == GoRegexpOp.EmptyMatch)
        {
            return null;
        }

        if (re.Op == GoRegexpOp.Concat && re.Sub.Count > 0)
        {
            GoRegexpNode sub = re.Sub[0];
            return sub.Op == GoRegexpOp.EmptyMatch ? null : sub;
        }

        return re;
    }

    private GoRegexpNode RemoveLeadingRegexp(GoRegexpNode re, bool reuse)
    {
        if (re.Op == GoRegexpOp.Concat && re.Sub.Count > 0)
        {
            if (reuse)
            {
                Reuse(re.Sub[0]);
            }

            re.Sub.RemoveAt(0);
            switch (re.Sub.Count)
            {
                case 0:
                    re.Op = GoRegexpOp.EmptyMatch;
                    re.Sub = [];
                    break;

                case 1:
                    GoRegexpNode old = re;
                    re = re.Sub[0];
                    Reuse(old);
                    break;
            }

            return re;
        }

        if (reuse)
        {
            Reuse(re);
        }

        return NewRegexp(GoRegexpOp.EmptyMatch);
    }

    // Reports whether a node can be represented as a character class: a single-rune literal, a class, or a dot.
    private static bool IsCharClass(GoRegexpNode re)
    {
        return (re.Op == GoRegexpOp.Literal && re.Rune.Count == 1) ||
            re.Op == GoRegexpOp.CharClass ||
            re.Op == GoRegexpOp.AnyCharNotNL ||
            re.Op == GoRegexpOp.AnyChar;
    }

    private static bool MatchRune(GoRegexpNode re, int r)
    {
        switch (re.Op)
        {
            case GoRegexpOp.Literal:
                return re.Rune.Count == 1 && re.Rune[0] == r;

            case GoRegexpOp.CharClass:
                for (int i = 0; i < re.Rune.Count; i += 2)
                {
                    if (re.Rune[i] <= r && r <= re.Rune[i + 1])
                    {
                        return true;
                    }
                }

                return false;

            case GoRegexpOp.AnyCharNotNL:
                return r != '\n';

            case GoRegexpOp.AnyChar:
                return true;
        }

        return false;
    }

    private void ParseVerticalBar()
    {
        Concat();

        // The concatenation just parsed is on top of the stack. If it sits above a vertical bar, swap it below;
        // otherwise push a new vertical bar.
        if (!SwapVerticalBar())
        {
            Op(GoRegexpOp.VerticalBar);
        }
    }

    // Makes dst = dst|src. The caller ensures dst.Op >= src.Op.
    private static void MergeCharClass(GoRegexpNode dst, GoRegexpNode src)
    {
        switch (dst.Op)
        {
            case GoRegexpOp.AnyChar:
                break;

            case GoRegexpOp.AnyCharNotNL:
                if (MatchRune(src, '\n'))
                {
                    dst.Op = GoRegexpOp.AnyChar;
                }

                break;

            case GoRegexpOp.CharClass:
                if (src.Op == GoRegexpOp.Literal)
                {
                    AppendLiteral(dst.Rune, src.Rune[0], src.Flags);
                }
                else
                {
                    AppendClass(dst.Rune, CollectionsMarshal.AsSpan(src.Rune));
                }

                break;

            case GoRegexpOp.Literal:
                if (src.Rune[0] == dst.Rune[0] && src.Flags == dst.Flags)
                {
                    break;
                }

                int first = dst.Rune[0];
                dst.Op = GoRegexpOp.CharClass;
                dst.Rune.Clear();
                AppendLiteral(dst.Rune, first, dst.Flags);
                AppendLiteral(dst.Rune, src.Rune[0], src.Flags);
                break;
        }
    }

    // If the top of the stack is an element followed by a vertical bar, swaps the two and returns true.
    private bool SwapVerticalBar()
    {
        // If above and below the vertical bar are literals or classes, they merge into a single class.
        int n = _stack.Count;
        if (n >= 3 && _stack[n - 2].Op == GoRegexpOp.VerticalBar && IsCharClass(_stack[n - 1]) && IsCharClass(_stack[n - 3]))
        {
            GoRegexpNode re1 = _stack[n - 1];
            GoRegexpNode re3 = _stack[n - 3];

            // Make re3 the more complex of the two.
            if (re1.Op > re3.Op)
            {
                (re1, re3) = (re3, re1);
                _stack[n - 3] = re3;
            }

            MergeCharClass(re3, re1);
            Reuse(re1);
            _stack.RemoveAt(n - 1);
            return true;
        }

        if (n >= 2)
        {
            GoRegexpNode re1 = _stack[n - 1];
            GoRegexpNode re2 = _stack[n - 2];
            if (re2.Op == GoRegexpOp.VerticalBar)
            {
                if (n >= 3)
                {
                    // Now out of reach; clean opportunistically.
                    CleanAlt(_stack[n - 3]);
                }

                _stack[n - 2] = re1;
                _stack[n - 1] = re2;
                return true;
            }
        }

        return false;
    }

    private void ParseRightParen()
    {
        Concat();
        if (SwapVerticalBar())
        {
            _stack.RemoveAt(_stack.Count - 1);
        }

        Alternate();

        int n = _stack.Count;
        if (n < 2)
        {
            throw Error(GoRegexpErrorCode.UnexpectedParen, 0, _s.Length);
        }

        GoRegexpNode re1 = _stack[n - 1];
        GoRegexpNode re2 = _stack[n - 2];
        _stack.RemoveRange(n - 2, 2);
        if (re2.Op != GoRegexpOp.LeftParen)
        {
            throw Error(GoRegexpErrorCode.UnexpectedParen, 0, _s.Length);
        }

        // Restore the flags in effect at the parenthesis.
        _flags = re2.Flags;
        if (re2.Cap == 0)
        {
            // Just for grouping.
            Push(re1);
        }
        else
        {
            re2.Op = GoRegexpOp.Capture;
            re2.Sub = [re1];
            Push(re2);
        }
    }

    // Parses {min}, {min,}, or {min,max}. A well-formed repeat with a count that is too big has min == -1.
    private bool TryParseRepeat(int start, out int min, out int max, out int rest)
    {
        byte[] s = _s;
        min = 0;
        max = 0;
        rest = start;
        int t = start + 1;
        if (!TryParseInt(ref t, out min) || t >= s.Length)
        {
            return false;
        }

        if (s[t] != ',')
        {
            max = min;
        }
        else
        {
            t++;
            if (t >= s.Length)
            {
                return false;
            }

            if (s[t] == '}')
            {
                max = -1;
            }
            else if (!TryParseInt(ref t, out max))
            {
                return false;
            }
            else if (max < 0)
            {
                // The maximum was too big.
                min = -1;
            }
        }

        if (t >= s.Length || s[t] != '}')
        {
            return false;
        }

        rest = t + 1;
        return true;
    }

    // Parses a decimal integer without leading zeros; a value of 1e8 or more is returned as -1.
    private bool TryParseInt(ref int t, out int n)
    {
        byte[] s = _s;
        n = 0;
        if (t >= s.Length || s[t] < '0' || s[t] > '9')
        {
            return false;
        }

        if (s.Length - t >= 2 && s[t] == '0' && s[t + 1] >= '0' && s[t + 1] <= '9')
        {
            return false;
        }

        int digitsStart = t;
        while (t < s.Length && s[t] >= '0' && s[t] <= '9')
        {
            t++;
        }

        for (int i = digitsStart; i < t; i++)
        {
            // Avoid overflow.
            if (n >= 100_000_000)
            {
                n = -1;
                break;
            }

            n = (n * 10) + s[i] - '0';
        }

        return true;
    }

    // Parses a (? group: a named capture, a flag change, or a non-capturing group with flags.
    private int ParsePerlFlags(int start)
    {
        byte[] s = _s;
        int remaining = s.Length - start;

        // Named captures: (?P<name>expr), the Python form, and (?<name>expr), the .NET and Perl 5.10 form.
        bool startsWithP = remaining > 4 && s[start + 2] == 'P' && s[start + 3] == '<';
        bool startsWithName = remaining > 3 && s[start + 2] == '<';
        if (startsWithP || startsWithName)
        {
            int nameStart = start + (startsWithName ? 3 : 4);
            int end = s.AsSpan(start).IndexOf((byte)'>');
            if (end < 0)
            {
                CheckUtf8(start, s.Length);
                throw Error(GoRegexpErrorCode.InvalidNamedCapture, start, s.Length);
            }

            end += start;
            CheckUtf8(nameStart, end);
            if (!IsValidCaptureName(s.AsSpan(nameStart, end - nameStart)))
            {
                throw Error(GoRegexpErrorCode.InvalidNamedCapture, start, end + 1);
            }

            string name = Encoding.ASCII.GetString(s, nameStart, end - nameStart);
            _numCap++;
            GoRegexpNode re = Op(GoRegexpOp.LeftParen)!;
            re.Cap = _numCap;
            re.Name = name;
            _capNames.Add(name);
            return end + 1;
        }

        // A non-capturing group, which might also change flags.
        int t = start + 2;
        GoRegexpFlags flags = _flags;
        int sign = 1;
        bool sawFlag = false;
        while (t < s.Length)
        {
            int c = NextRune(ref t, s.Length);
            switch (c)
            {
                case 'i':
                    flags |= GoRegexpFlags.FoldCase;
                    sawFlag = true;
                    continue;

                case 'm':
                    flags &= ~GoRegexpFlags.OneLine;
                    sawFlag = true;
                    continue;

                case 's':
                    flags |= GoRegexpFlags.DotNL;
                    sawFlag = true;
                    continue;

                case 'U':
                    flags |= GoRegexpFlags.NonGreedy;
                    sawFlag = true;
                    continue;

                case '-':
                    if (sign < 0)
                    {
                        break;
                    }

                    // Invert the flags so that setting a flag clears it; they are inverted back at the end.
                    sign = -1;
                    flags = Invert(flags);
                    sawFlag = false;
                    continue;

                case ':':
                case ')':
                    if (sign < 0)
                    {
                        if (!sawFlag)
                        {
                            break;
                        }

                        flags = Invert(flags);
                    }

                    if (c == ':')
                    {
                        // Open a new group.
                        Op(GoRegexpOp.LeftParen);
                    }

                    _flags = flags;
                    return t;
            }

            break;
        }

        throw Error(GoRegexpErrorCode.InvalidPerlOp, start, t);
    }

    private static GoRegexpFlags Invert(GoRegexpFlags flags)
    {
        return (GoRegexpFlags)(ushort)~(ushort)flags;
    }

    // A valid capture name is [A-Za-z0-9_]+.
    private static bool IsValidCaptureName(ReadOnlySpan<byte> name)
    {
        if (name.IsEmpty)
        {
            return false;
        }

        foreach (byte c in name)
        {
            if (c != '_' && !IsAlnum(c))
            {
                return false;
            }
        }

        return true;
    }

    private int ParseEscape(ref int position)
    {
        byte[] s = _s;
        int start = position;
        int t = start + 1;
        if (t >= s.Length)
        {
            throw new GoRegexpParseException(GoRegexpErrorCode.TrailingBackslash, []);
        }

        int c = NextRune(ref t, s.Length);
        switch (c)
        {
            case >= '1' and <= '7':
                // A single non-zero digit is a backreference, which is not supported.
                if (t >= s.Length || s[t] < '0' || s[t] > '7')
                {
                    break;
                }

                goto case '0';

            case '0':
                {
                    // Up to three octal digits; one is already consumed.
                    int r = c - '0';
                    for (int i = 1; i < 3; i++)
                    {
                        if (t >= s.Length || s[t] < '0' || s[t] > '7')
                        {
                            break;
                        }

                        r = (r * 8) + s[t] - '0';
                        t++;
                    }

                    position = t;
                    return r;
                }

            case 'x':
                {
                    if (t >= s.Length)
                    {
                        break;
                    }

                    c = NextRune(ref t, s.Length);
                    if (c == '{')
                    {
                        // Any number of hex digits in braces, at least one.
                        int digits = 0;
                        int r = 0;
                        while (true)
                        {
                            if (t >= s.Length)
                            {
                                throw Error(GoRegexpErrorCode.InvalidEscape, start, t);
                            }

                            c = NextRune(ref t, s.Length);
                            if (c == '}')
                            {
                                break;
                            }

                            int v = Unhex(c);
                            if (v < 0)
                            {
                                throw Error(GoRegexpErrorCode.InvalidEscape, start, t);
                            }

                            r = (r * 16) + v;
                            if (r > MaxRune)
                            {
                                throw Error(GoRegexpErrorCode.InvalidEscape, start, t);
                            }

                            digits++;
                        }

                        if (digits == 0)
                        {
                            break;
                        }

                        position = t;
                        return r;
                    }

                    // Two hex digits.
                    int x = Unhex(c);
                    c = NextRune(ref t, s.Length);
                    int y = Unhex(c);
                    if (x < 0 || y < 0)
                    {
                        break;
                    }

                    position = t;
                    return (x * 16) + y;
                }

            // C escapes. There is no \b, which would be confused with the Perl word boundary.
            case 'a':
                position = t;
                return '\a';

            case 'f':
                position = t;
                return '\f';

            case 'n':
                position = t;
                return '\n';

            case 'r':
                position = t;
                return '\r';

            case 't':
                position = t;
                return '\t';

            case 'v':
                position = t;
                return '\v';

            default:
                if (c < GoUtf8.RuneSelf && !IsAlnum(c))
                {
                    // Escaped non-word characters are always themselves.
                    position = t;
                    return c;
                }

                break;
        }

        throw Error(GoRegexpErrorCode.InvalidEscape, start, t);
    }

    private int ParseClassChar(ref int t, int wholeClassStart)
    {
        if (t >= _s.Length)
        {
            throw Error(GoRegexpErrorCode.MissingBracket, wholeClassStart, _s.Length);
        }

        // Allow regular escape sequences even though many need not be escaped in this context.
        if (_s[t] == '\\')
        {
            return ParseEscape(ref t);
        }

        return NextRune(ref t, _s.Length);
    }

    private bool TryParsePerlClassEscape(int start, List<int> r, out int rest)
    {
        rest = start;
        byte[] s = _s;
        if ((_flags & GoRegexpFlags.PerlX) == 0 || s.Length - start < 2 || s[start] != '\\')
        {
            return false;
        }

        (int[]? group, int sign) = s[start + 1] switch
        {
            (byte)'d' => (s_digitClass, 1),
            (byte)'D' => (s_digitClass, -1),
            (byte)'s' => (s_spaceClass, 1),
            (byte)'S' => (s_spaceClass, -1),
            (byte)'w' => (s_wordClass, 1),
            (byte)'W' => (s_wordClass, -1),
            _ => ((int[]?)null, 0),
        };
        if (group is null)
        {
            return false;
        }

        AppendGroup(r, group, sign);
        rest = start + 2;
        return true;
    }

    // Parses a POSIX class like [:alnum:]. A name without a closing :] is not a class.
    private bool TryParseNamedClass(int start, List<int> r, out int rest)
    {
        rest = start;
        byte[] s = _s;
        if (s.Length - start < 2 || s[start] != '[' || s[start + 1] != ':')
        {
            return false;
        }

        int i = s.AsSpan(start + 2).IndexOf(":]"u8);
        if (i < 0)
        {
            return false;
        }

        int end = start + 2 + i + 2;
        (int[]? group, int sign) = GetPosixGroup(s.AsSpan(start, end - start));
        if (group is null)
        {
            throw Error(GoRegexpErrorCode.InvalidCharRange, start, end);
        }

        AppendGroup(r, group, sign);
        rest = end;
        return true;
    }

    private static (int[]? Group, int Sign) GetPosixGroup(ReadOnlySpan<byte> name)
    {
        bool negated = name.Length > 3 && name[2] == '^';
        ReadOnlySpan<byte> bare = name[(negated ? 3 : 2)..^2];
        int[]? group = bare switch
        {
            _ when bare.SequenceEqual("alnum"u8) => s_alnumClass,
            _ when bare.SequenceEqual("alpha"u8) => s_alphaClass,
            _ when bare.SequenceEqual("ascii"u8) => s_asciiClass,
            _ when bare.SequenceEqual("blank"u8) => s_blankClass,
            _ when bare.SequenceEqual("cntrl"u8) => s_cntrlClass,
            _ when bare.SequenceEqual("digit"u8) => s_digitClass,
            _ when bare.SequenceEqual("graph"u8) => s_graphClass,
            _ when bare.SequenceEqual("lower"u8) => s_lowerClass,
            _ when bare.SequenceEqual("print"u8) => s_printClass,
            _ when bare.SequenceEqual("punct"u8) => s_punctClass,
            _ when bare.SequenceEqual("space"u8) => s_posixSpaceClass,
            _ when bare.SequenceEqual("upper"u8) => s_upperClass,
            _ when bare.SequenceEqual("word"u8) => s_wordClass,
            _ when bare.SequenceEqual("xdigit"u8) => s_xdigitClass,
            _ => null,
        };
        return (group, negated ? -1 : 1);
    }

    private void AppendGroup(List<int> r, int[] group, int sign)
    {
        if ((_flags & GoRegexpFlags.FoldCase) == 0)
        {
            if (sign < 0)
            {
                AppendNegatedClass(r, group);
            }
            else
            {
                AppendClass(r, group);
            }

            return;
        }

        _tmpClass.Clear();
        AppendFoldedClass(_tmpClass, group);
        CleanClass(_tmpClass);
        if (sign < 0)
        {
            AppendNegatedClass(r, CollectionsMarshal.AsSpan(_tmpClass));
        }
        else
        {
            AppendClass(r, CollectionsMarshal.AsSpan(_tmpClass));
        }
    }

    // Parses a Unicode class like \p{Han}, \pL, or \P{^Greek}.
    private bool TryParseUnicodeClass(int start, List<int> r, out int rest)
    {
        rest = start;
        byte[] s = _s;
        if ((_flags & GoRegexpFlags.UnicodeGroups) == 0 ||
            s.Length - start < 2 ||
            s[start] != '\\' ||
            (s[start + 1] != 'p' && s[start + 1] != 'P'))
        {
            return false;
        }

        // Committed to parse or return an error.
        int sign = s[start + 1] == 'P' ? -1 : 1;
        int t = start + 2;
        int c = NextRune(ref t, s.Length);
        int sequenceEnd;
        int nameStart;
        int nameEnd;
        if (c != '{')
        {
            // A single-letter name.
            sequenceEnd = t;
            nameStart = start + 2;
            nameEnd = t;
        }
        else
        {
            // The name is in braces.
            int end = s.AsSpan(start).IndexOf((byte)'}');
            if (end < 0)
            {
                CheckUtf8(start, s.Length);
                throw Error(GoRegexpErrorCode.InvalidCharRange, start, s.Length);
            }

            end += start;
            sequenceEnd = end + 1;
            t = end + 1;
            nameStart = start + 3;
            nameEnd = end;
            CheckUtf8(nameStart, nameEnd);
        }

        // A leading ^ negates too: \p{^Han} is \P{Han}, and \P{^Han} is \p{Han}.
        if (nameEnd > nameStart && s[nameStart] == '^')
        {
            sign = -sign;
            nameStart++;
        }

        string name = Encoding.UTF8.GetString(s, nameStart, nameEnd - nameStart);
        int[]? table = GoRegexpUnicodeClasses.GetTable(name);
        if (table is null)
        {
            throw Error(GoRegexpErrorCode.InvalidCharRange, start, sequenceEnd);
        }

        if ((_flags & GoRegexpFlags.FoldCase) == 0 || !GoRegexpUnicodeClasses.HasFoldTable(name))
        {
            if (sign > 0)
            {
                AppendClass(r, table);
            }
            else
            {
                AppendNegatedClass(r, table);
            }
        }
        else
        {
            int[] folded = GoRegexpUnicodeClasses.GetFoldedTable(name)!;
            if (sign > 0)
            {
                AppendClass(r, folded);
            }
            else
            {
                AppendNegatedClass(r, folded);
            }
        }

        rest = t;
        return true;
    }

    // Parses a bracketed character class and pushes it.
    private int ParseClass(int start)
    {
        byte[] s = _s;
        int t = start + 1;
        GoRegexpNode re = NewRegexp(GoRegexpOp.CharClass);
        re.Flags = _flags;
        List<int> runes = re.Rune;

        int sign = 1;
        if (t < s.Length && s[t] == '^')
        {
            sign = -1;
            t++;

            // If the class does not match \n, add it here so that negation removes it.
            if ((_flags & GoRegexpFlags.ClassNL) == 0)
            {
                runes.Add('\n');
                runes.Add('\n');
            }
        }

        // ] and - are allowed as the first character of a class.
        bool first = true;
        while (t >= s.Length || s[t] != ']' || first)
        {
            first = false;

            // Look for POSIX [:alnum:] and the like.
            if (s.Length - t > 2 && s[t] == '[' && s[t + 1] == ':' && TryParseNamedClass(t, runes, out int namedRest))
            {
                t = namedRest;
                continue;
            }

            // Look for a Unicode character group like \p{Han}.
            if (TryParseUnicodeClass(t, runes, out int unicodeRest))
            {
                t = unicodeRest;
                continue;
            }

            // Look for a Perl character class symbol.
            if (TryParsePerlClassEscape(t, runes, out int perlRest))
            {
                t = perlRest;
                continue;
            }

            // A single character or a simple range.
            int rangeStart = t;
            int lo = ParseClassChar(ref t, start);
            int hi = lo;

            // [a-] means (a|-), so check for a final ].
            if (s.Length - t >= 2 && s[t] == '-' && s[t + 1] != ']')
            {
                t++;
                hi = ParseClassChar(ref t, start);
                if (hi < lo)
                {
                    throw Error(GoRegexpErrorCode.InvalidCharRange, rangeStart, t);
                }
            }

            if ((_flags & GoRegexpFlags.FoldCase) == 0)
            {
                AppendRange(runes, lo, hi);
            }
            else
            {
                AppendFoldedRange(runes, lo, hi);
            }
        }

        // Chop the ].
        t++;

        CleanClass(runes);
        if (sign < 0)
        {
            NegateClass(runes);
        }

        Push(re);
        return t;
    }

    // Sorts the ranges by increasing start and decreasing end, then merges abutting and overlapping ranges.
    private static void CleanClass(List<int> r)
    {
        int count = r.Count / 2;
        if (count > 1)
        {
            var pairs = new (int Lo, int Hi)[count];
            for (int i = 0; i < count; i++)
            {
                pairs[i] = (r[2 * i], r[(2 * i) + 1]);
            }

            Array.Sort(pairs, static (x, y) => x.Lo != y.Lo ? x.Lo.CompareTo(y.Lo) : y.Hi.CompareTo(x.Hi));
            for (int i = 0; i < count; i++)
            {
                r[2 * i] = pairs[i].Lo;
                r[(2 * i) + 1] = pairs[i].Hi;
            }
        }

        if (r.Count < 2)
        {
            return;
        }

        int w = 2;
        for (int i = 2; i < r.Count; i += 2)
        {
            int lo = r[i];
            int hi = r[i + 1];
            if (lo <= r[w - 1] + 1)
            {
                // Merge with the previous range.
                if (hi > r[w - 1])
                {
                    r[w - 1] = hi;
                }

                continue;
            }

            r[w] = lo;
            r[w + 1] = hi;
            w += 2;
        }

        r.RemoveRange(w, r.Count - w);
    }

    private static void AppendLiteral(List<int> r, int x, GoRegexpFlags flags)
    {
        if ((flags & GoRegexpFlags.FoldCase) != 0)
        {
            AppendFoldedRange(r, x, x);
        }
        else
        {
            AppendRange(r, x, x);
        }
    }

    // Appends a range, extending the last or next-to-last range when it overlaps or abuts.
    private static void AppendRange(List<int> r, int lo, int hi)
    {
        int n = r.Count;
        for (int i = 2; i <= 4; i += 2)
        {
            if (n >= i)
            {
                int rlo = r[n - i];
                int rhi = r[n - i + 1];
                if (lo <= rhi + 1 && rlo <= hi + 1)
                {
                    if (lo < rlo)
                    {
                        r[n - i] = lo;
                    }

                    if (hi > rhi)
                    {
                        r[n - i + 1] = hi;
                    }

                    return;
                }
            }
        }

        r.Add(lo);
        r.Add(hi);
    }

    // Appends a range and its case-folding equivalents.
    private static void AppendFoldedRange(List<int> r, int lo, int hi)
    {
        if (lo <= MinFold && hi >= MaxFold)
        {
            // The range is full: folding cannot add more.
            AppendRange(r, lo, hi);
            return;
        }

        if (hi < MinFold || lo > MaxFold)
        {
            // The range is outside folding possibilities.
            AppendRange(r, lo, hi);
            return;
        }

        if (lo < MinFold)
        {
            AppendRange(r, lo, MinFold - 1);
            lo = MinFold;
        }

        if (hi > MaxFold)
        {
            AppendRange(r, MaxFold + 1, hi);
            hi = MaxFold;
        }

        for (int c = lo; c <= hi; c++)
        {
            AppendRange(r, c, c);
            for (int f = GoUnicode.SimpleFold(c); f != c; f = GoUnicode.SimpleFold(f))
            {
                AppendRange(r, f, f);
            }
        }
    }

    private static void AppendClass(List<int> r, ReadOnlySpan<int> x)
    {
        for (int i = 0; i < x.Length; i += 2)
        {
            AppendRange(r, x[i], x[i + 1]);
        }
    }

    private static void AppendFoldedClass(List<int> r, ReadOnlySpan<int> x)
    {
        for (int i = 0; i < x.Length; i += 2)
        {
            AppendFoldedRange(r, x[i], x[i + 1]);
        }
    }

    // Appends the negation of a clean class.
    private static void AppendNegatedClass(List<int> r, ReadOnlySpan<int> x)
    {
        int nextLo = 0;
        for (int i = 0; i < x.Length; i += 2)
        {
            int lo = x[i];
            int hi = x[i + 1];
            if (nextLo <= lo - 1)
            {
                AppendRange(r, nextLo, lo - 1);
            }

            nextLo = hi + 1;
        }

        if (nextLo <= MaxRune)
        {
            AppendRange(r, nextLo, MaxRune);
        }
    }

    // Replaces a clean class with its negation.
    private static void NegateClass(List<int> r)
    {
        int nextLo = 0;
        int w = 0;
        for (int i = 0; i < r.Count; i += 2)
        {
            int lo = r[i];
            int hi = r[i + 1];
            if (nextLo <= lo - 1)
            {
                r[w] = nextLo;
                r[w + 1] = lo - 1;
                w += 2;
            }

            nextLo = hi + 1;
        }

        r.RemoveRange(w, r.Count - w);
        if (nextLo <= MaxRune)
        {
            r.Add(nextLo);
            r.Add(MaxRune);
        }
    }

    private void CheckUtf8(int start, int end)
    {
        ReadOnlySpan<byte> s = _s.AsSpan(start, end - start);
        int offset = 0;
        while (offset < s.Length)
        {
            int rune = GoUtf8.DecodeRune(s[offset..], out int size);
            if (rune == GoUtf8.RuneError && size == 1)
            {
                throw Error(GoRegexpErrorCode.InvalidUtf8, start + offset, end);
            }

            offset += size;
        }
    }

    // Decodes the rune at t within s[..end] and advances t; at the end it returns RuneError without advancing.
    private int NextRune(ref int t, int end)
    {
        int rune = GoUtf8.DecodeRune(_s.AsSpan(t, end - t), out int size);
        if (rune == GoUtf8.RuneError && size == 1)
        {
            throw Error(GoRegexpErrorCode.InvalidUtf8, t, end);
        }

        t += size;
        return rune;
    }

    private static bool IsAlnum(int c)
    {
        return c is (>= '0' and <= '9') or (>= 'A' and <= 'Z') or (>= 'a' and <= 'z');
    }

    private static int Unhex(int c)
    {
        return c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }

    private GoRegexpParseException Error(string code, int start, int end)
    {
        return new GoRegexpParseException(code, _s.AsSpan(start, end - start).ToArray());
    }
}

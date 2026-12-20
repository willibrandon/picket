using System.Globalization;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// Writes a Go parse tree as a Scout pattern that matches what Go's compiled program matches.
/// </summary>
/// <remarks>
/// <para>
/// Go resolves classes, case folding, and flags while parsing, so the tree already holds Go's meaning: classes are
/// explicit rune ranges built from Go's Unicode tables, case-insensitive literals carry a fold flag, and anchors and
/// dots are distinct operators. The translator writes every class as explicit ranges and scopes every flag to the
/// node it applies to, which leaves no Go syntax for Scout's Rust-style parser to read differently and no Unicode
/// table version for the two to disagree on. A case-insensitive literal matches the rune's <c>unicode.SimpleFold</c>
/// orbit, as Go's matcher does.
/// </para>
/// <para>
/// Scout picks its fast paths by reading the pattern text again, so the output is spelled the way hand-written
/// patterns usually are: negated classes stay negated, ASCII runes are written as themselves or with short escapes,
/// and an ASCII class or literal that Go folded is written under <c>(?i:)</c>. Simple case folding of ASCII letters
/// is the same in Go and Scout: it adds U+017F to s and U+212A to k.
/// </para>
/// <para>
/// Go compiles <c>x*</c> as <c>(x+)?</c> when <c>x</c> can match empty, so that an empty iteration still sets the
/// captures inside <c>x</c>. Scout does not, so the translator writes that form itself.
/// </para>
/// <para>
/// Go decodes input into runes and never yields a surrogate, so surrogates in the tree can never match. Scout does
/// not accept surrogate escapes, so the translator drops them from classes and writes a class that matches nothing
/// where a surrogate literal appears.
/// </para>
/// </remarks>
internal static class GoRegexpTranslator
{
    private const string NeverMatch = @"[^\x{0}-\x{10FFFF}]";
    private const int LongS = 0x17F;
    private const int Kelvin = 0x212A;
    private const int MaxRune = GoUnicode.MaxRune;
    private const int SurrogateMin = 0xD800;
    private const int SurrogateMax = 0xDFFF;

    /// <summary>
    /// Writes the Scout pattern for a Go parse tree.
    /// </summary>
    /// <param name="root">The tree <see cref="GoRegexpParser" /> returned.</param>
    /// <returns>A pattern for Scout's parser in Unicode mode.</returns>
    internal static string Translate(GoRegexpNode root)
    {
        ArgumentNullException.ThrowIfNull(root);

        var builder = new StringBuilder();
        Append(builder, root);
        return builder.ToString();
    }

    private static void Append(StringBuilder builder, GoRegexpNode re)
    {
        switch (re.Op)
        {
            case GoRegexpOp.NoMatch:
                builder.Append(NeverMatch);
                break;

            case GoRegexpOp.EmptyMatch:
                builder.Append("(?:)");
                break;

            case GoRegexpOp.Literal:
                AppendLiteral(builder, re.Rune, (re.Flags & GoRegexpFlags.FoldCase) != 0);
                break;

            case GoRegexpOp.CharClass:
                AppendClass(builder, re.Rune);
                break;

            case GoRegexpOp.AnyCharNotNL:
                builder.Append('.');
                break;

            case GoRegexpOp.AnyChar:
                builder.Append("(?s:.)");
                break;

            case GoRegexpOp.BeginLine:
                builder.Append("(?m:^)");
                break;

            case GoRegexpOp.EndLine:
                builder.Append("(?m:$)");
                break;

            case GoRegexpOp.BeginText:
                builder.Append('^');
                break;

            case GoRegexpOp.EndText:
                builder.Append('$');
                break;

            case GoRegexpOp.WordBoundary:
                builder.Append(GitleaksRegexCompiler.AsciiWordBoundary);
                break;

            case GoRegexpOp.NoWordBoundary:
                builder.Append(GitleaksRegexCompiler.AsciiNotWordBoundary);
                break;

            case GoRegexpOp.Capture:
                builder.Append('(');
                Append(builder, re.Sub[0]);
                builder.Append(')');
                break;

            case GoRegexpOp.Star:
            case GoRegexpOp.Plus:
            case GoRegexpOp.Quest:
            case GoRegexpOp.Repeat:
                AppendRepeated(builder, re);
                break;

            case GoRegexpOp.Concat:
                if (re.Sub.Count == 0)
                {
                    builder.Append("(?:)");
                    break;
                }

                foreach (GoRegexpNode sub in re.Sub)
                {
                    if (sub.Op == GoRegexpOp.Alternate)
                    {
                        AppendGroup(builder, sub);
                    }
                    else
                    {
                        Append(builder, sub);
                    }
                }

                break;

            case GoRegexpOp.Alternate:
                if (re.Sub.Count == 0)
                {
                    builder.Append(NeverMatch);
                    break;
                }

                for (int i = 0; i < re.Sub.Count; i++)
                {
                    if (i != 0)
                    {
                        builder.Append('|');
                    }

                    Append(builder, re.Sub[i]);
                }

                break;

            default:
                throw new InvalidOperationException($"Unexpected Go regexp operator {re.Op}.");
        }
    }

    private static void AppendRepeated(StringBuilder builder, GoRegexpNode re)
    {
        GoRegexpNode sub = re.Sub[0];
        bool nonGreedy = (re.Flags & GoRegexpFlags.NonGreedy) != 0;
        if ((re.Op == GoRegexpOp.Star || (re.Op == GoRegexpOp.Repeat && re.Min == 0 && re.Max < 0)) && IsNullable(sub))
        {
            // Go compiles x* as (x+)? when x can match empty, so an empty iteration still sets x's captures.
            builder.Append("(?:");
            AppendOperand(builder, sub);
            builder.Append(nonGreedy ? "+?)??" : "+)?");
            return;
        }

        AppendOperand(builder, sub);
        switch (re.Op)
        {
            case GoRegexpOp.Star:
                builder.Append('*');
                break;

            case GoRegexpOp.Plus:
                builder.Append('+');
                break;

            case GoRegexpOp.Quest:
                builder.Append('?');
                break;

            default:
                builder.Append('{').Append(re.Min.ToString(CultureInfo.InvariantCulture));
                if (re.Max != re.Min)
                {
                    builder.Append(',');
                    if (re.Max >= 0)
                    {
                        builder.Append(re.Max.ToString(CultureInfo.InvariantCulture));
                    }
                }

                builder.Append('}');
                break;
        }

        if (nonGreedy)
        {
            builder.Append('?');
        }
    }

    private static void AppendOperand(StringBuilder builder, GoRegexpNode sub)
    {
        if (IsAtom(sub))
        {
            Append(builder, sub);
        }
        else
        {
            AppendGroup(builder, sub);
        }
    }

    // Go's compiler decides this from the shape of the tree, not from whether the pattern can actually match empty.
    private static bool IsNullable(GoRegexpNode re)
    {
        switch (re.Op)
        {
            case GoRegexpOp.NoMatch:
            case GoRegexpOp.CharClass:
            case GoRegexpOp.AnyChar:
            case GoRegexpOp.AnyCharNotNL:
                return false;

            case GoRegexpOp.Literal:
                return re.Rune.Count == 0;

            case GoRegexpOp.Capture:
            case GoRegexpOp.Plus:
                return IsNullable(re.Sub[0]);

            case GoRegexpOp.Repeat:
                return re.Min == 0 || IsNullable(re.Sub[0]);

            case GoRegexpOp.Concat:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    if (!IsNullable(sub))
                    {
                        return false;
                    }
                }

                return true;

            case GoRegexpOp.Alternate:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    if (IsNullable(sub))
                    {
                        return true;
                    }
                }

                return false;

            default:
                return true;
        }
    }

    private static void AppendGroup(StringBuilder builder, GoRegexpNode re)
    {
        builder.Append("(?:");
        Append(builder, re);
        builder.Append(')');
    }

    private static bool IsAtom(GoRegexpNode re) => re.Op switch
    {
        GoRegexpOp.Literal => re.Rune.Count == 1,
        GoRegexpOp.CharClass or GoRegexpOp.AnyChar or GoRegexpOp.AnyCharNotNL or GoRegexpOp.NoMatch or
            GoRegexpOp.EmptyMatch or GoRegexpOp.Capture => true,
        _ => false,
    };

    private static void AppendLiteral(StringBuilder builder, List<int> runes, bool foldCase)
    {
        int i = 0;
        while (i < runes.Count)
        {
            int rune = runes[i];
            if (foldCase && rune < 0x80 && char.IsAsciiLetter((char)rune))
            {
                // ASCII letters have the same fold orbits in Go and Scout, and Scout searches (?i:) runs quickly.
                builder.Append("(?i:");
                for (; i < runes.Count && runes[i] < 0x80; i++)
                {
                    AppendLiteralRune(builder, runes[i]);
                }

                builder.Append(')');
                continue;
            }

            AppendFoldedRune(builder, rune, foldCase);
            i++;
        }
    }

    private static void AppendFoldedRune(StringBuilder builder, int rune, bool foldCase)
    {
        int folded = foldCase ? GoUnicode.SimpleFold(rune) : rune;
        if (folded == rune)
        {
            if (IsSurrogate(rune))
            {
                builder.Append(NeverMatch);
            }
            else
            {
                AppendLiteralRune(builder, rune);
            }

            return;
        }

        // Go's matcher accepts any rune in the literal's SimpleFold orbit.
        var orbit = new List<int> { rune };
        for (; folded != rune; folded = GoUnicode.SimpleFold(folded))
        {
            orbit.Add(folded);
        }

        orbit.Sort();
        builder.Append('[');
        foreach (int member in orbit)
        {
            AppendClassRune(builder, member);
        }

        builder.Append(']');
    }

    private static void AppendClass(StringBuilder builder, List<int> ranges)
    {
        List<int> scalars = [];
        for (int i = 0; i + 1 < ranges.Count; i += 2)
        {
            AddScalarRange(scalars, ranges[i], ranges[i + 1]);
        }

        if (scalars.Count == 0)
        {
            builder.Append(NeverMatch);
            return;
        }

        // Negated classes are written negated, as Gitleaks rules spell them; Scout's fast paths handle that form.
        bool negated = scalars[^1] == MaxRune;
        List<int> body = negated ? Complement(scalars) : scalars;
        if (body.Count == 0)
        {
            builder.Append("(?s:.)");
            return;
        }

        bool foldCase = IsAsciiFoldClosure(body);
        if (foldCase)
        {
            builder.Append("(?i:");
        }

        builder.Append(negated ? "[^" : "[");
        for (int i = 0; i < body.Count; i += 2)
        {
            if (foldCase && body[i] >= 0x80)
            {
                break;
            }

            AppendClassRange(builder, body[i], body[i + 1]);
        }

        builder.Append(']');
        if (foldCase)
        {
            builder.Append(')');
        }
    }

    private static void AddScalarRange(List<int> ranges, int lo, int hi)
    {
        if (lo < SurrogateMin)
        {
            ranges.Add(lo);
            ranges.Add(Math.Min(hi, SurrogateMin - 1));
        }

        if (hi > SurrogateMax)
        {
            ranges.Add(Math.Max(lo, SurrogateMax + 1));
            ranges.Add(hi);
        }
    }

    private static List<int> Complement(List<int> scalars)
    {
        List<int> complement = [];
        int next = 0;
        for (int i = 0; i < scalars.Count; i += 2)
        {
            if (scalars[i] > next)
            {
                AddScalarRange(complement, next, scalars[i] - 1);
            }

            next = scalars[i + 1] + 1;
        }

        if (next <= MaxRune)
        {
            AddScalarRange(complement, next, MaxRune);
        }

        return complement;
    }

    // Reports whether a class is an ASCII class closed under Go's case folding. Folding adds U+017F to s and U+212A to
    // k in Go and in Scout alike, so such a class can be written as the ASCII class under (?i), which Scout matches
    // without decoding UTF-8.
    private static bool IsAsciiFoldClosure(List<int> ranges)
    {
        Span<bool> ascii = stackalloc bool[0x80];
        bool longS = false;
        bool kelvin = false;
        for (int i = 0; i < ranges.Count; i += 2)
        {
            int lo = ranges[i];
            int hi = ranges[i + 1];
            if (hi < 0x80)
            {
                ascii[lo..(hi + 1)].Fill(true);
            }
            else if (lo == hi && lo == LongS)
            {
                longS = true;
            }
            else if (lo == hi && lo == Kelvin)
            {
                kelvin = true;
            }
            else
            {
                return false;
            }
        }

        if (!longS && !kelvin)
        {
            return false;
        }

        for (int c = 'a'; c <= 'z'; c++)
        {
            if (ascii[c] != ascii[c - 0x20])
            {
                return false;
            }
        }

        return longS == ascii['s'] && kelvin == ascii['k'];
    }

    private static void AppendClassRange(StringBuilder builder, int lo, int hi)
    {
        AppendClassRune(builder, lo);
        if (hi != lo)
        {
            builder.Append('-');
            AppendClassRune(builder, hi);
        }
    }

    // Scout's fast paths read pattern text again, so runes are written the way patterns usually spell them: ASCII as
    // itself or as a short escape, and only other runes in braces.
    private static void AppendLiteralRune(StringBuilder builder, int rune)
    {
        if (rune is '\\' or '.' or '+' or '*' or '?' or '(' or ')' or '|' or '[' or ']' or '{' or '}' or '^' or '$')
        {
            builder.Append('\\').Append((char)rune);
            return;
        }

        AppendRune(builder, rune);
    }

    private static void AppendClassRune(StringBuilder builder, int rune)
    {
        if (rune is '\\' or '[' or ']' or '^' or '-' or '&' or '~')
        {
            builder.Append('\\').Append((char)rune);
            return;
        }

        AppendRune(builder, rune);
    }

    private static void AppendRune(StringBuilder builder, int rune)
    {
        switch (rune)
        {
            case '\t':
                builder.Append(@"\t");
                return;

            case '\n':
                builder.Append(@"\n");
                return;

            case '\r':
                builder.Append(@"\r");
                return;

            case '\f':
                builder.Append(@"\f");
                return;
        }

        if (rune is >= 0x20 and < 0x7F)
        {
            builder.Append((char)rune);
        }
        else if (rune < 0x80)
        {
            builder.Append(@"\x").Append(rune.ToString("X2", CultureInfo.InvariantCulture));
        }
        else
        {
            builder.Append(@"\x{").Append(rune.ToString("X", CultureInfo.InvariantCulture)).Append('}');
        }
    }

    private static bool IsSurrogate(int rune) => rune is >= SurrogateMin and <= SurrogateMax;
}

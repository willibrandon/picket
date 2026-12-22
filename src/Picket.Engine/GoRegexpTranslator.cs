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
/// and ASCII letters that Go folded are written under <c>(?i:)</c>. Runes above ASCII are written as themselves,
/// never as <c>\x{...}</c>: Scout compiles some reverse and ASCII-only programs from a pattern whose text is ASCII
/// without decoding the escapes first, and an escaped rune above ASCII makes that compilation throw. Go reads each
/// byte of malformed UTF-8 as U+FFFD; Scout does so only when the pattern has an atom that needs U+FFFD, and a class
/// of runes written as themselves is not such an atom, so a class that holds U+FFFD is written with U+FFFD as a
/// separate branch. The fold orbits of k and s reach U+212A and U+017F, which some of Scout's case-insensitive literal
/// searches miss, so those two letters are written as explicit classes rather than under <c>(?i:)</c>.
/// </para>
/// <para>
/// <c>regexp.Compile</c> simplifies the tree before compiling it, so the translator first applies the parts of Go's
/// <c>Simplify</c> that change what matches or how large the program is: it collapses nested repeats of the same kind
/// and greediness, as <c>(?:a*)*</c> to <c>a*</c>, and turns <c>{0,}</c>, <c>{1,}</c>, and <c>{0,1}</c> into
/// <c>*</c>, <c>+</c>, and <c>?</c>. Other counted repeats stay counted, because Scout expands them as Go does. A
/// greedy <c>x+</c> whose body can match empty without an assertion matches as <c>x*</c> does in Go and is written
/// that way, because Scout copies the body of <c>x+</c> and nested copies grow exponentially.
/// </para>
/// <para>
/// Go compiles <c>x*</c> as <c>(x+)?</c> when x can match empty, and its matcher drops a thread that reaches an
/// instruction already reached at the same position, so its loop drops an iteration that returns to the loop without
/// consuming. Scout's greedy loop leaves at that point instead, ahead of the body's paths that rank later, and drops
/// the groups an empty first iteration sets. When the body can match empty before it can consume, the translator
/// writes the loop's first iteration as the body's paths in order, where a consuming path continues into a loop over
/// the body's consuming paths and an empty path leaves, so Scout's loop never runs an empty iteration. Splitting a body
/// can write a capture group more than once; <see cref="GoRegexpGroupMap" /> then reads Go's groups from the copies.
/// A greedy <c>x*</c> whose body has groups and whose empty paths come last is written as <c>(?:x+)?</c>, so that an
/// empty first iteration sets those groups. Lazy <c>x*?</c> stays as it is: Scout's lazy loop leaves first and drops a
/// repeated empty iteration, as Go's does.
/// </para>
/// <para>
/// The copies have their own instructions, while in Go an iteration's path out of the body can block the next
/// iteration's path into it at the same position. <see cref="GoRegexpLoopBody" /> checks from Go's program for the body
/// that no such blocked path can rank ahead of Go's; where it can, as in <c>(?:a*?|b)*</c>, or where a loop inside the
/// body can itself repeat without consuming, the translator keeps Go's own <c>(x+)?</c> shape, which PARITY.md records
/// as a remaining difference.
/// </para>
/// <para>
/// Each rewrite, and each <c>x+</c> Scout copies, can multiply the size of Scout's program, so the rewrites share a
/// fixed size allowance; once a pattern has spent it, further loops keep their plain form, which differs from Go only
/// in the cases above.
/// </para>
/// <para>
/// Go decodes input into runes and never yields a surrogate, so surrogates in the tree can never match. Scout does
/// not accept surrogates, so the translator drops them from classes and writes a class that matches nothing where a
/// surrogate literal appears.
/// </para>
/// </remarks>
internal sealed class GoRegexpTranslator
{
    // U+10FFFF is written as itself for the reason the remarks give for every rune above ASCII.
    private const string NeverMatch = "[^\\x00-\uDBFF\uDFFF]";
    private const char CaptureMarker = '\u0001';
    private const char CaptureMarkerEnd = '\u0002';
    private const long RewriteSizeBudget = 4096;
    private const int SplitNodeBudget = 4096;
    private const int MaxRune = GoUnicode.MaxRune;
    private const int SurrogateMin = 0xD800;
    private const int SurrogateMax = 0xDFFF;
    private const int ReplacementRune = 0xFFFD;

    private readonly Dictionary<GoRegexpNode, GoRegexpNode> _rewritten = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, List<(GoRegexpNode Node, bool Consumes)>?> _paths =
        new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, bool> _nullable = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, bool> _consumes = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, bool> _matches = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, bool> _hasCapture = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<GoRegexpNode, long> _size = new(ReferenceEqualityComparer.Instance);
    private long _rewriteBudget = RewriteSizeBudget;
    private int _splitNodes;

    private GoRegexpTranslator()
    {
    }

    /// <summary>
    /// Writes the Scout pattern for a Go parse tree.
    /// </summary>
    /// <param name="root">The tree <see cref="GoRegexpParser" /> returned.</param>
    /// <returns>A pattern for Scout's parser in Unicode mode.</returns>
    internal static string Translate(GoRegexpNode root) => Translate(root, out _);

    /// <summary>
    /// Writes the Scout pattern for a Go parse tree and reports how its groups map to Go's.
    /// </summary>
    /// <param name="root">The tree <see cref="GoRegexpParser" /> returned.</param>
    /// <param name="groups">
    /// The map from Go's groups to the pattern's groups, or <see langword="null" /> when the pattern's groups are Go's.
    /// </param>
    /// <returns>A pattern for Scout's parser in Unicode mode.</returns>
    internal static string Translate(GoRegexpNode root, out GoRegexpGroupMap? groups)
    {
        ArgumentNullException.ThrowIfNull(root);

        int goGroupCount = MaxCap(root) + 1;
        var translator = new GoRegexpTranslator();
        GoRegexpNode rewritten = translator.Rewrite(Simplify(root));
        var builder = new StringBuilder();
        Append(builder, rewritten);
        return ResolveGroups(builder, goGroupCount, out groups);
    }

    private static int MaxCap(GoRegexpNode re)
    {
        int max = re.Op == GoRegexpOp.Capture ? re.Cap : 0;
        foreach (GoRegexpNode sub in re.Sub)
        {
            max = Math.Max(max, MaxCap(sub));
        }

        return max;
    }

    // Numbers the groups in the order Scout does, by the position of their opening parenthesis, and removes the
    // markers that carry each group's Go number.
    private static string ResolveGroups(StringBuilder builder, int goGroupCount, out GoRegexpGroupMap? groups)
    {
        string text = builder.ToString();
        List<int> goGroupOfScoutGroup = [0];
        var output = new StringBuilder(text.Length);
        int copyStart = 0;
        for (int i = text.IndexOf(CaptureMarker); i >= 0; i = text.IndexOf(CaptureMarker, copyStart))
        {
            output.Append(text, copyStart, i - copyStart);
            int end = text.IndexOf(CaptureMarkerEnd, i);
            goGroupOfScoutGroup.Add(int.Parse(text.AsSpan(i + 1, end - i - 1), NumberStyles.None, CultureInfo.InvariantCulture));
            copyStart = end + 1;
        }

        output.Append(text, copyStart, text.Length - copyStart);

        bool identity = goGroupOfScoutGroup.Count == goGroupCount;
        for (int i = 0; identity && i < goGroupOfScoutGroup.Count; i++)
        {
            identity = goGroupOfScoutGroup[i] == i;
        }

        groups = identity ? null : new GoRegexpGroupMap([.. goGroupOfScoutGroup], goGroupCount);
        return output.ToString();
    }

    // Go's Simplify, except that counted repeats stay counted: Scout expands them the way Go does, and expanding them
    // in the pattern text would number their groups apart.
    private static GoRegexpNode Simplify(GoRegexpNode re)
    {
        switch (re.Op)
        {
            case GoRegexpOp.Capture:
            case GoRegexpOp.Concat:
            case GoRegexpOp.Alternate:
                List<GoRegexpNode>? subs = null;
                for (int i = 0; i < re.Sub.Count; i++)
                {
                    GoRegexpNode sub = Simplify(re.Sub[i]);
                    if (subs is null && !ReferenceEquals(sub, re.Sub[i]))
                    {
                        subs = [.. re.Sub.GetRange(0, i)];
                    }

                    subs?.Add(sub);
                }

                return subs is null ? re : Copy(re, subs);

            case GoRegexpOp.Star:
            case GoRegexpOp.Quest:
                return Simplify1(re.Op, re.Flags, Simplify(re.Sub[0]), re);

            case GoRegexpOp.Plus:
                return SimplifyPlus(re.Flags, Simplify(re.Sub[0]), re);

            case GoRegexpOp.Repeat:
                if (re.Min == 0 && re.Max == 0)
                {
                    return new GoRegexpNode { Op = GoRegexpOp.EmptyMatch };
                }

                GoRegexpNode repeated = Simplify(re.Sub[0]);
                if (re.Max == -1 && re.Min <= 1)
                {
                    return re.Min == 0
                        ? Simplify1(GoRegexpOp.Star, re.Flags, repeated, null)
                        : SimplifyPlus(re.Flags, repeated, null);
                }

                if (re.Min == 1 && re.Max == 1)
                {
                    return repeated;
                }

                if (re.Min == 0 && re.Max == 1)
                {
                    return Simplify1(GoRegexpOp.Quest, re.Flags, repeated, null);
                }

                return ReferenceEquals(repeated, re.Sub[0]) ? re : Copy(re, [repeated]);

            default:
                return re;
        }
    }

    // A greedy x+ whose body can match empty without testing an assertion matches as x* does in Go: the skip that x*
    // adds comes last and reaches the rest of the pattern at the position x's empty path already reached it, so Go
    // drops it. Writing it as x* keeps nested x+ from doubling Scout's program at every level, as Scout copies the body
    // of x+.
    private static GoRegexpNode SimplifyPlus(GoRegexpFlags flags, GoRegexpNode sub, GoRegexpNode? re) =>
        (flags & GoRegexpFlags.NonGreedy) == 0 && MatchesEmptyUnconditionally(sub)
            ? Simplify1(GoRegexpOp.Star, flags, sub, null)
            : Simplify1(GoRegexpOp.Plus, flags, sub, re);

    private static bool MatchesEmptyUnconditionally(GoRegexpNode re)
    {
        switch (re.Op)
        {
            case GoRegexpOp.EmptyMatch:
            case GoRegexpOp.Star:
            case GoRegexpOp.Quest:
                return true;

            case GoRegexpOp.Literal:
                return re.Rune.Count == 0;

            case GoRegexpOp.Capture:
            case GoRegexpOp.Plus:
                return MatchesEmptyUnconditionally(re.Sub[0]);

            case GoRegexpOp.Repeat:
                return re.Min == 0 || MatchesEmptyUnconditionally(re.Sub[0]);

            case GoRegexpOp.Concat:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    if (!MatchesEmptyUnconditionally(sub))
                    {
                        return false;
                    }
                }

                return true;

            case GoRegexpOp.Alternate:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    if (MatchesEmptyUnconditionally(sub))
                    {
                        return true;
                    }
                }

                return false;

            default:
                return false;
        }
    }

    // Go's simplify1: a repeat of the empty string is the empty string, and a repeat of the same kind and greediness
    // is idempotent.
    private static GoRegexpNode Simplify1(GoRegexpOp op, GoRegexpFlags flags, GoRegexpNode sub, GoRegexpNode? re)
    {
        if (sub.Op == GoRegexpOp.EmptyMatch)
        {
            return sub;
        }

        if (op == sub.Op && (flags & GoRegexpFlags.NonGreedy) == (sub.Flags & GoRegexpFlags.NonGreedy))
        {
            return sub;
        }

        if (re is not null &&
            re.Op == op &&
            (re.Flags & GoRegexpFlags.NonGreedy) == (flags & GoRegexpFlags.NonGreedy) &&
            ReferenceEquals(sub, re.Sub[0]))
        {
            return re;
        }

        return new GoRegexpNode { Op = op, Flags = flags, Sub = [sub] };
    }

    private static GoRegexpNode Copy(GoRegexpNode re, List<GoRegexpNode> subs) => new()
    {
        Op = re.Op,
        Flags = re.Flags,
        Sub = subs,
        Rune = re.Rune,
        Min = re.Min,
        Max = re.Max,
        Cap = re.Cap,
        Name = re.Name,
    };

    // Rewrites the loops whose plain Scout form matches differently from Go's program, bottom up.
    private GoRegexpNode Rewrite(GoRegexpNode re)
    {
        if (re.Sub.Count == 0)
        {
            return re;
        }

        if (_rewritten.TryGetValue(re, out GoRegexpNode? cached))
        {
            return cached;
        }

        List<GoRegexpNode>? subs = null;
        for (int i = 0; i < re.Sub.Count; i++)
        {
            GoRegexpNode sub = Rewrite(re.Sub[i]);
            if (subs is null && !ReferenceEquals(sub, re.Sub[i]))
            {
                subs = [.. re.Sub.GetRange(0, i)];
            }

            subs?.Add(sub);
        }

        GoRegexpNode result = subs is null ? re : Copy(re, subs);
        if (IsLoop(result) && IsNullable(result.Sub[0]))
        {
            result = RewriteLoop(re.Sub[0], result);
        }

        _rewritten[re] = result;
        return result;
    }

    private static bool IsLoop(GoRegexpNode re) =>
        re.Op is GoRegexpOp.Star or GoRegexpOp.Plus || (re.Op == GoRegexpOp.Repeat && re.Max < 0);

    // Writes a loop over a body that can match empty in a form whose Scout program matches as Go's does where the
    // translator can show it, and otherwise in Go's own shape.
    private GoRegexpNode RewriteLoop(GoRegexpNode goBody, GoRegexpNode loop)
    {
        bool lazy = (loop.Flags & GoRegexpFlags.NonGreedy) != 0;
        if (lazy && loop.Op == GoRegexpOp.Star)
        {
            // Go compiles x*? as (x+?)??, which leaves before any iteration and drops an iteration that returns to the
            // loop without consuming; Scout's lazy loop does both, and it does not copy x as Scout's x+? would.
            return loop;
        }

        GoRegexpNode body = loop.Sub[0];
        GoRegexpNode goShape = loop.Op == GoRegexpOp.Star
            ? new GoRegexpNode
            {
                Op = GoRegexpOp.Quest,
                Sub = [new GoRegexpNode { Op = GoRegexpOp.Plus, Sub = [body] }],
            }
            : loop;
        if (!GoRegexpLoopBody.CanCopy(goBody))
        {
            // Go compiles x* as (x+)? when x can match empty, so this is the closest shape; PARITY.md records where
            // it still differs.
            return Spend(goShape, loop);
        }

        List<(GoRegexpNode Node, bool Consumes)>? paths = Paths(body);
        if (paths is null)
        {
            return Spend(goShape, loop);
        }

        bool emptyBeforeConsuming = false;
        bool sawEmpty = false;
        foreach ((GoRegexpNode _, bool consumes) in paths)
        {
            emptyBeforeConsuming |= sawEmpty && consumes;
            sawEmpty |= !consumes;
        }

        if (!emptyBeforeConsuming)
        {
            // Scout's loop leaves on an empty iteration as Go's does when the body's empty paths come last; only an
            // empty first iteration of x* has to be written out, as (x+)?, so that it sets the body's groups.
            return !lazy && HasCapture(body) ? Spend(goShape, loop) : loop;
        }

        GoRegexpNode iterations = Alternate(LoopPaths(paths, star: loop.Op == GoRegexpOp.Star, lazy));
        GoRegexpNode exact = loop.Op != GoRegexpOp.Repeat
            ? iterations
            : Concat(
                loop.Min == 2
                    ? body
                    : new GoRegexpNode { Op = GoRegexpOp.Repeat, Flags = loop.Flags, Min = loop.Min - 1, Max = loop.Min - 1, Sub = [body] },
                iterations);
        GoRegexpNode result = Spend(exact, loop);
        return ReferenceEquals(result, loop) ? Spend(goShape, loop) : result;
    }

    // Scout copies the body of x+ and the pattern text copies rewritten bodies, so nested rewrites multiply the size of
    // Scout's program. Each pattern gets a fixed allowance for that growth; past it, loops keep their plain form.
    private GoRegexpNode Spend(GoRegexpNode candidate, GoRegexpNode plain)
    {
        if (ReferenceEquals(candidate, plain))
        {
            return plain;
        }

        long extra = Size(candidate) - Size(plain);
        if (extra > _rewriteBudget)
        {
            return plain;
        }

        _rewriteBudget -= Math.Max(extra, 0);
        return candidate;
    }

    // The paths of a Go loop's first iteration over a body with the given paths: a consuming path continues into a loop
    // over the body's consuming paths, an empty path leaves the loop, and x* can also skip the body. Go's loop drops an
    // empty iteration after any other, because the iteration would return to the loop instruction at the same position.
    private static List<(GoRegexpNode Node, bool Consumes)> LoopPaths(
        List<(GoRegexpNode Node, bool Consumes)> paths,
        bool star,
        bool lazy)
    {
        List<(GoRegexpNode Node, bool Consumes)> consuming = [];
        foreach ((GoRegexpNode node, bool consumes) in paths)
        {
            if (consumes)
            {
                consuming.Add((node, true));
            }
        }

        GoRegexpNode later = new()
        {
            Op = GoRegexpOp.Star,
            Flags = lazy ? GoRegexpFlags.NonGreedy : GoRegexpFlags.None,
            Sub = [Alternate(consuming)],
        };
        List<(GoRegexpNode Node, bool Consumes)> result = [];
        foreach ((GoRegexpNode node, bool consumes) in paths)
        {
            AddPath(result, consumes ? Concat(node, later) : node, consumes);
        }

        if (star)
        {
            AddPath(result, Empty(), consumes: false);
        }

        return result;
    }

    // Splits a node into its paths in Go's order of preference, grouped into alternatives that either all consume
    // input or all match empty. Returns null once the splitting has made more nodes than its budget allows.
    private List<(GoRegexpNode Node, bool Consumes)>? Paths(GoRegexpNode re)
    {
        if (!IsNullable(re))
        {
            return [(re, true)];
        }

        if (!Consumes(re))
        {
            return [(re, false)];
        }

        if (_paths.TryGetValue(re, out List<(GoRegexpNode Node, bool Consumes)>? cached))
        {
            return cached;
        }

        List<(GoRegexpNode Node, bool Consumes)>? result = SplitPaths(re);
        if (result is not null)
        {
            _splitNodes += result.Count;
            if (_splitNodes > SplitNodeBudget)
            {
                result = null;
            }
        }

        _paths[re] = result;
        return result;
    }

    private List<(GoRegexpNode Node, bool Consumes)>? SplitPaths(GoRegexpNode re)
    {
        bool lazy = (re.Flags & GoRegexpFlags.NonGreedy) != 0;
        List<(GoRegexpNode Node, bool Consumes)>? paths;
        List<(GoRegexpNode Node, bool Consumes)> result = [];
        switch (re.Op)
        {
            case GoRegexpOp.Capture:
                paths = Paths(re.Sub[0]);
                if (paths is null || paths.Count == 1)
                {
                    return paths is null ? null : [(re, paths[0].Consumes)];
                }

                foreach ((GoRegexpNode node, bool consumes) in paths)
                {
                    result.Add((new GoRegexpNode { Op = GoRegexpOp.Capture, Cap = re.Cap, Name = re.Name, Sub = [node] }, consumes));
                }

                return result;

            case GoRegexpOp.Alternate:
                foreach (GoRegexpNode sub in re.Sub)
                {
                    paths = Paths(sub);
                    if (paths is null)
                    {
                        return null;
                    }

                    foreach ((GoRegexpNode node, bool consumes) in paths)
                    {
                        AddPath(result, node, consumes);
                    }
                }

                return result;

            case GoRegexpOp.Concat:
                return SplitConcat(re.Sub);

            case GoRegexpOp.Quest:
                paths = Paths(re.Sub[0]);
                if (paths is null)
                {
                    return null;
                }

                if (lazy)
                {
                    AddPath(result, Empty(), consumes: false);
                }

                foreach ((GoRegexpNode node, bool consumes) in paths)
                {
                    AddPath(result, node, consumes);
                }

                if (!lazy)
                {
                    AddPath(result, Empty(), consumes: false);
                }

                return result;

            case GoRegexpOp.Star:
            case GoRegexpOp.Plus:
                if (IsNullable(re.Sub[0]))
                {
                    // A loop that can repeat without consuming; GoRegexpLoopBody keeps such bodies away from here.
                    return null;
                }

                // Only x* reaches here: its paths are x+ and then the skip, or the reverse when lazy.
                GoRegexpNode plus = new() { Op = GoRegexpOp.Plus, Flags = re.Flags, Sub = [re.Sub[0]] };
                return lazy ? [(Empty(), false), (plus, true)] : [(plus, true), (Empty(), false)];

            case GoRegexpOp.Repeat:
                GoRegexpNode body = re.Sub[0];
                if (!IsNullable(body))
                {
                    // Only x{0,m} reaches here: at least one copy, then none, or the reverse when lazy.
                    GoRegexpNode some = re.Max == 1
                        ? body
                        : new GoRegexpNode { Op = GoRegexpOp.Repeat, Flags = re.Flags, Min = 1, Max = re.Max, Sub = [body] };
                    return lazy ? [(Empty(), false), (some, true)] : [(some, true), (Empty(), false)];
                }

                return re.Max >= 0 && ExpandRepeat(re) is GoRegexpNode expanded ? Paths(expanded) : null;

            default:
                return null;
        }
    }

    // The paths of a concatenation: a path of the first part that consumes is followed by any path of the rest, and an
    // empty path of the first part by each path of the rest in turn.
    private List<(GoRegexpNode Node, bool Consumes)>? SplitConcat(List<GoRegexpNode> parts)
    {
        var suffixPaths = new List<(GoRegexpNode Node, bool Consumes)>?[parts.Count];
        suffixPaths[^1] = Paths(parts[^1]);
        for (int i = parts.Count - 2; i >= 0; i--)
        {
            List<(GoRegexpNode Node, bool Consumes)>? head = Paths(parts[i]);
            List<(GoRegexpNode Node, bool Consumes)>? tail = suffixPaths[i + 1];
            if (head is null || tail is null)
            {
                return null;
            }

            GoRegexpNode rest = i + 2 == parts.Count
                ? parts[i + 1]
                : new GoRegexpNode { Op = GoRegexpOp.Concat, Sub = parts.GetRange(i + 1, parts.Count - i - 1) };
            List<(GoRegexpNode Node, bool Consumes)> result = [];
            foreach ((GoRegexpNode node, bool consumes) in head)
            {
                if (consumes)
                {
                    AddPath(result, Concat(node, rest), consumes: true);
                    continue;
                }

                foreach ((GoRegexpNode tailNode, bool tailConsumes) in tail)
                {
                    AddPath(result, Concat(node, tailNode), tailConsumes);
                }
            }

            _splitNodes += result.Count;
            if (_splitNodes > SplitNodeBudget)
            {
                return null;
            }

            suffixPaths[i] = result;
        }

        return suffixPaths[0];
    }

    // Writes a counted repeat of a body that can match empty as Go's Simplify does: n copies followed by nested
    // optional copies.
    private GoRegexpNode? ExpandRepeat(GoRegexpNode re)
    {
        GoRegexpNode body = re.Sub[0];
        GoRegexpFlags flags = re.Flags & GoRegexpFlags.NonGreedy;
        int optional = re.Max - re.Min;
        _splitNodes += re.Max;
        if (_splitNodes > SplitNodeBudget)
        {
            return null;
        }

        List<GoRegexpNode> parts = [];
        for (int i = 0; i < re.Min; i++)
        {
            parts.Add(body);
        }

        if (optional > 0)
        {
            GoRegexpNode suffix = new() { Op = GoRegexpOp.Quest, Flags = flags, Sub = [body] };
            for (int i = 1; i < optional; i++)
            {
                suffix = new GoRegexpNode { Op = GoRegexpOp.Quest, Flags = flags, Sub = [Concat(body, suffix)] };
            }

            parts.Add(suffix);
        }

        return parts.Count == 1 ? parts[0] : new GoRegexpNode { Op = GoRegexpOp.Concat, Sub = parts };
    }

    private static void AddPath(List<(GoRegexpNode Node, bool Consumes)> paths, GoRegexpNode node, bool consumes)
    {
        if (paths.Count != 0 && paths[^1].Consumes == consumes)
        {
            paths[^1] = (Alternate([paths[^1], (node, consumes)]), consumes);
            return;
        }

        paths.Add((node, consumes));
    }

    private static GoRegexpNode Alternate(List<(GoRegexpNode Node, bool Consumes)> paths)
    {
        if (paths.Count == 1)
        {
            return paths[0].Node;
        }

        List<GoRegexpNode> subs = [];
        foreach ((GoRegexpNode node, bool _) in paths)
        {
            if (node.Op == GoRegexpOp.Alternate)
            {
                subs.AddRange(node.Sub);
            }
            else
            {
                subs.Add(node);
            }
        }

        return new GoRegexpNode { Op = GoRegexpOp.Alternate, Sub = subs };
    }

    private static GoRegexpNode Concat(GoRegexpNode first, GoRegexpNode second)
    {
        List<GoRegexpNode> subs = [];
        foreach (GoRegexpNode part in (ReadOnlySpan<GoRegexpNode>)[first, second])
        {
            if (part.Op == GoRegexpOp.Concat)
            {
                subs.AddRange(part.Sub);
            }
            else
            {
                subs.Add(part);
            }
        }

        return new GoRegexpNode { Op = GoRegexpOp.Concat, Sub = subs };
    }

    private static GoRegexpNode Empty() => new() { Op = GoRegexpOp.EmptyMatch };

    // Go's compiler decides this from the shape of the tree, not from whether the pattern can actually match empty.
    private bool IsNullable(GoRegexpNode re)
    {
        if (re.Sub.Count == 0)
        {
            return re.Op switch
            {
                GoRegexpOp.NoMatch or GoRegexpOp.CharClass or GoRegexpOp.AnyChar or GoRegexpOp.AnyCharNotNL => false,
                GoRegexpOp.Literal => re.Rune.Count == 0,
                _ => true,
            };
        }

        if (_nullable.TryGetValue(re, out bool cached))
        {
            return cached;
        }

        bool result;
        switch (re.Op)
        {
            case GoRegexpOp.Capture:
            case GoRegexpOp.Plus:
                result = IsNullable(re.Sub[0]);
                break;

            case GoRegexpOp.Repeat:
                result = re.Min == 0 || IsNullable(re.Sub[0]);
                break;

            case GoRegexpOp.Concat:
                result = true;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result &= IsNullable(sub);
                }

                break;

            case GoRegexpOp.Alternate:
                result = false;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result |= IsNullable(sub);
                }

                break;

            default:
                result = true;
                break;
        }

        _nullable[re] = result;
        return result;
    }

    // Reports whether some path of the node consumes input.
    private bool Consumes(GoRegexpNode re)
    {
        if (re.Sub.Count == 0)
        {
            return re.Op switch
            {
                GoRegexpOp.CharClass or GoRegexpOp.AnyChar or GoRegexpOp.AnyCharNotNL => true,
                GoRegexpOp.Literal => re.Rune.Count != 0,
                _ => false,
            };
        }

        if (_consumes.TryGetValue(re, out bool cached))
        {
            return cached;
        }

        bool result;
        switch (re.Op)
        {
            case GoRegexpOp.Concat:
                bool consumes = false;
                result = true;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result &= Matches(sub);
                    consumes |= Consumes(sub);
                }

                result &= consumes;
                break;

            case GoRegexpOp.Alternate:
                result = false;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result |= Consumes(sub);
                }

                break;

            case GoRegexpOp.Repeat:
                result = re.Max != 0 && Consumes(re.Sub[0]);
                break;

            default:
                result = Consumes(re.Sub[0]);
                break;
        }

        _consumes[re] = result;
        return result;
    }

    // Reports whether the node has any path at all.
    private bool Matches(GoRegexpNode re)
    {
        if (re.Sub.Count == 0)
        {
            return re.Op != GoRegexpOp.NoMatch;
        }

        if (_matches.TryGetValue(re, out bool cached))
        {
            return cached;
        }

        bool result;
        switch (re.Op)
        {
            case GoRegexpOp.Concat:
                result = true;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result &= Matches(sub);
                }

                break;

            case GoRegexpOp.Alternate:
                result = false;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result |= Matches(sub);
                }

                break;

            case GoRegexpOp.Star:
            case GoRegexpOp.Quest:
                result = true;
                break;

            case GoRegexpOp.Repeat:
                result = re.Min == 0 || Matches(re.Sub[0]);
                break;

            default:
                result = Matches(re.Sub[0]);
                break;
        }

        _matches[re] = result;
        return result;
    }

    private bool HasCapture(GoRegexpNode re)
    {
        if (re.Op == GoRegexpOp.Capture)
        {
            return true;
        }

        if (re.Sub.Count == 0)
        {
            return false;
        }

        if (_hasCapture.TryGetValue(re, out bool cached))
        {
            return cached;
        }

        bool result = false;
        foreach (GoRegexpNode sub in re.Sub)
        {
            result |= HasCapture(sub);
        }

        _hasCapture[re] = result;
        return result;
    }

    // Estimates the number of states in Scout's program for the node, counting each copy Scout makes of a repeated
    // body and each copy the pattern text holds.
    private long Size(GoRegexpNode re)
    {
        if (re.Sub.Count == 0)
        {
            return re.Op == GoRegexpOp.Literal ? Math.Max(re.Rune.Count, 1) : 1;
        }

        if (_size.TryGetValue(re, out long cached))
        {
            return cached;
        }

        long result;
        switch (re.Op)
        {
            case GoRegexpOp.Concat:
            case GoRegexpOp.Alternate:
                result = re.Sub.Count;
                foreach (GoRegexpNode sub in re.Sub)
                {
                    result = SaturatingAdd(result, Size(sub));
                }

                break;

            case GoRegexpOp.Plus:
                result = SaturatingAdd(SaturatingMultiply(Size(re.Sub[0]), 2), 1);
                break;

            case GoRegexpOp.Repeat:
                int copies = re.Max < 0 ? re.Min + 1 : re.Max;
                result = SaturatingAdd(SaturatingMultiply(Size(re.Sub[0]), copies), copies);
                break;

            default:
                result = SaturatingAdd(Size(re.Sub[0]), 2);
                break;
        }

        _size[re] = result;
        return result;
    }

    private static long SaturatingAdd(long x, long y) => x > long.MaxValue - y ? long.MaxValue : x + y;

    private static long SaturatingMultiply(long x, long y) => y != 0 && x > long.MaxValue / y ? long.MaxValue : x * y;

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
                builder.Append(CaptureMarker)
                    .Append(re.Cap.ToString(CultureInfo.InvariantCulture))
                    .Append(CaptureMarkerEnd)
                    .Append('(');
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
        AppendOperand(builder, re.Sub[0]);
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

        if ((re.Flags & GoRegexpFlags.NonGreedy) != 0)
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
            if (foldCase && rune < 0x80 && char.IsAsciiLetter((char)rune) && !HasWideFoldOrbit(rune))
            {
                // Other ASCII letters fold only to each other in Go and Scout, and Scout searches (?i:) runs quickly.
                builder.Append("(?i:");
                for (; i < runes.Count && runes[i] < 0x80 && !HasWideFoldOrbit(runes[i]); i++)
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

    // The ASCII letters whose fold orbits reach beyond ASCII: k to U+212A and s to U+017F.
    private static bool HasWideFoldOrbit(int rune) => rune is 'K' or 'k' or 'S' or 's';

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

        // Go reads each byte of malformed UTF-8 as U+FFFD. Scout does too, but only when some atom outside a class, a
        // negated class, or an escaped rune needs U+FFFD; a class of runes written as themselves does not count. A class
        // that holds U+FFFD is therefore written with U+FFFD as a separate branch.
        bool replacement = !negated && Contains(body, ReplacementRune);
        if (replacement)
        {
            body = Subtract(body, ReplacementRune);
            if (body.Count == 0)
            {
                AppendRune(builder, ReplacementRune);
                return;
            }

            builder.Append("(?:");
        }

        builder.Append(negated ? "[^" : "[");
        for (int i = 0; i < body.Count; i += 2)
        {
            AppendClassRange(builder, body[i], body[i + 1]);
        }

        builder.Append(']');
        if (replacement)
        {
            builder.Append('|');
            AppendRune(builder, ReplacementRune);
            builder.Append(')');
        }
    }

    private static bool Contains(List<int> ranges, int rune)
    {
        for (int i = 0; i < ranges.Count; i += 2)
        {
            if (ranges[i] <= rune && rune <= ranges[i + 1])
            {
                return true;
            }
        }

        return false;
    }

    private static List<int> Subtract(List<int> ranges, int rune)
    {
        List<int> result = [];
        for (int i = 0; i < ranges.Count; i += 2)
        {
            int lo = ranges[i];
            int hi = ranges[i + 1];
            if (rune < lo || rune > hi)
            {
                result.Add(lo);
                result.Add(hi);
                continue;
            }

            if (lo < rune)
            {
                result.Add(lo);
                result.Add(rune - 1);
            }

            if (rune < hi)
            {
                result.Add(rune + 1);
                result.Add(hi);
            }
        }

        return result;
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
    // itself or as a short escape, and other runes as themselves.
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
            builder.Append(char.ConvertFromUtf32(rune));
        }
    }

    private static bool IsSurrogate(int rune) => rune is >= SurrogateMin and <= SurrogateMax;
}

using System.Runtime.InteropServices;

namespace Picket.Engine;

/// <summary>
/// A node of a Go <c>regexp/syntax</c> parse tree, which the parser builds only to reproduce Go's limits and errors.
/// </summary>
/// <remarks>
/// The parser recycles discarded nodes through a free list, as Go's does, because Go's size and nesting limits
/// depend on how many nodes it has allocated and on caches keyed by node identity.
/// </remarks>
internal sealed class GoRegexpNode
{
    /// <summary>Gets or sets the operator.</summary>
    internal GoRegexpOp Op { get; set; }

    /// <summary>Gets or sets the flags in effect when the node was parsed.</summary>
    internal GoRegexpFlags Flags { get; set; }

    /// <summary>Gets or sets the subexpressions.</summary>
    internal List<GoRegexpNode> Sub { get; set; } = [];

    /// <summary>Gets or sets the runes of a literal, or the range pairs of a character class.</summary>
    internal List<int> Rune { get; set; } = [];

    /// <summary>Gets or sets the minimum count of a counted repetition.</summary>
    internal int Min { get; set; }

    /// <summary>Gets or sets the maximum count of a counted repetition, or -1 for no limit.</summary>
    internal int Max { get; set; }

    /// <summary>Gets or sets the capture index of a capturing group or of the parenthesis that opened it.</summary>
    internal int Cap { get; set; }

    /// <summary>Gets or sets the name of a capturing group.</summary>
    internal string? Name { get; set; }

    /// <summary>Gets or sets the next node on the parser's free list.</summary>
    internal GoRegexpNode? NextFree { get; set; }

    /// <summary>Clears the node for reuse, as Go's parser zeroes a recycled node.</summary>
    internal void Reset()
    {
        Op = 0;
        Flags = GoRegexpFlags.None;
        Sub = [];
        Rune = [];
        Min = 0;
        Max = 0;
        Cap = 0;
        Name = null;
        NextFree = null;
    }

    /// <summary>Reports whether two trees have identical structure, as Go's <c>Regexp.Equal</c> does.</summary>
    /// <param name="x">The first tree.</param>
    /// <param name="y">The second tree.</param>
    /// <returns>Whether the trees are equal.</returns>
    internal static bool AreEqual(GoRegexpNode? x, GoRegexpNode? y)
    {
        if (x is null || y is null)
        {
            return ReferenceEquals(x, y);
        }

        if (x.Op != y.Op)
        {
            return false;
        }

        switch (x.Op)
        {
            case GoRegexpOp.EndText:
                if ((x.Flags & GoRegexpFlags.WasDollar) != (y.Flags & GoRegexpFlags.WasDollar))
                {
                    return false;
                }

                break;

            case GoRegexpOp.Literal:
            case GoRegexpOp.CharClass:
                return CollectionsMarshal.AsSpan(x.Rune).SequenceEqual(CollectionsMarshal.AsSpan(y.Rune));

            case GoRegexpOp.Alternate:
            case GoRegexpOp.Concat:
                if (x.Sub.Count != y.Sub.Count)
                {
                    return false;
                }

                for (int index = 0; index < x.Sub.Count; index++)
                {
                    if (!AreEqual(x.Sub[index], y.Sub[index]))
                    {
                        return false;
                    }
                }

                return true;

            case GoRegexpOp.Star:
            case GoRegexpOp.Plus:
            case GoRegexpOp.Quest:
                if ((x.Flags & GoRegexpFlags.NonGreedy) != (y.Flags & GoRegexpFlags.NonGreedy) || !AreEqual(x.Sub[0], y.Sub[0]))
                {
                    return false;
                }

                break;

            case GoRegexpOp.Repeat:
                if ((x.Flags & GoRegexpFlags.NonGreedy) != (y.Flags & GoRegexpFlags.NonGreedy) ||
                    x.Min != y.Min ||
                    x.Max != y.Max ||
                    !AreEqual(x.Sub[0], y.Sub[0]))
                {
                    return false;
                }

                break;

            case GoRegexpOp.Capture:
                if (x.Cap != y.Cap || x.Name != y.Name || !AreEqual(x.Sub[0], y.Sub[0]))
                {
                    return false;
                }

                break;
        }

        return true;
    }
}

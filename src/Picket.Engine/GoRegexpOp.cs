namespace Picket.Engine;

/// <summary>
/// The operators of a Go <c>regexp/syntax</c> parse tree, in Go's order.
/// </summary>
/// <remarks>
/// The parser compares operators by value: the character class operators run from simplest to most complex, and
/// the pseudo-operators that only appear on the parse stack sort after every real operator.
/// </remarks>
internal enum GoRegexpOp : byte
{
    /// <summary>Matches no strings.</summary>
    NoMatch = 1,

    /// <summary>Matches the empty string.</summary>
    EmptyMatch,

    /// <summary>Matches a sequence of runes.</summary>
    Literal,

    /// <summary>Matches a rune in a set of ranges.</summary>
    CharClass,

    /// <summary>Matches any rune except a newline.</summary>
    AnyCharNotNL,

    /// <summary>Matches any rune.</summary>
    AnyChar,

    /// <summary>Matches the empty string at the beginning of a line.</summary>
    BeginLine,

    /// <summary>Matches the empty string at the end of a line.</summary>
    EndLine,

    /// <summary>Matches the empty string at the beginning of the text.</summary>
    BeginText,

    /// <summary>Matches the empty string at the end of the text.</summary>
    EndText,

    /// <summary>Matches an ASCII word boundary.</summary>
    WordBoundary,

    /// <summary>Matches anywhere but an ASCII word boundary.</summary>
    NoWordBoundary,

    /// <summary>A capturing group.</summary>
    Capture,

    /// <summary>Zero or more repetitions.</summary>
    Star,

    /// <summary>One or more repetitions.</summary>
    Plus,

    /// <summary>Zero or one repetition.</summary>
    Quest,

    /// <summary>A counted repetition.</summary>
    Repeat,

    /// <summary>A concatenation.</summary>
    Concat,

    /// <summary>An alternation.</summary>
    Alternate,

    /// <summary>An open parenthesis on the parse stack.</summary>
    LeftParen = 128,

    /// <summary>A vertical bar on the parse stack.</summary>
    VerticalBar,
}

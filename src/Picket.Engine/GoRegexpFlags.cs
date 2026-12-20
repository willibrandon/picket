namespace Picket.Engine;

/// <summary>
/// The parser flags of Go's <c>regexp/syntax</c>, which also record context on parse tree nodes.
/// </summary>
[Flags]
internal enum GoRegexpFlags : ushort
{
    /// <summary>No flags.</summary>
    None = 0,

    /// <summary>Case-insensitive matching.</summary>
    FoldCase = 1 << 0,

    /// <summary>Treats the pattern as a literal string.</summary>
    Literal = 1 << 1,

    /// <summary>Lets negated classes and POSIX classes match a newline.</summary>
    ClassNL = 1 << 2,

    /// <summary>Lets <c>.</c> match a newline.</summary>
    DotNL = 1 << 3,

    /// <summary>Makes <c>^</c> and <c>$</c> match only at the beginning and end of the text.</summary>
    OneLine = 1 << 4,

    /// <summary>Makes repetition operators non-greedy by default.</summary>
    NonGreedy = 1 << 5,

    /// <summary>Allows Perl extensions.</summary>
    PerlX = 1 << 6,

    /// <summary>Allows <c>\p{Han}</c> and <c>\P{Han}</c> Unicode groups.</summary>
    UnicodeGroups = 1 << 7,

    /// <summary>Records that an end-of-text node was written as <c>$</c>.</summary>
    WasDollar = 1 << 8,

    /// <summary>Records that a node has no counted repetition.</summary>
    Simple = 1 << 9,

    /// <summary>The flags <c>regexp.Compile</c> parses with: as close to Perl as possible.</summary>
    Perl = ClassNL | OneLine | PerlX | UnicodeGroups,
}

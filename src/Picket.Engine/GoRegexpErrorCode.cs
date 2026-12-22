namespace Picket.Engine;

/// <summary>
/// The error codes Go's <c>regexp/syntax</c> parser reports, with Go's text.
/// </summary>
internal static class GoRegexpErrorCode
{
    /// <summary>A bad character class range or an unknown class name.</summary>
    internal const string InvalidCharRange = "invalid character class range";

    /// <summary>An unsupported escape sequence.</summary>
    internal const string InvalidEscape = "invalid escape sequence";

    /// <summary>A named capture without a valid name.</summary>
    internal const string InvalidNamedCapture = "invalid named capture";

    /// <summary>An unsupported <c>(?</c> construct or flag.</summary>
    internal const string InvalidPerlOp = "invalid or unsupported Perl syntax";

    /// <summary>A repetition operator applied to another repetition.</summary>
    internal const string InvalidRepeatOp = "invalid nested repetition operator";

    /// <summary>A repeat count above 1000, a minimum above the maximum, or nested counts above 1000.</summary>
    internal const string InvalidRepeatSize = "invalid repeat count";

    /// <summary>A pattern that is not valid UTF-8.</summary>
    internal const string InvalidUtf8 = "invalid UTF-8";

    /// <summary>A character class without its closing bracket.</summary>
    internal const string MissingBracket = "missing closing ]";

    /// <summary>A group without its closing parenthesis.</summary>
    internal const string MissingParen = "missing closing )";

    /// <summary>A repetition operator with nothing to repeat.</summary>
    internal const string MissingRepeatArgument = "missing argument to repetition operator";

    /// <summary>A backslash at the end of the pattern.</summary>
    internal const string TrailingBackslash = "trailing backslash at end of expression";

    /// <summary>A closing parenthesis without an opening one.</summary>
    internal const string UnexpectedParen = "unexpected )";

    /// <summary>A parse tree deeper than 1000 nodes.</summary>
    internal const string NestingDepth = "expression nests too deeply";

    /// <summary>A pattern that would compile to too many instructions or class ranges.</summary>
    internal const string Large = "expression too large";
}

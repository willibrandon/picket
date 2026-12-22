namespace Picket.Report;

/// <summary>
/// Names the states of the text/template lexer (lex.go stateFn).
/// </summary>
internal enum GoTemplateLexerState
{
    /// <summary>The <c>lexDone</c> state.</summary>
    Done,

    /// <summary>The <c>lexText</c> state.</summary>
    Text,

    /// <summary>The <c>lexLeftDelim</c> state.</summary>
    LeftDelim,

    /// <summary>The <c>lexComment</c> state.</summary>
    Comment,

    /// <summary>The <c>lexRightDelim</c> state.</summary>
    RightDelim,

    /// <summary>The <c>lexInsideAction</c> state.</summary>
    InsideAction,

    /// <summary>The <c>lexSpace</c> state.</summary>
    Space,

    /// <summary>The <c>lexIdentifier</c> state.</summary>
    Identifier,

    /// <summary>The <c>lexField</c> state.</summary>
    Field,

    /// <summary>The <c>lexVariable</c> state.</summary>
    Variable,

    /// <summary>The <c>lexChar</c> state.</summary>
    Char,

    /// <summary>The <c>lexNumber</c> state.</summary>
    Number,

    /// <summary>The <c>lexQuote</c> state.</summary>
    Quote,

    /// <summary>The <c>lexRawQuote</c> state.</summary>
    RawQuote,
}

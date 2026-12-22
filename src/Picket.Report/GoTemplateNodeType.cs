namespace Picket.Report;

/// <summary>
/// Mirrors text/template/parse NodeType.
/// </summary>
internal enum GoTemplateNodeType
{
    Text,
    Action,
    Bool,
    Chain,
    Command,
    Dot,
    Else,
    End,
    Field,
    Identifier,
    If,
    List,
    Nil,
    Number,
    Pipe,
    Range,
    String,
    Template,
    Variable,
    With,
    Comment,
    Break,
    Continue,
}

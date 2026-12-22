namespace Picket.Engine;

/// <summary>
/// Describes how a source file writes assignment values.
/// </summary>
internal enum NativeAssignmentSyntax
{
    /// <summary>
    /// Program source, where unquoted assignment values are expressions.
    /// </summary>
    Code,

    /// <summary>
    /// Configuration, environment, build, and shell files, where unquoted assignment values are literal text.
    /// </summary>
    Configuration,

    /// <summary>
    /// SQL scripts, where password clauses can take a string literal without an assignment operator.
    /// </summary>
    Sql,
}

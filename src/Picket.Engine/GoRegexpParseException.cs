namespace Picket.Engine;

/// <summary>
/// Carries a parse error out of <see cref="GoRegexpParser" />, as Go's parser returns errors and panics on limits.
/// </summary>
/// <param name="code">The error code, one of <see cref="GoRegexpErrorCode" />.</param>
/// <param name="expression">The part of the pattern the error names.</param>
internal sealed class GoRegexpParseException(string code, byte[] expression) : Exception(code)
{
    /// <summary>Gets the error code.</summary>
    internal string Code { get; } = code;

    /// <summary>Gets the part of the pattern the error names.</summary>
    internal byte[] Expression { get; } = expression;
}

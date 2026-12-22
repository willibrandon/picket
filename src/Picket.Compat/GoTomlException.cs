namespace Picket.Compat;

/// <summary>
/// Carries a go-toml v2 error out of the parser, with the exact text its <c>err.Error()</c> returns.
/// </summary>
internal sealed class GoTomlException : Exception
{
    /// <summary>Creates an exception for a parser error, which go-toml reports with a <c>toml: </c> prefix.</summary>
    /// <param name="message">The parser message without the prefix.</param>
    /// <returns>The exception.</returns>
    internal static GoTomlException Parser(string message)
    {
        return new GoTomlException(string.Concat("toml: ", message));
    }

    /// <summary>Creates an exception whose text is used as is.</summary>
    /// <param name="message">The complete error text.</param>
    internal GoTomlException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception.</summary>
    public GoTomlException()
    {
    }

    /// <summary>Creates an exception that wraps another.</summary>
    /// <param name="message">The complete error text.</param>
    /// <param name="innerException">The wrapped exception.</param>
    public GoTomlException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

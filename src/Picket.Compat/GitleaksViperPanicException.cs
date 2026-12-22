namespace Picket.Compat;

/// <summary>
/// Signals that the Go code Gitleaks runs would panic instead of returning an error.
/// </summary>
internal sealed class GitleaksViperPanicException : Exception
{
    /// <summary>Creates an exception with the Go panic value's text.</summary>
    /// <param name="message">The text Go prints after <c>panic: </c>.</param>
    public GitleaksViperPanicException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception.</summary>
    public GitleaksViperPanicException()
    {
    }

    /// <summary>Creates an exception that wraps another.</summary>
    /// <param name="message">The text Go prints after <c>panic: </c>.</param>
    /// <param name="innerException">The wrapped exception.</param>
    public GitleaksViperPanicException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

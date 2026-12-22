namespace Picket.Compat;

/// <summary>
/// Signals that reading a config would overflow Gitleaks' goroutine stack, which Go ends with the fatal error
/// <c>stack overflow</c>.
/// </summary>
internal sealed class GitleaksConfigStackOverflowException : Exception
{
    /// <summary>Creates an exception.</summary>
    public GitleaksConfigStackOverflowException()
        : base("stack overflow")
    {
    }

    /// <summary>Creates an exception with a message.</summary>
    /// <param name="message">The message.</param>
    public GitleaksConfigStackOverflowException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception that wraps another.</summary>
    /// <param name="message">The message.</param>
    /// <param name="innerException">The wrapped exception.</param>
    public GitleaksConfigStackOverflowException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

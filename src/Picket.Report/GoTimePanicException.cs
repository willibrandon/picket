namespace Picket.Report;

/// <summary>
/// A Go <c>time</c> package panic, such as passing a nil location to <c>Time.In</c>; Go's <c>text/template</c> reports
/// the panic value as the call's error.
/// </summary>
internal sealed class GoTimePanicException : Exception
{
    /// <summary>Creates the exception.</summary>
    public GoTimePanicException()
    {
    }

    /// <summary>Creates the exception with Go's panic text.</summary>
    /// <param name="message">The panic text, such as <c>time: missing Location in call to Time.In</c>.</param>
    public GoTimePanicException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with Go's panic text and an inner exception.</summary>
    /// <param name="message">The panic text.</param>
    /// <param name="innerException">The inner exception.</param>
    public GoTimePanicException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

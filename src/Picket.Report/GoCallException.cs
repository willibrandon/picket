namespace Picket.Report;

/// <summary>
/// Carries the error a Go function returned or the value it panicked with,
/// formatted as Go's text/template reports it after recovering the call.
/// </summary>
internal sealed class GoCallException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="GoCallException"/> class.
    /// </summary>
    public GoCallException(string message)
        : base(message)
    {
        GoMessage = GitleaksTextBytes(message);
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="GoCallException"/> class
    /// from Go string bytes.
    /// </summary>
    public GoCallException(byte[] message)
        : base(Picket.Engine.GitleaksText.Decode(message))
    {
        GoMessage = message;
    }

    /// <summary>
    /// Gets the error text as Go string bytes.
    /// </summary>
    public byte[] GoMessage { get; }

    private static byte[] GitleaksTextBytes(string message)
    {
        return Picket.Engine.GitleaksText.GetBytes(message);
    }
}

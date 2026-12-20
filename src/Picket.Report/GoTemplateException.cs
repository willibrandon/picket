namespace Picket.Report;

/// <summary>
/// Carries a Go text/template parse or execution error.
/// </summary>
internal sealed class GoTemplateException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="GoTemplateException"/> class.
    /// </summary>
    public GoTemplateException(byte[] message)
        : base(Picket.Engine.GitleaksText.Decode(message))
    {
        GoMessage = message;
    }

    /// <summary>
    /// Gets the error text as Go string bytes.
    /// </summary>
    public byte[] GoMessage { get; }
}

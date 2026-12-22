namespace Picket.Compat;

/// <summary>
/// Carries an error that Gitleaks' <c>config.Translate</c> returns.
/// </summary>
internal sealed class GitleaksConfigException : Exception
{
    /// <summary>Creates an exception with the Go error text.</summary>
    public GitleaksConfigException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception.</summary>
    public GitleaksConfigException()
    {
    }

    /// <summary>Creates an exception that wraps another.</summary>
    public GitleaksConfigException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

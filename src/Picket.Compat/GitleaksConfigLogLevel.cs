namespace Picket.Compat;

/// <summary>
/// Names the zerolog levels Gitleaks uses while it loads a config.
/// </summary>
internal enum GitleaksConfigLogLevel
{
    /// <summary>A <c>DBG</c> line.</summary>
    Debug,

    /// <summary>A <c>WRN</c> line.</summary>
    Warn,

    /// <summary>A <c>FTL</c> line, after which Gitleaks exits with code 1.</summary>
    Fatal,
}

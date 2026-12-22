namespace Picket.Engine;

/// <summary>
/// Names the zerolog levels of the log lines a strict scan writes as Gitleaks does.
/// </summary>
internal enum GitleaksLogLevel
{
    /// <summary>A <c>TRC</c> line.</summary>
    Trace,

    /// <summary>A <c>DBG</c> line.</summary>
    Debug,

    /// <summary>An <c>INF</c> line.</summary>
    Info,

    /// <summary>A <c>WRN</c> line.</summary>
    Warn,

    /// <summary>An <c>ERR</c> line.</summary>
    Error,

    /// <summary>An <c>FTL</c> line.</summary>
    Fatal,
}

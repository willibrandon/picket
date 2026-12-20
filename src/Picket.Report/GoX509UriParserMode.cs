namespace Picket.Report;

/// <summary>
/// The part of a URI the X.509 URI parser unescapes, as in the encoding modes of Go's net/url package.
/// </summary>
internal enum GoX509UriParserMode
{
    /// <summary>The path.</summary>
    Path,

    /// <summary>The host.</summary>
    Host,

    /// <summary>An IPv6 zone identifier.</summary>
    Zone,

    /// <summary>The user name or password.</summary>
    UserPassword,

    /// <summary>The fragment.</summary>
    Fragment,
}

namespace Picket.Report;

/// <summary>
/// The URL component whose escaping rules apply, as Go's <c>net/url</c> distinguishes them.
/// </summary>
internal enum GoUrlEncodingMode
{
    /// <summary>A whole path; only <c>?</c> among the reserved characters is escaped.</summary>
    Path = 1,

    /// <summary>One path segment; <c>/</c>, <c>;</c>, <c>,</c>, and <c>?</c> are also escaped.</summary>
    PathSegment,

    /// <summary>A host or <c>host:port</c>.</summary>
    Host,

    /// <summary>An IPv6 zone identifier.</summary>
    Zone,

    /// <summary>A user name or password.</summary>
    UserPassword,

    /// <summary>A query component; every reserved character is escaped and a space becomes <c>+</c>.</summary>
    QueryComponent,

    /// <summary>A fragment.</summary>
    Fragment,
}

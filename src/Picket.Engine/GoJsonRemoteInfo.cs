namespace Picket.Engine;

/// <summary>
/// A Gitleaks 8.30.1 <c>sources.RemoteInfo</c> as Go's <c>json.Unmarshal</c> fills it.
/// </summary>
internal sealed class GoJsonRemoteInfo
{
    /// <summary>Gets or sets <c>Platform</c>, an <c>scm.Platform</c>, which is a Go <c>int</c>.</summary>
    internal long Platform { get; set; }

    /// <summary>Gets or sets <c>Url</c>.</summary>
    internal string Url { get; set; } = string.Empty;
}

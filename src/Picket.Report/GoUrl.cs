using Picket.Engine;
using System.Diagnostics.CodeAnalysis;

namespace Picket.Report;

/// <summary>
/// A parsed URL with the fields and methods of Go 1.24's <c>url.URL</c>, so that parsing, error text, and
/// reassembly match Go byte for byte.
/// </summary>
/// <remarks>
/// Every string is a byte sequence that may hold invalid UTF-8, as Go strings may. The properties are settable so
/// that a URL can be built field by field, as Sprig's <c>urlJoin</c> builds a <c>url.URL</c> literal.
/// </remarks>
internal sealed class GoUrl
{
    /// <summary>Gets or sets the lowercased scheme, without its colon.</summary>
    internal byte[] Scheme { get; set; } = [];

    /// <summary>Gets or sets the encoded opaque data of a URL such as <c>mailto:user@example.com</c>.</summary>
    internal byte[] Opaque { get; set; } = [];

    /// <summary>Gets or sets the user information, or <see langword="null" /> when the URL has none.</summary>
    internal GoUrlUserinfo? User { get; set; }

    /// <summary>Gets or sets the host or <c>host:port</c>.</summary>
    internal byte[] Host { get; set; } = [];

    /// <summary>Gets or sets the unescaped path.</summary>
    internal byte[] Path { get; set; } = [];

    /// <summary>Gets or sets the encoded path hint, set only when it differs from the default encoding of the path.</summary>
    internal byte[] RawPath { get; set; } = [];

    /// <summary>Gets or sets whether an empty host is omitted, as for <c>scheme:/path</c>.</summary>
    internal bool OmitHost { get; set; }

    /// <summary>Gets or sets whether a <c>?</c> is written even when the query is empty.</summary>
    internal bool ForceQuery { get; set; }

    /// <summary>Gets or sets the encoded query, without its <c>?</c>.</summary>
    internal byte[] RawQuery { get; set; } = [];

    /// <summary>Gets or sets the unescaped fragment, without its <c>#</c>.</summary>
    internal byte[] Fragment { get; set; } = [];

    /// <summary>Gets or sets the encoded fragment hint, set only when it differs from the default encoding.</summary>
    internal byte[] RawFragment { get; set; } = [];

    /// <summary>Parses a URL, as <c>url.Parse</c> does.</summary>
    /// <param name="rawUrl">The URL bytes.</param>
    /// <param name="url">The parsed URL on success.</param>
    /// <param name="error">On failure, the text of Go's <c>*url.Error</c>, such as <c>parse "x": reason</c>.</param>
    /// <returns><see langword="true" /> when the URL parses.</returns>
    internal static bool TryParse(
        ReadOnlySpan<byte> rawUrl,
        [NotNullWhen(true)] out GoUrl? url,
        [NotNullWhen(false)] out byte[]? error)
    {
        int fragmentIndex = rawUrl.IndexOf((byte)'#');
        ReadOnlySpan<byte> beforeFragment = fragmentIndex < 0 ? rawUrl : rawUrl[..fragmentIndex];
        ReadOnlySpan<byte> fragment = fragmentIndex < 0 ? [] : rawUrl[(fragmentIndex + 1)..];
        var parsed = new GoUrl();
        byte[]? reason = parsed.ParseWithoutFragment(beforeFragment);
        if (reason is not null)
        {
            url = null;
            error = ParseError(beforeFragment, reason);
            return false;
        }

        if (!fragment.IsEmpty)
        {
            if (!GoUrlEscaping.TryUnescape(fragment, GoUrlEncodingMode.Fragment, out byte[] unescaped, out reason))
            {
                url = null;
                error = ParseError(rawUrl, reason);
                return false;
            }

            parsed.Fragment = unescaped;
            parsed.RawFragment = GoUrlEscaping.Escape(unescaped, GoUrlEncodingMode.Fragment).AsSpan().SequenceEqual(fragment)
                ? []
                : fragment.ToArray();
        }

        url = parsed;
        error = null;
        return true;
    }

    /// <summary>
    /// Parses the user information that Sprig's <c>urlJoin</c> reads from its <c>userinfo</c> key, by parsing
    /// <c>proto://{userinfo}@host</c> and taking the URL's user.
    /// </summary>
    /// <param name="userinfo">The <c>userinfo</c> value; empty means no user information.</param>
    /// <param name="user">The user information, which is <see langword="null" /> when the value is empty or when the
    /// parsed URL has no user, for example because the value holds a <c>#</c>.</param>
    /// <param name="error">On failure, the text of Go's <c>*url.Error</c>.</param>
    /// <returns><see langword="true" /> when the value parses.</returns>
    internal static bool TryParseJoinUserinfo(
        ReadOnlySpan<byte> userinfo,
        out GoUrlUserinfo? user,
        [NotNullWhen(false)] out byte[]? error)
    {
        user = null;
        error = null;
        if (userinfo.IsEmpty)
        {
            return true;
        }

        var builder = new GoByteBuilder(userinfo.Length + 13);
        builder.Append("proto://"u8);
        builder.Append(userinfo);
        builder.Append("@host"u8);
        if (!TryParse(builder.AsSpan(), out GoUrl? url, out error))
        {
            return false;
        }

        user = url.User;
        return true;
    }

    /// <summary>Escapes a string for a URL query, as <c>url.QueryEscape</c> does.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The escaped bytes.</returns>
    internal static byte[] QueryEscape(ReadOnlySpan<byte> value)
    {
        return GoUrlEscaping.Escape(value, GoUrlEncodingMode.QueryComponent);
    }

    /// <summary>Returns the host without any valid port or IPv6 brackets, as <c>(*url.URL).Hostname</c> does.</summary>
    /// <returns>The host name bytes.</returns>
    internal byte[] Hostname()
    {
        SplitHostPort(Host, out ReadOnlySpan<byte> host, out _);
        return host.ToArray();
    }

    /// <summary>Returns the numeric port without its colon, as <c>(*url.URL).Port</c> does.</summary>
    /// <returns>The port bytes, or empty when the host has no valid port.</returns>
    internal byte[] Port()
    {
        SplitHostPort(Host, out _, out ReadOnlySpan<byte> port);
        return port.ToArray();
    }

    /// <summary>Returns the escaped path, as <c>(*url.URL).EscapedPath</c> does.</summary>
    /// <returns>The escaped path bytes.</returns>
    internal byte[] EscapedPath()
    {
        if (RawPath.Length != 0
            && GoUrlEscaping.IsValidEncoded(RawPath, GoUrlEncodingMode.Path)
            && GoUrlEscaping.TryUnescape(RawPath, GoUrlEncodingMode.Path, out byte[] path, out _)
            && path.AsSpan().SequenceEqual(Path))
        {
            return [.. RawPath];
        }

        if (Path.AsSpan().SequenceEqual("*"u8))
        {
            return "*"u8.ToArray();
        }

        return GoUrlEscaping.Escape(Path, GoUrlEncodingMode.Path);
    }

    /// <summary>Returns the escaped fragment, as <c>(*url.URL).EscapedFragment</c> does.</summary>
    /// <returns>The escaped fragment bytes.</returns>
    internal byte[] EscapedFragment()
    {
        if (RawFragment.Length != 0
            && GoUrlEscaping.IsValidEncoded(RawFragment, GoUrlEncodingMode.Fragment)
            && GoUrlEscaping.TryUnescape(RawFragment, GoUrlEncodingMode.Fragment, out byte[] fragment, out _)
            && fragment.AsSpan().SequenceEqual(Fragment))
        {
            return [.. RawFragment];
        }

        return GoUrlEscaping.Escape(Fragment, GoUrlEncodingMode.Fragment);
    }

    /// <summary>Reassembles the URL, as <c>(*url.URL).String</c> does.</summary>
    /// <returns>The URL bytes.</returns>
    internal byte[] ToGoString()
    {
        var builder = new GoByteBuilder(Scheme.Length + Opaque.Length + Host.Length + Path.Length + RawQuery.Length + 16);
        if (Scheme.Length != 0)
        {
            builder.Append(Scheme);
            builder.Append((byte)':');
        }

        if (Opaque.Length != 0)
        {
            builder.Append(Opaque);
        }
        else
        {
            if ((Scheme.Length != 0 || Host.Length != 0 || User is not null)
                && !(OmitHost && Host.Length == 0 && User is null))
            {
                if (Host.Length != 0 || Path.Length != 0 || User is not null)
                {
                    builder.Append("//"u8);
                }

                if (User is not null)
                {
                    builder.Append(User.ToGoString());
                    builder.Append((byte)'@');
                }

                if (Host.Length != 0)
                {
                    builder.Append(GoUrlEscaping.Escape(Host, GoUrlEncodingMode.Host));
                }
            }

            byte[] path = EscapedPath();
            if (path.Length != 0 && path[0] != '/' && Host.Length != 0)
            {
                builder.Append((byte)'/');
            }

            if (builder.Length == 0 && FirstSegmentHasColon(path))
            {
                builder.Append("./"u8);
            }

            builder.Append(path);
        }

        if (ForceQuery || RawQuery.Length != 0)
        {
            builder.Append((byte)'?');
            builder.Append(RawQuery);
        }

        if (Fragment.Length != 0)
        {
            builder.Append((byte)'#');
            builder.Append(EscapedFragment());
        }

        return builder.ToArray();
    }

    private static byte[] ParseError(ReadOnlySpan<byte> url, byte[] reason)
    {
        var builder = new GoByteBuilder(url.Length + reason.Length + 16);
        builder.Append("parse "u8);
        builder.Append(GoStrconv.Quote(url));
        builder.Append(": "u8);
        builder.Append(reason);
        return builder.ToArray();
    }

    private static bool FirstSegmentHasColon(ReadOnlySpan<byte> path)
    {
        int slash = path.IndexOf((byte)'/');
        ReadOnlySpan<byte> segment = slash < 0 ? path : path[..slash];
        return segment.Contains((byte)':');
    }

    private static bool IsValidOptionalPort(ReadOnlySpan<byte> port)
    {
        if (port.IsEmpty)
        {
            return true;
        }

        if (port[0] != ':')
        {
            return false;
        }

        foreach (byte character in port[1..])
        {
            if (character is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        return true;
    }

    private static void SplitHostPort(ReadOnlySpan<byte> hostPort, out ReadOnlySpan<byte> host, out ReadOnlySpan<byte> port)
    {
        host = hostPort;
        port = [];
        int colon = host.LastIndexOf((byte)':');
        if (colon >= 0 && IsValidOptionalPort(host[colon..]))
        {
            port = host[(colon + 1)..];
            host = host[..colon];
        }

        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']')
        {
            host = host[1..^1];
        }
    }

    private static bool ContainsControlByte(ReadOnlySpan<byte> value)
    {
        foreach (byte character in value)
        {
            if (character < ' ' || character == 0x7f)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidUserinfo(ReadOnlySpan<byte> value)
    {
        foreach (byte character in value)
        {
            if (character is >= (byte)'A' and <= (byte)'Z' or >= (byte)'a' and <= (byte)'z' or >= (byte)'0' and <= (byte)'9')
            {
                continue;
            }

            switch (character)
            {
                case (byte)'-' or (byte)'.' or (byte)'_' or (byte)':' or (byte)'~' or (byte)'!' or (byte)'$' or (byte)'&'
                    or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*' or (byte)'+' or (byte)',' or (byte)';'
                    or (byte)'=' or (byte)'%' or (byte)'@':
                    continue;
                default:
                    return false;
            }
        }

        return true;
    }

    private static byte[]? ParseHost(ReadOnlySpan<byte> host, out byte[] result)
    {
        result = [];
        int openBracket = host.LastIndexOf((byte)'[');
        if (openBracket >= 0)
        {
            int closeBracket = host.LastIndexOf((byte)']');
            if (closeBracket < 0)
            {
                return "missing ']' in host"u8.ToArray();
            }

            ReadOnlySpan<byte> colonPort = host[(closeBracket + 1)..];
            if (!IsValidOptionalPort(colonPort))
            {
                return InvalidPortError(colonPort);
            }

            if (!GoUrlEscaping.TryUnescape(colonPort, GoUrlEncodingMode.Host, out byte[] unescapedPort, out byte[]? error))
            {
                return error;
            }

            ReadOnlySpan<byte> hostname = host[(openBracket + 1)..closeBracket];
            byte[] unescapedHostname;
            int zoneIndex = hostname.IndexOf("%25"u8);
            if (zoneIndex >= 0)
            {
                if (!GoUrlEscaping.TryUnescape(hostname[..zoneIndex], GoUrlEncodingMode.Host, out byte[] hostPart, out error))
                {
                    return error;
                }

                if (!GoUrlEscaping.TryUnescape(hostname[zoneIndex..], GoUrlEncodingMode.Zone, out byte[] zonePart, out error))
                {
                    return error;
                }

                unescapedHostname = [.. hostPart, .. zonePart];
            }
            else if (!GoUrlEscaping.TryUnescape(hostname, GoUrlEncodingMode.Host, out unescapedHostname, out error))
            {
                return error;
            }

            error = GoUrlIPLiteral.Validate(unescapedHostname);
            if (error is not null)
            {
                return error;
            }

            result = [(byte)'[', .. unescapedHostname, (byte)']', .. unescapedPort];
            return null;
        }

        int colon = host.LastIndexOf((byte)':');
        if (colon >= 0 && !IsValidOptionalPort(host[colon..]))
        {
            return InvalidPortError(host[colon..]);
        }

        return GoUrlEscaping.TryUnescape(host, GoUrlEncodingMode.Host, out result, out byte[]? hostError) ? null : hostError;
    }

    private static byte[] InvalidPortError(ReadOnlySpan<byte> colonPort)
    {
        var builder = new GoByteBuilder(colonPort.Length + 24);
        builder.Append("invalid port "u8);
        builder.Append(GoStrconv.Quote(colonPort));
        builder.Append(" after host"u8);
        return builder.ToArray();
    }

    private byte[]? ParseWithoutFragment(ReadOnlySpan<byte> rawUrl)
    {
        if (ContainsControlByte(rawUrl))
        {
            return "net/url: invalid control character in URL"u8.ToArray();
        }

        if (rawUrl.SequenceEqual("*"u8))
        {
            Path = "*"u8.ToArray();
            return null;
        }

        ReadOnlySpan<byte> rest = rawUrl;
        for (int index = 0; index < rawUrl.Length; index++)
        {
            byte character = rawUrl[index];
            if (character is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z')
            {
                continue;
            }

            if (character is >= (byte)'0' and <= (byte)'9' or (byte)'+' or (byte)'-' or (byte)'.')
            {
                if (index == 0)
                {
                    break;
                }

                continue;
            }

            if (character == ':')
            {
                if (index == 0)
                {
                    return "missing protocol scheme"u8.ToArray();
                }

                byte[] scheme = rawUrl[..index].ToArray();
                for (int schemeIndex = 0; schemeIndex < scheme.Length; schemeIndex++)
                {
                    if (scheme[schemeIndex] is >= (byte)'A' and <= (byte)'Z')
                    {
                        scheme[schemeIndex] = (byte)(scheme[schemeIndex] + 32);
                    }
                }

                Scheme = scheme;
                rest = rawUrl[(index + 1)..];
            }

            break;
        }

        if (rest.Length != 0 && rest[^1] == '?' && rest.Count((byte)'?') == 1)
        {
            ForceQuery = true;
            rest = rest[..^1];
        }
        else
        {
            int query = rest.IndexOf((byte)'?');
            if (query >= 0)
            {
                RawQuery = rest[(query + 1)..].ToArray();
                rest = rest[..query];
            }
        }

        bool startsWithSlash = rest.Length != 0 && rest[0] == '/';
        if (!startsWithSlash)
        {
            if (Scheme.Length != 0)
            {
                Opaque = rest.ToArray();
                return null;
            }

            if (FirstSegmentHasColon(rest))
            {
                return "first path segment in URL cannot contain colon"u8.ToArray();
            }
        }

        if ((Scheme.Length != 0 || !rest.StartsWith("///"u8)) && rest.StartsWith("//"u8))
        {
            ReadOnlySpan<byte> authority = rest[2..];
            rest = [];
            int slash = authority.IndexOf((byte)'/');
            if (slash >= 0)
            {
                rest = authority[slash..];
                authority = authority[..slash];
            }

            byte[]? error = ParseAuthority(authority);
            if (error is not null)
            {
                return error;
            }
        }
        else if (Scheme.Length != 0 && startsWithSlash)
        {
            OmitHost = true;
        }

        if (!GoUrlEscaping.TryUnescape(rest, GoUrlEncodingMode.Path, out byte[] path, out byte[]? pathError))
        {
            return pathError;
        }

        Path = path;
        RawPath = GoUrlEscaping.Escape(path, GoUrlEncodingMode.Path).AsSpan().SequenceEqual(rest) ? [] : rest.ToArray();
        return null;
    }

    private byte[]? ParseAuthority(ReadOnlySpan<byte> authority)
    {
        int at = authority.LastIndexOf((byte)'@');
        byte[]? error = ParseHost(at < 0 ? authority : authority[(at + 1)..], out byte[] host);
        if (error is not null)
        {
            return error;
        }

        if (at < 0)
        {
            Host = host;
            return null;
        }

        ReadOnlySpan<byte> userinfo = authority[..at];
        if (!IsValidUserinfo(userinfo))
        {
            return "net/url: invalid userinfo"u8.ToArray();
        }

        int colon = userinfo.IndexOf((byte)':');
        if (colon < 0)
        {
            if (!GoUrlEscaping.TryUnescape(userinfo, GoUrlEncodingMode.UserPassword, out byte[] username, out error))
            {
                return error;
            }

            User = GoUrlUserinfo.User(username);
        }
        else
        {
            if (!GoUrlEscaping.TryUnescape(userinfo[..colon], GoUrlEncodingMode.UserPassword, out byte[] username, out error))
            {
                return error;
            }

            if (!GoUrlEscaping.TryUnescape(userinfo[(colon + 1)..], GoUrlEncodingMode.UserPassword, out byte[] password, out error))
            {
                return error;
            }

            User = GoUrlUserinfo.UserPassword(username, password);
        }

        Host = host;
        return null;
    }
}

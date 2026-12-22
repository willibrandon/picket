using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// The parts of Go's <c>net/url.Parse</c> that decide whether a URI is accepted and what its host is, with
/// <c>net/url</c>'s error text. <c>crypto/x509</c> uses it for URI subject alternative names.
/// </summary>
internal static class GoX509UriParser
{
    /// <summary>Parses a URI as Go's <c>url.Parse</c> does.</summary>
    /// <param name="raw">The URI text.</param>
    /// <param name="host">The parsed <c>URL.Host</c>.</param>
    /// <returns>The <c>*url.Error</c> text, or <see langword="null" /> on success.</returns>
    internal static byte[]? Parse(ReadOnlySpan<byte> raw, out byte[] host)
    {
        host = [];
        int hash = raw.IndexOf((byte)'#');
        ReadOnlySpan<byte> beforeFragment = hash < 0 ? raw : raw[..hash];
        byte[]? error = ParseReference(beforeFragment, out host);
        if (error is not null)
        {
            return UrlError(beforeFragment, error);
        }

        if (hash < 0 || hash == raw.Length - 1)
        {
            return null;
        }

        error = Unescape(raw[(hash + 1)..], GoX509UriParserMode.Fragment, out _);
        return error is null ? null : UrlError(raw, error);
    }

    private static byte[] UrlError(ReadOnlySpan<byte> url, byte[] error)
    {
        var builder = new GoByteBuilder(url.Length + error.Length + 16);
        builder.AppendAscii("parse ");
        builder.Append(GoStrconv.Quote(url));
        builder.AppendAscii(": ");
        builder.Append(error);
        return builder.ToArray();
    }

    private static byte[]? ParseReference(ReadOnlySpan<byte> raw, out byte[] host)
    {
        host = [];
        foreach (byte value in raw)
        {
            if (value < 0x20 || value == 0x7f)
            {
                return SprigCryptoText.Ascii("net/url: invalid control character in URL");
            }
        }

        if (raw.SequenceEqual("*"u8))
        {
            return null;
        }

        bool hasScheme = false;
        ReadOnlySpan<byte> rest = raw;
        for (int i = 0; i < raw.Length; i++)
        {
            byte c = raw[i];
            if (c is (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z'))
            {
                continue;
            }

            if (c is (>= (byte)'0' and <= (byte)'9') or (byte)'+' or (byte)'-' or (byte)'.')
            {
                if (i == 0)
                {
                    break;
                }

                continue;
            }

            if (c == (byte)':')
            {
                if (i == 0)
                {
                    return SprigCryptoText.Ascii("missing protocol scheme");
                }

                hasScheme = true;
                rest = raw[(i + 1)..];
            }

            break;
        }

        int question = rest.IndexOf((byte)'?');
        if (question >= 0)
        {
            rest = rest[..question];
        }

        if (!rest.StartsWith("/"u8))
        {
            if (hasScheme)
            {
                return null;
            }

            int slash = rest.IndexOf((byte)'/');
            ReadOnlySpan<byte> segment = slash < 0 ? rest : rest[..slash];
            if (segment.IndexOf((byte)':') >= 0)
            {
                return SprigCryptoText.Ascii("first path segment in URL cannot contain colon");
            }
        }

        if ((hasScheme || !rest.StartsWith("///"u8)) && rest.StartsWith("//"u8))
        {
            ReadOnlySpan<byte> authority = rest[2..];
            rest = default;
            int slash = authority.IndexOf((byte)'/');
            if (slash >= 0)
            {
                rest = authority[slash..];
                authority = authority[..slash];
            }

            byte[]? error = ParseAuthority(authority, out host);
            if (error is not null)
            {
                return error;
            }
        }

        return Unescape(rest, GoX509UriParserMode.Path, out _);
    }

    private static byte[]? ParseAuthority(ReadOnlySpan<byte> authority, out byte[] host)
    {
        int at = authority.LastIndexOf((byte)'@');
        byte[]? error = ParseHost(at < 0 ? authority : authority[(at + 1)..], out host);
        if (error is not null || at < 0)
        {
            return error;
        }

        ReadOnlySpan<byte> userinfo = authority[..at];
        foreach (byte c in userinfo)
        {
            if (!IsUserinfoCharacter(c))
            {
                host = [];
                return SprigCryptoText.Ascii("net/url: invalid userinfo");
            }
        }

        int colon = userinfo.IndexOf((byte)':');
        if (colon < 0)
        {
            error = Unescape(userinfo, GoX509UriParserMode.UserPassword, out _);
        }
        else
        {
            error = Unescape(userinfo[..colon], GoX509UriParserMode.UserPassword, out _) ?? Unescape(userinfo[(colon + 1)..], GoX509UriParserMode.UserPassword, out _);
        }

        if (error is not null)
        {
            host = [];
        }

        return error;
    }

    private static byte[]? ParseHost(ReadOnlySpan<byte> host, out byte[] result)
    {
        result = [];
        int open = host.LastIndexOf((byte)'[');
        if (open >= 0)
        {
            int close = host.LastIndexOf((byte)']');
            if (close < 0)
            {
                return SprigCryptoText.Ascii("missing ']' in host");
            }

            ReadOnlySpan<byte> colonPort = host[(close + 1)..];
            if (!IsValidOptionalPort(colonPort))
            {
                return InvalidPort(colonPort);
            }

            byte[]? error = Unescape(colonPort, GoX509UriParserMode.Host, out byte[] port);
            if (error is not null)
            {
                return error;
            }

            ReadOnlySpan<byte> hostname = host[(open + 1)..close];
            byte[] unescaped;
            int zone = hostname.IndexOf("%25"u8);
            if (zone >= 0)
            {
                error = Unescape(hostname[..zone], GoX509UriParserMode.Host, out byte[] hostPart);
                if (error is not null)
                {
                    return error;
                }

                error = Unescape(hostname[zone..], GoX509UriParserMode.Zone, out byte[] zonePart);
                if (error is not null)
                {
                    return error;
                }

                unescaped = [.. hostPart, .. zonePart];
            }
            else
            {
                error = Unescape(hostname, GoX509UriParserMode.Host, out unescaped);
                if (error is not null)
                {
                    return error;
                }
            }

            byte[]? addressError = GoX509NetIP.ParseAddr(unescaped, out _, out bool is4, out _);
            if (addressError is not null)
            {
                return SprigCryptoText.Concat("invalid host: ", addressError);
            }

            if (is4)
            {
                return SprigCryptoText.Ascii("invalid IP-literal");
            }

            result = [(byte)'[', .. unescaped, (byte)']', .. port];
            return null;
        }

        int lastColon = host.LastIndexOf((byte)':');
        if (lastColon >= 0)
        {
            ReadOnlySpan<byte> colonPort = host[lastColon..];
            if (!IsValidOptionalPort(colonPort))
            {
                return InvalidPort(colonPort);
            }
        }

        return Unescape(host, GoX509UriParserMode.Host, out result);
    }

    private static byte[] InvalidPort(ReadOnlySpan<byte> colonPort)
    {
        return SprigCryptoText.Concat("invalid port ", GoStrconv.Quote(colonPort), " after host");
    }

    private static bool IsValidOptionalPort(ReadOnlySpan<byte> port)
    {
        if (port.IsEmpty)
        {
            return true;
        }

        if (port[0] != (byte)':')
        {
            return false;
        }

        foreach (byte c in port[1..])
        {
            if (c is < (byte)'0' or > (byte)'9')
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsUserinfoCharacter(byte c)
    {
        if (c is (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'a' and <= (byte)'z') or (>= (byte)'0' and <= (byte)'9'))
        {
            return true;
        }

        return c is (byte)'-' or (byte)'.' or (byte)'_' or (byte)':' or (byte)'~' or (byte)'!' or (byte)'$' or (byte)'&'
            or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*' or (byte)'+' or (byte)',' or (byte)';' or (byte)'='
            or (byte)'%' or (byte)'@';
    }

    private static byte[]? Unescape(ReadOnlySpan<byte> s, GoX509UriParserMode mode, out byte[] result)
    {
        result = [];
        int escapes = 0;
        for (int i = 0; i < s.Length;)
        {
            byte c = s[i];
            if (c == (byte)'%')
            {
                escapes++;
                if (i + 2 >= s.Length || !IsHex(s[i + 1]) || !IsHex(s[i + 2]))
                {
                    ReadOnlySpan<byte> bad = s[i..];
                    return EscapeError(bad.Length > 3 ? bad[..3] : bad);
                }

                if (mode == GoX509UriParserMode.Host && Unhex(s[i + 1]) < 8 && !s.Slice(i, 3).SequenceEqual("%25"u8))
                {
                    return EscapeError(s.Slice(i, 3));
                }

                if (mode == GoX509UriParserMode.Zone)
                {
                    byte decoded = (byte)((Unhex(s[i + 1]) << 4) | Unhex(s[i + 2]));
                    if (!s.Slice(i, 3).SequenceEqual("%25"u8) && decoded != (byte)' ' && ShouldEscape(decoded, GoX509UriParserMode.Host))
                    {
                        return EscapeError(s.Slice(i, 3));
                    }
                }

                i += 3;
                continue;
            }

            if ((mode == GoX509UriParserMode.Host || mode == GoX509UriParserMode.Zone) && c < 0x80 && ShouldEscape(c, mode))
            {
                return SprigCryptoText.Concat("invalid character ", GoStrconv.Quote(s.Slice(i, 1)), " in host name");
            }

            i++;
        }

        if (escapes == 0)
        {
            result = s.ToArray();
            return null;
        }

        var builder = new GoByteBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == (byte)'%')
            {
                builder.Append((byte)((Unhex(s[i + 1]) << 4) | Unhex(s[i + 2])));
                i += 2;
            }
            else
            {
                builder.Append(s[i]);
            }
        }

        result = builder.ToArray();
        return null;
    }

    private static byte[] EscapeError(ReadOnlySpan<byte> value)
    {
        return SprigCryptoText.Concat("invalid URL escape ", GoStrconv.Quote(value));
    }

    private static bool ShouldEscape(byte c, GoX509UriParserMode mode)
    {
        if (c is (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'0' and <= (byte)'9'))
        {
            return false;
        }

        if (mode is GoX509UriParserMode.Host or GoX509UriParserMode.Zone
            && c is (byte)'!' or (byte)'$' or (byte)'&' or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*' or (byte)'+'
                or (byte)',' or (byte)';' or (byte)'=' or (byte)':' or (byte)'[' or (byte)']' or (byte)'<' or (byte)'>'
                or (byte)'"')
        {
            return false;
        }

        if (c is (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~')
        {
            return false;
        }

        if (c is (byte)'$' or (byte)'&' or (byte)'+' or (byte)',' or (byte)'/' or (byte)':' or (byte)';' or (byte)'='
            or (byte)'?' or (byte)'@')
        {
            switch (mode)
            {
                case GoX509UriParserMode.Path:
                    return c == (byte)'?';
                case GoX509UriParserMode.UserPassword:
                    return c is (byte)'@' or (byte)'/' or (byte)'?' or (byte)':';
                case GoX509UriParserMode.Fragment:
                    return false;
            }
        }

        if (mode == GoX509UriParserMode.Fragment && c is (byte)'!' or (byte)'(' or (byte)')' or (byte)'*')
        {
            return false;
        }

        return true;
    }

    private static bool IsHex(byte c)
    {
        return c is (>= (byte)'0' and <= (byte)'9') or (>= (byte)'a' and <= (byte)'f') or (>= (byte)'A' and <= (byte)'F');
    }

    private static int Unhex(byte c)
    {
        return c switch
        {
            >= (byte)'0' and <= (byte)'9' => c - '0',
            >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
            _ => c - 'A' + 10,
        };
    }
}

using Picket.Engine;

namespace Picket.Report;

/// <summary>
/// Ports Sprig v3.3.0's url.go functions.
/// </summary>
internal static class SprigUrlFunctions
{
    /// <summary>
    /// Mirrors urlParse.
    /// </summary>
    public static GoValue Parse(byte[] text)
    {
        if (!GoUrl.TryParse(text, out GoUrl? url, out byte[]? error))
        {
            throw new GoCallException(Concat("unable to parse url: "u8, error!));
        }

        GoMap map = GoMap.Create();
        Put(map, "scheme", url!.Scheme);
        Put(map, "host", url.Host);
        Put(map, "hostname", url.Hostname());
        Put(map, "path", url.Path);
        Put(map, "query", url.RawQuery);
        Put(map, "opaque", url.Opaque);
        Put(map, "fragment", url.Fragment);
        Put(map, "userinfo", url.User is null ? [] : url.User.ToGoString());
        return GoValue.FromMap(SprigValues.Dict, map);
    }

    /// <summary>
    /// Mirrors urlJoin.
    /// </summary>
    public static byte[] Join(GoValue dict)
    {
        var url = new GoUrl
        {
            Scheme = GetOrEmpty(dict, "scheme"),
            Host = GetOrEmpty(dict, "host"),
            Path = GetOrEmpty(dict, "path"),
            RawQuery = GetOrEmpty(dict, "query"),
            Opaque = GetOrEmpty(dict, "opaque"),
            Fragment = GetOrEmpty(dict, "fragment"),
        };
        byte[] userinfo = GetOrEmpty(dict, "userinfo");
        if (userinfo.Length > 0)
        {
            if (!GoUrl.TryParseJoinUserinfo(userinfo, out GoUrlUserinfo? user, out byte[]? error))
            {
                throw new GoCallException(Concat("unable to parse userinfo in dict: "u8, error!));
            }

            url.User = user;
        }

        return url.ToGoString();
    }

    private static void Put(GoMap map, string key, byte[] value)
    {
        map.Set(GoValue.FromString(key), GoValue.FromInterface(SprigValues.Any, GoValue.FromString(value)));
    }

    private static byte[] GetOrEmpty(GoValue dict, string key)
    {
        if (!dict.Map.TryGetValue(GoValue.FromString(key), out GoValue stored))
        {
            return [];
        }

        GoValue value = stored.ToInterface();
        GoKind kind = SprigValues.KindOrPanic(value);
        if (kind != GoKind.String)
        {
            throw new GoCallException("unable to parse " + key + " key, must be of type string, but " + GoType.KindToString(kind) + " found");
        }

        return value.StringBytes;
    }

    private static byte[] Concat(ReadOnlySpan<byte> prefix, byte[] message)
    {
        var builder = new GoByteBuilder(prefix.Length + message.Length);
        builder.Append(prefix);
        builder.Append(message);
        return builder.ToArray();
    }
}

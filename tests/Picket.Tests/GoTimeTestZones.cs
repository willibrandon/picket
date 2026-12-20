using Picket.Report;
using System.Buffers.Binary;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Builds the platform-independent locations the Go time tests use; expected values come from Go 1.24.11.
/// </summary>
internal static class GoTimeTestZones
{
    /// <summary>The Asia/Kolkata TZif file from tzdata 2026b (public domain), which has LMT, HMT, MMT, +0630, and IST.</summary>
    private const string KolkataTZif = "VFppZjIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGAAAABAAAABKAAAAAh528usrbjCjMBXEYzJUyqNJ0EpgBAgMCAwIAAFLYAAAAAEtGAAQAAE1YAAgAAFtoAQxMTVQATU1UAElTVAArMDYzMABUWmlmMgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAcAAAAFAAAAFv////8muhgo/////0Pn6zD/////h528uv/////K24wo/////8wFcRj/////zJUyqP/////SdBKYAQIDBAMEAwAAUtgAAAAAUtAABAAAS0YACAAATVgADAAAW2gBEExNVABITVQATU1UAElTVAArMDYzMAAKSVNULTU6MzAK";

    /// <summary>
    /// The America/Los_Angeles TZif file from tzdata 2026b (public domain), the zone the template function oracle in
    /// <c>tests/fixtures/oracles/template-functions</c> was captured in.
    /// </summary>
    private const string LosAngelesTZif = "VFppZjIAAAAAAAAAAAAAAAAAAAAAAAAGAAAABgAAAAAAAAC6AAAABgAAABSAAAAAnqZIoJ+7FZCghiqgoZr3kMuJGqDSI/Rw0mEmENb+dFzYgK2Q2v7DkNvAkBDc3qWQ3amskN6+h5DfiY6Q4J5pkOFpcJDifkuQ40lSkOReLZDlKTSQ5kdKEOcSURDoJywQ6PIzEOoHDhDq0hUQ6+bwEOyx9xDtxtIQ7pHZEO+v7pDwcbsQ8Y/QkPJ/wZDzb7KQ9F+jkPVPlJD2P4WQ9y92kPgoohD5D1iQ+giEEPr4gyD76GYQ/NhlIP3ISBD+uEcg/6gqEACYKSABiAwQAngLIANxKJAEYSegBVEKkAZBCaAHMOyQB41DoAkQzpAJrb8gCvCwkAvgr6AM2c0QDcCRoA65rxAPqa4gEJmREBGJkCASeXMQE2lyIBRZVRAVSVQgFjk3EBcpNiAYIlOQGQkYIBoCNZAa8jSgG+IXkBzSFqAdwfmQHrH4oB+h25AgdisgIYG9kCJWDSAjatoQJDXvICVKvBAmFdEgJyqeECf+7aApCoAQKd7PoCrqYhArvrGgLNN+kC2ek6Aus2CQL351oDCTQpAxZ5IgMnMkkDNHdCA0UwaQNSdWIDYy6JA3BzggOBwFEDjnGiA5++cQOsb8IDvbyRA8sBigPburED6P+qA/m40QQG/coEGEqZBCT76gQ2SLkEQvoKBFRG2QRfPTIEctihBH07UgSQ1sEEmzlyBK7U4QS5yzoEzWapBNfJWgTrZMkE9cd6BQli6QUTxZoFJ2EJBTHDugVFXykFT8HaBWNdSQVuU6IFge8RBYxRwgWf7TEFqk/iBb3rUQXITgIF2+lxBeZMIgX555EGBN3qBhh5WQYi3AoGNnd5BkDaKgZUdZkGXthKBnJzuQZ81moGkHHZBprUigaub/kGuWZSBs0BwQbXZHIG6v/hBvVikgcI/gEHE2CyByb8IQcxXtIHRPpBB0/wmgdjjAkHbe66B4GKKQeL7NoHn4hJB6nq+ge9hmkHx+kaB9uEiQfl5zoH+YKpAFAQIBAgMEAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQL//5EmAAD//52QAQT//4+AAAj//52QAQz//52QARD//4+AAAhMTVQAUERUAFBTVABQV1QAUFBUAAAAAAABAQAAAAABAVRaaWYyAAAAAAAAAAAAAAAAAAAAAAAABgAAAAYAAAAAAAAAugAAAAYAAAAU/////14EGsD/////nqZIoP////+fuxWQ/////6CGKqD/////oZr3kP/////LiRqg/////9Ij9HD/////0mEmEP/////W/nRc/////9iArZD/////2v7DkP/////bwJAQ/////9zepZD/////3amskP/////evoeQ/////9+JjpD/////4J5pkP/////haXCQ/////+J+S5D/////40lSkP/////kXi2Q/////+UpNJD/////5kdKEP/////nElEQ/////+gnLBD/////6PIzEP/////qBw4Q/////+rSFRD/////6+bwEP/////ssfcQ/////+3G0hD/////7pHZEP/////vr+6Q//////BxuxD/////8Y/QkP/////yf8GQ//////NvspD/////9F+jkP/////1T5SQ//////Y/hZD/////9y92kP/////4KKIQ//////kPWJD/////+giEEP/////6+IMg//////voZhD//////NhlIP/////9yEgQ//////64RyD//////6gqEAAAAAAAmCkgAAAAAAGIDBAAAAAAAngLIAAAAAADcSiQAAAAAARhJ6AAAAAABVEKkAAAAAAGQQmgAAAAAAcw7JAAAAAAB41DoAAAAAAJEM6QAAAAAAmtvyAAAAAACvCwkAAAAAAL4K+gAAAAAAzZzRAAAAAADcCRoAAAAAAOua8QAAAAAA+priAAAAAAEJmREAAAAAARiZAgAAAAABJ5cxAAAAAAE2lyIAAAAAAUWVUQAAAAABVJVCAAAAAAFjk3EAAAAAAXKTYgAAAAABgiU5AAAAAAGQkYIAAAAAAaAjWQAAAAABryNKAAAAAAG+IXkAAAAAAc0hagAAAAAB3B+ZAAAAAAHrH4oAAAAAAfoduQAAAAACB2KyAAAAAAIYG9kAAAAAAiVg0gAAAAACNq2hAAAAAAJDXvIAAAAAAlSrwQAAAAACYV0SAAAAAAJyqeEAAAAAAn/u2gAAAAACkKgBAAAAAAKd7PoAAAAAAq6mIQAAAAACu+saAAAAAALNN+kAAAAAAtnpOgAAAAAC6zYJAAAAAAL351oAAAAAAwk0KQAAAAADFnkiAAAAAAMnMkkAAAAAAzR3QgAAAAADRTBpAAAAAANSdWIAAAAAA2MuiQAAAAADcHOCAAAAAAOBwFEAAAAAA45xogAAAAADn75xAAAAAAOsb8IAAAAAA728kQAAAAADywGKAAAAAAPburEAAAAAA+j/qgAAAAAD+bjRAAAAAAQG/coAAAAABBhKmQAAAAAEJPvqAAAAAAQ2SLkAAAAABEL6CgAAAAAEVEbZAAAAAARfPTIAAAAABHLYoQAAAAAEfTtSAAAAAASQ1sEAAAAABJs5cgAAAAAErtThAAAAAAS5yzoAAAAABM1mqQAAAAAE18laAAAAAATrZMkAAAAABPXHegAAAAAFCWLpAAAAAAUTxZoAAAAABSdhCQAAAAAFMcO6AAAAAAVFXykAAAAABU/B2gAAAAAFY11JAAAAAAVuU6IAAAAABYHvEQAAAAAFjFHCAAAAAAWf7TEAAAAABapP4gAAAAAFvetRAAAAAAXITgIAAAAABdvpcQAAAAAF5kwiAAAAAAX555EAAAAABgTd6gAAAAAGGHlZAAAAAAYi3AoAAAAABjZ3eQAAAAAGQNoqAAAAAAZUdZkAAAAABl7YSgAAAAAGcnO5AAAAAAZ81moAAAAABpBx2QAAAAAGmtSKAAAAAAaub/kAAAAABrlmUgAAAAAGzQHBAAAAAAbXZHIAAAAABur/4QAAAAAG9WKSAAAAAAcI/gEAAAAABxNgsgAAAAAHJvwhAAAAAAcxXtIAAAAAB0T6QQAAAAAHT/CaAAAAAAdjjAkAAAAAB23uugAAAAAHgYopAAAAAAeL7NoAAAAAB5+ISQAAAAAHqer6AAAAAAe9hmkAAAAAB8fpGgAAAAAH24SJAAAAAAfl5zoAAAAAB/mCqQBQECAQIDBAIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgECAQIBAgEC//+RJgAA//+dkAEE//+PgAAI//+dkAEM//+dkAEQ//+PgAAITE1UAFBEVABQU1QAUFdUAFBQVAAAAAAAAQEAAAAAAQEKUFNUOFBEVCxNMy4yLjAsTTExLjEuMAo=";

    /// <summary>Gets a location by test name.</summary>
    /// <param name="spec">
    /// <c>UTC</c>; <c>ny</c> (a TZif with no transitions and footer <c>EST5EDT,M3.2.0,M11.1.0</c>, named
    /// <c>America/New_York</c>); <c>lhw</c> (footer <c>&lt;+1030&gt;-10:30&lt;+11&gt;-11,M10.1.0,M4.1.0</c>, named
    /// <c>Australia/Lord_Howe</c>); <c>kolkata</c>; <c>la</c>; or <c>fixed:NAME:OFFSET</c>.
    /// </param>
    /// <returns>The location.</returns>
    internal static GoLocation Get(string spec)
    {
        switch (spec)
        {
            case "UTC":
                return GoLocation.Utc;
            case "ny":
                return Load("America/New_York", FooterOnly("EST5EDT,M3.2.0,M11.1.0"));
            case "lhw":
                return Load("Australia/Lord_Howe", FooterOnly("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0"));
            case "kolkata":
                return Load("Asia/Kolkata", Convert.FromBase64String(KolkataTZif));
            case "la":
                return Load("America/Los_Angeles", Convert.FromBase64String(LosAngelesTZif));
        }

        string[] parts = spec.Split(':', 3);
        Assert.AreEqual("fixed", parts[0], spec);
        return GoLocation.FixedZone(Encoding.UTF8.GetBytes(parts[1]), int.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture));
    }

    /// <summary>Builds a version 2 TZif file with one LMT zone, no transitions, and a POSIX TZ footer.</summary>
    /// <param name="footer">The footer TZ string.</param>
    /// <returns>The TZif bytes.</returns>
    internal static byte[] FooterOnly(string footer)
    {
        var bytes = new List<byte>();
        for (int block = 0; block < 2; block++)
        {
            bytes.AddRange("TZif2"u8.ToArray());
            bytes.AddRange(new byte[15]);
            foreach (uint count in s_counts)
            {
                AppendBig4(bytes, count);
            }

            AppendBig4(bytes, unchecked((uint)-18000));
            bytes.Add(0);
            bytes.Add(0);
            bytes.AddRange("LMT\0"u8.ToArray());
        }

        bytes.Add((byte)'\n');
        bytes.AddRange(Encoding.UTF8.GetBytes(footer));
        bytes.Add((byte)'\n');
        return [.. bytes];
    }

    /// <summary>Converts a test string to the UTF-8 bytes of a Go string.</summary>
    /// <param name="value">The text.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Utf8(string value)
    {
        return Encoding.UTF8.GetBytes(value);
    }

    /// <summary>Converts Go string bytes to text for assertions.</summary>
    /// <param name="value">The bytes.</param>
    /// <returns>The text.</returns>
    internal static string Text(byte[]? value)
    {
        return value is null ? "<null>" : Encoding.UTF8.GetString(value);
    }

    private static readonly uint[] s_counts = [0, 0, 0, 0, 1, 4];

    private static GoLocation Load(string name, byte[] data)
    {
        Assert.IsTrue(GoLocation.TryLoadFromTZData(Utf8(name), data, out GoLocation? location, out byte[]? error), Text(error));
        return location!;
    }

    private static void AppendBig4(List<byte> bytes, uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buffer, value);
        bytes.AddRange(buffer.ToArray());
    }
}

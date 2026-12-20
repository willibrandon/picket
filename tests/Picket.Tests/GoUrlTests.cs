using Picket.Engine;
using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoUrl" /> with expectations captured from Go 1.24.11's <c>net/url</c> and Sprig v3.3.0's
/// <c>urlJoin</c>.
/// </summary>
/// <remarks>
/// Strings write each byte that is not valid UTF-8 as <c>\uDC80</c> through <c>\uDCFF</c>, as
/// <see cref="GitleaksText" /> does.
/// </remarks>
[TestClass]
public sealed class GoUrlTests
{
    private static readonly (string Input, string Expected)[] s_parseCases =
    [
        ("", "String="),
        ("*", "Path=* | EscapedPath=* | String=*"),
        ("http://example.com", "Scheme=http | Host=example.com | Hostname=example.com | String=http://example.com"),
        ("http://example.com/", "Scheme=http | Host=example.com | Path=/ | Hostname=example.com | EscapedPath=/ | String=http://example.com/"),
        ("http://www.example.com/path/to?q=1#frag", "Scheme=http | Host=www.example.com | Path=/path/to | RawQuery=q=1 | Fragment=frag | Hostname=www.example.com | EscapedPath=/path/to | EscapedFragment=frag | String=http://www.example.com/path/to?q=1#frag"),
        ("https://user:pass@example.com:8443/a/b?c=d#e", "Scheme=https | Username=user | Password=pass | User=user:pass | Host=example.com:8443 | Path=/a/b | RawQuery=c=d | Fragment=e | Hostname=example.com | Port=8443 | EscapedPath=/a/b | EscapedFragment=e | String=https://user:pass@example.com:8443/a/b?c=d#e"),
        ("mailto:user@example.com", "Scheme=mailto | Opaque=user@example.com | String=mailto:user@example.com"),
        ("mailto:?subject=x", "Scheme=mailto | RawQuery=subject=x | String=mailto:?subject=x"),
        ("file:///etc/passwd", "Scheme=file | Path=/etc/passwd | EscapedPath=/etc/passwd | String=file:///etc/passwd"),
        ("file://localhost/etc/passwd", "Scheme=file | Host=localhost | Path=/etc/passwd | Hostname=localhost | EscapedPath=/etc/passwd | String=file://localhost/etc/passwd"),
        ("file:/etc/passwd", "Scheme=file | Path=/etc/passwd | OmitHost | EscapedPath=/etc/passwd | String=file:/etc/passwd"),
        ("file:", "Scheme=file | String=file:"),
        ("http:", "Scheme=http | String=http:"),
        ("http:/", "Scheme=http | Path=/ | OmitHost | EscapedPath=/ | String=http:/"),
        ("http://", "Scheme=http | String=http:"),
        ("http:///", "Scheme=http | Path=/ | EscapedPath=/ | String=http:///"),
        ("//example.com/a", "Host=example.com | Path=/a | Hostname=example.com | EscapedPath=/a | String=//example.com/a"),
        ("///a", "Path=///a | EscapedPath=///a | String=///a"),
        ("/a/b", "Path=/a/b | EscapedPath=/a/b | String=/a/b"),
        ("a/b", "Path=a/b | EscapedPath=a/b | String=a/b"),
        ("./a:b", "Path=./a:b | EscapedPath=./a:b | String=./a:b"),
        ("a/b:c", "Path=a/b:c | EscapedPath=a/b:c | String=a/b:c"),
        ("HTTP://EXAMPLE.COM/A", "Scheme=http | Host=EXAMPLE.COM | Path=/A | Hostname=EXAMPLE.COM | EscapedPath=/A | String=http://EXAMPLE.COM/A"),
        ("git+ssh://git@github.com/a/b.git", "Scheme=git+ssh | Username=git | User=git | Host=github.com | Path=/a/b.git | Hostname=github.com | EscapedPath=/a/b.git | String=git+ssh://git@github.com/a/b.git"),
        ("ssh://git@github.com:22/a", "Scheme=ssh | Username=git | User=git | Host=github.com:22 | Path=/a | Hostname=github.com | Port=22 | EscapedPath=/a | String=ssh://git@github.com:22/a"),
        ("urn:isbn:0451450523", "Scheme=urn | Opaque=isbn:0451450523 | String=urn:isbn:0451450523"),
        ("tel:+1-816-555-1212", "Scheme=tel | Opaque=+1-816-555-1212 | String=tel:+1-816-555-1212"),
        ("data:text/plain;base64,SGVsbG8=", "Scheme=data | Opaque=text/plain;base64,SGVsbG8= | String=data:text/plain;base64,SGVsbG8="),
        ("http://[::1]:8080/", "Scheme=http | Host=[::1]:8080 | Path=/ | Hostname=::1 | Port=8080 | EscapedPath=/ | String=http://[::1]:8080/"),
        ("http://[fe80::1%25en0]/", "Scheme=http | Host=[fe80::1%en0] | Path=/ | Hostname=fe80::1%en0 | EscapedPath=/ | String=http://[fe80::1%25en0]/"),
        ("http://[fe80::1%25en0]:8080/x", "Scheme=http | Host=[fe80::1%en0]:8080 | Path=/x | Hostname=fe80::1%en0 | Port=8080 | EscapedPath=/x | String=http://[fe80::1%25en0]:8080/x"),
        ("http://[::1.2.3.4]/", "Scheme=http | Host=[::1.2.3.4] | Path=/ | Hostname=::1.2.3.4 | EscapedPath=/ | String=http://[::1.2.3.4]/"),
        ("http://[::ffff:1.2.3.4]:443", "Scheme=http | Host=[::ffff:1.2.3.4]:443 | Hostname=::ffff:1.2.3.4 | Port=443 | String=http://[::ffff:1.2.3.4]:443"),
        ("http://[::]/", "Scheme=http | Host=[::] | Path=/ | Hostname=:: | EscapedPath=/ | String=http://[::]/"),
        ("http://[1:2:3:4:5:6:7:8]/", "Scheme=http | Host=[1:2:3:4:5:6:7:8] | Path=/ | Hostname=1:2:3:4:5:6:7:8 | EscapedPath=/ | String=http://[1:2:3:4:5:6:7:8]/"),
        ("http://[fe80::1%25%65th0]/", "Scheme=http | Host=[fe80::1%eth0] | Path=/ | Hostname=fe80::1%eth0 | EscapedPath=/ | String=http://[fe80::1%25eth0]/"),
        ("http://[fe80::1%25eth%200]/", "Scheme=http | Host=[fe80::1%eth 0] | Path=/ | Hostname=fe80::1%eth 0 | EscapedPath=/ | String=http://[fe80::1%25eth%200]/"),
        ("http://%C3%BC/", "Scheme=http | Host=\u00FC | Path=/ | Hostname=\u00FC | EscapedPath=/ | String=http://%C3%BC/"),
        ("http://\u00FC.com/\u00FC?\u00FC#\u00FC", "Scheme=http | Host=\u00FC.com | Path=/\u00FC | RawPath=/\u00FC | RawQuery=\u00FC | Fragment=\u00FC | RawFragment=\u00FC | Hostname=\u00FC.com | EscapedPath=/%C3%BC | EscapedFragment=%C3%BC | String=http://%C3%BC.com/%C3%BC?\u00FC#%C3%BC"),
        ("http://x/\uDCFF", "Scheme=http | Host=x | Path=/\uDCFF | RawPath=/\uDCFF | Hostname=x | EscapedPath=/%FF | String=http://x/%FF"),
        ("http://h:/", "Scheme=http | Host=h: | Path=/ | Hostname=h | EscapedPath=/ | String=http://h:/"),
        ("http://:80/", "Scheme=http | Host=:80 | Path=/ | Port=80 | EscapedPath=/ | String=http://:80/"),
        ("http://x/a%2Fb", "Scheme=http | Host=x | Path=/a/b | RawPath=/a%2Fb | Hostname=x | EscapedPath=/a%2Fb | String=http://x/a%2Fb"),
        ("http://x/a%2fb", "Scheme=http | Host=x | Path=/a/b | RawPath=/a%2fb | Hostname=x | EscapedPath=/a%2fb | String=http://x/a%2fb"),
        ("http://x/a b", "Scheme=http | Host=x | Path=/a b | RawPath=/a b | Hostname=x | EscapedPath=/a%20b | String=http://x/a%20b"),
        ("http://x/#a%2Fb", "Scheme=http | Host=x | Path=/ | Fragment=a/b | RawFragment=a%2Fb | Hostname=x | EscapedPath=/ | EscapedFragment=a%2Fb | String=http://x/#a%2Fb"),
        ("http://x/#a b", "Scheme=http | Host=x | Path=/ | Fragment=a b | RawFragment=a b | Hostname=x | EscapedPath=/ | EscapedFragment=a%20b | String=http://x/#a%20b"),
        ("http://x/#%41", "Scheme=http | Host=x | Path=/ | Fragment=A | RawFragment=%41 | Hostname=x | EscapedPath=/ | EscapedFragment=%41 | String=http://x/#%41"),
        ("http://x/%41", "Scheme=http | Host=x | Path=/A | RawPath=/%41 | Hostname=x | EscapedPath=/%41 | String=http://x/%41"),
        ("http://x/a;b,c", "Scheme=http | Host=x | Path=/a;b,c | Hostname=x | EscapedPath=/a;b,c | String=http://x/a;b,c"),
        ("http://x/*", "Scheme=http | Host=x | Path=/* | RawPath=/* | Hostname=x | EscapedPath=/* | String=http://x/*"),
        ("x:*", "Scheme=x | Opaque=* | String=x:*"),
        ("http://x/%2A", "Scheme=http | Host=x | Path=/* | Hostname=x | EscapedPath=/%2A | String=http://x/%2A"),
        ("http://x/a%20b", "Scheme=http | Host=x | Path=/a b | Hostname=x | EscapedPath=/a%20b | String=http://x/a%20b"),
        ("http://x/a+b", "Scheme=http | Host=x | Path=/a+b | Hostname=x | EscapedPath=/a+b | String=http://x/a+b"),
        ("http://x/[x]", "Scheme=http | Host=x | Path=/[x] | RawPath=/[x] | Hostname=x | EscapedPath=/[x] | String=http://x/[x]"),
        ("http://x/a?b?c", "Scheme=http | Host=x | Path=/a | RawQuery=b?c | Hostname=x | EscapedPath=/a | String=http://x/a?b?c"),
        ("http://a@b@c/", "Scheme=http | Username=a@b | User=a%40b | Host=c | Path=/ | Hostname=c | EscapedPath=/ | String=http://a%40b@c/"),
        ("http://a:b:c@d/", "Scheme=http | Username=a | Password=b:c | User=a:b%3Ac | Host=d | Path=/ | Hostname=d | EscapedPath=/ | String=http://a:b%3Ac@d/"),
        ("http://u%3Ap@x/", "Scheme=http | Username=u:p | User=u%3Ap | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://u%3Ap@x/"),
        ("http://u%40v:p%3Aq@x/", "Scheme=http | Username=u@v | Password=p:q | User=u%40v:p%3Aq | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://u%40v:p%3Aq@x/"),
        ("http://:@x/", "Scheme=http | Username= | Password= | User=: | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://:@x/"),
        ("http://u:@x/", "Scheme=http | Username=u | Password= | User=u: | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://u:@x/"),
        ("http://:p@x/", "Scheme=http | Username= | Password=p | User=:p | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://:p@x/"),
        ("http://!$&'()*+,;=:@x/", "Scheme=http | Username=!$&'()*+,;= | Password= | User=%21$&%27%28%29%2A+,;=: | Host=x | Path=/ | Hostname=x | EscapedPath=/ | String=http://%21$&%27%28%29%2A+,;=:@x/"),
        ("?a=b", "RawQuery=a=b | String=?a=b"),
        ("#f", "Fragment=f | EscapedFragment=f | String=#f"),
        ("?", "ForceQuery | String=?"),
        ("??", "RawQuery=? | String=??"),
        ("a?", "Path=a | ForceQuery | EscapedPath=a | String=a?"),
        ("a??", "Path=a | RawQuery=? | EscapedPath=a | String=a??"),
        ("/?", "Path=/ | ForceQuery | EscapedPath=/ | String=/?"),
        ("#", "String="),
        ("##", "Fragment=# | RawFragment=# | EscapedFragment=%23 | String=#%23"),
        ("http://x?", "Scheme=http | Host=x | ForceQuery | Hostname=x | String=http://x?"),
        ("http://x??", "Scheme=http | Host=x | RawQuery=? | Hostname=x | String=http://x??"),
        ("http://x/?#", "Scheme=http | Host=x | Path=/ | ForceQuery | Hostname=x | EscapedPath=/ | String=http://x/?"),
        ("http://example.com:65536/", "Scheme=http | Host=example.com:65536 | Path=/ | Hostname=example.com | Port=65536 | EscapedPath=/ | String=http://example.com:65536/"),
        ("http://example.com:00080/", "Scheme=http | Host=example.com:00080 | Path=/ | Hostname=example.com | Port=00080 | EscapedPath=/ | String=http://example.com:00080/"),
        ("s3://bucket/key", "Scheme=s3 | Host=bucket | Path=/key | Hostname=bucket | EscapedPath=/key | String=s3://bucket/key"),
        ("c:/windows", "Scheme=c | Path=/windows | OmitHost | EscapedPath=/windows | String=c:/windows"),
        ("javascript:alert(1)", "Scheme=javascript | Opaque=alert(1) | String=javascript:alert(1)"),
        ("x:", "Scheme=x | String=x:"),
        ("x:/", "Scheme=x | Path=/ | OmitHost | EscapedPath=/ | String=x:/"),
        ("x://", "Scheme=x | String=x:"),
        ("http://x/%2e%2E/", "Scheme=http | Host=x | Path=/../ | RawPath=/%2e%2E/ | Hostname=x | EscapedPath=/%2e%2E/ | String=http://x/%2e%2E/"),
        ("http://x/\u00E9t\u00E9", "Scheme=http | Host=x | Path=/\u00E9t\u00E9 | RawPath=/\u00E9t\u00E9 | Hostname=x | EscapedPath=/%C3%A9t%C3%A9 | String=http://x/%C3%A9t%C3%A9"),
        ("/%2F", "Path=// | RawPath=/%2F | EscapedPath=/%2F | String=/%2F"),
        ("%3A", "Path=: | RawPath=%3A | EscapedPath=%3A | String=%3A"),
        ("a%3Ab", "Path=a:b | RawPath=a%3Ab | EscapedPath=a%3Ab | String=a%3Ab"),
        ("http://a,b;c=d/", "Scheme=http | Host=a,b;c=d | Path=/ | Hostname=a,b;c=d | EscapedPath=/ | String=http://a,b;c=d/"),
        ("http://h%25/", "Scheme=http | Host=h% | Path=/ | Hostname=h% | EscapedPath=/ | String=http://h%25/"),
        ("http://[fe80::1%25en0]", "Scheme=http | Host=[fe80::1%en0] | Hostname=fe80::1%en0 | String=http://[fe80::1%25en0]"),
        ("//[::1]", "Host=[::1] | Hostname=::1 | String=//[::1]"),
        ("http://x#a#b", "Scheme=http | Host=x | Fragment=a#b | RawFragment=a#b | Hostname=x | EscapedFragment=a%23b | String=http://x#a%23b"),
        ("http://x#\uDCFF", "Scheme=http | Host=x | Fragment=\uDCFF | RawFragment=\uDCFF | Hostname=x | EscapedFragment=%FF | String=http://x#%FF"),
        ("http://x?\uDCFF", "Scheme=http | Host=x | RawQuery=\uDCFF | Hostname=x | String=http://x?\uDCFF"),
        ("http://\uDCFF/", "Scheme=http | Host=\uDCFF | Path=/ | Hostname=\uDCFF | EscapedPath=/ | String=http://%FF/"),
        ("http://x/\u00FC%C3%BC", "Scheme=http | Host=x | Path=/\u00FC\u00FC | RawPath=/\u00FC%C3%BC | Hostname=x | EscapedPath=/%C3%BC%C3%BC | String=http://x/%C3%BC%C3%BC"),
        ("a:b", "Scheme=a | Opaque=b | String=a:b"),
        ("http://x/a?b=%zz", "Scheme=http | Host=x | Path=/a | RawQuery=b=%zz | Hostname=x | EscapedPath=/a | String=http://x/a?b=%zz"),
        ("http://a<b>/", "Scheme=http | Host=a<b> | Path=/ | Hostname=a<b> | EscapedPath=/ | String=http://a<b>/"),
        ("http://example.com:80:90/", "Scheme=http | Host=example.com:80:90 | Path=/ | Hostname=example.com:80 | Port=90 | EscapedPath=/ | String=http://example.com:80:90/"),
        ("http://x:8080:/", "Scheme=http | Host=x:8080: | Path=/ | Hostname=x:8080 | EscapedPath=/ | String=http://x:8080:/"),
        ("C:\\Windows", "Scheme=c | Opaque=\\Windows | String=c:\\Windows"),
    ];

    private static readonly (string Input, string Error)[] s_parseErrorCases =
    [
        ("http://ex%41mple.com/", "parse \"http://ex%41mple.com/\": invalid URL escape \"%41\""),
        (":", "parse \":\": missing protocol scheme"),
        (":x", "parse \":x\": missing protocol scheme"),
        ("://x", "parse \"://x\": missing protocol scheme"),
        ("1http://x", "parse \"1http://x\": first path segment in URL cannot contain colon"),
        ("a_b:c", "parse \"a_b:c\": first path segment in URL cannot contain colon"),
        ("http://x/\u007F", "parse \"http://x/\\x7f\": net/url: invalid control character in URL"),
        ("http://x/\u0000", "parse \"http://x/\\x00\": net/url: invalid control character in URL"),
        ("http://x/\u0009", "parse \"http://x/\\t\": net/url: invalid control character in URL"),
        ("http://x/\u000A", "parse \"http://x/\\n\": net/url: invalid control character in URL"),
        ("\u0001", "parse \"\\x01\": net/url: invalid control character in URL"),
        ("http://a b.com/", "parse \"http://a b.com/\": invalid character \" \" in host name"),
        ("http://%41/", "parse \"http://%41/\": invalid URL escape \"%41\""),
        ("http://h:abc/", "parse \"http://h:abc/\": invalid port \":abc\" after host"),
        ("http://x/%zz", "parse \"http://x/%zz\": invalid URL escape \"%zz\""),
        ("http://x/#%zz", "parse \"http://x/#%zz\": invalid URL escape \"%zz\""),
        ("http://x/%", "parse \"http://x/%\": invalid URL escape \"%\""),
        ("http://x/%2", "parse \"http://x/%2\": invalid URL escape \"%2\""),
        ("http://%zz@x/", "parse \"http://%zz@x/\": invalid URL escape \"%zz\""),
        ("http://u p@x/", "parse \"http://u p@x/\": net/url: invalid userinfo"),
        ("http://\u00FC@x/", "parse \"http://\u00FC@x/\": net/url: invalid userinfo"),
        ("http://[::1]@x/", "parse \"http://[::1]@x/\": net/url: invalid userinfo"),
        ("http://u:p%zz@x/", "parse \"http://u:p%zz@x/\": invalid URL escape \"%zz\""),
        ("http://[::1", "parse \"http://[::1\": missing ']' in host"),
        ("http://::1]/", "parse \"http://::1]/\": invalid port \":1]\" after host"),
        ("http://[]/", "parse \"http://[]/\": invalid host: ParseAddr(\"\"): unable to parse IP"),
        ("http://[1.2.3.4]/", "parse \"http://[1.2.3.4]/\": invalid IP-literal"),
        ("http://[fe80::1%en0]/", "parse \"http://[fe80::1%en0]/\": invalid URL escape \"%en\""),
        ("http://[fe80::1%25]/", "parse \"http://[fe80::1%25]/\": invalid host: ParseAddr(\"fe80::1%\"): zone must be a non-empty string"),
        ("http://[fe80::1%25en 0]/", "parse \"http://[fe80::1%25en 0]/\": invalid character \" \" in host name"),
        ("http://[fe80::1%25%zz]/", "parse \"http://[fe80::1%25%zz]/\": invalid URL escape \"%zz\""),
        ("http://[fe80::1%25a%2Fb]/", "parse \"http://[fe80::1%25a%2Fb]/\": invalid URL escape \"%2F\""),
        ("http://[::1]:x/", "parse \"http://[::1]:x/\": invalid port \":x\" after host"),
        ("http://[::1]x/", "parse \"http://[::1]x/\": invalid port \"x\" after host"),
        ("http://[12345::]/", "parse \"http://[12345::]/\": invalid host: ParseAddr(\"12345::\"): each group must have 4 or less digits (at \"12345::\")"),
        ("http://[g::]/", "parse \"http://[g::]/\": invalid host: ParseAddr(\"g::\"): each colon-separated field must have at least one digit (at \"g::\")"),
        ("http://[1::2::3]/", "parse \"http://[1::2::3]/\": invalid host: ParseAddr(\"1::2::3\"): multiple :: in address (at \":3\")"),
        ("http://[1:2:3:4:5:6:7:1.2.3.4]/", "parse \"http://[1:2:3:4:5:6:7:1.2.3.4]/\": invalid host: ParseAddr(\"1:2:3:4:5:6:7:1.2.3.4\"): embedded IPv4 address must replace the final 2 fields of the address (at \"1.2.3.4\")"),
        ("http://[1:2:3:4:5:6:7:8:9]/", "parse \"http://[1:2:3:4:5:6:7:8:9]/\": invalid host: ParseAddr(\"1:2:3:4:5:6:7:8:9\"): trailing garbage after address (at \"9\")"),
        ("http://[1:2:3:4:5:6:7::8]/", "parse \"http://[1:2:3:4:5:6:7::8]/\": invalid host: ParseAddr(\"1:2:3:4:5:6:7::8\"): the :: must expand to at least one field of zeros"),
        ("http://[::1:2:3:4:5:6:7:1.2.3.4]/", "parse \"http://[::1:2:3:4:5:6:7:1.2.3.4]/\": invalid host: ParseAddr(\"::1:2:3:4:5:6:7:1.2.3.4\"): too many hex fields to fit an embedded IPv4 at the end of the address (at \"1.2.3.4\")"),
        ("http://[1.2.3.4.5]/", "parse \"http://[1.2.3.4.5]/\": invalid host: ParseAddr(\"1.2.3.4.5\"): IPv4 address too long"),
        ("http://[%25en0]/", "parse \"http://[%25en0]/\": invalid host: ParseAddr(\"%en0\"): missing IPv6 address"),
        ("http://[::01.2.3.4]/", "parse \"http://[::01.2.3.4]/\": invalid host: ParseAddr(\"::01.2.3.4\"): IPv4 field has octet with leading zero"),
        ("http://[::1.2.3.256]/", "parse \"http://[::1.2.3.256]/\": invalid host: ParseAddr(\"::1.2.3.256\"): IPv4 field has value >255"),
        ("http://[::1.2.3]/", "parse \"http://[::1.2.3]/\": invalid host: ParseAddr(\"::1.2.3\"): IPv4 address too short"),
        ("http://[::1..2.3]/", "parse \"http://[::1..2.3]/\": invalid host: ParseAddr(\"::1..2.3\"): IPv4 field must have at least one digit (at \".2.3\")"),
        ("http://[1:]/", "parse \"http://[1:]/\": invalid host: ParseAddr(\"1:\"): colon must be followed by more characters (at \":\")"),
        ("http://[:1]/", "parse \"http://[:1]/\": invalid host: ParseAddr(\":1\"): each colon-separated field must have at least one digit (at \":1\")"),
        ("http://[1:2]/", "parse \"http://[1:2]/\": invalid host: ParseAddr(\"1:2\"): address string too short"),
        ("http://[fe80::%41]/", "parse \"http://[fe80::%41]/\": invalid URL escape \"%41\""),
        ("http://[v1.x]/", "parse \"http://[v1.x]/\": invalid host: ParseAddr(\"v1.x\"): unexpected character (at \"v1.x\")"),
        ("http://h%2/", "parse \"http://h%2/\": invalid URL escape \"%2\""),
        ("http://h%7Fx/", "parse \"http://h%7Fx/\": invalid URL escape \"%7F\""),
        ("http://\uDCFF%zz/", "parse \"http://\\xff%zz/\": invalid URL escape \"%zz\""),
        ("http://x/%C3%", "parse \"http://x/%C3%\": invalid URL escape \"%\""),
        ("http://x#%", "parse \"http://x#%\": invalid URL escape \"%\""),
        ("http://[::1]:80:/", "parse \"http://[::1]:80:/\": invalid port \":80:\" after host"),
        ("http://[\uDCFF]/", "parse \"http://[\\xff]/\": invalid host: ParseAddr(\"\\xff\"): unable to parse IP"),
    ];

    private static readonly (string Scheme, string Host, string Path, string Query, string Opaque, string Fragment, string Userinfo, string Expected)[] s_joinCases =
    [
        ("", "", "", "", "", "", "", ""),
        ("http", "", "", "", "", "", "", "http:"),
        ("", "example.com", "", "", "", "", "", "//example.com"),
        ("", "", "/a/b", "", "", "", "", "/a/b"),
        ("", "", "a/b", "", "", "", "", "a/b"),
        ("", "", "a:b", "", "", "", "", "./a:b"),
        ("", "", "x/y:z", "", "", "", "", "x/y:z"),
        ("", "", "", "a=b", "", "", "", "?a=b"),
        ("", "", "", "", "opaque", "", "", "opaque"),
        ("", "", "", "", "", "frag", "", "#frag"),
        ("", "", "", "", "", "", "user", "//user@"),
        ("http", "example.com", "/a b", "q=1", "", "f g", "", "http://example.com/a%20b?q=1#f%20g"),
        ("http", "example.com", "a/b", "", "", "", "", "http://example.com/a/b"),
        ("https", "example.com:8443", "/p", "x=y&z", "", "top", "user:pass", "https://user:pass@example.com:8443/p?x=y&z#top"),
        ("mailto", "", "", "subject=x", "user@example.com", "", "", "mailto:user@example.com?subject=x"),
        ("http", "ignored", "/ignored", "q", "opaque", "frag", "user", "http:opaque?q#frag"),
        ("file", "", "/etc/passwd", "", "", "", "", "file:///etc/passwd"),
        ("file", "", "", "", "", "", "", "file:"),
        ("http", "", "", "", "", "", "user", "http://user@"),
        ("", "", "", "", "", "", "user:pass", "//user:pass@"),
        ("", "h\u00FCst", "/\u00FC", "", "", "\u00FC", "", "//h%C3%BCst/%C3%BC#%C3%BC"),
        ("", "a b", "", "", "", "", "", "//a%20b"),
        ("", "a%b", "", "", "", "", "", "//a%25b"),
        ("", "\uDCFF", "", "", "", "", "", "//%FF"),
        ("", "[fe80::1%en0]", "", "", "", "", "", "//[fe80::1%25en0]"),
        ("", "", "*", "", "", "", "", "*"),
        ("", "", "/a?b", "", "", "", "", "/a%3Fb"),
        ("", "", "/a#b", "", "", "", "", "/a%23b"),
        ("", "", "/a%2Fb", "", "", "", "", "/a%252Fb"),
        ("", "", "", "#", "", "", "", "?#"),
        ("", "", "", "", "", "!()*", "", "#!()*"),
        ("", "", "", "", "", "a/b?c", "", "#a/b?c"),
        ("", "", "", "", "", "%41", "", "#%2541"),
        ("a b", "", "", "", "", "", "", "a b:"),
        ("x:y", "", "p", "", "", "", "", "x:y://p"),
        ("http", "h", "", "", "", "", "us%40er", "http://us%40er@h"),
        ("http", "h", "", "", "", "", "a b", "panic: unable to parse userinfo in dict: parse \"proto://a b@host\": net/url: invalid userinfo"),
        ("http", "h", "", "", "", "", "u:p:q", "http://u:p%3Aq@h"),
        ("http", "h", "", "", "", "", "%zz", "panic: unable to parse userinfo in dict: parse \"proto://%zz@host\": invalid URL escape \"%zz\""),
        ("http", "h", "", "", "", "", "a#b", "http://h"),
        ("http", "h", "", "", "", "", "a/b", "http://h"),
        ("http", "h", "", "", "", "", "u@v", "http://u%40v@h"),
        ("http", "h", "", "", "", "", ":", "http://:@h"),
        ("http", "h", "", "", "", "", "\u00FC", "panic: unable to parse userinfo in dict: parse \"proto://\u00FC@host\": net/url: invalid userinfo"),
        ("http", "h", "", "", "", "", "a?b", "http://h"),
        ("http", "h", "", "", "", "", "[::1]", "panic: unable to parse userinfo in dict: parse \"proto://[::1]@host\": net/url: invalid userinfo"),
        ("http", "h", "", "", "", "", "x:y@z", "http://x:y%40z@h"),
        ("http", "h", "", "", "", "", "h:abc", "http://h:abc@h"),
        ("http", "h", "", "", "", "", "u:", "http://u:@h"),
    ];

    private static readonly (string Scheme, string Opaque, string? Username, string? Password, string Host, string Path, string RawPath, bool OmitHost, bool ForceQuery, string RawQuery, string Fragment, string RawFragment, string Expected)[] s_stringCases =
    [
        ("", "", null, null, "", "/a/b", "/a%2Fb", false, false, "", "", "", "/a%2Fb"),
        ("", "", null, null, "", "/a/b", "/a%2Fc", false, false, "", "", "", "/a/b"),
        ("", "", null, null, "", "/a b", "/a b", false, false, "", "", "", "/a%20b"),
        ("", "", null, null, "", "/a", "/a%zz", false, false, "", "", "", "/a"),
        ("", "", null, null, "", "/a b", "/a%20b", false, false, "", "", "", "/a%20b"),
        ("", "", null, null, "", "", "", false, false, "", "a/b", "a%2Fb", "#a%2Fb"),
        ("", "", null, null, "", "", "", false, false, "", "x", "y", "#x"),
        ("", "", null, null, "", "", "", false, false, "", "a b", "a b", "#a%20b"),
        ("http", "", null, null, "", "/x", "", true, false, "", "", "", "http:/x"),
        ("http", "", null, null, "h", "/x", "", true, false, "", "", "", "http://h/x"),
        ("s", "", "u", null, "", "", "", true, false, "", "", "", "s://u@"),
        ("", "", null, null, "", "", "", false, true, "", "", "", "?"),
        ("", "", null, null, "", "", "", false, true, "q", "", "", "?q"),
        ("", "", null, null, "", "a:b", "", false, false, "", "", "", "./a:b"),
        ("", "", null, null, "", "a:b", "a%3Ab", false, false, "", "", "", "a%3Ab"),
        ("", "", null, null, "h", "p", "", false, false, "", "", "", "//h/p"),
        ("", "", null, null, "", "*", "", false, false, "", "", "", "*"),
        ("", "", null, null, "", "*", "%2A", false, false, "", "", "", "%2A"),
        ("", "o", null, null, "", "/ignored", "", false, false, "", "f", "", "o#f"),
        ("s", "", null, null, "", "a:b", "", false, false, "", "", "", "s://a:b"),
        ("", "", "a@b/c?d", "e:f g", "h", "", "", false, false, "", "", "", "//a%40b%2Fc%3Fd:e%3Af%20g@h"),
        ("", "", "x:y", null, "h", "", "", false, false, "", "", "", "//x%3Ay@h"),
        ("", "", "", "", "h", "", "", false, false, "", "", "", "//:@h"),
        ("", "", "", null, "h", "", "", false, false, "", "", "", "//@h"),
        ("", "", null, null, "[fe80::1%en0]:80", "/\u00FC", "", false, false, "", "", "", "//[fe80::1%25en0]:80/%C3%BC"),
        ("file", "", null, null, "", "/x", "", false, false, "", "", "", "file:///x"),
        ("file", "", null, null, "", "", "", false, false, "", "", "", "file:"),
        ("", "", null, null, "", "/x?y#z", "", false, false, "", "", "", "/x%3Fy%23z"),
        ("", "", null, null, "", "//x", "", false, false, "", "", "", "//x"),
        ("", "", null, null, "", "x", "", false, false, "a b", "", "", "x?a b"),
    ];

    private static readonly (string Input, string Expected)[] s_queryEscapeCases =
    [
        ("", ""),
        ("abc", "abc"),
        ("a b", "a+b"),
        ("a+b", "a%2Bb"),
        ("a&b=c", "a%26b%3Dc"),
        ("100%", "100%25"),
        ("~-_.", "~-_."),
        ("!*'();:@&=+$,/?#[]", "%21%2A%27%28%29%3B%3A%40%26%3D%2B%24%2C%2F%3F%23%5B%5D"),
        ("\u00FC", "%C3%BC"),
        ("\uDCFF\u0000", "%FF%00"),
        ("\u0009\u000A\u000D", "%09%0A%0D"),
        ("<script>", "%3Cscript%3E"),
        ("\"quoted\"", "%22quoted%22"),
        ("back\\slash", "back%5Cslash"),
        ("a/b/c", "a%2Fb%2Fc"),
        ("x y z", "x+y+z"),
        ("%20", "%2520"),
        ("caf\u00E9 \u2603", "caf%C3%A9+%E2%98%83"),
        ("\u007F", "%7F"),
        ("`{|}^", "%60%7B%7C%7D%5E"),
    ];

    /// <summary>
    /// Verifies parsed fields, <c>Hostname</c>, <c>Port</c>, <c>EscapedPath</c>, <c>EscapedFragment</c>, and
    /// <c>String</c> match Go.
    /// </summary>
    [TestMethod]
    public void TryParseMatchesGo()
    {
        foreach ((string input, string expected) in s_parseCases)
        {
            Assert.IsTrue(GoUrl.TryParse(GitleaksText.GetBytes(input), out GoUrl? url, out byte[]? error), $"{input}: {Text(error)}");
            Assert.AreEqual(expected, Describe(url), input);
        }
    }

    /// <summary>
    /// Verifies malformed URLs fail with Go's <c>*url.Error</c> text.
    /// </summary>
    [TestMethod]
    public void TryParseErrorsMatchGo()
    {
        foreach ((string input, string expected) in s_parseErrorCases)
        {
            Assert.IsFalse(GoUrl.TryParse(GitleaksText.GetBytes(input), out GoUrl? url, out byte[]? error), input);
            Assert.IsNull(url, input);
            Assert.AreEqual(expected, Text(error), input);
        }
    }

    /// <summary>
    /// Verifies the URL that Sprig's <c>urlJoin</c> builds from a dictionary, including its panic text when the
    /// <c>userinfo</c> value does not parse.
    /// </summary>
    [TestMethod]
    public void SprigUrlJoinMatchesGo()
    {
        foreach ((string scheme, string host, string path, string query, string opaque, string fragment, string userinfo, string expected) in s_joinCases)
        {
            string context = $"{scheme}|{host}|{path}|{query}|{opaque}|{fragment}|{userinfo}";
            if (!GoUrl.TryParseJoinUserinfo(GitleaksText.GetBytes(userinfo), out GoUrlUserinfo? user, out byte[]? error))
            {
                Assert.AreEqual(expected, "panic: unable to parse userinfo in dict: " + Text(error), context);
                continue;
            }

            var url = new GoUrl
            {
                Scheme = GitleaksText.GetBytes(scheme),
                Host = GitleaksText.GetBytes(host),
                Path = GitleaksText.GetBytes(path),
                RawQuery = GitleaksText.GetBytes(query),
                Opaque = GitleaksText.GetBytes(opaque),
                Fragment = GitleaksText.GetBytes(fragment),
                User = user,
            };
            Assert.AreEqual(expected, Text(url.ToGoString()), context);
        }
    }

    /// <summary>
    /// Verifies <c>String</c> for URLs built field by field, including raw path and fragment hints that are or are
    /// not valid, omitted and empty hosts, forced queries, and the <c>./</c> added before a colon in the first
    /// segment.
    /// </summary>
    [TestMethod]
    public void ToGoStringMatchesGoForBuiltUrls()
    {
        foreach (var testCase in s_stringCases)
        {
            GoUrlUserinfo? user = testCase.Username is null
                ? null
                : testCase.Password is null
                    ? GoUrlUserinfo.User(GitleaksText.GetBytes(testCase.Username))
                    : GoUrlUserinfo.UserPassword(GitleaksText.GetBytes(testCase.Username), GitleaksText.GetBytes(testCase.Password));
            var url = new GoUrl
            {
                Scheme = GitleaksText.GetBytes(testCase.Scheme),
                Opaque = GitleaksText.GetBytes(testCase.Opaque),
                User = user,
                Host = GitleaksText.GetBytes(testCase.Host),
                Path = GitleaksText.GetBytes(testCase.Path),
                RawPath = GitleaksText.GetBytes(testCase.RawPath),
                OmitHost = testCase.OmitHost,
                ForceQuery = testCase.ForceQuery,
                RawQuery = GitleaksText.GetBytes(testCase.RawQuery),
                Fragment = GitleaksText.GetBytes(testCase.Fragment),
                RawFragment = GitleaksText.GetBytes(testCase.RawFragment),
            };
            Assert.AreEqual(testCase.Expected, Text(url.ToGoString()), testCase.ToString());
        }
    }

    /// <summary>
    /// Verifies <c>url.QueryEscape</c>, which text/template's <c>urlquery</c> uses.
    /// </summary>
    [TestMethod]
    public void QueryEscapeMatchesGo()
    {
        foreach ((string input, string expected) in s_queryEscapeCases)
        {
            Assert.AreEqual(expected, Text(GoUrl.QueryEscape(GitleaksText.GetBytes(input))), input);
        }
    }

    /// <summary>
    /// Verifies that Sprig's <c>urlJoin</c> user information is absent when the value is empty or when a <c>#</c>
    /// cuts the user part off the temporary URL.
    /// </summary>
    [TestMethod]
    public void TryParseJoinUserinfoReturnsNoUserWithoutUserPart()
    {
        Assert.IsTrue(GoUrl.TryParseJoinUserinfo([], out GoUrlUserinfo? empty, out _));
        Assert.IsNull(empty);
        Assert.IsTrue(GoUrl.TryParseJoinUserinfo("a#b"u8, out GoUrlUserinfo? cut, out _));
        Assert.IsNull(cut);
        Assert.IsTrue(GoUrl.TryParseJoinUserinfo("u%40v:p"u8, out GoUrlUserinfo? user, out _));
        Assert.IsNotNull(user);
        Assert.AreEqual("u@v", Text(user.Username));
        Assert.AreEqual("p", Text(user.Password));
        Assert.IsTrue(user.PasswordSet);
    }

    private static string Describe(GoUrl url)
    {
        var parts = new List<string>();
        Add(parts, "Scheme", url.Scheme);
        Add(parts, "Opaque", url.Opaque);
        if (url.User is not null)
        {
            parts.Add("Username=" + Text(url.User.Username));
            if (url.User.PasswordSet)
            {
                parts.Add("Password=" + Text(url.User.Password));
            }

            parts.Add("User=" + Text(url.User.ToGoString()));
        }

        Add(parts, "Host", url.Host);
        Add(parts, "Path", url.Path);
        Add(parts, "RawPath", url.RawPath);
        if (url.OmitHost)
        {
            parts.Add("OmitHost");
        }

        if (url.ForceQuery)
        {
            parts.Add("ForceQuery");
        }

        Add(parts, "RawQuery", url.RawQuery);
        Add(parts, "Fragment", url.Fragment);
        Add(parts, "RawFragment", url.RawFragment);
        Add(parts, "Hostname", url.Hostname());
        Add(parts, "Port", url.Port());
        Add(parts, "EscapedPath", url.EscapedPath());
        Add(parts, "EscapedFragment", url.EscapedFragment());
        parts.Add("String=" + Text(url.ToGoString()));
        return string.Join(" | ", parts);
    }

    private static void Add(List<string> parts, string name, byte[] value)
    {
        if (value.Length != 0)
        {
            parts.Add(name + "=" + Text(value));
        }
    }

    private static string Text(byte[]? value)
    {
        return value is null ? "<null>" : GitleaksText.Decode(value);
    }
}

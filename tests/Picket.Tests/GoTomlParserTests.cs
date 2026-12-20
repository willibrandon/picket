using Picket.Compat;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoTomlParser" />, with expectations captured from go-toml v2.2.3 <c>toml.Unmarshal</c> into a
/// <c>map[string]any</c> as Gitleaks 8.30.1 builds it.
/// </summary>
/// <remarks>
/// Each expectation is the Go harness output for the input: the decoded tree in <see cref="GoTomlTestDump" /> format,
/// or <c>error: </c> followed by the exact <c>err.Error()</c> text.
/// </remarks>
[TestClass]
public sealed class GoTomlParserTests
{
    private static readonly string[] s_rootKeys = ["b", "a", "c"];
    private static readonly string[] s_tableKeys = ["z", "y"];

    /// <summary>
    /// Verifies that a document decodes to the tree go-toml builds, or fails with go-toml's error text.
    /// </summary>
    /// <param name="toml">The document.</param>
    /// <param name="expected">The Go-captured result.</param>
    [TestMethod]
    [DataRow("", "{}", DisplayName = "empty-doc")]
    [DataRow("\"\" = 1\n", "{\"\"=i1}", DisplayName = "empty-key")]
    [DataRow("[\"\"]\na = 1\n", "{\"\"={\"a\"=i1}}", DisplayName = "empty-key-table")]
    [DataRow("[\"\"]\n[\"\".\"b\"]\nc = 1\n", "{\"\"={\"b\"={\"c\"=i1}}}", DisplayName = "empty-key-table-nested")]
    [DataRow("# hi\n", "{}", DisplayName = "only-comment")]
    [DataRow("a = [ # c\n 1, # d\n 2 # e\n]\n", "{\"a\"=[i1,i2]}", DisplayName = "syn-array-comments")]
    [DataRow("a = [1,,2]\n", "error: toml: incomplete number", DisplayName = "syn-array-double-comma")]
    [DataRow("a = [,1]\n", "error: toml: array cannot start with comma", DisplayName = "syn-array-leading-comma")]
    [DataRow("a = [1, \"a\", 1.5, true, [1], {b = 1}]\n", "{\"a\"=[i1,s\"a\",f1.5,btrue,[i1],{\"b\"=i1}]}", DisplayName = "syn-array-mixed")]
    [DataRow("a = [{b = 1, b = 2}]\n", "error: toml: key b is already defined", DisplayName = "syn-array-of-inline-dup")]
    [DataRow("a = [{b = 1}]\n[a.c]\n", "error: toml: expected a to be a table, not a value", DisplayName = "syn-array-of-tables-inline-then-header")]
    [DataRow("[[a]]\n[[a.b]]\nc = 1\n[[a.b]]\nc = 2\n[[a]]\n[[a.b]]\nc = 3\n", "{\"a\"=[{\"b\"=[{\"c\"=i1},{\"c\"=i2}]},{\"b\"=[{\"c\"=i3}]}]}", DisplayName = "syn-array-table-nested")]
    [DataRow("a = []\n[[a]]\n", "error: toml: key value already exists as a a,  but should be an array table", DisplayName = "syn-array-table-over-inline")]
    [DataRow("[a]\n[[a]]\n", "error: toml: key table already exists as a a,  but should be an array table", DisplayName = "syn-array-table-over-table")]
    [DataRow("a = 1\n[[a]]\n", "error: toml: key value already exists as a a,  but should be an array table", DisplayName = "syn-array-table-over-value")]
    [DataRow("[[a]]\n[a.b]\n[[a]]\n[a.b]\n", "{\"a\"=[{\"b\"={}},{\"b\"={}}]}", DisplayName = "syn-array-table-reset")]
    [DataRow("[ [a]]\n", "error: toml: invalid character at start of key: [", DisplayName = "syn-array-table-space")]
    [DataRow("[[a]]\n[a.b]\nc = 1\n[[a]]\n[a.b]\nc = 2\n", "{\"a\"=[{\"b\"={\"c\"=i1}},{\"b\"={\"c\"=i2}}]}", DisplayName = "syn-array-table-subtable")]
    [DataRow("a = [1, 2,]\n", "{\"a\"=[i1,i2]}", DisplayName = "syn-array-trailing-comma")]
    [DataRow("a = [1, 2\n", "error: toml: expected character ] but the document ended here", DisplayName = "syn-array-unclosed")]
    [DataRow("title = \"\\q\"\n", "error: toml: invalid escaped character U+0071 'q'", DisplayName = "syn-bad-escape-q")]
    [DataRow("title = \"\\x41\"\n", "error: toml: invalid escaped character U+0078 'x'", DisplayName = "syn-bad-escape-x")]
    [DataRow("\uFEFFtitle = \"x\"\n", "error: toml: invalid character at start of key: \u00EF", DisplayName = "syn-bom")]
    [DataRow("\uFEFF", "error: toml: invalid character at start of key: \u00EF", DisplayName = "syn-bom-only")]
    [DataRow("a = True\n", "error: toml: incomplete number", DisplayName = "syn-bool-bad")]
    [DataRow("a = tru\n", "error: toml: expected 'true'", DisplayName = "syn-bool-partial")]
    [DataRow("a = truex\n", "error: toml: expected newline but got U+0078 'x'", DisplayName = "syn-bool-trailing")]
    [DataRow("[rules]]\n", "error: toml: expected newline but got U+005D ']'", DisplayName = "syn-bracket-extra")]
    [DataRow("[[rules]\nid = \"a\"\n", "error: toml: expected character ]", DisplayName = "syn-bracket-unclosed")]
    [DataRow("[rules\n", "error: toml: expected character ]", DisplayName = "syn-bracket-unclosed-2")]
    [DataRow("[a] # c\nb = 1\n[[c]] # d\n", "{\"a\"={\"b\"=i1},\"c\"=[{}]}", DisplayName = "syn-comment-after-header")]
    [DataRow("# \u0001\n", "error: toml: invalid character in comment", DisplayName = "syn-control-comment")]
    [DataRow("title = \"x\"\r", "error: toml: windows new line expected", DisplayName = "syn-cr-alone")]
    [DataRow("# a\rb\n", "error: toml: invalid character in comment", DisplayName = "syn-cr-comment")]
    [DataRow("title = \"x\"\r\n[[rules]]\r\nid = \"a\"\r\n", "{\"rules\"=[{\"id\"=s\"a\"}],\"title\"=s\"x\"}", DisplayName = "syn-crlf")]
    [DataRow("a = 2020-02-30\n", "error: toml: impossible date", DisplayName = "syn-date-bad-day")]
    [DataRow("a = 2020-13-01\n", "error: toml: impossible date", DisplayName = "syn-date-bad-month")]
    [DataRow("a = [1979-05-27, 07:32:00, 1979-05-27T07:32:00, 1979-05-27 07:32:00, 1979-05-27t07:32:00z, 1979-05-27T00:32:00.999999-07:00]\n", "{\"a\"=[D1979-5-27,T7:32:0.0/0,DT1979-5-27/7:32:0.0/0,DT1979-5-27/7:32:0.0/0,Z\"1979-05-27 07:32:00 +0000 UTC\",Z\"1979-05-27 00:32:00.999999 -0700 -0700\"]}", DisplayName = "syn-date-basic")]
    [DataRow("a = [2020-02-29, 2000-02-29]\n", "{\"a\"=[D2020-2-29,D2000-2-29]}", DisplayName = "syn-date-leap")]
    [DataRow("a = 1900-02-29\n", "error: toml: impossible date", DisplayName = "syn-date-not-leap")]
    [DataRow("a = 2020-1-01\n", "error: toml: dates are expected to have the format YYYY-MM-DD", DisplayName = "syn-date-short")]
    [DataRow("a = 2020-01-00\n", "error: toml: impossible date", DisplayName = "syn-date-zero-day")]
    [DataRow("a = 1979-05-27X07:32:00\n", "error: toml: expected newline but got U+0058 'X'", DisplayName = "syn-datetime-bad-sep")]
    [DataRow("a = 2016-12-31T23:59:59.100Z\n", "{\"a\"=Z\"2016-12-31 23:59:59.1 +0000 UTC\"}", DisplayName = "syn-datetime-frac-z")]
    [DataRow("a = 2016-12-31T23:59:60\n", "{\"a\"=DT2016-12-31/23:59:60.0/0}", DisplayName = "syn-datetime-leap-second-local")]
    [DataRow("a = 2016-12-31T23:59:60Z\n", "{\"a\"=Z\"2017-01-01 00:00:00 +0000 UTC\"}", DisplayName = "syn-datetime-leap-second-z")]
    [DataRow("a = 1979-05-27 x\n", "error: toml: expected newline but got U+0078 'x'", DisplayName = "syn-datetime-space-no-time")]
    [DataRow("a = 1979-05-27 \n", "{\"a\"=D1979-5-27}", DisplayName = "syn-datetime-trailing-space")]
    [DataRow("a = 1979-05-27T07:32:00+7:00\n", "error: toml: invalid date-time timezone", DisplayName = "syn-datetime-tz-bad")]
    [DataRow("a = 1979-05-27T07:32:00Zx\n", "error: toml: expected newline but got U+0078 'x'", DisplayName = "syn-datetime-tz-extra")]
    [DataRow("a = 1979-05-27T07:32:00+24:00\n", "error: toml: invalid timezone offset hours", DisplayName = "syn-datetime-tz-hours")]
    [DataRow("a = 1979-05-27T07:32:00+05:60\n", "error: toml: invalid timezone offset minutes", DisplayName = "syn-datetime-tz-minutes")]
    [DataRow("a = 1979-05-27T07:32:00+0500\n", "error: toml: invalid date-time timezone", DisplayName = "syn-datetime-tz-nocolon")]
    [DataRow("a = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = {b = 1}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}\n", "{\"a\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"={\"b\"=i1}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}}", DisplayName = "syn-deep-inline")]
    [DataRow("a = [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]\n", "{\"a\"=[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}", DisplayName = "syn-deep-nesting")]
    [DataRow("# \u007F\n", "error: toml: invalid character in comment", DisplayName = "syn-del-comment")]
    [DataRow("[[a]]\n[a.b]\n[[a]]\nb.c = 1\n", "{\"a\"=[{\"b\"={}},{\"b\"={\"c\"=i1}}]}", DisplayName = "syn-dotted-into-array-table")]
    [DataRow("[a.b]\n[a]\nb.c = 1\n", "error: toml: cannot redefine table b that has already been explicitly defined", DisplayName = "syn-dotted-over-explicit")]
    [DataRow("a = 1\na.b = 2\n", "error: toml: expected a to be a table, not a value", DisplayName = "syn-dotted-over-value")]
    [DataRow("[x]\na.b = 1\n[x.a]\n", "error: toml: table a already exists", DisplayName = "syn-dotted-then-subtable")]
    [DataRow("a.b = 1\n[a]\n", "error: toml: table a already exists", DisplayName = "syn-dotted-then-table")]
    [DataRow("title = \"a\"\ntitle = \"b\"\n", "error: toml: key title is already defined", DisplayName = "syn-dup-key")]
    [DataRow("title = \"a\"\nTitle = \"b\"\n", "{\"Title\"=s\"b\",\"title\"=s\"a\"}", DisplayName = "syn-dup-key-case")]
    [DataRow("[a]\n[a]\n", "error: toml: table a already exists", DisplayName = "syn-dup-table")]
    [DataRow("[a.b]\n[a]\n[a]\n", "error: toml: table a already exists", DisplayName = "syn-dup-table-implicit")]
    [DataRow("title = \"\\U00110000\"\n", "error: toml: escape sequence is invalid Unicode code point", DisplayName = "syn-escape-U-big")]
    [DataRow("title = \"\\b\\t\\n\\f\\r\\\"\\\\\\u00e9\\U0001F600\"\n", "{\"title\"=s\"\\b\\t\\n\\f\\r\\\"\\\\\u00E9\U0001F600\"}", DisplayName = "syn-escape-all")]
    [DataRow("title = \"\\e\"\n", "{\"title\"=s\"\\x1b\"}", DisplayName = "syn-escape-e")]
    [DataRow("title = \"\\u12g4\"\n", "error: toml: non-hex character", DisplayName = "syn-escape-u-bad")]
    [DataRow("title = \"\\u12\"\n", "error: toml: unicode point needs 4 character, not 2", DisplayName = "syn-escape-u-short")]
    [DataRow("title = \"\\ud800\"\n", "error: toml: escape sequence is invalid Unicode code point", DisplayName = "syn-escape-u-surrogate")]
    [DataRow("a = [1.5, -1.5, +1.5, 1e10, 1E-10, 1.5e+3, 0.0, -0.0, +0.0, 1_000.5, 1e1_0]\n", "{\"a\"=[f1.5,f-1.5,f1.5,f1e+10,f1e-10,f1500,f0,f-0,f0,f1000.5,f1e+10]}", DisplayName = "syn-float-basic")]
    [DataRow("a = 5.\n", "error: toml: float cannot end with a dot", DisplayName = "syn-float-dot-end")]
    [DataRow("a = 5.e3\n", "error: toml: float decimal point must be followed by a digit", DisplayName = "syn-float-dot-exp")]
    [DataRow("a = .5\n", "error: toml: float cannot start with a dot", DisplayName = "syn-float-dot-start")]
    [DataRow("a = 1._5\n", "error: toml: cannot have underscore after decimal point", DisplayName = "syn-float-dot-underscore")]
    [DataRow("a = +-1\n", "error: toml: couldn't parse decimal number: strconv.ParseInt: parsing \"+-1\": invalid syntax", DisplayName = "syn-float-double-sign")]
    [DataRow("a = 5e3.1\n", "error: toml: unable to parse float: strconv.ParseFloat: parsing \"5e3.1\": invalid syntax", DisplayName = "syn-float-exp-dot")]
    [DataRow("a = 1e\n", "error: toml: unable to parse float: strconv.ParseFloat: parsing \"1e\": invalid syntax", DisplayName = "syn-float-exp-empty")]
    [DataRow("a = 1e+\n", "error: toml: unable to parse float: strconv.ParseFloat: parsing \"1e+\": invalid syntax", DisplayName = "syn-float-exp-sign-only")]
    [DataRow("a = 1e_3\n", "error: toml: cannot have underscore after exponent", DisplayName = "syn-float-exp-underscore")]
    [DataRow("a = 0x1p3\n", "error: toml: expected newline but got U+0070 'p'", DisplayName = "syn-float-hex")]
    [DataRow("a = infinity\n", "error: toml: expected newline but got U+0069 'i'", DisplayName = "syn-float-inf-bad")]
    [DataRow("a = [inf, +inf, -inf, nan, +nan, -nan]\n", "{\"a\"=[f+Inf,f+Inf,f-Inf,fNaN,fNaN,fNaN]}", DisplayName = "syn-float-inf-nan")]
    [DataRow("a = 01.5\n", "error: toml: expected newline but got U+0031 '1'", DisplayName = "syn-float-leading-zero")]
    [DataRow("a = 01e2\n", "error: toml: expected newline but got U+0031 '1'", DisplayName = "syn-float-leading-zero-exp")]
    [DataRow("a = 3.14159265358979323846264338327950288419716939937510582097494459\n", "{\"a\"=f3.141592653589793}", DisplayName = "syn-float-long")]
    [DataRow("a = NaN\n", "error: toml: incomplete number", DisplayName = "syn-float-nan-upper")]
    [DataRow("a = 1e400\n", "error: toml: unable to parse float: strconv.ParseFloat: parsing \"1e400\": value out of range", DisplayName = "syn-float-overflow")]
    [DataRow("a = [0.1, 0.30000000000000004, 1.7976931348623157e308, 5e-324, 2.2250738585072014e-308]\n", "{\"a\"=[f0.1,f0.30000000000000004,f1.7976931348623157e+308,f5e-324,f2.2250738585072014e-308]}", DisplayName = "syn-float-round")]
    [DataRow("a = 1.2.3\n", "error: toml: float can have at most one decimal point", DisplayName = "syn-float-two-dots")]
    [DataRow("a = 1e-400\n", "{\"a\"=f0}", DisplayName = "syn-float-underflow")]
    [DataRow("a = 1_.5\n", "error: toml: cannot have underscore before decimal point", DisplayName = "syn-float-underscore-dot")]
    [DataRow("a = 1_e3\n", "error: toml: cannot have underscore before exponent", DisplayName = "syn-float-underscore-exp")]
    [DataRow("a = 0e0\n", "{\"a\"=f0}", DisplayName = "syn-float-zero-exp")]
    [DataRow("[a] b\n", "error: toml: expected newline but got U+0062 'b'", DisplayName = "syn-garbage-after-header")]
    [DataRow("a = {b = 1, b = 2}\n", "error: toml: key b is already defined", DisplayName = "syn-inline-dup")]
    [DataRow("a = {b = 1}\na.c = 2\n", "error: toml: expected a to be a table, not a value", DisplayName = "syn-inline-extend")]
    [DataRow("a = {b = 1}\n[a.c]\n", "error: toml: expected a to be a table, not a value", DisplayName = "syn-inline-extend-table")]
    [DataRow("a = {b.c = 1, b.d = 2}\n", "{\"a\"={\"b\"={\"c\"=i1,\"d\"=i2}}}", DisplayName = "syn-inline-nested-dotted")]
    [DataRow("a = {b.c = 1, b = 2}\n", "error: toml: key b is already defined", DisplayName = "syn-inline-nested-dup")]
    [DataRow("a = {b = 1,\nc = 2}\n", "error: toml: invalid character at start of key: \n", DisplayName = "syn-inline-newline")]
    [DataRow("a = {b = 1,}\n", "error: toml: invalid character at start of key: }", DisplayName = "syn-inline-trailing-comma")]
    [DataRow("a = 0b1010\n", "{\"a\"=i10}", DisplayName = "syn-int-bin")]
    [DataRow("a = 0b2\n", "error: toml: leading zero not allowed on decimal number", DisplayName = "syn-int-bin-bad")]
    [DataRow("a = 0b1111111111111111111111111111111111111111111111111111111111111111\n", "error: toml: couldn't parse binary number: strconv.ParseInt: parsing \"1111111111111111111111111111111111111111111111111111111111111111\": value out of range", DisplayName = "syn-int-bin-overflow")]
    [DataRow("a = 0x\n", "error: toml: leading zero not allowed on decimal number", DisplayName = "syn-int-empty-prefix")]
    [DataRow("a = 0x1__2\n", "error: toml: number must have at least one digit between underscores", DisplayName = "syn-int-hex-double-underscore")]
    [DataRow("a = 0x7fffffffffffffff\n", "{\"a\"=i9223372036854775807}", DisplayName = "syn-int-hex-max")]
    [DataRow("a = 0x8000000000000000\n", "error: toml: couldn't parse hexadecimal number: strconv.ParseInt: parsing \"8000000000000000\": value out of range", DisplayName = "syn-int-hex-overflow")]
    [DataRow("a = +0x1\n", "error: toml: expected newline but got U+0078 'x'", DisplayName = "syn-int-hex-sign")]
    [DataRow("a = 0x1_\n", "error: toml: number cannot end with underscore", DisplayName = "syn-int-hex-trailing-underscore")]
    [DataRow("a = 0x_1\n", "error: toml: number cannot start with underscore", DisplayName = "syn-int-hex-underscore")]
    [DataRow("a = 0x1_2\n", "{\"a\"=i18}", DisplayName = "syn-int-hex-underscore-mid")]
    [DataRow("a = 0xDEADbeef\n", "{\"a\"=i3735928559}", DisplayName = "syn-int-hex-upper")]
    [DataRow("a = 01\n", "error: toml: expected newline but got U+0031 '1'", DisplayName = "syn-int-leading-zero")]
    [DataRow("a = -9223372036854775808\n", "{\"a\"=i-9223372036854775808}", DisplayName = "syn-int-min")]
    [DataRow("a = -0\n", "{\"a\"=i0}", DisplayName = "syn-int-minus-zero")]
    [DataRow("a = 0o777\n", "{\"a\"=i511}", DisplayName = "syn-int-oct")]
    [DataRow("a = 0o8\n", "error: toml: leading zero not allowed on decimal number", DisplayName = "syn-int-oct-bad")]
    [DataRow("a = 9223372036854775808\n", "error: toml: couldn't parse decimal number: strconv.ParseInt: parsing \"9223372036854775808\": value out of range", DisplayName = "syn-int-overflow")]
    [DataRow("a = +01\n", "error: toml: leading zero not allowed on decimal number", DisplayName = "syn-int-plus-leading")]
    [DataRow("a = +0\n", "{\"a\"=i0}", DisplayName = "syn-int-plus-zero")]
    [DataRow("a = -9223372036854775809\n", "error: toml: couldn't parse decimal number: strconv.ParseInt: parsing \"-9223372036854775809\": value out of range", DisplayName = "syn-int-underflow")]
    [DataRow("a = 1_000_000\n", "{\"a\"=i1000000}", DisplayName = "syn-int-underscore")]
    [DataRow("a = 1__0\n", "error: toml: number must have at least one digit between underscores", DisplayName = "syn-int-underscore-double")]
    [DataRow("a = _1\n", "error: toml: number cannot start with underscore", DisplayName = "syn-int-underscore-lead")]
    [DataRow("a = -1_\n", "error: toml: number cannot end with underscore", DisplayName = "syn-int-underscore-minus-trail")]
    [DataRow("a = +_1\n", "error: toml: number cannot start with underscore", DisplayName = "syn-int-underscore-sign")]
    [DataRow("a = 1_\n", "error: toml: number cannot end with underscore", DisplayName = "syn-int-underscore-trail")]
    [DataRow("a = 0X1\n", "error: toml: expected newline but got U+0058 'X'", DisplayName = "syn-int-upper-prefix")]
    [DataRow("a-b_c = 1\n1234 = 2\n-_ = 3\n", "{\"-_\"=i3,\"1234\"=i2,\"a-b_c\"=i1}", DisplayName = "syn-key-bare-chars")]
    [DataRow("a.\"b.c\".d = 1\n", "{\"a\"={\"b.c\"={\"d\"=i1}}}", DisplayName = "syn-key-dotted-quoted")]
    [DataRow("a . b . c = 1\n", "{\"a\"={\"b\"={\"c\"=i1}}}", DisplayName = "syn-key-dotted-ws")]
    [DataRow("= 1\n", "error: toml: invalid character at start of key: =", DisplayName = "syn-key-eq-only")]
    [DataRow("1.5 = 1\n", "{\"1\"={\"5\"=i1}}", DisplayName = "syn-key-float-like")]
    [DataRow("\"\"\"a\"\"\" = 1\n", "error: toml: expected character =", DisplayName = "syn-key-multiline-string")]
    [DataRow("a\n= 1\n", "error: toml: expected character =", DisplayName = "syn-key-newline")]
    [DataRow("title \"x\"\n", "error: toml: expected character =", DisplayName = "syn-key-no-eq")]
    [DataRow("title =\n", "error: toml: incomplete number", DisplayName = "syn-key-no-value")]
    [DataRow("\"a b\" = 1\n'c\"d' = 2\n\"\" = 3\n", "{\"\"=i3,\"a b\"=i1,\"c\\\"d\"=i2}", DisplayName = "syn-key-quoted")]
    [DataRow("\u00E9 = 1\n", "error: toml: invalid character at start of key: \u00C3", DisplayName = "syn-key-unicode-bare")]
    [DataRow("title = \"\"\"a \\   b\"\"\"\n", "error: toml: invalid escaped character U+0020 ' '", DisplayName = "syn-ml-backslash-space-only")]
    [DataRow("title = \"\"\"a \\   \n\n   b\"\"\"\n", "{\"title\"=s\"a b\"}", DisplayName = "syn-ml-backslash-ws")]
    [DataRow("title = \"\"\"\r\na\r\nb\"\"\"\n", "{\"title\"=s\"a\\r\\nb\"}", DisplayName = "syn-ml-crlf")]
    [DataRow("title = '''a''''''\n", "error: toml: ''' not allowed in multiline literal string", DisplayName = "syn-ml-literal-6")]
    [DataRow("title = '''a''''\n", "{\"title\"=s\"a'\"}", DisplayName = "syn-ml-literal-quotes")]
    [DataRow("title = \"\"\"a\"\"\"\"\n", "{\"title\"=s\"a\\\"\"}", DisplayName = "syn-ml-quotes")]
    [DataRow("title = \"\"\"a\"\"\"\"\"\n", "{\"title\"=s\"a\\\"\\\"\"}", DisplayName = "syn-ml-quotes-5")]
    [DataRow("title = \"\"\"a\"\"\"\"\"\"\n", "error: toml: \"\"\" not allowed in multiline basic string", DisplayName = "syn-ml-quotes-6")]
    [DataRow("title = \"a\0b\"\n", "error: toml: invalid UTF-8", DisplayName = "syn-nul")]
    [DataRow("\0 = 1\n", "error: toml: invalid character at start of key: \0", DisplayName = "syn-nul-key")]
    [DataRow("# \t ok\ntitle = \"x\"\n", "{\"title\"=s\"x\"}", DisplayName = "syn-tab-comment")]
    [DataRow("[a\n]\n", "error: toml: expected character ]", DisplayName = "syn-table-newline")]
    [DataRow("[[a]]\n[a]\n", "error: toml: key a should be a table, not a array table", DisplayName = "syn-table-over-array-table")]
    [DataRow("a = 1\n[a]\n", "error: toml: key a should be a table, not a value", DisplayName = "syn-table-over-value")]
    [DataRow("[ a . b ]\nc = 1\n[[ d . e ]]\nf = 2\n", "{\"a\"={\"b\"={\"c\"=i1}},\"d\"={\"e\"=[{\"f\"=i2}]}}", DisplayName = "syn-table-ws")]
    [DataRow("a = 24:00:00\n", "error: toml: hour cannot be greater 23", DisplayName = "syn-time-bad-hour")]
    [DataRow("a = 23:60:00\n", "error: toml: minutes cannot be greater 59", DisplayName = "syn-time-bad-minute")]
    [DataRow("a = 23:59:00.\n", "error: toml: nanoseconds need at least one digit", DisplayName = "syn-time-frac-empty")]
    [DataRow("a = 23:59:00.1234567891234\n", "{\"a\"=T23:59:0.123456789/9}", DisplayName = "syn-time-frac-long")]
    [DataRow("a = 23:59\n", "error: toml: times are expected to have the format HH:MM:SS[.NNNNNN]", DisplayName = "syn-time-no-seconds")]
    [DataRow("a = 23:59:60\n", "{\"a\"=T23:59:60.0/0}", DisplayName = "syn-time-second-60")]
    [DataRow("a = 23:59:61\n", "error: toml: seconds cannot be greater 60", DisplayName = "syn-time-second-61")]
    [DataRow("a = 1 b = 2\n", "error: toml: expected newline but got U+0062 'b'", DisplayName = "syn-two-on-line")]
    [DataRow("a = \"\u4E2D\u6587 \U0001F600\"\nb = '\u00E9'\n", "{\"a\"=s\"\u4E2D\u6587 \U0001F600\",\"b\"=s\"\u00E9\"}", DisplayName = "syn-unicode-values")]
    [DataRow("title = 'abc\n", "error: toml: literal strings cannot have new lines", DisplayName = "syn-unterminated-literal")]
    [DataRow("title = \"\"\"abc\n", "error: toml: multiline basic string not terminated by \"\"\"", DisplayName = "syn-unterminated-ml")]
    [DataRow("title = '''abc\n", "error: toml: multiline literal string not terminated by '''", DisplayName = "syn-unterminated-ml-literal")]
    [DataRow("title = \"abc\n", "error: toml: basic strings cannot have new lines", DisplayName = "syn-unterminated-string")]
    [DataRow("a = \n1\n", "error: toml: incomplete number", DisplayName = "syn-value-newline")]
    [DataRow("title = \"x\" y\n", "error: toml: expected newline but got U+0079 'y'", DisplayName = "syn-value-trailing")]
    [DataRow("title = \"x\" # ok\n", "{\"title\"=s\"x\"}", DisplayName = "syn-value-trailing-comment")]
    [DataRow("  \t\n\n\r\n", "{}", DisplayName = "ws-only")]
    public void ParseMatchesGoToml(string toml, string expected)
    {
        Assert.AreEqual(expected, Parse(Encoding.UTF8.GetBytes(toml)));
    }

    /// <summary>
    /// Verifies that documents that are not valid UTF-8 fail with go-toml's error text.
    /// </summary>
    /// <param name="hex">The document bytes in hexadecimal.</param>
    /// <param name="expected">The Go-captured result.</param>
    [TestMethod]
    [DataRow("2320C3280A7469746C65203D202278220A", "error: toml: invalid character in comment", DisplayName = "syn-invalid-utf8-comment")]
    [DataRow("E282203D20310A", "error: toml: invalid character at start of key: \u00E2", DisplayName = "syn-invalid-utf8-key")]
    [DataRow("7469746C65203D2027EDA080270A", "error: toml: invalid character", DisplayName = "syn-invalid-utf8-literal")]
    [DataRow("7469746C65203D20222222F09F982222220A", "error: toml: invalid UTF-8", DisplayName = "syn-invalid-utf8-multiline")]
    [DataRow("7469746C65203D2022FF220A", "error: toml: invalid UTF-8", DisplayName = "syn-invalid-utf8-string")]
    [DataRow("7469746C65203D2022C0AF220A", "error: toml: invalid UTF-8", DisplayName = "syn-overlong")]
    public void ParseBytesMatchesGoToml(string hex, string expected)
    {
        Assert.AreEqual(expected, Parse(Convert.FromHexString(hex)));
    }

    /// <summary>
    /// Verifies that tables keep their keys in document order.
    /// </summary>
    [TestMethod]
    public void TablesKeepDocumentOrder()
    {
        Assert.IsTrue(GoTomlParser.TryParse("b = 1\na = 2\n[c]\nz = 3\ny = 4\n"u8, out GoTomlTable? document, out string? error), error);

        CollectionAssert.AreEqual(s_rootKeys, document.OrderedKeys.ToArray());
        var table = (GoTomlTable)document["c"];
        CollectionAssert.AreEqual(s_tableKeys, table.OrderedKeys.ToArray());
    }

    /// <summary>
    /// Verifies that dates and times print as go-toml and Go's <c>time.Time</c> print them.
    /// </summary>
    [TestMethod]
    public void DateTimesPrintAsGo()
    {
        Assert.IsTrue(
            GoTomlParser.TryParse("a = [1979-05-27, 07:32:00.120, 1979-05-27T07:32:00.5, 1979-05-27T07:32:00.5-07:00, 2016-12-31T23:59:60Z]\n"u8, out GoTomlTable? document, out string? error),
            error);

        var values = (GoTomlArray)document["a"];
        Assert.AreEqual("1979-05-27", values[0].ToString());
        Assert.AreEqual("07:32:00.120", values[1].ToString());
        Assert.AreEqual("1979-05-27T07:32:00.5", values[2].ToString());
        Assert.AreEqual("1979-05-27 07:32:00.5 -0700 -0700", values[3].ToString());
        Assert.AreEqual("2017-01-01 00:00:00 +0000 UTC", values[4].ToString());
    }

    private static string Parse(byte[] toml)
    {
        return GoTomlParser.TryParse(toml, out GoTomlTable? document, out string? error)
            ? GoTomlTestDump.Value(document)
            : "error: " + error;
    }
}

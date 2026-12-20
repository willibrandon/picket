using Picket.Engine;

namespace Picket.Tests;

/// <summary>
/// Tests <see cref="GoJsonDecoder" /> against values and errors captured from Go 1.24 <c>json.Unmarshal</c> into an
/// <c>interface{}</c>.
/// </summary>
/// <remarks>
/// Inputs write raw bytes as U+F780 to U+F7FF; see <see cref="GoJsonTestFormatter.Bytes" />.
/// </remarks>
[TestClass]
public sealed class GoJsonDecoderTests
{
    /// <summary>
    /// Verifies that decoding gives Go's value, error kind, message, and offset.
    /// </summary>
    /// <param name="input">The document.</param>
    /// <param name="expectedValue">The value as the Go harness printed it.</param>
    /// <param name="expectedKind">The error kind, or empty when Go returned no error.</param>
    /// <param name="expectedError">The Go error message, or empty.</param>
    /// <param name="expectedOffset">The Go error offset.</param>
    [TestMethod]
    [DataRow("null", "null", "", "", 0)]
    [DataRow("true", "true", "", "", 0)]
    [DataRow("false", "false", "", "", 0)]
    [DataRow(" 0 ", "0", "", "", 0)]
    [DataRow("-0", "-0", "", "", 0)]
    [DataRow("1.5e3", "1500", "", "", 0)]
    [DataRow("1E-7", "1e-07", "", "", 0)]
    [DataRow("123456789012345678901234567890", "1.2345678901234568e+29", "", "", 0)]
    [DataRow("1e-400", "0", "", "", 0)]
    [DataRow("4.9e-324", "5e-324", "", "", 0)]
    [DataRow("2.4e-324", "0", "", "", 0)]
    [DataRow("9007199254740993", "9.007199254740992e+15", "", "", 0)]
    [DataRow("0.1", "0.1", "", "", 0)]
    [DataRow("1e21", "1e+21", "", "", 0)]
    [DataRow("\"\"", "\"\"", "", "", 0)]
    [DataRow("\"abc\"", "\"abc\"", "", "", 0)]
    [DataRow("\"\\u00e9\\u2028\\u00E9\"", "\"\\u00e9\\u2028\\u00e9\"", "", "", 0)]
    [DataRow("\"\\ud83d\\ude00\"", "\"\\U0001f600\"", "", "", 0)]
    [DataRow("\"\\ud800\"", "\"\\ufffd\"", "", "", 0)]
    [DataRow("\"\\ud800\\ud800\\udc00\"", "\"\\ufffd\\U00010000\"", "", "", 0)]
    [DataRow("\"\\udc00\\ud800\"", "\"\\ufffd\\ufffd\"", "", "", 0)]
    [DataRow("\"\\ud800x\"", "\"\\ufffdx\"", "", "", 0)]
    [DataRow("\"\\ud800\\u0041\"", "\"\\ufffdA\"", "", "", 0)]
    [DataRow("\"\\/\\b\\f\\n\\r\\t\\\\\\\"\"", "\"/\\b\\f\\n\\r\\t\\\\\\\"\"", "", "", 0)]
    [DataRow("\"\\u0000\"", "\"\\x00\"", "", "", 0)]
    [DataRow("\"\uF7FF\"", "\"\\ufffd\"", "", "", 0)]
    [DataRow("\"a\uF7ED\uF7A0\uF780b\"", "\"a\\ufffd\\ufffd\\ufffdb\"", "", "", 0)]
    [DataRow("\"\uF7C0\uF780\"", "\"\\ufffd\\ufffd\"", "", "", 0)]
    [DataRow("\"\uF7E2\uF780\"", "\"\\ufffd\\ufffd\"", "", "", 0)]
    [DataRow("\"\uD83D\uDE00\"", "\"\\U0001f600\"", "", "", 0)]
    [DataRow("[]", "[]", "", "", 0)]
    [DataRow("{}", "{}", "", "", 0)]
    [DataRow("[1,\"a\",null,[{}],true]", "[1,\"a\",null,[{}],true]", "", "", 0)]
    [DataRow("{\"b\":1,\"a\":2,\"c\":{\"d\":[]}}", "{\"a\":2,\"b\":1,\"c\":{\"d\":[]}}", "", "", 0)]
    [DataRow("{\"a\":1,\"a\":2}", "{\"a\":2}", "", "", 0)]
    [DataRow("{\"\\u0061\":1,\"a\":2}", "{\"a\":2}", "", "", 0)]
    [DataRow("{\"\\ud800\":1,\"\\udc00\":2}", "{\"\\ufffd\":2}", "", "", 0)]
    [DataRow("{\"\uF7FF\":1,\"\uF7FE\":2}", "{\"\\ufffd\":2}", "", "", 0)]
    [DataRow(" \t\r\n[ 1 , 2 ]\n", "[1,2]", "", "", 0)]
    [DataRow("1e400", "null", "UnmarshalType", "json: cannot unmarshal number 1e400 into Go value of type float64", 6)]
    [DataRow("-1e400", "null", "UnmarshalType", "json: cannot unmarshal number -1e400 into Go value of type float64", 7)]
    [DataRow("[1,1e999,{\"x\":1e400,\"y\":2}]", "[1,null,{\"x\":null,\"y\":2}]", "UnmarshalType", "json: cannot unmarshal number 1e999 into Go value of type float64", 9)]
    [DataRow("{\"a\":1e999,\"a\":2}", "{\"a\":2}", "UnmarshalType", "json: cannot unmarshal number 1e999 into Go value of type float64", 11)]
    [DataRow("", "null", "Syntax", "unexpected end of JSON input", 0)]
    [DataRow(" ", "null", "Syntax", "unexpected end of JSON input", 1)]
    [DataRow("nul", "null", "Syntax", "invalid character ' ' in literal null (expecting 'l')", 3)]
    [DataRow("nulx", "null", "Syntax", "invalid character 'x' in literal null (expecting 'l')", 4)]
    [DataRow("tru", "null", "Syntax", "invalid character ' ' in literal true (expecting 'e')", 3)]
    [DataRow("trUe", "null", "Syntax", "invalid character 'U' in literal true (expecting 'u')", 3)]
    [DataRow("fals", "null", "Syntax", "invalid character ' ' in literal false (expecting 'e')", 4)]
    [DataRow("t", "null", "Syntax", "invalid character ' ' in literal true (expecting 'r')", 1)]
    [DataRow("n", "null", "Syntax", "invalid character ' ' in literal null (expecting 'u')", 1)]
    [DataRow("-", "null", "Syntax", "invalid character ' ' in numeric literal", 1)]
    [DataRow("-a", "null", "Syntax", "invalid character 'a' in numeric literal", 2)]
    [DataRow("01", "null", "Syntax", "invalid character '1' after top-level value", 2)]
    [DataRow("1.", "null", "Syntax", "invalid character ' ' after decimal point in numeric literal", 2)]
    [DataRow("1.e5", "null", "Syntax", "invalid character 'e' after decimal point in numeric literal", 3)]
    [DataRow(".5", "null", "Syntax", "invalid character '.' looking for beginning of value", 1)]
    [DataRow("1e", "null", "Syntax", "invalid character ' ' in exponent of numeric literal", 2)]
    [DataRow("1e+", "null", "Syntax", "invalid character ' ' in exponent of numeric literal", 3)]
    [DataRow("1ea", "null", "Syntax", "invalid character 'a' in exponent of numeric literal", 3)]
    [DataRow("+1", "null", "Syntax", "invalid character '+' looking for beginning of value", 1)]
    [DataRow("0x10", "null", "Syntax", "invalid character 'x' after top-level value", 2)]
    [DataRow("NaN", "null", "Syntax", "invalid character 'N' looking for beginning of value", 1)]
    [DataRow("1 2", "null", "Syntax", "invalid character '2' after top-level value", 3)]
    [DataRow("[1,]", "null", "Syntax", "invalid character ']' looking for beginning of value", 4)]
    [DataRow("[,1]", "null", "Syntax", "invalid character ',' looking for beginning of value", 2)]
    [DataRow("[1 2]", "null", "Syntax", "invalid character '2' after array element", 4)]
    [DataRow("[1:2]", "null", "Syntax", "invalid character ':' after array element", 3)]
    [DataRow("[", "null", "Syntax", "unexpected end of JSON input", 1)]
    [DataRow("{\"a\"}", "null", "Syntax", "invalid character '}' after object key", 5)]
    [DataRow("{\"a\" 1}", "null", "Syntax", "invalid character '1' after object key", 6)]
    [DataRow("{\"a\":1 \"b\":2}", "null", "Syntax", "invalid character '\"' after object key:value pair", 8)]
    [DataRow("{1:2}", "null", "Syntax", "invalid character '1' looking for beginning of object key string", 2)]
    [DataRow("{\"a\":1,}", "null", "Syntax", "invalid character '}' looking for beginning of object key string", 8)]
    [DataRow("{\"a\":1]", "null", "Syntax", "invalid character ']' after object key:value pair", 7)]
    [DataRow("\"abc", "null", "Syntax", "unexpected end of JSON input", 4)]
    [DataRow("\"\\x\"", "null", "Syntax", "invalid character 'x' in string escape code", 3)]
    [DataRow("\"\\'\"", "null", "Syntax", "invalid character '\\'' in string escape code", 3)]
    [DataRow("\"\\u12g4\"", "null", "Syntax", "invalid character 'g' in \\u hexadecimal character escape", 6)]
    [DataRow("\"\u0000\"", "null", "Syntax", "invalid character '\\x00' in string literal", 2)]
    [DataRow("\"\t\"", "null", "Syntax", "invalid character '\\t' in string literal", 2)]
    [DataRow("\uFEFF{}", "null", "Syntax", "invalid character '\u00EF' looking for beginning of value", 1)]
    [DataRow("\uF780", "null", "Syntax", "invalid character '\\u0080' looking for beginning of value", 1)]
    [DataRow("\uF7A0", "null", "Syntax", "invalid character '\\u00a0' looking for beginning of value", 1)]
    [DataRow("\uF7FF", "null", "Syntax", "invalid character '\u00FF' looking for beginning of value", 1)]
    [DataRow("'a'", "null", "Syntax", "invalid character '\\'' looking for beginning of value", 1)]
    [DataRow("\"a\"x", "null", "Syntax", "invalid character 'x' after top-level value", 4)]
    [DataRow("{}}", "null", "Syntax", "invalid character '}' after top-level value", 3)]
    [DataRow("/", "null", "Syntax", "invalid character '/' looking for beginning of value", 1)]
    [DataRow("[1e999,", "null", "Syntax", "unexpected end of JSON input", 7)]
    [DataRow("{\"a\":1e999", "null", "Syntax", "unexpected end of JSON input", 10)]
    public void UnmarshalMatchesGo(string input, string expectedValue, string expectedKind, string expectedError, int expectedOffset)
    {
        byte[] data = GoJsonTestFormatter.Bytes(input);

        bool decoded = GoJsonDecoder.TryUnmarshal(data, out GoJsonNode value, out GoJsonError? error);

        Assert.AreEqual(expectedKind.Length == 0, decoded);
        Assert.AreEqual(expectedValue, GoJsonTestFormatter.FormatNode(value));
        Assert.AreEqual(expectedKind, error?.Kind.ToString() ?? string.Empty);
        Assert.AreEqual(expectedError, error?.Message ?? string.Empty);
        Assert.AreEqual(expectedOffset, error?.Offset ?? 0);
        Assert.AreEqual(expectedKind != nameof(GoJsonErrorKind.Syntax), GoJsonDecoder.Valid(data));
    }

    /// <summary>
    /// Verifies Go's nesting limit of 10000 and the offsets of its depth and end-of-input errors.
    /// </summary>
    /// <param name="open">The text that opens one level.</param>
    /// <param name="value">The innermost value.</param>
    /// <param name="close">The text that closes one level.</param>
    /// <param name="depth">The number of levels.</param>
    /// <param name="closed">Whether the levels are closed.</param>
    /// <param name="expectedError">The Go error message, or empty.</param>
    /// <param name="expectedOffset">The Go error offset.</param>
    [TestMethod]
    [DataRow("[", "", "]", 10000, true, "", 0)]
    [DataRow("[", "", "]", 10001, true, "invalid character '[' exceeded max depth", 10001)]
    [DataRow("{\"a\":", "1", "}", 10001, true, "invalid character '{' exceeded max depth", 50001)]
    [DataRow("[", "", "]", 10000, false, "unexpected end of JSON input", 10000)]
    public void NestingMatchesGo(string open, string value, string close, int depth, bool closed, string expectedError, int expectedOffset)
    {
        string text = string.Concat(Enumerable.Repeat(open, depth)) + value + (closed ? string.Concat(Enumerable.Repeat(close, depth)) : string.Empty);

        bool decoded = GoJsonDecoder.TryUnmarshal(GoJsonTestFormatter.Bytes(text), out GoJsonNode result, out GoJsonError? error);

        Assert.AreEqual(expectedError.Length == 0, decoded);
        Assert.AreEqual(expectedError, error?.Message ?? string.Empty);
        Assert.AreEqual(expectedOffset, error?.Offset ?? 0);
        int levels = 0;
        while (result.Kind == GoJsonKind.Array && result.Elements!.Count == 1)
        {
            result = result.Elements[0];
            levels++;
        }

        Assert.AreEqual(decoded ? depth - 1 : 0, levels);
    }

    /// <summary>
    /// Verifies that numbers with more digits than Go's 800-digit slow path keeps decode to Go's value.
    /// </summary>
    /// <param name="prefix">The text before the repeated digits.</param>
    /// <param name="digit">The repeated digit.</param>
    /// <param name="count">The number of repeated digits.</param>
    /// <param name="suffix">The text after the repeated digits.</param>
    /// <param name="expectedBits">The bits of the Go <c>float64</c>.</param>
    /// <param name="expectedRangeError">Whether Go reports a range error.</param>
    [TestMethod]
    [DataRow("", '9', 801, "e-800", 0x3FF0000000000000UL, false)]
    [DataRow("", '9', 800, "e-800", 0x3FF0000000000000UL, false)]
    [DataRow("", '9', 801, "5e-801", 0x3FB999999999999AUL, false)]
    [DataRow("-1", '0', 800, "e-798", 0xC024000000000000UL, false)]
    [DataRow("1", '0', 1199, "e-1199", 0x0000000000000000UL, false)]
    [DataRow("1", '0', 1199, "1e-1199", 0x0000000000000000UL, false)]
    [DataRow("-1", '0', 1199, "e-1199", 0x8000000000000000UL, false)]
    [DataRow("1", '0', 900, "", 0x7FF0000000000000UL, true)]
    [DataRow("0.", '0', 700, "1e700", 0x3FB999999999999AUL, false)]
    [DataRow("1", '0', 30, "1e-30", 0x4024000000000000UL, false)]
    [DataRow("9007199254740993", '0', 20, "e-20", 0x4340000000000000UL, false)]
    [DataRow("1.", '0', 820, "1", 0x3FF0000000000000UL, false)]
    [DataRow("", '1', 801, "e-790", 0x4204B230CE38E38EUL, false)]
    [DataRow("2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125", '0', 0, "e-324", 0x0000000000000000UL, false)]
    [DataRow("2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125", '0', 200, "1e-324", 0x0000000000000001UL, false)]
    public void LongNumbersMatchGo(string prefix, char digit, int count, string suffix, ulong expectedBits, bool expectedRangeError)
    {
        string number = prefix + new string(digit, count) + suffix;

        bool decoded = GoJsonDecoder.TryUnmarshal(GoJsonTestFormatter.Bytes(number), out GoJsonNode value, out GoJsonError? error);

        Assert.AreEqual(!expectedRangeError, decoded);
        if (expectedRangeError)
        {
            Assert.AreEqual(GoJsonErrorKind.UnmarshalType, error!.Kind);
            Assert.AreEqual(GoJsonKind.Null, value.Kind);
        }
        else
        {
            Assert.AreEqual(expectedBits, BitConverter.DoubleToUInt64Bits(value.FloatValue));
        }
    }

    /// <summary>
    /// Verifies that unquoting replaces invalid UTF-8 and unpaired surrogates as Go does.
    /// </summary>
    /// <param name="literal">The string literal, including quotes.</param>
    /// <param name="expected">The unquoted bytes as test text.</param>
    [TestMethod]
    [DataRow("\"\\ud800\\ud800\\udc00\"", "\uFFFD\uD800\uDC00")]
    [DataRow("\"\\udc00\"", "\uFFFD")]
    [DataRow("\"a\uF7FFb\"", "a\uFFFDb")]
    [DataRow("\"\\u00e9\\/\"", "\u00E9/")]
    [DataRow("\"plain\"", "plain")]
    public void UnquoteMatchesGo(string literal, string expected)
    {
        Assert.AreEqual(expected, GoJsonTestFormatter.Text(GoJsonDecoder.Unquote(GoJsonTestFormatter.Bytes(literal))));
    }
}

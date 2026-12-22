using Picket.Engine;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests <see cref="GoJsonEncoder" /> against output captured from Go 1.24 <c>json.Marshal</c>,
/// <c>json.MarshalIndent</c>, and <c>json.Encoder</c>.
/// </summary>
/// <remarks>
/// Inputs write raw bytes as U+F780 to U+F7FF; see <see cref="GoJsonTestFormatter.Bytes" />.
/// </remarks>
[TestClass]
public sealed class GoJsonEncoderTests
{
    private const string RawJsonType = "main.rawJSON";

    private static readonly byte[] s_twoSpaces = Encoding.ASCII.GetBytes("  ");

    /// <summary>
    /// Verifies that a decoded document encodes as Go encodes the same <c>interface{}</c> value.
    /// </summary>
    /// <param name="input">The document to decode.</param>
    /// <param name="expectedMarshal">The <c>json.Marshal</c> output.</param>
    /// <param name="expectedIndent">The <c>json.MarshalIndent(v, "", "  ")</c> output.</param>
    /// <param name="expectedEncode">The <c>json.Encoder</c> output with <c>SetEscapeHTML(false)</c>.</param>
    [TestMethod]
    [DataRow("null", "null", "null", "null\n")]
    [DataRow("true", "true", "true", "true\n")]
    [DataRow("[]", "[]", "[]", "[]\n")]
    [DataRow("{}", "{}", "{}", "{}\n")]
    [DataRow("[[],{}]", "[[],{}]", "[\n  [],\n  {}\n]", "[[],{}]\n")]
    [DataRow("\"<a href=\\\"x\\\">&amp;</a>\"", "\"\\u003ca href=\\\"x\\\"\\u003e\\u0026amp;\\u003c/a\\u003e\"", "\"\\u003ca href=\\\"x\\\"\\u003e\\u0026amp;\\u003c/a\\u003e\"", "\"<a href=\\\"x\\\">&amp;</a>\"\n")]
    [DataRow("\"\\u2028\\u2029\"", "\"\\u2028\\u2029\"", "\"\\u2028\\u2029\"", "\"\\u2028\\u2029\"\n")]
    [DataRow("\"\\u0000\\u001f\\u007f\"", "\"\\u0000\\u001f\u007F\"", "\"\\u0000\\u001f\u007F\"", "\"\\u0000\\u001f\u007F\"\n")]
    [DataRow("\"\\b\\f\\n\\r\\t\\\"\\\\\\/\"", "\"\\b\\f\\n\\r\\t\\\"\\\\/\"", "\"\\b\\f\\n\\r\\t\\\"\\\\/\"", "\"\\b\\f\\n\\r\\t\\\"\\\\/\"\n")]
    [DataRow("\"\uF7FF\"", "\"\uFFFD\"", "\"\uFFFD\"", "\"\uFFFD\"\n")]
    [DataRow("\"\\ud800\"", "\"\uFFFD\"", "\"\uFFFD\"", "\"\uFFFD\"\n")]
    [DataRow("\"\\u00e9\\ud83d\\ude00\"", "\"\u00E9\uD83D\uDE00\"", "\"\u00E9\uD83D\uDE00\"", "\"\u00E9\uD83D\uDE00\"\n")]
    [DataRow("{\"b\":[1,2],\"a\":{\"<\":\">\"}}", "{\"a\":{\"\\u003c\":\"\\u003e\"},\"b\":[1,2]}", "{\n  \"a\": {\n    \"\\u003c\": \"\\u003e\"\n  },\n  \"b\": [\n    1,\n    2\n  ]\n}", "{\"a\":{\"<\":\">\"},\"b\":[1,2]}\n")]
    [DataRow("[1,-0,0.000001,1e-7,1e21,1e20,123456789]", "[1,-0,0.000001,1e-7,1e+21,100000000000000000000,123456789]", "[\n  1,\n  -0,\n  0.000001,\n  1e-7,\n  1e+21,\n  100000000000000000000,\n  123456789\n]", "[1,-0,0.000001,1e-7,1e+21,100000000000000000000,123456789]\n")]
    [DataRow("{\"z\":null,\"y\":[{\"x\":[]}]}", "{\"y\":[{\"x\":[]}],\"z\":null}", "{\n  \"y\": [\n    {\n      \"x\": []\n    }\n  ],\n  \"z\": null\n}", "{\"y\":[{\"x\":[]}],\"z\":null}\n")]
    [DataRow("[1.5,2.5e-8,3e+30,-4.0]", "[1.5,2.5e-8,3e+30,-4]", "[\n  1.5,\n  2.5e-8,\n  3e+30,\n  -4\n]", "[1.5,2.5e-8,3e+30,-4]\n")]
    public void DecodedValuesEncodeAsGo(string input, string expectedMarshal, string expectedIndent, string expectedEncode)
    {
        Assert.IsTrue(GoJsonDecoder.TryUnmarshal(GoJsonTestFormatter.Bytes(input), out GoJsonNode value, out _));

        Assert.AreEqual(expectedMarshal, Marshal(value));
        Assert.AreEqual(expectedIndent, MarshalIndent(value, string.Empty, "  "));
        Assert.AreEqual(expectedEncode, Encode(value, escapeHtml: false, string.Empty, string.Empty));
    }

    /// <summary>
    /// Verifies <c>float64</c> formatting, including the switch to exponent form below 1e-6 and from 1e21.
    /// </summary>
    /// <param name="bits">The value's bits.</param>
    /// <param name="expected">The Go output.</param>
    [TestMethod]
    [DataRow(0x0000000000000000UL, "0")]
    [DataRow(0x8000000000000000UL, "-0")]
    [DataRow(0x3FF0000000000000UL, "1")]
    [DataRow(0xBFF0000000000000UL, "-1")]
    [DataRow(0x3FB999999999999AUL, "0.1")]
    [DataRow(0x3FF8000000000000UL, "1.5")]
    [DataRow(0x4059000000000000UL, "100")]
    [DataRow(0x412E848000000000UL, "1000000")]
    [DataRow(0x4415AF1D78B58C40UL, "100000000000000000000")]
    [DataRow(0x444B1AE4D6E2EF50UL, "1e+21")]
    [DataRow(0x4480F0CF064DD592UL, "1e+22")]
    [DataRow(0x3EB0C6F7A0B5ED8DUL, "0.000001")]
    [DataRow(0x3E7AD7F29ABCAF48UL, "1e-7")]
    [DataRow(0x3DDB7CDFD9D7BDBBUL, "1e-10")]
    [DataRow(0x3E8091B5AEFFDB8EUL, "1.2345e-7")]
    [DataRow(0x419D6F3454000000UL, "123456789")]
    [DataRow(0x0000000000000001UL, "5e-324")]
    [DataRow(0x7FEFFFFFFFFFFFFFUL, "1.7976931348623157e+308")]
    [DataRow(0x0010000000000000UL, "2.2250738585072014e-308")]
    [DataRow(0x54B249AD2594C37DUL, "1e+100")]
    [DataRow(0x400921FB54442D18UL, "3.141592653589793")]
    [DataRow(0x400CAE00D1CFDEB5UL, "3.5849625007211565")]
    [DataRow(0x444B1AE4D6E2EF4FUL, "999999999999999900000")]
    [DataRow(0x3EB0C6F7A0B5ED8CUL, "9.999999999999997e-7")]
    [DataRow(0x43E56A95319D63E1UL, "12345678901234567000")]
    public void Float64EncodesAsGo(ulong bits, string expected)
    {
        Assert.AreEqual(expected, Marshal(GoJsonNode.FromFloat64(BitConverter.UInt64BitsToDouble(bits))));
    }

    /// <summary>
    /// Verifies <c>float32</c> formatting, which picks exponent form by <c>float32</c> comparisons.
    /// </summary>
    /// <param name="bits">The value's bits.</param>
    /// <param name="expected">The Go output.</param>
    [TestMethod]
    [DataRow(0x00000000U, "0")]
    [DataRow(0x80000000U, "-0")]
    [DataRow(0x3F800000U, "1")]
    [DataRow(0x3DCCCCCDU, "0.1")]
    [DataRow(0x40657007U, "3.5849626")]
    [DataRow(0x4B800000U, "16777216")]
    [DataRow(0x49742400U, "1000000")]
    [DataRow(0x60AD78ECU, "100000000000000000000")]
    [DataRow(0x6258D727U, "1e+21")]
    [DataRow(0x358637BDU, "0.000001")]
    [DataRow(0x33D6BF95U, "1e-7")]
    [DataRow(0x7F7FFFFFU, "3.4028235e+38")]
    [DataRow(0x00000001U, "1e-45")]
    [DataRow(0x6258D726U, "999999950000000000000")]
    [DataRow(0x358637BCU, "9.999999e-7")]
    [DataRow(0x358637BEU, "0.0000010000001")]
    public void Float32EncodesAsGo(uint bits, string expected)
    {
        Assert.AreEqual(expected, Marshal(GoJsonNode.FromFloat32(BitConverter.UInt32BitsToSingle(bits))));
    }

    /// <summary>
    /// Verifies string escaping with and without HTML escaping.
    /// </summary>
    /// <param name="value">The string bytes as test text.</param>
    /// <param name="expectedEscaped">The <c>json.Marshal</c> output.</param>
    /// <param name="expectedUnescaped">The <c>json.Encoder</c> output with <c>SetEscapeHTML(false)</c>, without its newline.</param>
    [TestMethod]
    [DataRow("", "\"\"", "\"\"")]
    [DataRow("plain", "\"plain\"", "\"plain\"")]
    [DataRow("<script>&</script>", "\"\\u003cscript\\u003e\\u0026\\u003c/script\\u003e\"", "\"<script>&</script>\"")]
    [DataRow("\u2028|\u2029|\u202A", "\"\\u2028|\\u2029|\u202A\"", "\"\\u2028|\\u2029|\u202A\"")]
    [DataRow("\u0000\u0001\u0008\t\n\u000B\u000C\r\u001F\u007F", "\"\\u0000\\u0001\\b\\t\\n\\u000b\\f\\r\\u001f\u007F\"", "\"\\u0000\\u0001\\b\\t\\n\\u000b\\f\\r\\u001f\u007F\"")]
    [DataRow("\"\\/'", "\"\\\"\\\\/'\"", "\"\\\"\\\\/'\"")]
    [DataRow("\uF7FF\uF7FE", "\"\\ufffd\\ufffd\"", "\"\\ufffd\\ufffd\"")]
    [DataRow("a\uF7ED\uF7A0\uF780b", "\"a\\ufffd\\ufffd\\ufffdb\"", "\"a\\ufffd\\ufffd\\ufffdb\"")]
    [DataRow("\uF7C3", "\"\\ufffd\"", "\"\\ufffd\"")]
    [DataRow("\uF7E2\uF780", "\"\\ufffd\\ufffd\"", "\"\\ufffd\\ufffd\"")]
    [DataRow("\u2028", "\"\\u2028\"", "\"\\u2028\"")]
    [DataRow("\u00E9\uD83D\uDE00", "\"\u00E9\uD83D\uDE00\"", "\"\u00E9\uD83D\uDE00\"")]
    [DataRow("\uFFFD", "\"\uFFFD\"", "\"\uFFFD\"")]
    [DataRow("tab\there", "\"tab\\there\"", "\"tab\\there\"")]
    public void StringsEncodeAsGo(string value, string expectedEscaped, string expectedUnescaped)
    {
        GoJsonNode node = GoJsonNode.FromString(GoJsonTestFormatter.Bytes(value));

        Assert.AreEqual(expectedEscaped, Marshal(node));
        Assert.AreEqual(expectedUnescaped + "\n", Encode(node, escapeHtml: false, string.Empty, string.Empty));
        var builder = new GoByteBuilder();
        GoJsonEncoder.AppendString(builder, GoJsonTestFormatter.Bytes(value), escapeHtml: true);
        Assert.AreEqual(expectedEscaped, GoJsonTestFormatter.Text(builder.AsSpan()));
    }

    /// <summary>
    /// Verifies integers at their limits, base64 byte slices, and nil slices and maps.
    /// </summary>
    [TestMethod]
    public void ScalarsBytesAndNilsEncodeAsGo()
    {
        GoJsonNode integers = GoJsonNode.FromArray([GoJsonNode.FromInt64(long.MinValue), GoJsonNode.FromInt64(long.MaxValue), GoJsonNode.FromUInt64(ulong.MaxValue)]);
        GoJsonNode bytes = GoJsonNode.FromArray([GoJsonNode.FromBytes(null), GoJsonNode.FromBytes([]), GoJsonNode.FromBytes(Encoding.ASCII.GetBytes("hi?>")), GoJsonNode.FromBytes([0xFF, 0x00, 0x01])]);
        GoJsonNode nils = GoJsonNode.FromArray([GoJsonNode.FromArray(null), GoJsonNode.FromObject(null)]);

        Assert.AreEqual("[-9223372036854775808,9223372036854775807,18446744073709551615]", Marshal(integers));
        Assert.AreEqual("[null,\"\",\"aGk/Pg==\",\"/wAB\"]", Marshal(bytes));
        Assert.AreEqual("[null,null]", Marshal(nils));
        Assert.AreEqual("null", Marshal(GoJsonNode.FromArray(null)));
    }

    /// <summary>
    /// Verifies that objects keep the caller's member order.
    /// </summary>
    [TestMethod]
    public void ObjectsKeepMemberOrder()
    {
        GoJsonNode value = GoJsonNode.FromObject([new GoJsonMember(Encoding.ASCII.GetBytes("b"), GoJsonNode.True), new GoJsonMember(Encoding.ASCII.GetBytes("<a>"), GoJsonNode.Null)]);

        Assert.AreEqual("{\"b\":true,\"\\u003ca\\u003e\":null}", Marshal(value));
        Assert.AreEqual("{\"b\":true,\"<a>\":null}\n", Encode(value, escapeHtml: false, string.Empty, string.Empty));
    }

    /// <summary>
    /// Verifies that <c>MarshalJSON</c> output is validated and compacted, and that its escaping follows the encoder.
    /// </summary>
    [TestMethod]
    public void MarshalerOutputIsCompactedAsGo()
    {
        GoJsonNode value = GoJsonNode.FromMarshalJson(RawJsonType, GoJsonTestFormatter.Bytes(" { \"a\" : [ 1 , \"<\u2028>\" ] } "));

        Assert.AreEqual("{\"a\":[1,\"\\u003c\\u2028\\u003e\"]}", Marshal(value));
        Assert.AreEqual("{\"a\":[1,\"<\u2028>\"]}\n", Encode(value, escapeHtml: false, string.Empty, string.Empty));
    }

    /// <summary>
    /// Verifies Go's errors for invalid <c>MarshalJSON</c> output, marshaler errors, unsupported types, and
    /// unsupported float values, and that the first error wins.
    /// </summary>
    [TestMethod]
    public void ErrorsMatchGo()
    {
        AssertMarshalError(GoJsonNode.FromMarshalJson(RawJsonType, GoJsonTestFormatter.Bytes("[1,]")), GoJsonErrorKind.Marshaler, "json: error calling MarshalJSON for type main.rawJSON: invalid character ']' looking for beginning of value");
        AssertMarshalError(GoJsonNode.FromMarshalJson(RawJsonType, []), GoJsonErrorKind.Marshaler, "json: error calling MarshalJSON for type main.rawJSON: unexpected end of JSON input");
        AssertMarshalError(GoJsonNode.FromMarshalJson(RawJsonType, GoJsonTestFormatter.Bytes("1 2")), GoJsonErrorKind.Marshaler, "json: error calling MarshalJSON for type main.rawJSON: invalid character '2' after top-level value");
        AssertMarshalError(GoJsonNode.FromMarshalJsonError(RawJsonType, "boom"), GoJsonErrorKind.Marshaler, "json: error calling MarshalJSON for type main.rawJSON: boom");
        AssertMarshalError(GoJsonNode.FromArray([GoJsonNode.FromFloat64(1), GoJsonNode.FromUnsupportedType("chan int")]), GoJsonErrorKind.UnsupportedType, "json: unsupported type: chan int");
        AssertMarshalError(GoJsonNode.FromArray([GoJsonNode.FromFloat64(1), GoJsonNode.FromFloat64(double.NaN)]), GoJsonErrorKind.UnsupportedValue, "json: unsupported value: NaN");
        AssertMarshalError(GoJsonNode.FromFloat32(float.NegativeInfinity), GoJsonErrorKind.UnsupportedValue, "json: unsupported value: -Inf");
        AssertMarshalError(GoJsonNode.FromArray([GoJsonNode.FromFloat64(double.PositiveInfinity), GoJsonNode.FromUnsupportedType("chan int")]), GoJsonErrorKind.UnsupportedValue, "json: unsupported value: +Inf");
    }

    /// <summary>
    /// Verifies indented layout, including empty containers, prefixes, an empty indent, and the encoder's newline.
    /// </summary>
    [TestMethod]
    public void IndentMatchesGo()
    {
        Assert.IsTrue(GoJsonDecoder.TryUnmarshal(GoJsonTestFormatter.Bytes("{\"a\":[1,{}],\"b\":[]}"), out GoJsonNode value, out _));

        Assert.AreEqual("{\n  \"a\": [\n    1,\n    {}\n  ],\n  \"b\": []\n}", MarshalIndent(value, string.Empty, "  "));
        Assert.AreEqual("{\n>\t\"a\": [\n>\t\t1,\n>\t\t{}\n>\t],\n>\t\"b\": []\n>}", MarshalIndent(value, ">", "\t"));
        Assert.AreEqual("{\n\"a\": [\n1,\n{}\n],\n\"b\": []\n}", MarshalIndent(value, string.Empty, string.Empty));
        Assert.AreEqual("{\n#-\"a\": [\n#--1,\n#--{}\n#-],\n#-\"b\": []\n#}\n", Encode(value, escapeHtml: true, "#", "-"));
    }

    /// <summary>
    /// Verifies that compact output has no depth limit while indenting stops past 10000 levels, as in Go.
    /// </summary>
    [TestMethod]
    public void DeepValuesMatchGo()
    {
        GoJsonNode value = GoJsonNode.Null;
        for (int depth = 0; depth < 10001; depth++)
        {
            value = GoJsonNode.FromArray([value]);
        }

        Assert.IsTrue(GoJsonEncoder.TryMarshal(value, out byte[] json, out GoJsonError? error));
        Assert.IsNull(error);
        Assert.HasCount(20006, json);
        Assert.IsFalse(GoJsonEncoder.TryMarshalIndent(value, [], s_twoSpaces, out byte[] indented, out error));
        Assert.IsEmpty(indented);
        Assert.AreEqual("invalid character '[' exceeded max depth", error!.Message);
    }

    private static string Marshal(GoJsonNode value)
    {
        Assert.IsTrue(GoJsonEncoder.TryMarshal(value, out byte[] json, out GoJsonError? error), error?.Message);
        return GoJsonTestFormatter.Text(json);
    }

    private static string MarshalIndent(GoJsonNode value, string prefix, string indent)
    {
        Assert.IsTrue(GoJsonEncoder.TryMarshalIndent(value, GoJsonTestFormatter.Bytes(prefix), GoJsonTestFormatter.Bytes(indent), out byte[] json, out GoJsonError? error), error?.Message);
        return GoJsonTestFormatter.Text(json);
    }

    private static string Encode(GoJsonNode value, bool escapeHtml, string prefix, string indent)
    {
        Assert.IsTrue(GoJsonEncoder.TryEncode(value, escapeHtml, GoJsonTestFormatter.Bytes(prefix), GoJsonTestFormatter.Bytes(indent), out byte[] json, out GoJsonError? error), error?.Message);
        return GoJsonTestFormatter.Text(json);
    }

    private static void AssertMarshalError(GoJsonNode value, GoJsonErrorKind expectedKind, string expectedMessage)
    {
        Assert.IsFalse(GoJsonEncoder.TryMarshal(value, out byte[] json, out GoJsonError? error));
        Assert.IsEmpty(json);
        Assert.AreEqual(expectedKind, error!.Kind);
        Assert.AreEqual(expectedMessage, error.Message);
        Assert.IsFalse(GoJsonEncoder.TryEncode(value, escapeHtml: false, [], [], out json, out error));
        Assert.IsEmpty(json);
        Assert.AreEqual(expectedMessage, error!.Message);
    }
}

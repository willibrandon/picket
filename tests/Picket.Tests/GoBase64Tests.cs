using Picket.Engine;
using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoBase64" /> with expectations captured from Go 1.24.11's <c>encoding/base64</c>.
/// </summary>
/// <remarks>
/// Strings write each byte that is not valid UTF-8 as <c>\uDC80</c> through <c>\uDCFF</c>, as
/// <see cref="GitleaksText" /> does.
/// </remarks>
[TestClass]
public sealed class GoBase64Tests
{
    private static readonly (string Input, string Expected)[] s_encodeCases =
    [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
        ("\u0000", "AA=="),
        ("\uDCFF\uDCFE\uDCFD", "//79"),
        ("Hello, world!", "SGVsbG8sIHdvcmxkIQ=="),
        ("\u00FC", "w7w="),
        ("a\u000Ab", "YQpi"),
        ("\u0000\u0000\u0000\u0000", "AAAAAA=="),
    ];

    private static readonly (string Input, string Data, string? Error)[] s_decodeCases =
    [
        ("", "", null),
        ("QUJDREVGR0g=", "ABCDEFGH", null),
        ("QUJDREVGR0", "ABCDEF", "illegal base64 data at input byte 8"),
        ("QUJDREVGR", "ABCDEF", "illegal base64 data at input byte 8"),
        ("QUJDREVG\u000D\u000A\u000D\u000AR0g=", "ABCDEFGH", null),
        ("QU=D", "", "illegal base64 data at input byte 2"),
        ("Q=JD", "", "illegal base64 data at input byte 1"),
        ("=QUJ", "", "illegal base64 data at input byte 0"),
        ("QUJD=", "ABC", "illegal base64 data at input byte 4"),
        ("QUJD==", "ABC", "illegal base64 data at input byte 4"),
        ("QUJDRA\u000A=\u000A=", "ABCD", null),
        ("QUJDRA=\u000A=\u000Ax", "ABCD", "illegal base64 data at input byte 10"),
        ("QQ==\u000D\u000A\u000D\u000A", "A", null),
        ("\uDCFFQUJD", "", "illegal base64 data at input byte 0"),
        ("QUJD\u0000", "ABC", "illegal base64 data at input byte 4"),
        ("Q", "", "illegal base64 data at input byte 0"),
        ("QQ", "", "illegal base64 data at input byte 0"),
        ("QQ=", "", "illegal base64 data at input byte 3"),
        ("QQ==", "A", null),
        ("QQ===", "A", "illegal base64 data at input byte 4"),
        ("QQ==Q", "A", "illegal base64 data at input byte 4"),
        ("QUI=", "AB", null),
        ("QUJD", "ABC", null),
        ("QUJD\u000A", "ABC", null),
        ("\u000AQUJD", "ABC", null),
        ("QU\u000AJD", "ABC", null),
        ("QU\u000DJD", "ABC", null),
        ("QQ=\u000A=", "A", null),
        ("QQ\u000A==", "A", null),
        ("QQ==\u000A", "A", null),
        ("QQ==\u000AQ", "A", "illegal base64 data at input byte 5"),
        ("Q===", "", "illegal base64 data at input byte 1"),
        ("====", "", "illegal base64 data at input byte 0"),
        ("=", "", "illegal base64 data at input byte 0"),
        ("QUJD!", "ABC", "illegal base64 data at input byte 4"),
        ("QUJ!", "", "illegal base64 data at input byte 3"),
        ("!QUJD", "", "illegal base64 data at input byte 0"),
        ("QUJDRA==", "ABCD", null),
        ("QUJDRA=", "ABC", "illegal base64 data at input byte 7"),
        ("QUJDRA", "ABC", "illegal base64 data at input byte 4"),
        ("QUJDRA===", "ABCD", "illegal base64 data at input byte 8"),
        ("QUJDREVG", "ABCDEF", null),
        ("QUJDREVGRw==", "ABCDEFG", null),
        ("QUJDREVGRw", "ABCDEF", "illegal base64 data at input byte 8"),
        ("QUJDREVG\u000A\u000A\u000A", "ABCDEF", null),
        ("QUJDREVGR\u000Aw==", "ABCDEFG", null),
        ("QUJ D", "", "illegal base64 data at input byte 3"),
        ("QUJD QUJD", "ABC", "illegal base64 data at input byte 4"),
        ("SGVsbG8sIHdvcmxkIQ==", "Hello, world!", null),
        ("SGVsbG8sIHdvcmxkIQ", "Hello, world", "illegal base64 data at input byte 16"),
        ("SGVsbG8sIHdvcmxkIQ=", "Hello, world", "illegal base64 data at input byte 19"),
        ("SGVsbG8sIHdvcmxkIQ===", "Hello, world!", "illegal base64 data at input byte 20"),
        ("SGVsbG8-", "Hel", "illegal base64 data at input byte 7"),
        ("SGVsbG8_", "Hel", "illegal base64 data at input byte 7"),
        ("SGVs\u000D\u000AbG8=", "Hello", null),
        ("QQ=A", "", "illegal base64 data at input byte 2"),
        ("QUI=QUI=", "AB", "illegal base64 data at input byte 4"),
        ("\u000A\u000A", "", null),
        ("\u000D", "", null),
        ("QUJD\u000A=", "ABC", "illegal base64 data at input byte 5"),
        ("Zm9v\uDCFF", "foo", "illegal base64 data at input byte 4"),
        ("Zm9vYmFy", "foobar", null),
        ("Zm9vYg==", "foob", null),
        ("Zm9vYmE=", "fooba", null),
        ("Zm9vYmE", "foo", "illegal base64 data at input byte 4"),
        ("Zm9vYg", "foo", "illegal base64 data at input byte 4"),
        ("Zm9vYmFyCg==", "foobar\u000A", null),
        ("QR==", "A", null),
        ("QUJ=", "AB", null),
        ("/+/+", "\uDCFF\uDCEF\uDCFE", null),
        ("QUJDREVGRw==\u000A\u000A", "ABCDEFG", null),
        ("QUJDREVGRw=\u000A=", "ABCDEFG", null),
    ];

    /// <summary>
    /// Verifies <c>StdEncoding.EncodeToString</c>, which Sprig's <c>b64enc</c> uses.
    /// </summary>
    [TestMethod]
    public void EncodeToStringMatchesGo()
    {
        foreach ((string input, string expected) in s_encodeCases)
        {
            Assert.AreEqual(expected, GitleaksText.Decode(GoBase64.EncodeToString(GitleaksText.GetBytes(input))), input);
        }
    }

    /// <summary>
    /// Verifies <c>StdEncoding.DecodeString</c>: decoded bytes, ignored line breaks, padding rules, and on malformed
    /// input the bytes decoded before the error and Go's error text, which Sprig's <c>b64dec</c> returns.
    /// </summary>
    [TestMethod]
    public void TryDecodeStringMatchesGo()
    {
        foreach ((string input, string data, string? error) in s_decodeCases)
        {
            bool decoded = GoBase64.TryDecodeString(GitleaksText.GetBytes(input), out byte[] actualData, out byte[]? actualError);
            Assert.AreEqual(error is null, decoded, input);
            Assert.AreEqual(data, GitleaksText.Decode(actualData), input);
            Assert.AreEqual(error, actualError is null ? null : GitleaksText.Decode(actualError), input);
        }
    }

    /// <summary>
    /// Verifies that decoding what <see cref="GoBase64.EncodeToString" /> writes returns the original bytes.
    /// </summary>
    [TestMethod]
    public void DecodeReversesEncode()
    {
        byte[] bytes = new byte[256];
        for (int index = 0; index < bytes.Length; index++)
        {
            bytes[index] = (byte)(255 - index);
        }

        for (int length = 0; length <= bytes.Length; length += 7)
        {
            byte[] source = bytes[..length];
            Assert.IsTrue(GoBase64.TryDecodeString(GoBase64.EncodeToString(source), out byte[] data, out byte[]? error), $"{length}: {error}");
            CollectionAssert.AreEqual(source, data, $"length {length}");
        }
    }
}

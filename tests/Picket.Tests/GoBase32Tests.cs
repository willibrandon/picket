using Picket.Engine;
using Picket.Report;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GoBase32" /> with expectations captured from Go 1.24.11's <c>encoding/base32</c>.
/// </summary>
/// <remarks>
/// Strings write each byte that is not valid UTF-8 as <c>\uDC80</c> through <c>\uDCFF</c>, as
/// <see cref="GitleaksText" /> does.
/// </remarks>
[TestClass]
public sealed class GoBase32Tests
{
    private static readonly (string Input, string Expected)[] s_encodeCases =
    [
        ("", ""),
        ("f", "MY======"),
        ("fo", "MZXQ===="),
        ("foo", "MZXW6==="),
        ("foob", "MZXW6YQ="),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI======"),
        ("\u0000", "AA======"),
        ("\uDCFF\uDCFE\uDCFD\uDCFC\uDCFB", "777P37H3"),
        ("Hello, world!", "JBSWY3DPFQQHO33SNRSCC==="),
        ("\u00FC", "YO6A===="),
        ("\u0000\u0000\u0000\u0000\u0000\u0000", "AAAAAAAAAA======"),
    ];

    private static readonly (string Input, string Data, string? Error)[] s_decodeCases =
    [
        ("", "", null),
        ("MZXW6YTBOI======\u000A\u000A", "foobar", null),
        ("MZXW6YTBOI==\u000A====", "foobar", null),
        ("MZXW6YTBOI=\u000D=====", "foobar", null),
        ("MZXW6Y=TBOI=====", "", "illegal base32 data at input byte 6"),
        ("MZXW6YTBOI======A", "foobar", null),
        ("MY=====A", "", "illegal base32 data at input byte 6"),
        ("MY==A===", "", "illegal base32 data at input byte 3"),
        ("MZXW6YTB\uDCFF", "fooba", "illegal base32 data at input byte 8"),
        ("\u0000", "", "illegal base32 data at input byte 0"),
        ("MZXW6YT", "", "illegal base32 data at input byte 0"),
        ("MZXW6Y", "", "illegal base32 data at input byte 0"),
        ("MZXW6", "", "illegal base32 data at input byte 0"),
        ("M", "", "illegal base32 data at input byte 0"),
        ("MY", "", "illegal base32 data at input byte 0"),
        ("MY=", "", "illegal base32 data at input byte 3"),
        ("MY======", "f", null),
        ("MY=====", "", "illegal base32 data at input byte 7"),
        ("MY=======", "f", null),
        ("MZXQ====", "fo", null),
        ("MZXW6===", "foo", null),
        ("MZXW6YQ=", "foob", null),
        ("MZXW6YTB", "fooba", null),
        ("MZXW6YTBOI======", "foobar", null),
        ("MZXW6YTBOI=====", "fooba", "illegal base32 data at input byte 15"),
        ("MZXW6YTBOI", "fooba", "illegal base32 data at input byte 8"),
        ("MY======AB", "f", null),
        ("M=======", "", "illegal base32 data at input byte 1"),
        ("MZX=====", "", "illegal base32 data at input byte 3"),
        ("MZXW6Y==", "", "illegal base32 data at input byte 6"),
        ("mzxw6ytb", "", "illegal base32 data at input byte 0"),
        ("MZXW6YT1", "", "illegal base32 data at input byte 7"),
        ("MZXW\u000A6YTB", "fooba", null),
        ("MZXW6YTB\u000D\u000A", "fooba", null),
        ("MY==\u000A====", "f", null),
        ("MZXW6YTBOI======MY======", "fooba", "illegal base32 data at input byte 10"),
        ("========", "", "illegal base32 data at input byte 0"),
        ("1", "", "illegal base32 data at input byte 0"),
        ("MZXW6YTBO", "fooba", "illegal base32 data at input byte 8"),
        ("MZXW6YTBOI=", "fooba", "illegal base32 data at input byte 11"),
        ("MZXW6YTBOJ======", "foobar", null),
        ("MZXW6YTB=", "fooba", "illegal base32 data at input byte 8"),
        ("MZ=XW6YT", "", "illegal base32 data at input byte 2"),
        ("MZXW6YTBOIQQ====", "foobar!", null),
        ("MZXW6YTBOIQQ===", "fooba", "illegal base32 data at input byte 15"),
        ("MZXW6YTBOIQXG===", "foobar!s", null),
        ("MZXW6YTBOIQXG", "fooba", "illegal base32 data at input byte 8"),
        ("\u000AMY======", "f", null),
        ("M\u000AY\u000A=\u000A=\u000A=\u000A=\u000A=\u000A=", "f", null),
        ("MY=\u000A=====X", "f", null),
        ("MZXW6YTB!", "fooba", "illegal base32 data at input byte 8"),
        ("JBSWY3DPFQQHO33SNRSCC===", "Hello, world!", null),
        ("JBSWY3DPFQQHO33SNRSCC", "Hello, wor", "illegal base32 data at input byte 16"),
        ("AAAAAAAA", "\u0000\u0000\u0000\u0000\u0000", null),
        ("77777777", "\uDCFF\uDCFF\uDCFF\uDCFF\uDCFF", null),
        ("88888888", "", "illegal base32 data at input byte 0"),
        ("MY======\u000A", "f", null),
    ];

    /// <summary>
    /// Verifies <c>StdEncoding.EncodeToString</c>, which Sprig's <c>b32enc</c> uses.
    /// </summary>
    [TestMethod]
    public void EncodeToStringMatchesGo()
    {
        foreach ((string input, string expected) in s_encodeCases)
        {
            Assert.AreEqual(expected, GitleaksText.Decode(GoBase32.EncodeToString(GitleaksText.GetBytes(input))), input);
        }
    }

    /// <summary>
    /// Verifies <c>StdEncoding.DecodeString</c>: decoded bytes, ignored line breaks, padding rules, and on malformed
    /// input the bytes decoded before the error and Go's error text, which Sprig's <c>b32dec</c> returns.
    /// </summary>
    [TestMethod]
    public void TryDecodeStringMatchesGo()
    {
        foreach ((string input, string data, string? error) in s_decodeCases)
        {
            bool decoded = GoBase32.TryDecodeString(GitleaksText.GetBytes(input), out byte[] actualData, out byte[]? actualError);
            Assert.AreEqual(error is null, decoded, input);
            Assert.AreEqual(data, GitleaksText.Decode(actualData), input);
            Assert.AreEqual(error, actualError is null ? null : GitleaksText.Decode(actualError), input);
        }
    }

    /// <summary>
    /// Verifies that decoding what <see cref="GoBase32.EncodeToString" /> writes returns the original bytes.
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
            Assert.IsTrue(GoBase32.TryDecodeString(GoBase32.EncodeToString(source), out byte[] data, out byte[]? error), $"{length}: {error}");
            CollectionAssert.AreEqual(source, data, $"length {length}");
        }
    }
}

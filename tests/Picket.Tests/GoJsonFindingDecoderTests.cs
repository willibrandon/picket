using Picket.Engine;

namespace Picket.Tests;

/// <summary>
/// Tests <see cref="GoJsonFindingDecoder" /> against Go 1.24 <c>json.Unmarshal</c> into the Gitleaks 8.30.1
/// <c>[]report.Finding</c> that <c>baseline.go</c> loads.
/// </summary>
/// <remarks>
/// Inputs write raw bytes as U+F780 to U+F7FF; see <see cref="GoJsonTestFormatter.Bytes" />.
/// </remarks>
[TestClass]
public sealed class GoJsonFindingDecoderTests
{
    /// <summary>
    /// Verifies that decoding gives Go's findings, error kind, message, and offset.
    /// </summary>
    /// <param name="input">The document.</param>
    /// <param name="expectedFindings">The findings as the Go harness printed them, or <c>-</c> on error.</param>
    /// <param name="expectedKind">The error kind, or empty when Go returned no error.</param>
    /// <param name="expectedError">The Go error message, or empty.</param>
    /// <param name="expectedOffset">The Go error offset.</param>
    [TestMethod]
    [DataRow("null", "nil", "", "", 0)]
    [DataRow("[]", "[]", "", "", 0)]
    [DataRow("{}", "-", "UnmarshalType", "json: cannot unmarshal object into Go value of type []report.Finding", 1)]
    [DataRow("\"x\"", "-", "UnmarshalType", "json: cannot unmarshal string into Go value of type []report.Finding", 3)]
    [DataRow("1", "-", "UnmarshalType", "json: cannot unmarshal number into Go value of type []report.Finding", 1)]
    [DataRow("true", "-", "UnmarshalType", "json: cannot unmarshal bool into Go value of type []report.Finding", 4)]
    [DataRow("[null]", "[{}]", "", "", 0)]
    [DataRow("[1]", "-", "UnmarshalType", "json: cannot unmarshal number into Go value of type report.Finding", 2)]
    [DataRow("[\"x\"]", "-", "UnmarshalType", "json: cannot unmarshal string into Go value of type report.Finding", 4)]
    [DataRow("[[]]", "-", "UnmarshalType", "json: cannot unmarshal array into Go value of type report.Finding", 2)]
    [DataRow("[{}]", "[{}]", "", "", 0)]
    [DataRow("[{\"RuleID\":\"r\",\"Description\":\"d\",\"StartLine\":1,\"EndLine\":2,\"StartColumn\":3,\"EndColumn\":4,\"Match\":\"m\",\"Secret\":\"s\",\"File\":\"f\",\"SymlinkFile\":\"l\",\"Commit\":\"c\",\"Link\":\"u\",\"Entropy\":3.5849626,\"Author\":\"a\",\"Email\":\"e\",\"Date\":\"t\",\"Message\":\"g\",\"Tags\":[\"x\",\"y\"],\"Fingerprint\":\"p\"}]", "[{RuleID:\"r\" Description:\"d\" StartLine:1 EndLine:2 StartColumn:3 EndColumn:4 Match:\"m\" Secret:\"s\" File:\"f\" SymlinkFile:\"l\" Commit:\"c\" Link:\"u\" Entropy:3.5849626 Author:\"a\" Email:\"e\" Date:\"t\" Message:\"g\" Tags:[\"x\",\"y\"] Fingerprint:\"p\"}]", "", "", 0)]
    [DataRow("[{\"ruleid\":\"r\",\"STARTLINE\":7}]", "[{RuleID:\"r\" StartLine:7}]", "", "", 0)]
    [DataRow("[{\"RuleId\":\"folded\",\"RuleID\":\"exact\"}]", "[{RuleID:\"exact\"}]", "", "", 0)]
    [DataRow("[{\"RuleID\":\"exact\",\"ruleid\":\"folded\"}]", "[{RuleID:\"folded\"}]", "", "", 0)]
    [DataRow("[{\"Lin\\u212a\":\"kelvin\",\"\\u017fecret\":\"long s\"}]", "[{Secret:\"long s\" Link:\"kelvin\"}]", "", "", 0)]
    [DataRow("[{\"Rule\\u0130D\":\"x\",\"Rule\\u0131D\":\"y\"}]", "[{}]", "", "", 0)]
    [DataRow("[{\"\\u0052uleID\":\"escaped\"}]", "[{RuleID:\"escaped\"}]", "", "", 0)]
    [DataRow("[{\"Line\":\"x\",\"WindowsFilePath\":\"w\",\"requiredFindings\":[1],\"Unknown\":1e999}]", "[{}]", "", "", 0)]
    [DataRow("[{\"StartLine\":\"1\"}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Finding.StartLine of type int", 17)]
    [DataRow("[{\"StartLine\":1.5}]", "-", "UnmarshalType", "json: cannot unmarshal number 1.5 into Go struct field Finding.StartLine of type int", 17)]
    [DataRow("[{\"StartLine\":1e2}]", "-", "UnmarshalType", "json: cannot unmarshal number 1e2 into Go struct field Finding.StartLine of type int", 17)]
    [DataRow("[{\"StartLine\":9223372036854775807}]", "[{StartLine:9223372036854775807}]", "", "", 0)]
    [DataRow("[{\"StartLine\":9223372036854775808}]", "-", "UnmarshalType", "json: cannot unmarshal number 9223372036854775808 into Go struct field Finding.StartLine of type int", 33)]
    [DataRow("[{\"StartLine\":-0}]", "[{}]", "", "", 0)]
    [DataRow("[{\"StartLine\":null,\"RuleID\":null}]", "[{}]", "", "", 0)]
    [DataRow("[{\"StartLine\":true}]", "-", "UnmarshalType", "json: cannot unmarshal bool into Go struct field Finding.StartLine of type int", 18)]
    [DataRow("[{\"StartLine\":[]}]", "-", "UnmarshalType", "json: cannot unmarshal array into Go struct field Finding.StartLine of type int", 15)]
    [DataRow("[{\"StartLine\":{}}]", "-", "UnmarshalType", "json: cannot unmarshal object into Go struct field Finding.StartLine of type int", 15)]
    [DataRow("[{\"RuleID\":1}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go struct field Finding.RuleID of type string", 12)]
    [DataRow("[{\"Entropy\":\"3\"}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Finding.Entropy of type float32", 15)]
    [DataRow("[{\"Entropy\":1e39}]", "-", "UnmarshalType", "json: cannot unmarshal number 1e39 into Go struct field Finding.Entropy of type float32", 16)]
    [DataRow("[{\"Entropy\":3.4028235677973366e38}]", "[{Entropy:3.4028235e+38}]", "", "", 0)]
    [DataRow("[{\"Entropy\":3.4028235677973362e38}]", "[{Entropy:3.4028235e+38}]", "", "", 0)]
    [DataRow("[{\"Entropy\":1e-50}]", "[{}]", "", "", 0)]
    [DataRow("[{\"Entropy\":1.00000005960464477539062501}]", "[{Entropy:1.0000001}]", "", "", 0)]
    [DataRow("[{\"Tags\":null}]", "[{}]", "", "", 0)]
    [DataRow("[{\"Tags\":[]}]", "[{Tags:[]}]", "", "", 0)]
    [DataRow("[{\"Tags\":\"a\"}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Finding.Tags of type []string", 12)]
    [DataRow("[{\"Tags\":[\"a\",1]}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go struct field Finding.Tags of type string", 15)]
    [DataRow("[{\"Tags\":[\"a\",null,\"b\"]}]", "[{Tags:[\"a\",\"\",\"b\"]}]", "", "", 0)]
    [DataRow("[{\"Tags\":[\"a\",\"b\",\"c\"],\"Tags\":[\"x\"],\"Tags\":[null,null,null]}]", "[{Tags:[\"x\",\"b\",\"c\"]}]", "", "", 0)]
    [DataRow("[{\"Tags\":[\"a\",\"b\"],\"Tags\":[],\"Tags\":[null]}]", "[{Tags:[\"\"]}]", "", "", 0)]
    [DataRow("[{\"Fragment\":null}]", "[{}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{}}]", "[{Fragment:&{}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":1}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go struct field Finding.Fragment of type sources.Fragment", 14)]
    [DataRow("[{\"Fragment\":[]}]", "-", "UnmarshalType", "json: cannot unmarshal array into Go struct field Finding.Fragment of type sources.Fragment", 14)]
    [DataRow("[{\"Fragment\":{\"Raw\":\"a\"},\"Fragment\":{\"FilePath\":\"b\"}}]", "[{Fragment:&{Raw:\"a\" FilePath:\"b\"}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Raw\":\"a\"},\"Fragment\":null}]", "[{}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"QUJD\"}}]", "[{Fragment:&{Bytes:0x414243}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"\"}}]", "[{Fragment:&{Bytes:0x}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"QQ\"}}]", "-", "InvalidBase64", "illegal base64 data at input byte 0", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"Q!==\"}}]", "-", "InvalidBase64", "illegal base64 data at input byte 1", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"QQ==\\nx\"}}]", "-", "InvalidBase64", "illegal base64 data at input byte 5", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"QU\\nJD\\r\\nRA==\"}}]", "[{Fragment:&{Bytes:0x41424344}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":[65,66,255]}}]", "[{Fragment:&{Bytes:0x4142ff}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"Bytes\":[256]}}]", "-", "UnmarshalType", "json: cannot unmarshal number 256 into Go struct field Fragment.Fragment.Bytes of type uint8", 26)]
    [DataRow("[{\"Fragment\":{\"Bytes\":[-1]}}]", "-", "UnmarshalType", "json: cannot unmarshal number -1 into Go struct field Fragment.Fragment.Bytes of type uint8", 25)]
    [DataRow("[{\"Fragment\":{\"Bytes\":[\"A\"]}}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Fragment.Fragment.Bytes of type uint8", 26)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"QUJD\",\"Bytes\":[null,null,null,null]}}]", "[{Fragment:&{Bytes:0x41424300}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"StartLine\":\"x\"}}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Fragment.Fragment.StartLine of type int", 29)]
    [DataRow("[{\"Fragment\":{\"InheritedFromFinding\":1}}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go struct field Fragment.Fragment.InheritedFromFinding of type bool", 38)]
    [DataRow("[{\"Fragment\":{\"WindowsFilePath\":\"w\",\"InheritedFromFinding\":true}}]", "[{Fragment:&{InheritedFromFinding:true}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"CommitInfo\":{\"AuthorEmail\":\"e\",\"AuthorName\":\"n\",\"Date\":\"d\",\"Message\":\"m\",\"SHA\":\"s\",\"Remote\":{\"Platform\":2,\"Url\":\"u\"}}}}]", "[{Fragment:&{CommitInfo:&{AuthorEmail:\"e\" AuthorName:\"n\" Date:\"d\" Message:\"m\" Remote:&{Platform:2 Url:\"u\"} SHA:\"s\"}}}]", "", "", 0)]
    [DataRow("[{\"Fragment\":{\"CommitInfo\":{\"Remote\":{\"Platform\":\"github\"}}}}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field RemoteInfo.Fragment.CommitInfo.Remote.Platform of type scm.Platform", 57)]
    [DataRow("[{\"Fragment\":{\"CommitInfo\":5}}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go struct field Fragment.Fragment.CommitInfo of type sources.CommitInfo", 28)]
    [DataRow("[1,{\"StartLine\":\"x\"}]", "-", "UnmarshalType", "json: cannot unmarshal number into Go value of type report.Finding", 2)]
    [DataRow("[{\"StartLine\":\"x\"},1]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Finding.StartLine of type int", 17)]
    [DataRow("[{\"Fragment\":{\"StartLine\":\"x\"}},{\"EndLine\":\"y\"}]", "-", "UnmarshalType", "json: cannot unmarshal string into Go struct field Fragment.Fragment.StartLine of type int", 29)]
    [DataRow("[{\"Fragment\":{\"Bytes\":\"!\"}},{\"Tags\":[1]}]", "-", "InvalidBase64", "illegal base64 data at input byte 0", 0)]
    [DataRow("[{\"RuleID\":\"\uF7FF\"}]", "[{RuleID:\"\\ufffd\"}]", "", "", 0)]
    [DataRow("[{\"RuleID\":\"\\ud800\"}]", "[{RuleID:\"\\ufffd\"}]", "", "", 0)]
    [DataRow("[{\"RuleID\":\"a\"}", "-", "Syntax", "unexpected end of JSON input", 15)]
    [DataRow("\uFEFF[]", "-", "Syntax", "invalid character '\u00EF' looking for beginning of value", 1)]
    public void UnmarshalFindingsMatchesGo(string input, string expectedFindings, string expectedKind, string expectedError, int expectedOffset)
    {
        bool decoded = GoJsonFindingDecoder.TryUnmarshalFindings(GoJsonTestFormatter.Bytes(input), out List<GoJsonFinding>? findings, out GoJsonError? error);

        Assert.AreEqual(expectedKind.Length == 0, decoded);
        Assert.AreEqual(expectedFindings, decoded ? GoJsonTestFormatter.FormatFindings(findings) : "-");
        Assert.AreEqual(expectedKind, error?.Kind.ToString() ?? string.Empty);
        Assert.AreEqual(expectedError, error?.Message ?? string.Empty);
        Assert.AreEqual(expectedOffset, error?.Offset ?? 0);
    }

    /// <summary>
    /// Verifies that folding maps every Unicode case variant of a letter to the same key, as Go's <c>foldName</c>
    /// does.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="expected">The folded key.</param>
    [TestMethod]
    [DataRow("RuleID", "RULEID")]
    [DataRow("ruleid", "RULEID")]
    [DataRow("Lin\u212A", "LINK")]
    [DataRow("\u017Fecret", "SECRET")]
    [DataRow("Rule\u0130D", "RULE\u0130D")]
    [DataRow("\u00E9", "\u00C9")]
    [DataRow("a\uF7FFb", "A\uFFFDB")]
    public void FoldNameMatchesGo(string key, string expected)
    {
        Assert.AreEqual(expected, GoJsonTestFormatter.Text(GoJsonFindingDecoder.FoldName(GoJsonTestFormatter.Bytes(key))));
    }
}

using Picket.Engine;
using Picket.Report;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Tests for <see cref="GitleaksTemplateReportWriter" />.
/// </summary>
[TestClass]
public sealed class GitleaksTemplateReportWriterTests
{
    /// <summary>
    /// Verifies the Gitleaks Markdown template fixture shape.
    /// </summary>
    [TestMethod]
    public void WriteRendersMarkdownRangeTemplate()
    {
        string report = GitleaksTemplateReportWriter.Write(
            [CreateFinding()],
            """
            | File | Line | Secret |
            |:-----|-----:|--------|
            {{ range . -}}
            | {{ .File }} | {{ .StartLine }} | {{ quote .Secret }} |
            {{ end -}}
            """);
        string normalizedReport = report.ReplaceLineEndings("\n");

        Assert.AreEqual("| File | Line | Secret |\n|:-----|-----:|--------|\n| auth.py | 1 | \"a secret\" |\n", normalizedReport);
    }

    /// <summary>
    /// Verifies indexed ranges, variables, conditions, and tag iteration used by Gitleaks JSON templates.
    /// </summary>
    [TestMethod]
    public void WriteRendersIndexedJsonTemplate()
    {
        string report = GitleaksTemplateReportWriter.Write(
            [CreateFinding()],
            """
            [{{ $lastFinding := (sub (len . ) 1) }}
            {{- range $i, $finding := . }}{{with $finding}}
                {
                    "Line": {{ quote .Line }},
                    "Link": {{ quote .Link }},
                    "Tags": [{{ $lastTag := (sub (len .Tags ) 1) }}{{ range $j, $tag := .Tags }}{{ quote . }}{{ if ne $j $lastTag }},{{ end }}{{ end }}],
                    "RuleID": {{ quote .RuleID }}
                }{{ if ne $i $lastFinding }},{{ end }}
            {{- end}}{{ end }}
            ]
            """);

        Assert.Contains("\"Line\": \"whole line containing secret\"", report);
        Assert.Contains("\"Link\": \"https://github.com/example/repo/blob/commit/auth.py#L1\"", report);
        Assert.Contains("\"Tags\": [\"tag1\",\"tag2\",\"tag3\"]", report);
        Assert.Contains("\"RuleID\": \"test-rule\"", report);
    }

    /// <summary>
    /// Verifies entropy uses Go's shortest float32 template representation.
    /// </summary>
    [TestMethod]
    public void WriteRendersEntropyAsShortestFloat32()
    {
        string report = GitleaksTemplateReportWriter.Write([CreateFinding()], "{{ range . }}{{ .Entropy }}{{ end }}");

        Assert.AreEqual("3.6818807", report);
    }

    /// <summary>
    /// Verifies that dangerous Sprig functions disabled by Gitleaks are rejected.
    /// </summary>
    [TestMethod]
    public void WriteRejectsDangerousFunctions()
    {
        InvalidDataException exception = Assert.ThrowsExactly<InvalidDataException>(
            () => GitleaksTemplateReportWriter.Write([CreateFinding()], "{{ env \"SECRET\" }}"));

        Assert.Contains("function \"env\" not defined", exception.Message);
    }

    /// <summary>
    /// Verifies that values nested deeper than a fixed recursion limit allows print, encode, copy, and merge as in
    /// Gitleaks 8.30.1 with Sprig v3.3.0. Go's <c>json.Indent</c> stops at 10,000 levels, so <c>toPrettyJson</c>
    /// returns an empty string at 25,000.
    /// </summary>
    /// <param name="templateText">The template.</param>
    /// <param name="expected">The output Gitleaks writes.</param>
    [TestMethod]
    [DataRow("{{ $d := dict }}{{ range until 12000 }}{{ $d = dict \"a\" $d }}{{ end }}{{ len (toJson $d) }}", "72002")]
    [DataRow("{{ $d := dict }}{{ range until 25000 }}{{ $d = dict \"a\" $d }}{{ end }}{{ len (deepCopy $d) }}|{{ len (merge (dict) $d) }}|{{ len (toPrettyJson $d) }}", "1|1|0")]
    [DataRow("{{ $d := list }}{{ range until 25000 }}{{ $d = list $d }}{{ end }}{{ len (printf \"%v\" $d) }}", "50002")]
    public void ExecuteHandlesDeeplyNestedValuesAsGitleaks(string templateText, string expected)
    {
        GitleaksTemplateResult result = Execute(templateText);

        Assert.IsNull(result.Error);
        Assert.IsFalse(result.IsFatal);
        Assert.AreEqual(expected, result.Output);
    }

    /// <summary>
    /// Verifies that printing a dict that contains itself ends with Go's fatal <c>stack overflow</c>, as in Gitleaks,
    /// instead of overflowing the .NET stack and terminating the process.
    /// </summary>
    [TestMethod]
    public void ExecuteStopsPrintingSelfReferentialDictWithGoStackOverflow()
    {
        GitleaksTemplateResult result = Execute("{{ $d := dict }}{{ $_ := set $d \"self\" $d }}{{ toString $d }}");

        Assert.IsTrue(result.IsFatal);
        Assert.AreEqual("stack overflow", result.Error);
        Assert.AreEqual(string.Empty, result.Output);
    }

    /// <summary>
    /// Verifies that merging a dict that contains itself, which has no cycle check in Go or Picket, ends with Go's fatal
    /// <c>stack overflow</c> and the output written before the failing action, as in Gitleaks, when the stack runs out.
    /// </summary>
    [TestMethod]
    public void ExecuteStopsSelfReferentialMergeWithGoStackOverflow()
    {
        Assert.IsTrue(
            GitleaksTemplateReportWriter.TryCreate(
                Encoding.UTF8.GetBytes("before|{{ $d := dict }}{{ $_ := set $d \"self\" $d }}{{ merge (dict) $d }}|after"),
                out GitleaksTemplateReportWriter? writer,
                out string? error),
            error);

        GitleaksTemplateResult result = writer.Execute([], maxStackSize: 4 << 20);

        Assert.IsTrue(result.IsFatal);
        Assert.AreEqual("stack overflow", result.Error);
        Assert.AreEqual("before|", result.Output);
    }

    /// <summary>
    /// Verifies that a template that calls itself inside nested actions ends with Go's fatal <c>stack overflow</c>
    /// when the stack runs out before text/template's call limit, instead of overflowing the .NET stack.
    /// </summary>
    [TestMethod]
    public void ExecuteStopsSelfCallingTemplateWithGoStackOverflow()
    {
        Assert.IsTrue(
            GitleaksTemplateReportWriter.TryCreate(
                Encoding.UTF8.GetBytes("before|{{define \"x\"}}{{with .}}{{with .}}{{template \"x\" .}}{{end}}{{end}}{{end}}{{template \"x\" .}}|after"),
                out GitleaksTemplateReportWriter? writer,
                out string? error),
            error);

        GitleaksTemplateResult result = writer.Execute([CreateFinding()], maxStackSize: 4 << 20);

        Assert.IsTrue(result.IsFatal);
        Assert.AreEqual("stack overflow", result.Error);
        Assert.AreEqual("before|", result.Output);
    }

    private static GitleaksTemplateResult Execute(string templateText)
    {
        Assert.IsTrue(
            GitleaksTemplateReportWriter.TryCreate(Encoding.UTF8.GetBytes(templateText), out GitleaksTemplateReportWriter? writer, out string? error),
            error);
        return writer.Execute([]);
    }

    private static Finding CreateFinding()
    {
        return new Finding(
            "test-rule",
            "A test rule",
            1,
            2,
            1,
            2,
            "line containing secret",
            "a secret",
            "auth.py",
            string.Empty,
            "0000000000000000",
            3.681880802803402,
            "John Doe",
            "johndoe@example.com",
            "10-19-2003",
            "opps",
            ["tag1", "tag2", "tag3"],
            "fingerprint",
            "whole line containing secret",
            "https://github.com/example/repo/blob/commit/auth.py#L1");
    }
}

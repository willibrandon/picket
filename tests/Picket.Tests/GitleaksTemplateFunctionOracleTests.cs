using Picket.Engine;
using Picket.Report;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Picket.Tests;

/// <summary>
/// Compares report templates with the output Gitleaks 8.30.1 produces for them, byte for byte.
/// </summary>
/// <remarks>
/// The cases live in <c>tests/fixtures/oracles/template-functions</c>; its README describes how they were captured.
/// </remarks>
[TestClass]
public sealed class GitleaksTemplateFunctionOracleTests
{
    // Masterminds sprig v3.3.0 functions.go genericMap, without the env, expandenv, and getHostByName entries that
    // Gitleaks 8.30.1 report/template.go deletes.
    private const string SprigFunctionNames = """
        abbrev abbrevboth add add1 add1f addf adler32sum ago all any append atoi b32dec b32enc b64dec b64enc base bcrypt
        biggest buildCustomCert camelcase cat ceil chunk clean coalesce compact concat contains date dateInZone
        dateModify date_in_zone date_modify decryptAES deepCopy deepEqual default derivePassword dict dig dir div divf
        duration durationRound empty encryptAES ext fail first float64 floor fromJson genCA genCAWithKey genPrivateKey
        genSelfSignedCert genSelfSignedCertWithKey genSignedCert genSignedCertWithKey get has hasKey hasPrefix hasSuffix
        hello htmlDate htmlDateInZone htpasswd indent initial initials int int64 isAbs join kebabcase keys kindIs kindOf
        last list lower max maxf merge mergeOverwrite min minf mod mul mulf mustAppend mustChunk mustCompact
        mustDateModify mustDeepCopy mustFirst mustFromJson mustHas mustInitial mustLast mustMerge mustMergeOverwrite
        mustPrepend mustPush mustRegexFind mustRegexFindAll mustRegexMatch mustRegexReplaceAll
        mustRegexReplaceAllLiteral mustRegexSplit mustRest mustReverse mustSlice mustToDate mustToJson mustToPrettyJson
        mustToRawJson mustUniq mustWithout must_date_modify nindent nospace now omit osBase osClean osDir osExt osIsAbs
        pick pluck plural prepend push quote randAlpha randAlphaNum randAscii randBytes randInt randNumeric regexFind
        regexFindAll regexMatch regexQuoteMeta regexReplaceAll regexReplaceAllLiteral regexSplit repeat replace rest
        reverse round semver semverCompare seq set sha1sum sha256sum sha512sum shuffle slice snakecase sortAlpha split
        splitList splitn squote sub subf substr swapcase ternary title toDate toDecimal toJson toPrettyJson toRawJson
        toString toStrings trim trimAll trimPrefix trimSuffix trimall trunc tuple typeIs typeIsLike typeOf uniq
        unixEpoch unset until untilStep untitle upper urlJoin urlParse uuidv4 values without wrap wrapWith
        """;

    /// <summary>
    /// Verifies that templates can call exactly the Sprig functions Gitleaks registers.
    /// </summary>
    [TestMethod]
    public void TemplateFunctionsMatchGitleaksSprigFunctionMap()
    {
        string[] expected = SprigFunctionNames.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        Array.Sort(expected, StringComparer.Ordinal);
        string[] actual = [.. GitleaksTemplateFunctions.Functions.Keys];
        Array.Sort(actual, StringComparer.Ordinal);

        Assert.HasCount(208, expected);
        CollectionAssert.AreEqual(expected, actual);
    }

    /// <summary>
    /// Verifies every captured template writes the same bytes and stops with the same error as in Gitleaks.
    /// </summary>
    [TestMethod]
    public void TemplatesMatchGitleaksOutput()
    {
        string oracleRoot = Path.Combine(GetRepositoryRoot(), "tests", "fixtures", "oracles", "template-functions");
        List<Finding> findings = ReadFindings(Path.Combine(oracleRoot, "findings.json"));
        var failures = new List<string>();
        int count = 0;
        foreach (string line in File.ReadLines(Path.Combine(oracleRoot, "cases.tsv")))
        {
            if (line.Length == 0)
            {
                continue;
            }

            string[] fields = line.Split('\t');

            // The cases were captured on Linux. Sprig's os* functions use Go's filepath, which follows Windows rules on
            // Windows; GoStringsTests covers those rules with cases captured from Go.
            if (OperatingSystem.IsWindows() && UsesFilepath(Convert.FromHexString(fields[0])))
            {
                continue;
            }

            count++;

            // Each case gets fresh data, as in the capture harness: sortAlpha sorts a []string argument in place.
            string actual = Run(Convert.FromHexString(fields[0]), GitleaksTemplateData.Create(findings));
            string expected = string.Concat(fields[1], "\t", fields[2]);
            if (!string.Equals(expected, actual, StringComparison.Ordinal) && failures.Count < 20)
            {
                failures.Add(string.Concat(
                    Describe(fields[0]),
                    "\n  expected: ",
                    Describe(expected),
                    "\n  actual:   ",
                    Describe(actual)));
            }
        }

        Assert.IsGreaterThan(2000, count);
        Assert.IsEmpty(failures, string.Join("\n", failures));
    }

    /// <summary>
    /// Verifies that the clock and random functions the captured cases leave out return values of Gitleaks' type and
    /// range, and stop with Gitleaks' errors.
    /// </summary>
    /// <param name="templateText">The template.</param>
    /// <param name="expected">Go's output, or its error after <c>E</c>.</param>
    [TestMethod]
    [DataRow("{{ randInt 5 5 }}", "Etemplate: custom:1:3: executing \"custom\" at <randInt 5 5>: error calling randInt: invalid argument to Intn")]
    [DataRow("{{ randInt 5 4 }}", "Etemplate: custom:1:3: executing \"custom\" at <randInt 5 4>: error calling randInt: invalid argument to Intn")]
    [DataRow("{{ printf \"%T\" now }}", "time.Time")]
    [DataRow("{{ now | ago }}", "0s")]
    [DataRow("{{ kindOf now }}", "struct")]
    [DataRow("{{ typeOf (randInt 1 2) }}", "int")]
    [DataRow("{{ len (randAlpha 7) }}", "7")]
    public void ClockAndRandomFunctionsMatchGitleaksShape(string templateText, string expected)
    {
        string[] fields = Run(Encoding.UTF8.GetBytes(templateText), GitleaksTemplateData.Create([])).Split('\t');
        string actual = fields[1].Length > 0
            ? string.Concat(Encoding.UTF8.GetString(Convert.FromHexString(fields[0])), fields[1][..1], Encoding.UTF8.GetString(Convert.FromHexString(fields[1][1..])))
            : Encoding.UTF8.GetString(Convert.FromHexString(fields[0]));

        Assert.AreEqual(expected, actual);
    }

    /// <summary>
    /// Verifies that <c>randInt</c> covers its half-open range and <c>now</c> reads the current time.
    /// </summary>
    [TestMethod]
    public void RandIntAndNowReturnCurrentValues()
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int iteration = 0; iteration < 400; iteration++)
        {
            seen.Add(RunText("{{ randInt -2 2 }}"));
        }

        string[] expected = ["-2", "-1", "0", "1"];
        string[] actual = [.. seen];
        CollectionAssert.AreEquivalent(expected, actual);

        long before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long now = long.Parse(RunText("{{ now | unixEpoch }}"), CultureInfo.InvariantCulture);
        long after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Assert.IsInRange(before, after, now);
    }

    private static string RunText(string templateText)
    {
        string[] fields = Run(Encoding.UTF8.GetBytes(templateText), GitleaksTemplateData.Create([])).Split('\t');
        Assert.AreEqual(string.Empty, fields[1]);
        return Encoding.UTF8.GetString(Convert.FromHexString(fields[0]));
    }

    private static bool UsesFilepath(byte[] templateText)
    {
        string text = Encoding.UTF8.GetString(templateText);
        return text.Contains("osBase", StringComparison.Ordinal)
            || text.Contains("osClean", StringComparison.Ordinal)
            || text.Contains("osDir", StringComparison.Ordinal)
            || text.Contains("osExt", StringComparison.Ordinal)
            || text.Contains("osIsAbs", StringComparison.Ordinal);
    }

    private static string Run(byte[] templateText, GoValue data)
    {
        GoTemplate template;
        try
        {
            template = GitleaksTemplateFunctions.ParseTemplate(templateText);
        }
        catch (GoTemplateException exception)
        {
            return "\tP" + Convert.ToHexStringLower(exception.GoMessage);
        }

        var output = new GoByteBuilder();
        string error = string.Empty;
        try
        {
            template.Execute(output, data);
        }
        catch (GoTemplateException exception)
        {
            error = "E" + Convert.ToHexStringLower(exception.GoMessage);
        }

        return string.Concat(Convert.ToHexStringLower(output.ToArray()), "\t", error);
    }

    private static string Describe(string hexFields)
    {
        var builder = new StringBuilder();
        foreach (string field in hexFields.Split('\t'))
        {
            if (builder.Length > 0)
            {
                builder.Append(" | ");
            }

            string hex = field.Length > 0 && field[0] is 'P' or 'E' ? field[1..] : field;
            builder.Append(field.Length > 0 && field[0] is 'P' or 'E' ? field[0] + ":" : string.Empty);
            builder.Append(Encoding.UTF8.GetString(Convert.FromHexString(hex)));
        }

        return builder.ToString();
    }

    private static List<Finding> ReadFindings(string path)
    {
        var findings = new List<Finding>();
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
        foreach (JsonElement element in document.RootElement.EnumerateArray())
        {
            var tags = new List<string>();
            foreach (JsonElement tag in element.GetProperty("Tags").EnumerateArray())
            {
                tags.Add(tag.GetString()!);
            }

            bool decoded = element.TryGetProperty("Decoded", out JsonElement decodedElement) && decodedElement.GetBoolean();
            findings.Add(new Finding(
                Text(element, "RuleID"),
                Text(element, "Description"),
                element.GetProperty("StartLine").GetInt32(),
                element.GetProperty("EndLine").GetInt32(),
                element.GetProperty("StartColumn").GetInt32(),
                element.GetProperty("EndColumn").GetInt32(),
                Text(element, "Match"),
                Text(element, "Secret"),
                Text(element, "File"),
                Text(element, "SymlinkFile"),
                Text(element, "Commit"),
                element.GetProperty("Entropy").GetDouble(),
                Text(element, "Author"),
                Text(element, "Email"),
                Text(element, "Date"),
                Text(element, "Message"),
                tags,
                Text(element, "Fingerprint"),
                Text(element, "Line"),
                Text(element, "Link"),
                decodePath: decoded ? ["base64"] : null));
        }

        return findings;
    }

    private static string Text(JsonElement element, string name)
    {
        return element.GetProperty(name).GetString() ?? string.Empty;
    }

    private static string GetRepositoryRoot()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null && !File.Exists(Path.Combine(directory, "Picket.slnx")))
        {
            directory = Directory.GetParent(directory)?.FullName;
        }

        return directory ?? throw new DirectoryNotFoundException("Could not locate repository root.");
    }
}

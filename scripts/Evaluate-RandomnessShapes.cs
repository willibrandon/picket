#!/usr/bin/env -S dotnet --
#:property TargetFramework=net10.0
#:property PackAsTool=false
#:project ../src/Picket.Engine/Picket.Engine.csproj
#:include RandomnessCalibrationCorpus.cs

using Picket.Engine;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

return RandomnessShapeEvaluationApp.Run(args);

/// <summary>
/// Measures how the native randomness model treats generated token shapes and structured values, and optionally
/// compares the native <c>generic-api-key</c> rule with Gitleaks on the same tokens.
/// </summary>
/// <remarks>
/// Tokens come from SHA-256-derived deterministic streams in a namespace separate from the calibration corpus, so the
/// numbers are reproducible and independent of the training data. The script uses only the public
/// <see cref="SecretRandomnessScorer" /> API; copying it and <c>RandomnessCalibrationCorpus.cs</c> into an older
/// checkout measures that checkout's model on the same inputs.
/// </remarks>
internal static class RandomnessShapeEvaluationApp
{
    /// <summary>The default number of tokens scored for each shape.</summary>
    private const int DefaultScoreSamples = 5000;

    /// <summary>The default number of tokens written for each shape in the rule comparison.</summary>
    private const int DefaultRuleSamples = 300;

    /// <summary>The first calibration-corpus index used for structured values, after the training and holdout ranges.</summary>
    private const int StructuredStartIndex = 200_000;

    /// <summary>The number of structured values scored against the rule thresholds.</summary>
    private const int StructuredSamples = 5000;

    /// <summary>The mixed-case alphanumeric alphabet.</summary>
    private const string MixedAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    /// <summary>The randomness thresholds used by shipped native rules.</summary>
    private static readonly double[] s_thresholds = [0.5, 0.6];

    /// <summary>The evaluated token shapes, their assignment keys, and their generators.</summary>
    private static readonly (string Id, string Description, string Key, Func<int, string> Create)[] s_shapes =
    [
        (
            "base32-26",
            "26-character uppercase base32",
            "API_KEY",
            static index => CreateToken("base32-26", index, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 26)),
        (
            "lower-51",
            "51-character lowercase alphanumeric",
            "CLIENT_SECRET",
            static index => CreateToken("lower-51", index, "abcdefghijklmnopqrstuvwxyz0123456789", 51)),
        (
            "mixed-19",
            "19-character mixed-case alphanumeric",
            "API_KEY",
            static index => CreateToken("mixed-19", index, MixedAlphabet, 19)),
        (
            "mixed-32",
            "32-character mixed-case alphanumeric",
            "API_KEY",
            static index => CreateToken("mixed-32", index, MixedAlphabet, 32)),
        (
            "upper-32",
            "32-character uppercase alphanumeric",
            "API_TOKEN",
            static index => CreateToken("upper-32", index, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 32)),
        (
            "hex-40",
            "40-character lowercase hexadecimal",
            "API_KEY",
            static index => CreateToken("hex-40", index, "0123456789abcdef", 40)),
        ("basic-credential", "Base64 `user:password` credential", "CREDENTIALS", CreateBasicCredential),
        ("uuid", "Version 4 UUID", "API_KEY", static index => CreateUuid("uuid", index)),
        (
            "pat-uuid",
            "`pat-na1-` prefixed version 4 UUID",
            "ACCESS_TOKEN",
            static index => "pat-na1-" + CreateUuid("pat-uuid", index)),
    ];

    /// <summary>The account names used to build encoded credential pairs.</summary>
    private static readonly string[] s_users =
    [
        "appuser",
        "svc_backup",
        "admin",
        "deploy",
        "reporting",
        "jenkins",
        "integration",
        "sa",
        "webapi",
        "etl_loader",
    ];

    /// <summary>
    /// Runs the score evaluation and, when both tool paths are given, the rule comparison.
    /// </summary>
    /// <param name="args">The command-line arguments.</param>
    /// <returns>The process exit code.</returns>
    internal static int Run(string[] args)
    {
        int scoreSamples = DefaultScoreSamples;
        int ruleSamples = DefaultRuleSamples;
        string? gitleaksPath = null;
        string? picketPath = null;
        for (int i = 0; i < args.Length; i++)
        {
            string value = i + 1 < args.Length ? args[i + 1] : string.Empty;
            switch (args[i])
            {
                case "--samples" when int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out scoreSamples):
                case "--rule-samples" when int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out ruleSamples):
                    i++;
                    break;
                case "--gitleaks" when value.Length != 0:
                    gitleaksPath = value;
                    i++;
                    break;
                case "--picket" when value.Length != 0:
                    picketPath = value;
                    i++;
                    break;
                default:
                    WriteUsage();
                    return 2;
            }
        }

        if ((gitleaksPath is null) != (picketPath is null) || scoreSamples < 1 || ruleSamples < 1)
        {
            WriteUsage();
            return 2;
        }

        WriteScoreEvaluation(scoreSamples);
        return gitleaksPath is null ? 0 : WriteRuleComparison(gitleaksPath, picketPath!, ruleSamples);
    }

    /// <summary>
    /// Writes command usage.
    /// </summary>
    private static void WriteUsage()
    {
        Console.Error.WriteLine(
            "usage: dotnet run --file scripts/Evaluate-RandomnessShapes.cs -- [--samples <n>] "
                + "[--gitleaks <path> --picket <path> [--rule-samples <n>]]");
    }

    /// <summary>
    /// Writes the per-shape counts of tokens below each threshold and the structured values at or above it.
    /// </summary>
    /// <param name="samples">The number of tokens scored for each shape.</param>
    private static void WriteScoreEvaluation(int samples)
    {
        Console.Out.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"model: {SecretRandomnessScorer.ModelVersion}; {samples} tokens per shape"));
        Console.Out.WriteLine();
        Console.Out.WriteLine("| Token shape | Below 0.5 | Below 0.6 |");
        Console.Out.WriteLine("| --- | ---: | ---: |");
        foreach ((string id, string description, _, Func<int, string> create) in s_shapes)
        {
            int[] below = new int[s_thresholds.Length];
            for (int index = 0; index < samples; index++)
            {
                double score = SecretRandomnessScorer.Assess(create(index)).Score;
                for (int t = 0; t < s_thresholds.Length; t++)
                {
                    if (score < s_thresholds[t])
                    {
                        below[t]++;
                    }
                }
            }

            Console.Out.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"| {description} | {below[0]:N0} | {below[1]:N0} |"));
        }

        int[] kept = new int[s_thresholds.Length];
        int likelyStructured = 0;
        int structuredCount = 0;
        foreach ((string value, double label) in RandomnessCalibrationCorpus.CreateValues(StructuredStartIndex, StructuredSamples))
        {
            if (label != 0)
            {
                continue;
            }

            structuredCount++;
            double score = SecretRandomnessScorer.Assess(value).Score;
            likelyStructured += score <= SecretRandomnessScorer.LikelyStructuredThreshold ? 1 : 0;
            for (int t = 0; t < s_thresholds.Length; t++)
            {
                if (score >= s_thresholds[t])
                {
                    kept[t]++;
                }
            }
        }

        Console.Out.WriteLine();
        Console.Out.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"structured values from the calibration generators, out of {structuredCount:N0}:"));
        Console.Out.WriteLine();
        Console.Out.WriteLine("| Structured values | Count |");
        Console.Out.WriteLine("| --- | ---: |");
        Console.Out.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"| Scored `likely-structured` (at or below {SecretRandomnessScorer.LikelyStructuredThreshold:0.0}) | {likelyStructured:N0} |"));
        for (int t = 0; t < s_thresholds.Length; t++)
        {
            Console.Out.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"| Kept by a {s_thresholds[t]:0.0} rule threshold | {kept[t]:N0} |"));
        }
    }

    /// <summary>
    /// Scans the same generated assignments with Gitleaks and Picket and compares their <c>generic-api-key</c> findings.
    /// </summary>
    /// <param name="gitleaksPath">The Gitleaks executable.</param>
    /// <param name="picketPath">The Picket executable.</param>
    /// <param name="samples">The number of tokens written for each shape.</param>
    /// <returns>The process exit code.</returns>
    private static int WriteRuleComparison(string gitleaksPath, string picketPath, int samples)
    {
        string root = Path.Combine(Path.GetTempPath(), "picket-randomness-shapes-" + Guid.NewGuid().ToString("N"));
        string source = Path.Combine(root, "source");
        try
        {
            foreach ((string id, _, string key, Func<int, string> create) in s_shapes)
            {
                string directory = Path.Combine(source, id);
                Directory.CreateDirectory(directory);
                var builder = new StringBuilder();
                for (int index = 0; index < samples; index++)
                {
                    builder.Append("private const string ").Append(key).Append(" = \"").Append(create(index)).Append("\";\n");
                }

                File.WriteAllText(Path.Combine(directory, "Keys.cs"), builder.ToString());
            }

            string gitleaksReport = Path.Combine(root, "gitleaks.json");
            string picketReport = Path.Combine(root, "picket.jsonl");
            if (!RunTool(gitleaksPath, ["dir", source, "--no-banner", "--exit-code", "0", "-f", "json", "-r", gitleaksReport])
                || !RunTool(picketPath, ["scan", source, "--no-ignore", "--exit-code", "0", "-f", "jsonl", "-r", picketReport]))
            {
                return 1;
            }

            HashSet<(string Shape, int Line, string Secret)> gitleaksFindings = ReadGitleaksFindings(gitleaksReport);
            HashSet<(string Shape, int Line, string Secret)> picketFindings = ReadPicketFindings(picketReport);
            Console.Out.WriteLine();
            Console.Out.WriteLine(string.Create(
                CultureInfo.InvariantCulture,
                $"generic-api-key findings over {samples} assignments per shape:"));
            Console.Out.WriteLine();
            Console.Out.WriteLine("| Token shape | Gitleaks | Picket | Both | Gitleaks only | Picket only |");
            Console.Out.WriteLine("| --- | ---: | ---: | ---: | ---: | ---: |");
            foreach ((string id, string description, _, _) in s_shapes)
            {
                int gitleaks = 0;
                int both = 0;
                foreach ((string Shape, int Line, string Secret) finding in gitleaksFindings)
                {
                    if (finding.Shape == id)
                    {
                        gitleaks++;
                        both += picketFindings.Contains(finding) ? 1 : 0;
                    }
                }

                int picket = picketFindings.Count(finding => finding.Shape == id);
                Console.Out.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"| {description} | {gitleaks} | {picket} | {both} | {gitleaks - both} | {picket - both} |"));
            }

            return 0;
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    /// <summary>
    /// Runs a scanner and reports whether it completed.
    /// </summary>
    /// <param name="path">The executable path.</param>
    /// <param name="arguments">The command arguments.</param>
    /// <returns><see langword="true" /> when the process exited with code 0.</returns>
    private static bool RunTool(string path, string[] arguments)
    {
        var startInfo = new ProcessStartInfo(path)
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(startInfo) ?? throw new InvalidOperationException($"could not start {path}");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        _ = stdout.GetAwaiter().GetResult();
        if (process.ExitCode == 0)
        {
            return true;
        }

        Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{path} exited with {process.ExitCode}"));
        Console.Error.WriteLine(stderr);
        return false;
    }

    /// <summary>
    /// Reads <c>generic-api-key</c> findings from a Gitleaks JSON report.
    /// </summary>
    /// <param name="path">The report path.</param>
    /// <returns>The findings keyed by shape directory, line, and secret.</returns>
    private static HashSet<(string Shape, int Line, string Secret)> ReadGitleaksFindings(string path)
    {
        var findings = new HashSet<(string Shape, int Line, string Secret)>();
        using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
        foreach (JsonElement finding in document.RootElement.EnumerateArray())
        {
            if (finding.GetProperty("RuleID").GetString() == "generic-api-key")
            {
                findings.Add((
                    GetShape(finding.GetProperty("File").GetString()),
                    finding.GetProperty("StartLine").GetInt32(),
                    finding.GetProperty("Secret").GetString() ?? string.Empty));
            }
        }

        return findings;
    }

    /// <summary>
    /// Reads <c>generic-api-key</c> findings from a Picket JSON Lines report.
    /// </summary>
    /// <param name="path">The report path.</param>
    /// <returns>The findings keyed by shape directory, line, and secret.</returns>
    private static HashSet<(string Shape, int Line, string Secret)> ReadPicketFindings(string path)
    {
        var findings = new HashSet<(string Shape, int Line, string Secret)>();
        foreach (string line in File.ReadLines(path))
        {
            using JsonDocument document = JsonDocument.Parse(line);
            JsonElement finding = document.RootElement;
            if (finding.TryGetProperty("ruleId", out JsonElement ruleId) && ruleId.GetString() == "generic-api-key")
            {
                findings.Add((
                    GetShape(finding.GetProperty("file").GetString()),
                    finding.GetProperty("startLine").GetInt32(),
                    finding.GetProperty("secret").GetString() ?? string.Empty));
            }
        }

        return findings;
    }

    /// <summary>
    /// Returns the shape directory name of a reported file path.
    /// </summary>
    /// <param name="file">The reported file path.</param>
    /// <returns>The shape identifier.</returns>
    private static string GetShape(string? file)
    {
        string normalized = (file ?? string.Empty).Replace('\\', '/');
        string directory = normalized[..Math.Max(0, normalized.LastIndexOf('/'))];
        return directory[(directory.LastIndexOf('/') + 1)..];
    }

    /// <summary>
    /// Creates a uniformly sampled token from a deterministic SHA-256 stream.
    /// </summary>
    /// <param name="shape">The shape identifier that namespaces the stream.</param>
    /// <param name="index">The token index.</param>
    /// <param name="alphabet">The token alphabet.</param>
    /// <param name="length">The token length.</param>
    /// <returns>The token.</returns>
    private static string CreateToken(string shape, int index, string alphabet, int length)
    {
        var builder = new StringBuilder(length);
        int rejectionLimit = 256 - (256 % alphabet.Length);
        for (int block = 0; builder.Length < length; block++)
        {
            foreach (byte value in CreateDigest(shape, index, block))
            {
                if (value < rejectionLimit)
                {
                    builder.Append(alphabet[value % alphabet.Length]);
                    if (builder.Length == length)
                    {
                        break;
                    }
                }
            }
        }

        return builder.ToString();
    }

    /// <summary>
    /// Creates a Base64-encoded <c>user:password</c> pair with an 8- to 16-character generated password.
    /// </summary>
    /// <param name="index">The token index.</param>
    /// <returns>The encoded credential.</returns>
    private static string CreateBasicCredential(int index)
    {
        byte[] digest = CreateDigest("basic-credential", index, -1);
        string user = s_users[digest[0] % s_users.Length];
        string password = CreateToken("basic-credential", index, MixedAlphabet + "!@#$%^&*", 8 + (digest[1] % 9));
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Concat(user, ":", password)));
    }

    /// <summary>
    /// Creates a lowercase canonical version 4 UUID.
    /// </summary>
    /// <param name="shape">The shape identifier that namespaces the stream.</param>
    /// <param name="index">The token index.</param>
    /// <returns>The UUID text.</returns>
    private static string CreateUuid(string shape, int index)
    {
        byte[] bytes = CreateDigest(shape, index, 0)[..16];
        bytes[6] = (byte)((bytes[6] & 0x0f) | 0x40);
        bytes[8] = (byte)((bytes[8] & 0x3f) | 0x80);
        string hex = Convert.ToHexStringLower(bytes);
        return string.Concat(hex[..8], "-", hex[8..12], "-", hex[12..16], "-", hex[16..20], "-", hex[20..]);
    }

    /// <summary>
    /// Creates one block of a deterministic SHA-256 stream.
    /// </summary>
    /// <param name="shape">The shape identifier.</param>
    /// <param name="index">The token index.</param>
    /// <param name="block">The block number.</param>
    /// <returns>The 32-byte digest.</returns>
    private static byte[] CreateDigest(string shape, int index, int block)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(string.Create(
            CultureInfo.InvariantCulture,
            $"picket-randomness-shapes:{shape}:{index}:{block}")));
    }
}

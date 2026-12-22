using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Picket.Tests;

/// <summary>
/// Verifies strict scans walk paths, skip files, and write debug and trace lines as the pinned Gitleaks 8.30.1 binary
/// does. Each expected text was captured from that binary on the same input.
/// </summary>
[TestClass]
public sealed partial class CliGitleaksLogTests
{
    private const string TokenConfig = "[[rules]]\nid = \"token\"\nregex = '''token-[0-9]+'''\n";

    /// <summary>
    /// Gets or sets the test context.
    /// </summary>
    public TestContext TestContext { get; set; } = null!;

    /// <summary>
    /// Verifies a single-file target keeps the form it was given in findings and fingerprints, as Gitleaks' walk does
    /// for its root (sources/files.go).
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanKeepsSingleFileTargetAsGiven()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig);
        Directory.CreateDirectory(Path.Combine(root.Path, "src"));
        File.WriteAllText(Path.Combine(root.Path, "src", "x.txt"), "token-123\n");

        CliResult dotted = await RunAsync(root.Path, null, "dir", "./src/x.txt", "-c", "config.toml", "--no-banner", "-f", "json", "-r", "-");
        CliResult doubled = await RunAsync(root.Path, null, "dir", "src//x.txt", "-c", "config.toml", "--no-banner", "-f", "csv", "-r", "-");

        Assert.AreEqual(1, dotted.ExitCode, dotted.Stderr);
        Assert.Contains("  \"File\": \"./src/x.txt\",\n", dotted.Stdout);
        Assert.Contains("  \"Fingerprint\": \"./src/x.txt:token:1\"\n", dotted.Stdout);
        Assert.Contains("token,,src//x.txt,,token-123,token-123,1,1,1,9,,,,,src//x.txt:token:1,\n", doubled.Stdout);
    }

    /// <summary>
    /// Verifies <c>--follow-symlinks</c> follows links to files only: a link to a directory, inside the tree or as the
    /// target, is skipped with Gitleaks' debug line.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanDoesNotDescendIntoSymlinkedDirectories()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig);
        Directory.CreateDirectory(Path.Combine(root.Path, "src", "real"));
        Directory.CreateDirectory(Path.Combine(root.Path, "src", "a"));
        File.WriteAllText(Path.Combine(root.Path, "src", "real", "r.txt"), "token-222\n");
        File.CreateSymbolicLink(Path.Combine(root.Path, "src", "a", "dirlink"), "../real");
        File.CreateSymbolicLink(Path.Combine(root.Path, "src", "rootlink"), "real");

        CliResult tree = await RunAsync(root.Path, null, "dir", "src", "-c", "config.toml", "--no-banner", "--no-color", "--follow-symlinks", "-l", "debug", "-f", "csv", "-r", "-");
        CliResult target = await RunAsync(root.Path, null, "dir", "src/rootlink", "-c", "config.toml", "--no-banner", "--no-color", "--follow-symlinks", "-l", "debug");

        Assert.AreEqual(1, tree.ExitCode, tree.Stderr);
        Assert.AreEqual(
            "RuleID,Commit,File,SymlinkFile,Secret,Match,StartLine,EndLine,StartColumn,EndColumn,Author,Message,Date,Email,Fingerprint,Tags\n"
                + "token,,src/real/r.txt,,token-222,token-222,1,1,1,9,,,,,src/real/r.txt:token:1,\n",
            tree.Stdout);
        string treeLog = NormalizeLog(tree.Stderr);
        Assert.Contains("DBG skipping symlink: target is directory path=src/a/dirlink target=src/real\n", treeLog);
        Assert.Contains("DBG skipping symlink: target is directory path=src/rootlink target=src/real\n", treeLog);
        Assert.AreEqual(0, target.ExitCode, target.Stderr);
        Assert.Contains("DBG skipping symlink: target is directory path=src/rootlink target=src/real\nINF scanned ~0 bytes (0)", NormalizeLog(target.Stderr));
    }

    /// <summary>
    /// Verifies a strict directory scan writes the same debug and trace lines as Gitleaks. Gitleaks writes scan lines
    /// from several goroutines, so the lines are compared in sorted order.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task DirectoryScanWritesGitleaksDebugAndTraceLines()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTraceFixture(root.Path);

        CliResult result = await RunAsync(root.Path, null, "dir", "src", "-c", "config.toml", "--no-banner", "--no-color", "-l", "trace");

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        string[] expected =
        [
            "DBG found .gitleaksignore file path=src/.gitleaksignore",
            "DBG no minVersion specified in config... consider adding minVersion to ensure compatibility. config path=config.toml",
            "DBG segment found: original=[0,24] pos=[0,24]: \"dG9rZW4tZGVjb2RlZDEyMwo=\" -> \"token-decoded123\\n\" decoder=base64",
            "DBG skipping directory: global allowlist path=src/skipdir",
            "DBG skipping empty file path=src/empty.txt",
            "DBG skipping file: global allowlist path=src/global-allowed.txt",
            "DBG skipping finding: global fingerprint finding=thing-12345 fingerprint=src/sub/t.txt:specific-thing:1",
            "DBG skipping symlink: follow symlinks disabled path=src/link.txt",
            "DBG using gitleaks config config.toml from `--config`",
            "DBG using stdlib regex engine",
            "TRC scanning path path=src/.gitleaksignore",
            "TRC scanning path path=src/a.txt",
            "TRC scanning path path=src/allow.txt",
            "TRC scanning path path=src/bin.dat",
            "TRC scanning path path=src/enc.txt",
            "TRC scanning path path=src/k.pem",
            "TRC scanning path path=src/low.txt",
            "TRC scanning path path=src/regex.txt",
            "TRC scanning path path=src/rule-allowed.txt",
            "TRC scanning path path=src/stop.txt",
            "TRC scanning path path=src/sub/t.txt",
            "TRC skipping file: rule allowlist allowed-path=true condition=OR path=src/rule-allowed.txt rule-id=token",
            "TRC skipping finding: 'gitleaks:allow' signature finding=token-abc123 path=src/allow.txt rule-id=token",
            "TRC skipping finding: global allowlist allowed-regex=true condition=OR finding=token-allowedbyregex path=src/regex.txt rule-id=token",
            "TRC skipping finding: rule allowlist allowed-stopword=stopword condition=OR finding=token-stopword99 path=src/stop.txt rule-id=token",
            "TRC skipping generic-thing finding (REDACTED), specific-thing rule takes precedence (REDACTED)",
            "WRN leaks found: 5",
        ];
        string[] actual = [.. NormalizeLog(result.Stderr)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => !line.StartsWith("INF scanned ", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal)];
        Assert.AreEqual(string.Join('\n', expected.Order(StringComparer.Ordinal)), string.Join('\n', actual));
    }

    /// <summary>
    /// Verifies <c>--redact</c> redacts scanned text in debug and trace lines, which Gitleaks writes as found.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task StrictLogLinesRedactScannedTextWithRedact()
    {
        using TempDirectory root = TempDirectory.Create();
        WriteTraceFixture(root.Path);

        CliResult result = await RunAsync(root.Path, null, "dir", "src", "-c", "config.toml", "--no-banner", "--no-color", "-l", "trace", "--redact");

        string log = NormalizeLog(result.Stderr);
        Assert.Contains("TRC skipping finding: 'gitleaks:allow' signature finding=REDACTED path=src/allow.txt rule-id=token\n", log);
        Assert.Contains("TRC skipping finding: rule allowlist allowed-stopword=stopword condition=OR finding=REDACTED path=src/stop.txt rule-id=token\n", log);
        Assert.Contains("DBG segment found: original=[0,24] pos=[0,24]: \"REDACTED\" -> \"REDACTED\" decoder=base64\n", log);
        Assert.Contains("DBG skipping finding: global fingerprint finding=REDACTED fingerprint=src/sub/t.txt:specific-thing:1\n", log);
        Assert.DoesNotContain("token-abc123", log);
    }

    /// <summary>
    /// Verifies <c>.gitleaksignore</c> loading writes Gitleaks' debug line for each file it reads, including the same
    /// file twice, and its warning for each entry without three or four parts.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanWarnsForInvalidGitleaksIgnoreEntries()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig + "# token-4242\n");
        Directory.CreateDirectory(Path.Combine(root.Path, "src"));
        File.WriteAllText(Path.Combine(root.Path, "src", "x.txt"), "token-123\n");
        File.WriteAllText(Path.Combine(root.Path, ".gitleaksignore"), "bad-entry\nsrc/x.txt:token:1\n");

        CliResult result = await RunAsync(root.Path, null, "dir", ".", "-c", "config.toml", "--no-banner", "--no-color", "-l", "debug");

        Assert.AreEqual(0, result.ExitCode, result.Stderr);
        Assert.Contains(
            "DBG found .gitleaksignore file path=.gitleaksignore\nWRN Invalid .gitleaksignore entry fingerprint=bad-entry\n"
                + "DBG found .gitleaksignore file path=.gitleaksignore\nWRN Invalid .gitleaksignore entry fingerprint=bad-entry\n",
            NormalizeLog(result.Stderr));
        Assert.Contains("DBG skipping finding: global fingerprint finding=token-123 fingerprint=src/x.txt:token:1\n", NormalizeLog(result.Stderr));
    }

    /// <summary>
    /// Verifies the config and baseline are skipped only when a scanned path equals the <c>--config</c> value, or
    /// <c>{source}/.gitleaks.toml</c>, and the loaded baseline's path relative to the source, as strings.
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanSkipsConfigAndBaselineByPathAsGiven()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig + "# token-4242\n");
        File.WriteAllText(Path.Combine(root.Path, "base.json"), "[]\n# token-6262\n");
        File.WriteAllText(Path.Combine(root.Path, "good.json"), "[]\n");

        CliResult dotted = await RunAsync(root.Path, null, "dir", ".", "-c", "./config.toml", "--no-banner", "--no-color", "-f", "csv", "-r", "-");
        CliResult plain = await RunAsync(root.Path, null, "dir", ".", "-c", "config.toml", "--no-banner", "--no-color", "-l", "trace", "-f", "csv", "-r", "-");
        CliResult failedBaseline = await RunAsync(root.Path, null, "dir", ".", "-c", "config.toml", "-b", "base.json", "--no-banner", "--no-color", "-f", "csv", "-r", "-");

        Assert.AreEqual(1, dotted.ExitCode, dotted.Stderr);
        Assert.Contains("token,,config.toml,,token-4242,token-4242,4,4,4,13,,,,,config.toml:token:4,\n", dotted.Stdout);
        Assert.AreEqual(1, plain.ExitCode, plain.Stderr);
        Assert.DoesNotContain("config.toml", plain.Stdout);
        Assert.Contains("TRC scanning path path=config.toml\n", NormalizeLog(plain.Stderr));
        Assert.Contains("TRC skipping file: matches config or baseline path\n", NormalizeLog(plain.Stderr));
        Assert.Contains("token,,base.json,,token-6262,", failedBaseline.Stdout);
    }

    /// <summary>
    /// Verifies a symbolic link to a file is handled as Gitleaks handles it: on Linux and macOS it is skipped unless
    /// <c>--follow-symlinks</c> is set, and on Windows it is always skipped as an empty file, because Go reads the size
    /// from the directory listing, where a link has no data (sources/files.go <c>scanTargets</c>,
    /// os/types_windows.go). The Unix results were captured from the pinned Gitleaks binary on Linux and the Windows
    /// result from Gitleaks 8.30.1 windows_x64 on Windows 11.
    /// </summary>
    /// <param name="absoluteTarget">Whether the link stores an absolute target path.</param>
    /// <param name="followSymlinks">Whether <c>--follow-symlinks</c> is set.</param>
    [TestMethod]
    [DataRow(false, false)]
    [DataRow(false, true)]
    [DataRow(true, false)]
    [DataRow(true, true)]
    public async Task DirectoryScanSkipsSymlinkAsGitleaksDoes(bool absoluteTarget, bool followSymlinks)
    {
        using TempDirectory root = TempDirectory.Create();
        Directory.CreateDirectory(Path.Combine(root.Path, "t"));
        Directory.CreateDirectory(Path.Combine(root.Path, "outside"));
        string targetPath = Path.Combine(root.Path, "outside", "target.txt");
        File.WriteAllText(targetPath, "token-12345\n");
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig);
        File.CreateSymbolicLink(
            Path.Combine(root.Path, "t", "link.txt"),
            absoluteTarget ? targetPath : Path.Combine("..", "outside", "target.txt"));
        List<string> arguments = ["dir", "t", "-c", "config.toml", "--no-banner", "--no-color", "-l", "debug", "-f", "csv", "-r", "-"];
        if (followSymlinks)
        {
            arguments.Add("--follow-symlinks");
        }

        CliResult result = await RunAsync(root.Path, null, [.. arguments]);

        string log = NormalizeLog(result.Stderr);
        if (OperatingSystem.IsWindows())
        {
            // zerolog quotes a value with a backslash, and the walk logs the path filepath.WalkDir joined.
            Assert.AreEqual(0, result.ExitCode, result.Stderr);
            Assert.Contains("DBG skipping empty file path=\"t\\\\link.txt\"\n", log);
            Assert.DoesNotContain("token-12345", result.Stdout);
        }
        else if (!followSymlinks)
        {
            Assert.AreEqual(0, result.ExitCode, result.Stderr);
            Assert.Contains("DBG skipping symlink: follow symlinks disabled path=t/link.txt\n", log);
            Assert.DoesNotContain("token-12345", result.Stdout);
        }
        else
        {
            // filepath.EvalSymlinks keeps a relative target relative and resolves an absolute one fully.
            Assert.AreEqual(1, result.ExitCode, result.Stderr);
            Assert.Contains($"{(absoluteTarget ? '/' : ',')}outside/target.txt,t/link.txt,token-12345,", result.Stdout);
        }
    }

    /// <summary>
    /// Verifies a strict scan skips <c>t/.gitleaks.toml</c> only when its walked path equals the <c>--config</c> value,
    /// or <c>filepath.Join(source, ".gitleaks.toml")</c> without one, as strings (cmd/root.go <c>Detector</c>,
    /// detect/detect.go <c>DetectContext</c>). On Windows, Gitleaks writes walked paths with forward slashes
    /// (sources/file.go) while <c>filepath.Join</c> uses backslashes, so any source with a separator scans the file. The
    /// Unix results were captured from the pinned Gitleaks binary on Linux and the Windows results from Gitleaks 8.30.1
    /// windows_x64 on Windows 11. With <c>useDefault</c>, the default allowlist's <c>gitleaks\.toml</c> path skips it in
    /// every case.
    /// </summary>
    /// <param name="sourceForm">How the <c>t</c> source is written: absolute, absolute with forward slashes, <c>t</c>
    /// from its parent, or <c>.</c> from inside it.</param>
    /// <param name="configForm">The <c>--config</c> value: none, the absolute path, or <c>t/.gitleaks.toml</c>.</param>
    /// <param name="useDefault">Whether the config extends the default config.</param>
    /// <param name="scannedOnWindows">Whether Gitleaks reports the secret in the config on Windows.</param>
    /// <param name="scannedOnUnix">Whether Gitleaks reports the secret in the config on Linux and macOS.</param>
    [TestMethod]
    [DataRow("absolute", "", false, true, false)]
    [DataRow("absolute-forward", "", false, true, false)]
    [DataRow("absolute", "absolute", false, true, false)]
    [DataRow("relative", "", false, true, false)]
    [DataRow("dot", "", false, false, false)]
    [DataRow("relative", "relative", false, false, false)]
    [DataRow("relative", "absolute", false, true, true)]
    [DataRow("absolute", "", true, false, false)]
    [DataRow("relative", "", true, false, false)]
    [DataRow("relative", "absolute", true, false, false)]
    public async Task DirectoryScanComparesSourceConfigPathAsGitleaksDoes(
        string sourceForm,
        string configForm,
        bool useDefault,
        bool scannedOnWindows,
        bool scannedOnUnix)
    {
        using TempDirectory root = TempDirectory.Create();
        string target = Path.Combine(root.Path, "t");
        Directory.CreateDirectory(target);
        string config = (useDefault ? "[extend]\nuseDefault = true\n\n" : string.Empty) + TokenConfig + "# token-5151\n";
        File.WriteAllText(Path.Combine(target, ".gitleaks.toml"), config);
        File.WriteAllText(Path.Combine(target, "a.txt"), "token-1\n");
        string targetWithSlashes = target.Replace('\\', '/');
        (string workingDirectory, string source, string findingPrefix) = sourceForm switch
        {
            "absolute" => (root.Path, target, targetWithSlashes + "/"),
            "absolute-forward" => (root.Path, targetWithSlashes, targetWithSlashes + "/"),
            "relative" => (root.Path, "t", "t/"),
            _ => (target, ".", string.Empty),
        };
        List<string> arguments = ["dir", source, "--no-banner", "--no-color", "-f", "csv", "-r", "-"];
        if (configForm.Length != 0)
        {
            arguments.AddRange(["-c", configForm == "absolute" ? Path.Combine(target, ".gitleaks.toml") : "t/.gitleaks.toml"]);
        }

        CliResult result = await RunAsync(workingDirectory, null, [.. arguments]);

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains($"token,,{findingPrefix}a.txt,,token-1,", result.Stdout);
        if (OperatingSystem.IsWindows() ? scannedOnWindows : scannedOnUnix)
        {
            Assert.Contains($"token,,{findingPrefix}.gitleaks.toml,,token-5151,", result.Stdout);
        }
        else
        {
            Assert.DoesNotContain("token-5151", result.Stdout);
        }
    }

    /// <summary>
    /// Verifies the walk skips a file larger than <c>--max-target-megabytes</c> million bytes, while an archive member
    /// of any size is scanned (sources/files.go, sources/file.go).
    /// </summary>
    [TestMethod]
    public async Task DirectoryScanAppliesMaxTargetToWalkedFilesOnly()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig);
        File.WriteAllText(Path.Combine(root.Path, "mid.txt"), "token-313\n" + new string('x', 1_300_000) + "\n");
        var block = new StringBuilder();
        var random = new Random(7);
        for (int i = 0; i < 2048; i++)
        {
            block.Append((char)('a' + random.Next(26)));
        }

        var member = new StringBuilder("x\ntoken-999\n");
        while (member.Length < 2_500_000)
        {
            member.Append(block).Append('\n');
        }

        using (ZipArchive archive = ZipFile.Open(Path.Combine(root.Path, "big.zip"), ZipArchiveMode.Create))
        {
            using StreamWriter writer = new(archive.CreateEntry("inner.txt").Open());
            writer.Write(member.ToString());
        }

        CliResult result = await RunAsync(
            root.Path,
            null,
            "dir",
            ".",
            "-c",
            "config.toml",
            "--no-banner",
            "--no-color",
            "--max-archive-depth=2",
            "--max-target-megabytes=1",
            "-f",
            "csv",
            "-r",
            "-");

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.Contains("WRN skipping file: too large max_size=1MB, size=1MB path=mid.txt\n", NormalizeLog(result.Stderr));
        Assert.DoesNotContain("token-313", result.Stdout);
        Assert.Contains("token,,big.zip!inner.txt,,token-999,token-999,2,2,2,10,,,,,big.zip!inner.txt:token:2,\n", result.Stdout);
    }

    /// <summary>
    /// Verifies strict scans skip content whose file type is an <c>application</c> MIME type, on stdin too, with
    /// Gitleaks' debug line naming the type, and stop reading a file at such a chunk before its first line feed.
    /// </summary>
    [TestMethod]
    public async Task StrictScansSkipApplicationContentWithMimeType()
    {
        using TempDirectory root = TempDirectory.Create();
        File.WriteAllText(Path.Combine(root.Path, "config.toml"), TokenConfig);
        Directory.CreateDirectory(Path.Combine(root.Path, "s"));
        File.WriteAllText(Path.Combine(root.Path, "s", "a.pdf"), "%PDF-1.4\ntoken-555\n");
        File.WriteAllText(
            Path.Combine(root.Path, "s", "x.txt"),
            "token-10101 " + new string('a', 125_000 - 12) + "MZ" + new string('b', 100) + " token-20202\n");

        CliResult stdin = await RunAsync(root.Path, "%PDF-1.4\ntoken-555\n"u8.ToArray(), "stdin", "-c", "config.toml", "--no-banner", "--no-color", "-l", "debug");
        CliResult directory = await RunAsync(root.Path, null, "dir", "s", "-c", "config.toml", "--no-banner", "--no-color", "-l", "debug", "-f", "csv", "-r", "-");

        Assert.AreEqual(0, stdin.ExitCode, stdin.Stderr);
        Assert.Contains("DBG skipping binary file mime_type=application/pdf path=\n", NormalizeLog(stdin.Stderr));
        Assert.AreEqual(1, directory.ExitCode, directory.Stderr);
        Assert.Contains("DBG skipping binary file mime_type=application/pdf path=s/a.pdf\n", NormalizeLog(directory.Stderr));
        Assert.Contains("DBG skipping binary file mime_type=application/vnd.microsoft.portable-executable path=s/x.txt\n", NormalizeLog(directory.Stderr));
        Assert.Contains("token-10101", directory.Stdout);
        Assert.DoesNotContain("token-20202", directory.Stdout);
    }

    /// <summary>
    /// Verifies a strict git scan writes Gitleaks' debug lines for the command it runs, the remote, and the commit
    /// count, and skips the committed config file.
    /// </summary>
    [TestMethod]
    [OSCondition(ConditionMode.Exclude, OperatingSystems.Windows)]
    public async Task GitScanWritesGitleaksDebugLinesAndSkipsConfig()
    {
        using TempDirectory root = TempDirectory.Create();
        await CreateRepositoryAsync(root.Path);

        CliResult result = await RunAsync(root.Path, null, "git", ".", "--no-banner", "--no-color", "-l", "debug", "-f", "csv", "-r", "-");

        Assert.AreEqual(1, result.ExitCode, result.Stderr);
        Assert.DoesNotContain(".gitleaks.toml", result.Stdout);
        Assert.Contains(",a.txt,,token-111,", result.Stdout);
        string log = NormalizeLog(result.Stderr);
        Assert.MatchesRegex(ExecutingLine(), log);
        Assert.Contains(
            "DBG skipping finding links: repository has no configured remote.\nINF 1 commits scanned.\n"
                + "DBG Note: this number might be smaller than expected due to commits with no additions\n",
            log);
    }

    /// <summary>
    /// Verifies a strict git scan names the remote's host, as Gitleaks reads it, when it cannot tell the platform.
    /// </summary>
    [TestMethod]
    public async Task GitScanReportsUnknownRemotePlatform()
    {
        using TempDirectory root = TempDirectory.Create();
        await CreateRepositoryAsync(root.Path);
        await RunGitAsync(root.Path, "remote", "add", "origin", "https://user:pw@Example.com:8443/o/r.git");

        CliResult unknown = await RunAsync(root.Path, null, "git", ".", "--no-banner", "--no-color");
        await RunGitAsync(root.Path, "remote", "set-url", "origin", "git@github.com:o/r.git");
        CliResult github = await RunAsync(root.Path, null, "git", ".", "--no-banner", "--no-color", "-l", "debug");

        Assert.StartsWith(
            "INF Unknown SCM platform. Use --platform to include links in findings. host=Example.com\nINF 1 commits scanned.\n",
            NormalizeLog(unknown.Stderr));
        Assert.Contains("DBG SCM platform parsed from host host=github.com platform=github\n", NormalizeLog(github.Stderr));
    }

    /// <summary>
    /// Verifies a strict git scan logs Git's error lines and keeps the exit status of its findings, as Gitleaks does,
    /// and warns for quoted <c>--log-opts</c> values.
    /// </summary>
    [TestMethod]
    public async Task GitScanLogsGitErrorsAndQuotedLogOptions()
    {
        using TempDirectory root = TempDirectory.Create();
        await CreateRepositoryAsync(root.Path);

        CliResult missing = await RunAsync(root.Path, null, "git", ".", "--no-banner", "--no-color", "--log-opts=nonexistent-ref", "-l", "debug");
        CliResult quoted = await RunAsync(root.Path, null, "git", ".", "--no-banner", "--no-color", "--log-opts='HEAD'");

        Assert.AreEqual(0, missing.ExitCode, missing.Stderr);
        string log = NormalizeLog(missing.Stderr);
        Assert.Contains("ERR [git] fatal: ambiguous argument 'nonexistent-ref': unknown revision or path not in the working tree.\n", log);
        Assert.Contains("ERR error=\"stderr is not empty\"\nDBG command aborted error=\"exit status 128\" cmd=\"", log);
        Assert.Contains(" -C . log -p -U0 nonexistent-ref\"\nINF 0 commits scanned.\n", log);
        Assert.AreEqual(0, quoted.ExitCode, quoted.Stderr);
        Assert.StartsWith(
            "WRN the following `--log-opts` values may not work as expected: ['HEAD']\n"
                + "\tsee https://github.com/gitleaks/gitleaks/issues/1153 for more information\n",
            NormalizeLog(quoted.Stderr));
    }

    private static void WriteTraceFixture(string root)
    {
        File.WriteAllText(
            Path.Combine(root, "config.toml"),
            """
            [[rules]]
            id = "token"
            regex = '''token-[0-9a-z]+'''
            keywords = ["token"]
            entropy = 2.0
            [[rules.allowlists]]
            paths = ['''rule-allowed\.txt''']
            [[rules.allowlists]]
            stopwords = ["stopword"]

            [[rules]]
            id = "generic-thing"
            regex = '''thing-[0-9a-z]+'''
            keywords = ["thing"]

            [[rules]]
            id = "specific-thing"
            regex = '''thing-[0-9]+'''
            keywords = ["thing"]

            [[rules]]
            id = "path-rule"
            path = '''\.pem$'''

            [allowlist]
            paths = ['''skipdir''', '''global-allowed\.txt''']
            regexes = ['''token-allowedbyregex''']
            """);
        string source = Path.Combine(root, "src");
        Directory.CreateDirectory(Path.Combine(source, "skipdir"));
        Directory.CreateDirectory(Path.Combine(source, "sub"));
        File.WriteAllText(Path.Combine(source, "allow.txt"), "token-abc123 gitleaks:allow\n");
        File.WriteAllText(Path.Combine(source, "a.txt"), "token-abc123xyz\n");
        File.WriteAllText(Path.Combine(source, "bin.dat"), "\u007fELF\u0002\u0001\u0001\0token-abc1\n");
        File.WriteAllText(Path.Combine(source, "empty.txt"), string.Empty);
        File.WriteAllText(Path.Combine(source, "enc.txt"), "dG9rZW4tZGVjb2RlZDEyMwo=\n");
        File.WriteAllText(Path.Combine(source, ".gitleaksignore"), "src/sub/t.txt:specific-thing:1\n");
        File.WriteAllText(Path.Combine(source, "global-allowed.txt"), "token-abc777\n");
        File.WriteAllText(Path.Combine(source, "k.pem"), "key\n");
        File.CreateSymbolicLink(Path.Combine(source, "link.txt"), "a.txt");
        File.WriteAllText(Path.Combine(source, "low.txt"), "token-aaaa\n");
        File.WriteAllText(Path.Combine(source, "regex.txt"), "token-allowedbyregex\n");
        File.WriteAllText(Path.Combine(source, "rule-allowed.txt"), "token-abc999\n");
        File.WriteAllText(Path.Combine(source, "skipdir", "x.txt"), "token-abc555\n");
        File.WriteAllText(Path.Combine(source, "stop.txt"), "token-stopword99\n");
        File.WriteAllText(Path.Combine(source, "sub", "t.txt"), "thing-12345\n");
    }

    private async Task CreateRepositoryAsync(string root)
    {
        await RunGitAsync(root, "init", "-q");
        await RunGitAsync(root, "config", "user.name", "Picket Test");
        await RunGitAsync(root, "config", "user.email", "picket@example.com");
        File.WriteAllText(Path.Combine(root, ".gitleaks.toml"), TokenConfig + "# token-4242\n");
        File.WriteAllText(Path.Combine(root, "a.txt"), "token-111\n");
        await RunGitAsync(root, "add", ".");
        await RunGitAsync(root, "commit", "-q", "-m", "one");
    }

    private async Task RunGitAsync(string root, params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo("git")
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root,
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        SetGitEnvironment(process.StartInfo);
        process.Start();
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(TestContext.CancellationToken);
        Task<string> stderr = process.StandardError.ReadToEndAsync(TestContext.CancellationToken);
        await process.WaitForExitAsync(TestContext.CancellationToken);
        _ = await stdout;
        Assert.AreEqual(0, process.ExitCode, await stderr);
    }

    private async Task<CliResult> RunAsync(string root, byte[]? standardInput, params string[] arguments)
    {
        using var process = new Process();
        process.StartInfo = new ProcessStartInfo(CliExecutablePath.Resolve(GetRepositoryRoot(), GetBuildConfiguration()))
        {
            RedirectStandardError = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
            WorkingDirectory = root,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (string argument in arguments)
        {
            process.StartInfo.ArgumentList.Add(argument);
        }

        SetGitEnvironment(process.StartInfo);
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG");
        process.StartInfo.Environment.Remove("GITLEAKS_CONFIG_TOML");
        process.StartInfo.Environment.Remove("PICKET_CONFIG");
        process.StartInfo.Environment.Remove("PICKET_CONFIG_TOML");
        process.StartInfo.Environment.Remove("NO_COLOR");
        process.Start();
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(TestContext.CancellationToken);
        Task<string> stderr = process.StandardError.ReadToEndAsync(TestContext.CancellationToken);
        try
        {
            await process.StandardInput.BaseStream.WriteAsync(standardInput ?? [], TestContext.CancellationToken);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // The command does not read stdin and has exited.
        }

        await process.WaitForExitAsync(TestContext.CancellationToken);
        return new CliResult(process.ExitCode, await stdout, await stderr);
    }

    private static void SetGitEnvironment(ProcessStartInfo startInfo)
    {
        startInfo.Environment["GIT_CONFIG_GLOBAL"] = OperatingSystem.IsWindows() ? "NUL" : "/dev/null";
        startInfo.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
    }

    /// <summary>
    /// Removes color and the clock time that starts each zerolog line.
    /// </summary>
    private static string NormalizeLog(string text)
    {
        return ClockTime().Replace(AnsiEscape().Replace(text, string.Empty), string.Empty);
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

    private static string GetBuildConfiguration()
    {
        string? directory = AppContext.BaseDirectory;
        while (directory is not null)
        {
            var info = new DirectoryInfo(directory);
            if (info.Parent?.Name.Equals("bin", StringComparison.Ordinal) == true)
            {
                return info.Name;
            }

            directory = info.Parent?.FullName;
        }

        return "Debug";
    }

    [GeneratedRegex("\u001b\\[[0-9;]*m")]
    private static partial Regex AnsiEscape();

    [GeneratedRegex("(?m)^[0-9]{1,2}:[0-9]{2}[AP]M ")]
    private static partial Regex ClockTime();

    [GeneratedRegex("DBG executing: \\S*git -C \\. log -p -U0 --full-history --all --diff-filter=tuxdb\n")]
    private static partial Regex ExecutingLine();
}

using Picket.Engine;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Picket;

internal static partial class Program
{
    /// <summary>
    /// Returns the command Gitleaks runs for a strict git scan, as its <c>executing:</c> debug line and
    /// <c>command aborted</c> field print it with Go's <c>exec.Cmd.String</c> (sources/git.go).
    /// </summary>
    /// <remarks>
    /// Picket runs its own <c>git</c> arguments; this string names the command Gitleaks would run so strict logs match.
    /// </remarks>
    static string FormatGitleaksGitCommand(string source, bool staged, bool preCommit, string? logOptions)
    {
        var builder = new StringBuilder(LookGitPath() ?? "git");
        builder.Append(" -C ").Append(GoStringsFilepath.Clean(source));
        if (staged || preCommit)
        {
            builder.Append(" diff -U0 --no-ext-diff");
            if (staged)
            {
                builder.Append(" --staged");
            }

            return builder.Append(" .").ToString();
        }

        builder.Append(" log -p -U0 ");
        return (string.IsNullOrEmpty(logOptions)
            ? builder.Append("--full-history --all --diff-filter=tuxdb")
            : builder.Append(logOptions)).ToString();
    }

    /// <summary>
    /// Writes what Gitleaks logs once Git exits: the error that ends the scan when Git wrote an error line, then the
    /// failed command when Git exited with an error (sources/git.go <c>Fragments</c>).
    /// </summary>
    static void WriteGitleaksGitExit(CompatibilityConsoleOptions consoleOptions, string command, int exitCode, bool hadErrors)
    {
        if (hadErrors)
        {
            CompatibilityConsoleWriter.WriteError(consoleOptions, string.Empty, ("error", "stderr is not empty"));
        }

        if (exitCode != 0)
        {
            CompatibilityConsoleWriter.WriteDebug(
                consoleOptions,
                "command aborted",
                ("error", "exit status " + exitCode.ToString(CultureInfo.InvariantCulture)),
                ("cmd", command));
        }
    }

    /// <summary>
    /// Writes Gitleaks' trace line for each global allowlist that lists a file's commit. Gitleaks logs it and still
    /// reads the file; the scan skips the commit later (sources/git.go <c>Fragments</c>).
    /// </summary>
    static void WriteGitleaksAllowedCommit(CompiledRuleSet rules, string commit)
    {
        GitleaksLog? log = s_gitleaksDebugLog;
        if (log is null)
        {
            return;
        }

        string lowerCommit = commit.ToLowerInvariant();
        foreach (CompiledAllowlist allowlist in rules.Allowlists)
        {
            // A validated allowlist looks commits up in a map, and CommitAllowed then returns an empty commit.
            if (allowlist.Allowlist.Commits.Contains(lowerCommit, StringComparer.Ordinal))
            {
                log.Trace("skipping commit: global allowlist", ("allowed-commit", string.Empty));
            }
        }
    }

    /// <summary>
    /// Writes the warning Gitleaks gives for <c>--log-opts</c> values wrapped in quotes (sources/git.go
    /// <c>NewGitLogCmdContext</c>, gitleaks#1153).
    /// </summary>
    static void WriteQuotedGitLogOptionsWarning(CompatibilityConsoleOptions consoleOptions, string? logOptions)
    {
        if (string.IsNullOrEmpty(logOptions))
        {
            return;
        }

        // Go splits on every space and matches ^(?:"[^"]+"|'[^']+')$ against each part.
        List<string>? quoted = null;
        foreach (string part in logOptions.Split(' '))
        {
            if (part.Length >= 3
                && (part[0] == '"' || part[0] == '\'')
                && part[^1] == part[0]
                && part.AsSpan(1, part.Length - 2).IndexOf(part[0]) < 0)
            {
                (quoted ??= []).Add(part);
            }
        }

        if (quoted is not null)
        {
            CompatibilityConsoleWriter.WriteWarning(
                consoleOptions,
                string.Concat(
                    "the following `--log-opts` values may not work as expected: [",
                    string.Join(' ', quoted),
                    "]\n\tsee https://github.com/gitleaks/gitleaks/issues/1153 for more information"));
        }
    }

    /// <summary>
    /// Resolves <c>git</c> as Go's <c>exec.LookPath</c> does, or returns <see langword="null" /> when Go would keep the
    /// bare name: when the file is not found or is found through a relative <c>PATH</c> entry.
    /// </summary>
    static string? LookGitPath()
    {
        string path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        if (OperatingSystem.IsWindows())
        {
            // os/exec/lp_windows.go: each PATH entry, with each PATHEXT extension in lowercase.
            string pathExt = Environment.GetEnvironmentVariable("PATHEXT") ?? string.Empty;
            string[] extensions = pathExt.Length == 0
                ? [".com", ".exe", ".bat", ".cmd"]
                : pathExt.ToLowerInvariant().Split(';', StringSplitOptions.RemoveEmptyEntries);
            foreach (string directory in path.Split(';'))
            {
                string trimmed = directory.Trim('"');
                if (trimmed.Length == 0 || !Path.IsPathFullyQualified(trimmed))
                {
                    continue;
                }

                foreach (string extension in extensions)
                {
                    string candidate = GoStringsFilepath.Join(trimmed, "git" + extension);
                    if (File.Exists(candidate))
                    {
                        return candidate;
                    }
                }
            }

            return null;
        }

        // os/exec/lp_unix.go: an empty entry means ".", and a match through a relative entry is ErrDot.
        foreach (string directory in path.Split(':'))
        {
            string candidate = GoStringsFilepath.Join(directory.Length == 0 ? "." : directory, "git");
            if (!File.Exists(candidate)
                || (File.GetUnixFileMode(candidate) & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) == 0)
            {
                continue;
            }

            return candidate.StartsWith('/') ? candidate : null;
        }

        return null;
    }

    /// <summary>
    /// Resolves the finding-link platform and remote of a strict git scan with Gitleaks' log lines
    /// (sources/git.go <c>NewRemoteInfoContext</c>).
    /// </summary>
    static void CreateGitleaksLinkContext(
        string root,
        bool disableLinks,
        string? platform,
        CompatibilityConsoleOptions consoleOptions,
        out string scmPlatform,
        out string remoteUrl)
    {
        scmPlatform = disableLinks ? "none" : NormalizeScmPlatform(platform);
        remoteUrl = string.Empty;
        if (scmPlatform == "none")
        {
            return;
        }

        if (!TryReadGitRemoteUrl(root, out string url, out string host, out string error))
        {
            if (error.Contains("No remote configured", StringComparison.Ordinal))
            {
                CompatibilityConsoleWriter.WriteDebug(consoleOptions, "skipping finding links: repository has no configured remote.");
                scmPlatform = "none";
            }
            else
            {
                CompatibilityConsoleWriter.WriteError(consoleOptions, "skipping finding links: unable to parse remote URL", ("error", error));
            }

            return;
        }

        remoteUrl = url;
        if (scmPlatform != "unknown")
        {
            return;
        }

        scmPlatform = GetScmPlatformFromRemoteUrl(remoteUrl);
        if (scmPlatform == "unknown")
        {
            CompatibilityConsoleWriter.WriteInfo(
                consoleOptions,
                "Unknown SCM platform. Use --platform to include links in findings.",
                ("host", host));
        }
        else
        {
            CompatibilityConsoleWriter.WriteDebug(
                consoleOptions,
                "SCM platform parsed from host",
                ("host", host),
                ("platform", scmPlatform));
        }
    }

    /// <summary>
    /// Runs <c>git ls-remote --quiet --get-url</c> and returns the normalized remote, or the error text Gitleaks'
    /// <c>getRemoteUrl</c> would wrap, with the remote's host as Gitleaks logs it.
    /// </summary>
    static bool TryReadGitRemoteUrl(string root, out string remoteUrl, out string host, out string error)
    {
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("git")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            },
        };
        AddGitRemoteArguments(process.StartInfo, "-C", root, "ls-remote", "--quiet", "--get-url");
        try
        {
            if (!process.Start())
            {
                remoteUrl = string.Empty;
                host = string.Empty;
                error = "exec: \"git\": executable file not found in $PATH";
                return false;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            remoteUrl = string.Empty;
            host = string.Empty;
            error = "exec: \"git\": executable file not found in $PATH";
            return false;
        }

        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        string output = process.StandardOutput.ReadToEnd().Trim();
        string stderr = stderrTask.GetAwaiter().GetResult().Trim();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            string exitCode = process.ExitCode.ToString(CultureInfo.InvariantCulture);
            remoteUrl = string.Empty;
            host = string.Empty;
            error = string.Concat("command failed (", exitCode, "): exit status ", exitCode, ", stderr: ", stderr);
            return false;
        }

        remoteUrl = NormalizeRemoteUrl(output);
        host = GetGoUrlHostname(TryNormalizeSshRemoteUrl(output, out string sshRemoteUrl) ? sshRemoteUrl : output);
        error = string.Empty;
        return true;
    }

    /// <summary>
    /// Returns the host of a remote URL as Go's <c>url.URL.Hostname</c> does: without user information, port, or IPv6
    /// brackets, and in its original case.
    /// </summary>
    static string GetGoUrlHostname(string remoteUrl)
    {
        // net/url Parse drops the fragment and query, then reads //authority after a valid scheme.
        string value = remoteUrl;
        int cut = value.IndexOfAny(['#', '?']);
        if (cut >= 0)
        {
            value = value[..cut];
        }

        int colon = value.IndexOf(':');
        if (colon <= 0 || !char.IsAsciiLetter(value[0]))
        {
            return string.Empty;
        }

        for (int i = 1; i < colon; i++)
        {
            char c = value[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.'))
            {
                return string.Empty;
            }
        }

        ReadOnlySpan<char> rest = value.AsSpan(colon + 1);
        if (!rest.StartsWith("//", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        rest = rest[2..];
        int slash = rest.IndexOf('/');
        ReadOnlySpan<char> authority = slash < 0 ? rest : rest[..slash];
        int at = authority.LastIndexOf('@');
        ReadOnlySpan<char> host = at < 0 ? authority : authority[(at + 1)..];

        // url.splitHostPort: drop a ":digits" port, then the brackets of an IPv6 literal.
        int portColon = host.LastIndexOf(':');
        if (portColon >= 0 && host[(portColon + 1)..].IndexOfAnyExceptInRange('0', '9') < 0)
        {
            host = host[..portColon];
        }

        if (host.Length >= 2 && host[0] == '[' && host[^1] == ']')
        {
            host = host[1..^1];
        }

        return host.ToString();
    }
}

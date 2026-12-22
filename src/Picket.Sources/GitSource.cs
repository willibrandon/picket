using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace Picket.Sources;

/// <summary>
/// Enumerates git patch fragments for compatibility-mode scans.
/// </summary>
public static class GitSource
{
    // bufio.Scanner's default token limit (bufio.MaxScanTokenSize): a line and its line feed must fit in 64 KiB.
    private const int MaxCommitHeaderLineBytes = 64 * 1024;

    private static readonly string[] s_benignGitWarningFragments =
    [
        "exhaustive rename detection was skipped",
        "inexact rename detection was skipped",
        "you may want to set your diff.renameLimit",
        "See \"git help gc\" for manual housekeeping",
        "Auto packing the repository in background for optimum performance",
    ];

    /// <summary>
    /// Enumerates added git patch fragments selected by the supplied options.
    /// </summary>
    /// <param name="options">The git scan options.</param>
    /// <returns>The added patch fragments in git output order.</returns>
    public static IReadOnlyList<GitPatchFragment> Enumerate(GitScanOptions options)
    {
        var fragments = new List<GitPatchFragment>();
        _ = Enumerate(options, fragments.Add);
        return fragments;
    }

    internal static int Enumerate(
        GitScanOptions options,
        Action<GitPatchFragment> fragmentSink)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(fragmentSink);

        using Process process = CreateGitProcess(options);
        try
        {
            if (!process.Start())
            {
                throw new InvalidOperationException("could not start git");
            }
        }
        catch (Win32Exception exception)
        {
            throw new InvalidOperationException("could not start git", exception);
        }

        Task<string> stderrTask = ReadGitStandardErrorAsync(process.StandardError, options.WarningSink, options.ErrorLineSink);
        int commitCount;
        try
        {
            commitCount = ParsePatch(process.StandardOutput.BaseStream, options, fragmentSink);
        }
        catch
        {
            TryKill(process);
            process.WaitForExit();
            _ = stderrTask.GetAwaiter().GetResult();
            throw;
        }

        bool cancelled = IsCancellationRequested(options);
        if (cancelled)
        {
            TryKill(process);
        }

        process.WaitForExit();
        string stderr = stderrTask.GetAwaiter().GetResult().Trim();
        if (options.ErrorLineSink is not null)
        {
            if (!cancelled)
            {
                options.ExitSink?.Invoke(process.ExitCode, stderr.Length != 0);
            }

            return commitCount;
        }

        if (!cancelled && (process.ExitCode != 0 || stderr.Length != 0))
        {
            throw new InvalidOperationException(stderr.Length == 0 ? $"git exited with code {process.ExitCode}" : stderr);
        }

        return commitCount;
    }

    /// <summary>
    /// Streams recognized non-fatal Git diagnostics to the warning sink and returns all other stderr text.
    /// </summary>
    /// <param name="stderr">The Git standard error reader.</param>
    /// <param name="warningSink">The optional sink for recognized non-fatal diagnostics.</param>
    /// <param name="errorLineSink">The optional sink that receives each other line as Git writes it.</param>
    /// <returns>The unrecognized standard error text.</returns>
    internal static async Task<string> ReadGitStandardErrorAsync(
        TextReader stderr,
        Action<string>? warningSink,
        Action<string>? errorLineSink = null)
    {
        ArgumentNullException.ThrowIfNull(stderr);

        var errors = new StringBuilder();
        while (await stderr.ReadLineAsync().ConfigureAwait(false) is string line)
        {
            if (IsBenignGitWarning(line))
            {
                warningSink?.Invoke(line);
                continue;
            }

            errorLineSink?.Invoke(line);
            if (errors.Length != 0)
            {
                errors.Append('\n');
            }

            errors.Append(line);
        }

        return errors.ToString();
    }

    private static Process CreateGitProcess(GitScanOptions options)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo("git")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                StandardErrorEncoding = Encoding.UTF8,
                UseShellExecute = false,
            },
        };

        if (options.Staged || options.PreCommit)
        {
            AddArguments(process.StartInfo, "-C", options.Root, "diff", "-U0", "--no-ext-diff");
            if (options.Staged)
            {
                process.StartInfo.ArgumentList.Add("--staged");
            }

            process.StartInfo.ArgumentList.Add(".");
            return process;
        }

        AddArguments(process.StartInfo, "-C", options.Root, "log", "-p", "-U0", "--date=iso-strict", "--no-ext-diff");
        if (options.LogOptions.Length == 0)
        {
            AddArguments(process.StartInfo, "--full-history", "--all", "--diff-filter=tuxdb");
            return process;
        }

        foreach (string argument in options.LogOptions.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!IsSafeLogOptionArgument(argument))
            {
                throw new InvalidOperationException($"unsafe git log option: {argument}");
            }

            process.StartInfo.ArgumentList.Add(argument);
        }

        return process;
    }

    private static bool IsSafeLogOptionArgument(string argument)
    {
        if (!argument.StartsWith('-'))
        {
            return true;
        }

        if (argument is "--all"
            or "--branches"
            or "--tags"
            or "--remotes"
            or "--full-history"
            or "--first-parent"
            or "--ancestry-path"
            or "--no-merges"
            or "--merges"
            or "--regexp-ignore-case"
            or "--fixed-strings"
            or "--extended-regexp")
        {
            return true;
        }

        if (argument is "--since"
            or "--after"
            or "--until"
            or "--before"
            or "--author"
            or "--committer"
            or "--grep"
            or "--max-count"
            or "--skip"
            or "--diff-filter")
        {
            return true;
        }

        if (argument.StartsWith("--branches=", StringComparison.Ordinal)
            || argument.StartsWith("--tags=", StringComparison.Ordinal)
            || argument.StartsWith("--remotes=", StringComparison.Ordinal)
            || argument.StartsWith("--since=", StringComparison.Ordinal)
            || argument.StartsWith("--after=", StringComparison.Ordinal)
            || argument.StartsWith("--until=", StringComparison.Ordinal)
            || argument.StartsWith("--before=", StringComparison.Ordinal)
            || argument.StartsWith("--author=", StringComparison.Ordinal)
            || argument.StartsWith("--committer=", StringComparison.Ordinal)
            || argument.StartsWith("--grep=", StringComparison.Ordinal)
            || argument.StartsWith("--max-count=", StringComparison.Ordinal)
            || argument.StartsWith("--skip=", StringComparison.Ordinal)
            || argument.StartsWith("--diff-filter=", StringComparison.Ordinal))
        {
            return true;
        }

        return IsSafeShortMaxCountOption(argument);
    }

    private static bool IsSafeShortMaxCountOption(string argument)
    {
        if (argument.Equals("-n", StringComparison.Ordinal))
        {
            return true;
        }

        if (!argument.StartsWith("-n", StringComparison.Ordinal) || argument.Length == 2)
        {
            return false;
        }

        for (int i = 2; i < argument.Length; i++)
        {
            if (!char.IsDigit(argument[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static void AddArguments(ProcessStartInfo startInfo, params string[] arguments)
    {
        foreach (string argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }
    }

    /// <summary>
    /// Parses raw git patch output into scan fragments.
    /// </summary>
    /// <param name="stream">The raw git patch stream.</param>
    /// <param name="options">The active git scan options.</param>
    /// <returns>The parsed added-line fragments.</returns>
    internal static List<GitPatchFragment> ParsePatch(Stream stream, GitScanOptions options)
    {
        var fragments = new List<GitPatchFragment>();
        _ = ParsePatch(stream, options, fragments.Add);
        return fragments;
    }

    internal static int ParsePatch(
        Stream stream,
        GitScanOptions options,
        Action<GitPatchFragment> fragmentSink)
    {
        ArgumentNullException.ThrowIfNull(stream);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(fragmentSink);

        using var reader = new GitPatchLineReader(stream, () => IsCancellationRequested(options));
        var commits = new HashSet<string>(StringComparer.Ordinal);
        string commit = string.Empty;
        string author = string.Empty;
        string email = string.Empty;
        string date = string.Empty;
        string message = string.Empty;
        string? diffFilePath = null;
        string? filePath = null;
        int hunkStartLine = 0;
        var headerLines = new List<string>();
        var addedBytes = new ArrayBufferWriter<byte>();
        bool hasAddedLines = false;
        bool readingHeader = false;
        bool headerTooLong = false;
        bool diffBinaryProcessed = false;
        bool diffDeleted = false;
        bool previousPatchLineWasAdded = false;
        bool removeFinalAddedLineEnding = false;
        bool inDiffFile = false;
        bool diffBinary = false;
        bool diffFileCommitReported = false;

        byte[]? rawLine;
        while ((rawLine = reader.ReadLine()) is not null)
        {
            if (IsCancellationRequested(options))
            {
                break;
            }

            ReadOnlySpan<byte> line = TrimLineEnding(rawLine);
            if (readingHeader && !line.StartsWith("commit "u8) && !line.StartsWith("diff --git "u8))
            {
                // go-gitdiff reads the lines after the commit line with a bufio.Scanner, which gives up on a line of
                // 64 KiB or more; Gitleaks then has no commit header for the commit's files (gitdiff/parser.go Parse).
                int lineBytes = rawLine.Length != 0 && rawLine[^1] == (byte)'\n' ? rawLine.Length - 1 : rawLine.Length;
                headerTooLong |= lineBytes >= MaxCommitHeaderLineBytes;
                headerLines.Add(DecodeText(line));
            }

            if (line.StartsWith("commit "u8))
            {
                FlushFragment();
                EndDiffFile();
                commit = DecodeText(line["commit ".Length..]).Trim();
                author = string.Empty;
                email = string.Empty;
                date = string.Empty;
                message = string.Empty;
                diffFilePath = null;
                filePath = null;
                hunkStartLine = 0;
                headerLines.Clear();
                readingHeader = true;
                headerTooLong = false;
                diffBinaryProcessed = false;
                diffDeleted = false;
                previousPatchLineWasAdded = false;
                removeFinalAddedLineEnding = false;
                continue;
            }

            if (line.StartsWith("Author: "u8))
            {
                (author, email) = ParseAuthor(DecodeText(line["Author: ".Length..]));
                continue;
            }

            if (line.StartsWith("Date: "u8))
            {
                date = FormatGitDate(DecodeText(line["Date: ".Length..]).Trim());
                continue;
            }

            if (line.StartsWith("diff --git "u8))
            {
                FlushFragment();
                EndDiffFile();
                inDiffFile = true;
                diffBinary = false;
                diffFileCommitReported = false;
                if (readingHeader)
                {
                    readingHeader = false;
                    if (headerTooLong)
                    {
                        commit = string.Empty;
                        author = string.Empty;
                        email = string.Empty;
                        date = string.Empty;
                        message = string.Empty;
                    }
                    else
                    {
                        message = CreateMessage(headerLines);
                    }
                }

                diffFilePath = ParseDiffNewFilePath(DecodeText(line));
                filePath = null;
                hunkStartLine = 0;
                diffBinaryProcessed = false;
                diffDeleted = false;
                previousPatchLineWasAdded = false;
                removeFinalAddedLineEnding = false;
                continue;
            }

            if (line.StartsWith("deleted file mode "u8))
            {
                diffDeleted = true;
                continue;
            }

            if (readingHeader)
            {
                continue;
            }

            if (hunkStartLine == 0 && line.StartsWith("+++ "u8))
            {
                FlushFragment();
                filePath = ParseNewFilePath(DecodeText(line));
                diffFilePath = filePath ?? diffFilePath;
                hunkStartLine = 0;
                continue;
            }

            if (IsBinaryDiffLine(line))
            {
                diffBinary = true;
                if (!diffDeleted && !diffBinaryProcessed && diffFilePath is not null)
                {
                    ReportDiffFileCommit();
                    bool yielded = AddArchiveFragments(
                        options,
                        fragmentSink,
                        diffFilePath,
                        commit,
                        author,
                        email,
                        date,
                        message,
                        out byte[]? blob);
                    if (!yielded && options.ReportBinaryFiles)
                    {
                        yielded = AddBinaryFileFragment(
                            options,
                            fragmentSink,
                            diffFilePath,
                            commit,
                            author,
                            email,
                            date,
                            message,
                            blob);
                    }

                    if (yielded && commit.Length != 0)
                    {
                        commits.Add(commit);
                    }

                    diffBinaryProcessed = true;
                }

                previousPatchLineWasAdded = false;
                continue;
            }

            if (line.StartsWith("@@ "u8))
            {
                FlushFragment();
                hunkStartLine = ParseNewStartLineBytes(line);
                if (!diffDeleted && filePath is not null && commit.Length != 0)
                {
                    commits.Add(commit);
                }

                previousPatchLineWasAdded = false;
                continue;
            }

            if (hunkStartLine != 0 && filePath is not null && line.Length != 0 && line[0] == (byte)'+')
            {
                ReadOnlySpan<byte> addedLine = rawLine.AsSpan(1);
                addedLine.CopyTo(addedBytes.GetSpan(addedLine.Length));
                addedBytes.Advance(addedLine.Length);
                hasAddedLines = true;
                previousPatchLineWasAdded = true;
                removeFinalAddedLineEnding = false;
                continue;
            }

            if (previousPatchLineWasAdded && IsNoNewlineMarker(line))
            {
                removeFinalAddedLineEnding = true;
            }

            previousPatchLineWasAdded = false;
        }

        FlushFragment();
        EndDiffFile();
        return commits.Count;

        // Gitleaks checks the commit allowlist once for each file it reads, before it yields the file's fragments.
        void ReportDiffFileCommit()
        {
            if (!inDiffFile
                || diffFileCommitReported
                || diffDeleted
                || commit.Length == 0
                || options.DiffFileCommitSink is null
                || (diffBinary && (diffFilePath is null || !ArchiveReader.IsArchivePath(diffFilePath))))
            {
                return;
            }

            diffFileCommitReported = true;
            options.DiffFileCommitSink(commit);
        }

        void EndDiffFile()
        {
            ReportDiffFileCommit();
            inDiffFile = false;
        }

        void FlushFragment()
        {
            if (filePath is null || hunkStartLine == 0 || !hasAddedLines)
            {
                addedBytes.Clear();
                hasAddedLines = false;
                previousPatchLineWasAdded = false;
                removeFinalAddedLineEnding = false;
                return;
            }

            ReportDiffFileCommit();
            ReadOnlySpan<byte> input = addedBytes.WrittenSpan;
            if (removeFinalAddedLineEnding && input.EndsWith("\n"u8))
            {
                input = input[..^1];
            }

            fragmentSink(new GitPatchFragment(
                input.ToArray(),
                filePath,
                hunkStartLine,
                commit,
                author,
                email,
                date,
                message));
            addedBytes.Clear();
            hasAddedLines = false;
            previousPatchLineWasAdded = false;
            removeFinalAddedLineEnding = false;
        }
    }

    private static bool AddArchiveFragments(
        GitScanOptions options,
        Action<GitPatchFragment> fragmentSink,
        string filePath,
        string commit,
        string author,
        string email,
        string date,
        string message,
        out byte[]? blob)
    {
        blob = null;
        if (options.MaxArchiveDepth == 0)
        {
            // Gitleaks still sends an archive blob through its archive depth check, which skips it (sources/file.go).
            if (options.SkippedArchiveSink is not null
                && !options.IdentifyArchivesByContent
                && ArchiveReader.IsArchivePath(filePath))
            {
                options.SkippedArchiveSink(filePath);
            }

            return false;
        }

        if (IsCancellationRequested(options))
        {
            return false;
        }

        if (!options.IdentifyArchivesByContent && !ArchiveReader.IsArchivePath(filePath))
        {
            return false;
        }

        blob = ReadGitBlob(options, commit, filePath);
        if (blob is null || !ArchiveReader.IsArchiveContent(blob))
        {
            return false;
        }

        var entries = new List<ArchiveEntry>();
        if (!ArchiveReader.TryReadBytesEntries(
            blob,
            filePath,
            options.MaxArchiveDepth,
            options.MaxArchiveEntries,
            options.MaxArchiveBytes,
            options.MaxArchiveCompressionRatio,
            options.MaxTargetBytes,
            options.IsPathAllowed,
            options.WarningSink,
            options.IsCancellationRequested,
            entries,
            options.SkippedArchiveSink))
        {
            return false;
        }

        foreach (ArchiveEntry entry in entries)
        {
            fragmentSink(new GitPatchFragment(
                entry.Content,
                entry.DisplayPath,
                1,
                commit,
                author,
                email,
                date,
                message));
        }

        return entries.Count != 0;
    }

    private static bool AddBinaryFileFragment(
        GitScanOptions options,
        Action<GitPatchFragment> fragmentSink,
        string filePath,
        string commit,
        string author,
        string email,
        string date,
        string message,
        byte[]? blob)
    {
        // Path-only rules do not read content, so the fragment carries no bytes. The blob is read only when archive
        // identification already needed it, and its size is looked up only when --max-target-megabytes applies.
        if (IsCancellationRequested(options))
        {
            return false;
        }

        if (options.MaxTargetBytes.HasValue)
        {
            long size;
            if (blob is not null)
            {
                size = blob.LongLength;
            }
            else if (!TryReadGitBlobSize(options, commit, filePath, out size))
            {
                return false;
            }

            if (size > options.MaxTargetBytes.Value)
            {
                return false;
            }
        }

        fragmentSink(new GitPatchFragment(
            ReadOnlyMemory<byte>.Empty,
            filePath,
            0,
            commit,
            author,
            email,
            date,
            message)
        {
            IsBinary = true,
        });
        return true;
    }

    private static bool IsNoNewlineMarker(ReadOnlySpan<byte> line)
    {
        // Git localizes the marker text, but every supported form starts with "\ ".
        return line.StartsWith("\\ "u8);
    }

    private static bool IsBenignGitWarning(string line)
    {
        for (int i = 0; i < s_benignGitWarningFragments.Length; i++)
        {
            if (line.Contains(s_benignGitWarningFragments[i], StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static byte[]? ReadGitBlob(GitScanOptions options, string commit, string filePath)
    {
        if (commit.Length == 0 && options.PreCommit && !options.Staged)
        {
            return ReadWorktreeBlob(options.Root, filePath);
        }

        string revision = commit.Length == 0 ? $":{filePath}" : $"{commit}:{filePath}";
        using Process process = CreateGitShowProcess(options.Root, revision);
        try
        {
            if (!process.Start())
            {
                return null;
            }
        }
        catch (Win32Exception)
        {
            return null;
        }

        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        using var stream = new MemoryStream();
        byte[] buffer = new byte[81920];
        int read;
        while ((read = process.StandardOutput.BaseStream.Read(buffer, 0, buffer.Length)) != 0)
        {
            if (IsCancellationRequested(options))
            {
                TryKill(process);
                break;
            }

            stream.Write(buffer, 0, read);
        }

        if (IsCancellationRequested(options))
        {
            TryKill(process);
        }

        process.WaitForExit();
        _ = stderrTask.GetAwaiter().GetResult();
        return process.ExitCode == 0 && !IsCancellationRequested(options) ? stream.ToArray() : null;
    }

    private static bool TryReadGitBlobSize(GitScanOptions options, string commit, string filePath, out long size)
    {
        size = 0;
        if (commit.Length == 0 && options.PreCommit && !options.Staged)
        {
            string path = Path.GetFullPath(Path.Combine(options.Root, filePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!IsPathWithinRoot(options.Root, path) || !File.Exists(path))
            {
                return false;
            }

            size = new FileInfo(path).Length;
            return true;
        }

        string revision = commit.Length == 0 ? $":{filePath}" : $"{commit}:{filePath}";
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo("git")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            },
        };
        AddArguments(process.StartInfo, "-C", options.Root, "cat-file", "-s", revision);
        try
        {
            if (!process.Start())
            {
                return false;
            }
        }
        catch (Win32Exception)
        {
            return false;
        }

        Task<string> stderrTask = process.StandardError.ReadToEndAsync();
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        _ = stderrTask.GetAwaiter().GetResult();
        return process.ExitCode == 0
            && long.TryParse(output.AsSpan().Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out size);
    }

    private static Process CreateGitShowProcess(string root, string revision)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo("git")
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            },
        };
        AddArguments(process.StartInfo, "-C", root, "show", revision);
        return process;
    }

    private static byte[]? ReadWorktreeBlob(string root, string filePath)
    {
        string path = Path.GetFullPath(Path.Combine(root, filePath.Replace('/', Path.DirectorySeparatorChar)));
        if (!IsPathWithinRoot(root, path) || !File.Exists(path))
        {
            return null;
        }

        return File.ReadAllBytes(path);
    }

    private static bool IsPathWithinRoot(string root, string path)
    {
        string normalizedRoot = Path.GetFullPath(root);
        StringComparison comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        return path.Equals(normalizedRoot, comparison)
            || path.StartsWith(normalizedRoot + Path.DirectorySeparatorChar, comparison);
    }

    private static bool IsCancellationRequested(GitScanOptions options)
    {
        return options.IsCancellationRequested is not null && options.IsCancellationRequested();
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
        {
        }
    }

    private static (string Author, string Email) ParseAuthor(string value)
    {
        int emailStart = value.LastIndexOf(" <", StringComparison.Ordinal);
        if (emailStart < 0 || !value.EndsWith('>'))
        {
            return (value.Trim(), string.Empty);
        }

        string author = value[..emailStart].Trim();
        string email = value[(emailStart + 2)..^1].Trim();
        return (author, email);
    }

    private static string FormatGitDate(string value)
    {
        return DateTimeOffset.TryParse(
            value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AllowWhiteSpaces,
            out DateTimeOffset date)
            ? date.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture)
            : value;
    }

    /// <summary>
    /// Builds a commit message from the lines git log prints after the commit line, as go-gitdiff's
    /// <c>PatchHeader.Message</c> does for Gitleaks (gitdiff/patch_header.go parseHeaderPretty).
    /// </summary>
    /// <remarks>
    /// The header fields end at the first blank line. The title joins the trimmed lines up to the next blank line
    /// with spaces, and the first title line's leading white space, git's indent included, is the indent. Body lines
    /// lose trailing white space and then that indent, and blank lines between them become one blank line.
    /// </remarks>
    private static string CreateMessage(List<string> headerLines)
    {
        int index = 0;
        while (index < headerLines.Count && !string.IsNullOrWhiteSpace(headerLines[index]))
        {
            index++;
        }

        index++;
        var title = new StringBuilder();
        string indent = string.Empty;
        for (int titleLine = 0; index < headerLines.Count; index++, titleLine++)
        {
            string line = headerLines[index];
            string trimmed = line.Trim();
            if (trimmed.Length == 0)
            {
                index++;
                break;
            }

            if (titleLine == 0)
            {
                indent = line[..(line.Length - line.TrimStart().Length)];
            }

            if (title.Length != 0)
            {
                title.Append(' ');
            }

            title.Append(trimmed);
        }

        if (title.Length == 0)
        {
            return string.Empty;
        }

        var body = new StringBuilder();
        int blankLines = 0;
        for (; index < headerLines.Count; index++)
        {
            string line = headerLines[index].TrimEnd();
            if (indent.Length != 0 && line.StartsWith(indent, StringComparison.Ordinal))
            {
                line = line[indent.Length..];
            }

            if (line.Length == 0)
            {
                blankLines++;
                continue;
            }

            if (body.Length != 0)
            {
                body.Append(blankLines > 0 ? "\n\n" : "\n");
            }

            blankLines = 0;
            body.Append(line);
        }

        return body.Length == 0 ? title.ToString() : string.Concat(title.ToString(), "\n\n", body.ToString());
    }

    private static string? ParseNewFilePath(string line)
    {
        string path = ParseGitPath(line.AsSpan("+++ ".Length));
        if (path.Equals("/dev/null", StringComparison.Ordinal))
        {
            return null;
        }

        return path.StartsWith("b/", StringComparison.Ordinal) ? path[2..] : path;
    }

    private static string? ParseDiffNewFilePath(string line)
    {
        ReadOnlySpan<char> text = line.AsSpan("diff --git ".Length);
        if (!text.IsEmpty && text[0] == '"')
        {
            if (!TryParseQuotedGitPath(text, out _, out int firstPathLength))
            {
                return null;
            }

            text = text[firstPathLength..].TrimStart();
            if (!TryParseQuotedGitPath(text, out string? quotedPath, out _))
            {
                return null;
            }

            return quotedPath.StartsWith("b/", StringComparison.Ordinal) ? quotedPath[2..] : quotedPath;
        }

        int newPathIndex = text.IndexOf(" b/", StringComparison.Ordinal);
        if (newPathIndex < 0)
        {
            return null;
        }

        return text[(newPathIndex + 3)..].Trim().ToString();
    }

    private static bool IsBinaryDiffLine(ReadOnlySpan<byte> line)
    {
        return line.StartsWith("Binary files "u8)
            || line.SequenceEqual("GIT binary patch"u8);
    }

    private static int ParseNewStartLine(string line)
    {
        return ParseNewStartLineBytes(Encoding.UTF8.GetBytes(line));
    }

    private static int ParseNewStartLineBytes(ReadOnlySpan<byte> line)
    {
        int plusIndex = line.IndexOf((byte)'+');
        if (plusIndex < 0)
        {
            return 0;
        }

        int start = plusIndex + 1;
        int end = start;
        while (end < line.Length && line[end] is >= (byte)'0' and <= (byte)'9')
        {
            end++;
        }

        return end != start && int.TryParse(Encoding.ASCII.GetString(line[start..end]), CultureInfo.InvariantCulture, out int startLine)
            ? startLine
            : 0;
    }

    private static ReadOnlySpan<byte> TrimLineEnding(ReadOnlySpan<byte> line)
    {
        if (!line.IsEmpty && line[^1] == (byte)'\n')
        {
            line = line[..^1];
        }

        return !line.IsEmpty && line[^1] == (byte)'\r' ? line[..^1] : line;
    }

    private static string DecodeText(ReadOnlySpan<byte> value)
    {
        return Encoding.UTF8.GetString(value);
    }

    private static string ParseGitPath(ReadOnlySpan<char> value)
    {
        value = value.Trim();
        return !value.IsEmpty && value[0] == '"' && TryParseQuotedGitPath(value, out string? path, out _)
            ? path
            : value.ToString();
    }

    private static bool TryParseQuotedGitPath(ReadOnlySpan<char> value, out string path, out int consumed)
    {
        path = string.Empty;
        consumed = 0;
        if (value.Length < 2 || value[0] != '"')
        {
            return false;
        }

        var bytes = new ArrayBufferWriter<byte>(value.Length);
        for (int i = 1; i < value.Length; i++)
        {
            char current = value[i];
            if (current == '"')
            {
                path = Encoding.UTF8.GetString(bytes.WrittenSpan);
                consumed = i + 1;
                return true;
            }

            if (current == '\\' && i + 1 < value.Length)
            {
                char escaped = value[++i];
                if (escaped is >= '0' and <= '7')
                {
                    int octal = escaped - '0';
                    int digits = 1;
                    while (digits < 3 && i + 1 < value.Length && value[i + 1] is >= '0' and <= '7')
                    {
                        octal = (octal * 8) + value[++i] - '0';
                        digits++;
                    }

                    AppendByte(bytes, (byte)octal);
                    continue;
                }

                AppendByte(bytes, escaped switch
                {
                    'a' => 0x07,
                    'b' => 0x08,
                    't' => (byte)'\t',
                    'n' => (byte)'\n',
                    'v' => 0x0B,
                    'f' => 0x0C,
                    'r' => (byte)'\r',
                    _ => (byte)escaped,
                });
                continue;
            }

            int charCount = i + 1 < value.Length && char.IsSurrogatePair(current, value[i + 1]) ? 2 : 1;
            int byteCount = Encoding.UTF8.GetBytes(value.Slice(i, charCount), bytes.GetSpan(4));
            bytes.Advance(byteCount);
            i += charCount - 1;
        }

        return false;
    }

    private static void AppendByte(ArrayBufferWriter<byte> bytes, byte value)
    {
        bytes.GetSpan(1)[0] = value;
        bytes.Advance(1);
    }
}

using Picket.Engine;
using System.Text;

namespace Picket.Sources;

/// <summary>
/// Walks a strict directory scan target as Gitleaks 8.30.1 does: <c>filepath.WalkDir</c> from the target as given,
/// with the checks of <c>Files.scanTargets</c> in sources/files.go.
/// </summary>
/// <remarks>
/// <para>
/// Each path is the target joined with entry names by <c>filepath.Join</c>, so only the target itself keeps a form
/// such as <c>./a.txt</c> or <c>a//b.txt</c>. Entries are visited in byte order of their names. An entry's size is its
/// own, so a symbolic link is measured by the path it stores; an empty entry is skipped before its size is checked
/// against <c>--max-target-megabytes</c>, and both checks come before a link is followed and before the path allowlist.
/// </para>
/// <para>
/// A symbolic link is followed only with <c>--follow-symlinks</c>, by <c>filepath.EvalSymlinks</c>, and only to a file:
/// the walk never descends into a linked directory, and a target that is itself a link to a directory scans nothing.
/// On Windows, Go reads an entry's size from its directory listing, where a symbolic link or junction has no data,
/// so every link is skipped as an empty file.
/// </para>
/// </remarks>
internal static class GitleaksDirectoryWalker
{
    private const int MaxLinksWalked = 255;

    /// <summary>
    /// Walks the target and reports each file to scan.
    /// </summary>
    /// <param name="options">The scan options; <see cref="DirectoryScanOptions.SourcePath" /> is the target.</param>
    /// <param name="yield">Receives the path to scan and the path of the symbolic link it was reached through, or an
    /// empty string, both as Go writes them.</param>
    internal static void Walk(DirectoryScanOptions options, Action<string, string> yield)
    {
        string root = options.SourcePath;
        if (!TryLstatRoot(root, out GitleaksDirectoryEntry rootEntry))
        {
            return;
        }

        WalkEntry(options, root, rootEntry, yield);
    }

    /// <summary>
    /// Returns the path to read a file Go names by <paramref name="path" />.
    /// </summary>
    internal static string ToSlash(string path)
    {
        return OperatingSystem.IsWindows() ? path.Replace('\\', '/') : path;
    }

    /// <summary>
    /// Visits one entry as <c>filepath.walkDir</c> does; returns <see langword="false" /> for <c>SkipDir</c>.
    /// </summary>
    private static bool WalkEntry(DirectoryScanOptions options, string path, GitleaksDirectoryEntry entry, Action<string, string> yield)
    {
        if (IsCancellationRequested(options))
        {
            return false;
        }

        if (!Visit(options, path, entry, yield))
        {
            return false;
        }

        if (!entry.IsDirectory)
        {
            return true;
        }

        List<(string Name, GitleaksDirectoryEntry Entry)> children;
        try
        {
            children = ReadDirectory(path);
        }
        catch (UnauthorizedAccessException)
        {
            // The walk function's second call reports the ReadDir error; a permission error skips the directory.
            options.Log?.Write(GitleaksLogLevel.Warn, "skipping directory", ("error", "permission denied"), ("path", path));
            return true;
        }
        catch (IOException exception)
        {
            options.Log?.Write(GitleaksLogLevel.Warn, "skipping", ("error", GoFileErrorText.Describe(path, exception)), ("path", path));
            return true;
        }

        foreach ((string name, GitleaksDirectoryEntry child) in children)
        {
            if (!WalkEntry(options, GoStringsFilepath.Join(path, name), child, yield))
            {
                if (child.IsDirectory)
                {
                    continue;
                }

                break;
            }
        }

        return true;
    }

    /// <summary>
    /// Runs the checks of Gitleaks' walk function for one entry; returns <see langword="false" /> for <c>SkipDir</c>.
    /// </summary>
    private static bool Visit(DirectoryScanOptions options, string path, GitleaksDirectoryEntry entry, Action<string, string> yield)
    {
        GitleaksLog? log = options.Log;
        if (!entry.IsDirectory)
        {
            if (entry.Size == 0)
            {
                log?.Debug("skipping empty file", ("path", path));
                return true;
            }

            if (options.MaxTargetBytes is long maxTargetBytes && maxTargetBytes > 0 && entry.Size > maxTargetBytes)
            {
                options.SkippedLargeFileSink?.Invoke(path, entry.Size);
                return true;
            }
        }

        string scanPath = path;
        string symlinkPath = string.Empty;
        if (entry.IsSymbolicLink)
        {
            if (!options.FollowSymbolicLinks)
            {
                log?.Debug("skipping symlink: follow symlinks disabled", ("path", path));
                return true;
            }

            if (!TryEvalSymlinks(path, out string realPath, out string? error))
            {
                log?.Write(GitleaksLogLevel.Error, "skipping symlink: could not evaluate", ("error", error!), ("path", path));
                return true;
            }

            if (Directory.Exists(realPath))
            {
                log?.Debug("skipping symlink: target is directory", ("target", realPath), ("path", path));
                return true;
            }

            scanPath = realPath;
            symlinkPath = path;
        }

        if (entry.IsDirectory)
        {
            if (ShouldSkipPath(options, path))
            {
                log?.Debug("skipping directory: global allowlist", ("path", path));
                return false;
            }

            return true;
        }

        if (ShouldSkipPath(options, path))
        {
            log?.Debug("skipping file: global allowlist", ("path", path));
            return true;
        }

        log?.Trace("scanning path", ("path", scanPath));
        yield(scanPath, symlinkPath);
        return true;
    }

    /// <summary>
    /// Ports sources/common.go <c>shouldSkipPath</c>, which on Windows also tries the path with forward slashes.
    /// </summary>
    private static bool ShouldSkipPath(DirectoryScanOptions options, string path)
    {
        Func<string, bool>? isPathAllowed = options.IsPathAllowed;
        if (isPathAllowed is null)
        {
            return false;
        }

        return isPathAllowed(path) || (OperatingSystem.IsWindows() && isPathAllowed(ToSlash(path)));
    }

    private static List<(string Name, GitleaksDirectoryEntry Entry)> ReadDirectory(string path)
    {
        var options = new EnumerationOptions
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
            MatchType = MatchType.Simple,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
        };
        var children = new List<(byte[] Key, string Name, GitleaksDirectoryEntry Entry)>();
        foreach (FileSystemInfo info in new DirectoryInfo(path).EnumerateFileSystemInfos("*", options))
        {
            children.Add((Encoding.UTF8.GetBytes(info.Name), info.Name, CreateEntry(info)));
        }

        // os.ReadDir sorts entries by name, comparing bytes.
        children.Sort(static (left, right) => left.Key.AsSpan().SequenceCompareTo(right.Key));
        return children.ConvertAll(static child => (child.Name, child.Entry));
    }

    private static bool TryLstatRoot(string root, out GitleaksDirectoryEntry entry)
    {
        // A trailing separator makes lstat follow a link to a directory, as the kernel resolves "link/".
        if (root.Length > 1 && (root[^1] == '/' || (OperatingSystem.IsWindows() && root[^1] == '\\')))
        {
            if (Directory.Exists(root))
            {
                entry = new GitleaksDirectoryEntry(IsDirectory: true, IsSymbolicLink: false, Size: 0);
                return true;
            }
        }

        var info = new FileInfo(root);
        if (!Exists(info))
        {
            entry = default;
            return false;
        }

        entry = CreateEntry(info);
        return true;
    }

    private static bool Exists(FileSystemInfo info)
    {
        try
        {
            return (int)info.Attributes != -1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static GitleaksDirectoryEntry CreateEntry(FileSystemInfo info)
    {
        if (info.LinkTarget is not null)
        {
            // Windows lists a link with no data; on Unix, lstat reports the length of the path the link stores.
            long linkSize = !OperatingSystem.IsWindows() && UnixSymbolicLink.TryGetLinkLength(info.FullName, out long length)
                ? length
                : 0;
            return new GitleaksDirectoryEntry(IsDirectory: false, IsSymbolicLink: true, Size: linkSize);
        }

        if ((info.Attributes & FileAttributes.Directory) != 0)
        {
            return new GitleaksDirectoryEntry(IsDirectory: true, IsSymbolicLink: false, Size: 0);
        }

        return new GitleaksDirectoryEntry(IsDirectory: false, IsSymbolicLink: false, Size: info is FileInfo file ? file.Length : 0);
    }

    /// <summary>
    /// Ports path/filepath <c>walkSymlinks</c> for <c>EvalSymlinks</c>: the result is relative when the path and every
    /// link it crosses are relative, and is cleaned.
    /// </summary>
    private static bool TryEvalSymlinks(string path, out string resolved, out string? error)
    {
        resolved = string.Empty;
        bool windows = OperatingSystem.IsWindows();
        int volumeLength = GoStringsFilepath.VolumeNameLength(Encoding.UTF8.GetBytes(path), windows);
        if (volumeLength < path.Length && IsSeparator(path[volumeLength]))
        {
            volumeLength++;
        }

        string volume = path[..volumeLength];
        string destination = volume;
        int linksWalked = 0;
        string separator = windows ? "\\" : "/";
        for (int start = volumeLength, end = volumeLength; start < path.Length; start = end)
        {
            while (start < path.Length && IsSeparator(path[start]))
            {
                start++;
            }

            end = start;
            while (end < path.Length && !IsSeparator(path[end]))
            {
                end++;
            }

            string component = path[start..end];
            if (end == start)
            {
                break;
            }

            if (component == ".")
            {
                continue;
            }

            if (component == "..")
            {
                int index = destination.Length - 1;
                while (index >= volumeLength && !IsSeparator(destination[index]))
                {
                    index--;
                }

                if (index < volumeLength || destination[(index + 1)..] == "..")
                {
                    if (destination.Length > volumeLength)
                    {
                        destination += separator;
                    }

                    destination += "..";
                }
                else
                {
                    destination = destination[..index];
                }

                continue;
            }

            if (destination.Length > 0 && !IsSeparator(destination[^1]))
            {
                destination += separator;
            }

            destination += component;
            var info = new FileInfo(destination);
            if (!Exists(info))
            {
                error = string.Concat("lstat ", destination, ": no such file or directory");
                return false;
            }

            string? link = info.LinkTarget;
            if (link is null)
            {
                if ((info.Attributes & FileAttributes.Directory) == 0 && end < path.Length)
                {
                    error = "not a directory";
                    return false;
                }

                continue;
            }

            if (++linksWalked > MaxLinksWalked)
            {
                error = "EvalSymlinks: too many links";
                return false;
            }

            path = string.Concat(link, path[end..]);
            int linkVolumeLength = GoStringsFilepath.VolumeNameLength(Encoding.UTF8.GetBytes(link), windows);
            if (linkVolumeLength > 0)
            {
                if (linkVolumeLength < link.Length && IsSeparator(link[linkVolumeLength]))
                {
                    linkVolumeLength++;
                }

                volume = link[..linkVolumeLength];
                destination = volume;
                end = volume.Length;
                volumeLength = volume.Length;
            }
            else if (link.Length > 0 && IsSeparator(link[0]))
            {
                destination = link[..1];
                end = 1;
                volume = link[..1];
                volumeLength = 1;
            }
            else
            {
                int index = destination.Length - 1;
                while (index >= volumeLength && !IsSeparator(destination[index]))
                {
                    index--;
                }

                destination = index < volumeLength ? volume : destination[..index];
                end = 0;
            }
        }

        resolved = GoStringsFilepath.Clean(destination);
        error = null;
        return true;
    }

    private static bool IsSeparator(char value)
    {
        return value == '/' || (OperatingSystem.IsWindows() && value == '\\');
    }

    private static bool IsCancellationRequested(DirectoryScanOptions options)
    {
        return options.IsCancellationRequested?.Invoke() == true;
    }
}

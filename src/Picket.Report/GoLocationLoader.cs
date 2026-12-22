using System.Buffers.Binary;
using System.Text;

namespace Picket.Report;

/// <summary>
/// Finds and reads TZif data the way Go 1.24's <c>time.LoadLocation</c> and Unix <c>initLocal</c> do.
/// </summary>
/// <remarks>
/// <para>
/// Go searches <c>$ZONEINFO</c> (a directory or an uncompressed zip), then the platform directories
/// (<c>/usr/share/zoneinfo/</c>, <c>/usr/share/lib/zoneinfo/</c>, <c>/usr/lib/locale/TZ/</c>, <c>/etc/zoneinfo</c> on
/// Unix and macOS; none on Windows), then <c>$GOROOT/lib/time/zoneinfo.zip</c>. Gitleaks does not embed
/// <c>time/tzdata</c>. Go also falls back to the <c>GOROOT</c> its binary was built with; that path is unknown here, so only
/// the <c>GOROOT</c> environment variable is honored.
/// </para>
/// <para>
/// File errors map to the Unix <c>errno</c> text Go prints, such as <c>is a directory</c>. A missing file is skipped, as
/// Go skips <c>ENOENT</c>. Sprig's date functions discard these errors and fall back to UTC.
/// </para>
/// </remarks>
internal static class GoLocationLoader
{
    private const int MaxFileSize = 10 << 20;
    private const uint ZipEndOfCentralDirectory = 0x06054b50;
    private const uint ZipCentralHeader = 0x02014b50;
    private const uint ZipLocalHeader = 0x04034b50;
    private const int ZipTailSize = 22;
    private const int ZipLocalHeaderSize = 30;

    private static readonly string[] s_unixZoneSources =
    [
        "/usr/share/zoneinfo/",
        "/usr/share/lib/zoneinfo/",
        "/usr/lib/locale/TZ/",
        "/etc/zoneinfo",
    ];

    private static readonly string[] s_etcSource = ["/etc"];
    private static readonly string[] s_rootSource = [string.Empty];
    private static readonly Lazy<string> s_zoneInfo = new(() => Environment.GetEnvironmentVariable("ZONEINFO") ?? string.Empty);

    /// <summary>Gets the platform directories Go searches.</summary>
    internal static IReadOnlyList<string> PlatformZoneSources => OperatingSystem.IsWindows() ? [] : s_unixZoneSources;

    /// <summary>Loads a location by name, as Go's <c>time.LoadLocation</c> does.</summary>
    /// <param name="name">The name bytes.</param>
    /// <param name="location">The location.</param>
    /// <param name="error">The Go error text.</param>
    /// <returns><see langword="true" /> on success.</returns>
    internal static bool TryLoadLocation(ReadOnlySpan<byte> name, out GoLocation? location, out byte[]? error)
    {
        location = null;
        error = null;
        if (name.IsEmpty || name.SequenceEqual("UTC"u8))
        {
            location = GoLocation.Utc;
            return true;
        }

        if (name.SequenceEqual("Local"u8))
        {
            location = GoLocation.Local;
            return true;
        }

        if (name.IndexOf(".."u8) >= 0 || name[0] == '/' || name[0] == '\\')
        {
            error = GoLocation.InvalidLocationNameError.ToArray();
            return false;
        }

        byte[]? firstError = null;
        string zoneInfo = s_zoneInfo.Value;
        if (zoneInfo.Length != 0)
        {
            GoLocationFileResult result = LoadFromDirectoryOrZip(zoneInfo, name, out byte[] data, out byte[]? readError);
            if (result == GoLocationFileResult.Success)
            {
                GoLocation? parsed = GoLocation.ParseTZData(name, data);
                if (parsed is not null)
                {
                    location = parsed;
                    return true;
                }

                // Go assigns the read error here, which is nil, rather than the parse error.
            }
            else if (result == GoLocationFileResult.Error)
            {
                firstError = readError;
            }
        }

        if (TryLoadFromSources(name, PlatformZoneSources, out location, out byte[]? loadError))
        {
            return true;
        }

        error = firstError ?? loadError;
        return false;
    }

    /// <summary>Initializes a location as Go's Unix <c>initLocal</c> initializes <c>time.Local</c>.</summary>
    /// <param name="target">The location to fill.</param>
    /// <param name="tz">The <c>TZ</c> value, or <see langword="null" /> when the variable is unset.</param>
    internal static void InitializeUnixLocal(GoLocation target, string? tz)
    {
        if (tz is null)
        {
            if (TryLoadFromSources("localtime"u8, s_etcSource, out GoLocation? system, out _))
            {
                target.CopyFrom(system!, "Local"u8.ToArray());
                return;
            }
        }
        else if (tz.Length != 0)
        {
            if (tz[0] == ':')
            {
                tz = tz[1..];
            }

            byte[] tzBytes = Encoding.UTF8.GetBytes(tz);
            if (tz.Length != 0 && tz[0] == '/')
            {
                if (TryLoadFromSources(tzBytes, s_rootSource, out GoLocation? file, out _))
                {
                    target.CopyFrom(file!, tz == "/etc/localtime" ? "Local"u8.ToArray() : tzBytes);
                    return;
                }
            }
            else if (tz.Length != 0 && tz != "UTC")
            {
                if (TryLoadFromSources(tzBytes, s_unixZoneSources, out GoLocation? zone, out _))
                {
                    target.CopyFrom(zone!, tzBytes);
                    return;
                }
            }
        }

        target.SetName("UTC"u8.ToArray());
    }

    private static bool TryLoadFromSources(ReadOnlySpan<byte> name, IReadOnlyList<string> sources, out GoLocation? location, out byte[]? error)
    {
        byte[]? firstError = null;
        foreach (string source in sources)
        {
            GoLocationFileResult result = LoadFromDirectoryOrZip(source, name, out byte[] data, out byte[]? readError);
            if (result == GoLocationFileResult.Success)
            {
                location = GoLocation.ParseTZData(name, data);
                if (location is not null)
                {
                    error = null;
                    return true;
                }

                readError = GoLocation.MalformedDataError.ToArray();
                result = GoLocationFileResult.Error;
            }

            if (firstError is null && result == GoLocationFileResult.Error)
            {
                firstError = readError;
            }
        }

        string? goRoot = Environment.GetEnvironmentVariable("GOROOT");
        if (!string.IsNullOrEmpty(goRoot))
        {
            string source = goRoot + "/lib/time/zoneinfo.zip";
            GoLocationFileResult result = LoadFromDirectoryOrZip(source, name, out byte[] data, out byte[]? readError);
            if (result == GoLocationFileResult.Success)
            {
                location = GoLocation.ParseTZData(name, data);
                if (location is not null)
                {
                    error = null;
                    return true;
                }

                readError = GoLocation.MalformedDataError.ToArray();
                result = GoLocationFileResult.Error;
            }

            if (firstError is null && result == GoLocationFileResult.Error)
            {
                firstError = readError;
            }
        }

        location = null;
        error = firstError ?? [.. "unknown time zone "u8, .. name];
        return false;
    }

    private static GoLocationFileResult LoadFromDirectoryOrZip(string directory, ReadOnlySpan<byte> name, out byte[] data, out byte[]? error)
    {
        if (directory.Length > 4 && directory.EndsWith(".zip", StringComparison.Ordinal))
        {
            return LoadFromZip(directory, name, out data, out error);
        }

        string nameText = Encoding.UTF8.GetString(name);
        string path = directory.Length != 0 ? directory + "/" + nameText : nameText;
        return ReadFile(path, nameText.Contains('\0', StringComparison.Ordinal), MaxFileSize, out data, out error);
    }

    private static GoLocationFileResult ReadFile(string path, bool hasNul, long maxSize, out byte[] data, out byte[]? error)
    {
        data = [];
        error = null;
        if (hasNul || path.Contains('\0', StringComparison.Ordinal))
        {
            error = "invalid argument"u8.ToArray();
            return GoLocationFileResult.Error;
        }

        try
        {
            if (!OperatingSystem.IsWindows() && !CheckComponents(path, out GoLocationFileResult componentResult, out error))
            {
                return componentResult;
            }

            if (Directory.Exists(path))
            {
                error = "is a directory"u8.ToArray();
                return GoLocationFileResult.Error;
            }

            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
            using var buffer = new MemoryStream();
            byte[] chunk = new byte[4096];
            while (true)
            {
                int read = stream.Read(chunk, 0, chunk.Length);
                if (read <= 0)
                {
                    break;
                }

                buffer.Write(chunk, 0, read);
                if (buffer.Length > maxSize)
                {
                    error = Encoding.UTF8.GetBytes("time: file " + path + " is too large");
                    return GoLocationFileResult.Error;
                }
            }

            data = buffer.ToArray();
            return GoLocationFileResult.Success;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return MapFileError(path, exception, out error);
        }
    }

    private static bool CheckComponents(string path, out GoLocationFileResult result, out byte[]? error)
    {
        // .NET collapses "." and empty segments before opening a file; the kernel requires each to follow a directory.
        result = GoLocationFileResult.Success;
        error = null;
        string[] segments = path.Split('/');
        string prefix = path.StartsWith('/') ? "/" : ".";
        bool directoryTarget = false;
        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (segment.Length == 0 || segment == ".")
            {
                if (i == 0)
                {
                    continue;
                }

                if (!Directory.Exists(prefix))
                {
                    if (File.Exists(prefix) || HasFileAncestor(prefix))
                    {
                        result = GoLocationFileResult.Error;
                        error = "not a directory"u8.ToArray();
                    }
                    else
                    {
                        result = GoLocationFileResult.NotFound;
                    }

                    return false;
                }

                directoryTarget = i == segments.Length - 1;
                continue;
            }

            prefix = prefix == "/" ? "/" + segment : prefix + "/" + segment;
            directoryTarget = false;
        }

        if (directoryTarget)
        {
            result = GoLocationFileResult.Error;
            error = "is a directory"u8.ToArray();
            return false;
        }

        return true;
    }

    private static GoLocationFileResult MapFileError(string path, Exception exception, out byte[]? error)
    {
        error = null;
        switch (exception)
        {
            case FileNotFoundException:
                return GoLocationFileResult.NotFound;
            case DirectoryNotFoundException:
                if (HasFileAncestor(path))
                {
                    error = "not a directory"u8.ToArray();
                    return GoLocationFileResult.Error;
                }

                return GoLocationFileResult.NotFound;
            case PathTooLongException:
                error = "file name too long"u8.ToArray();
                return GoLocationFileResult.Error;
            case UnauthorizedAccessException:
                error = "permission denied"u8.ToArray();
                return GoLocationFileResult.Error;
            case ArgumentException or NotSupportedException:
                error = "invalid argument"u8.ToArray();
                return GoLocationFileResult.Error;
        }

        error = exception.HResult switch
        {
            2 => null,
            20 => "not a directory"u8.ToArray(),
            21 => "is a directory"u8.ToArray(),
            36 or 63 => "file name too long"u8.ToArray(),
            40 or 62 => "too many levels of symbolic links"u8.ToArray(),
            _ => Encoding.UTF8.GetBytes(exception.Message),
        };
        return error is null ? GoLocationFileResult.NotFound : GoLocationFileResult.Error;
    }

    private static bool HasFileAncestor(string path)
    {
        string? directory = Path.GetDirectoryName(path);
        while (!string.IsNullOrEmpty(directory))
        {
            if (File.Exists(directory))
            {
                return true;
            }

            directory = Path.GetDirectoryName(directory);
        }

        return false;
    }

    private static GoLocationFileResult LoadFromZip(string zipFile, ReadOnlySpan<byte> name, out byte[] data, out byte[]? error)
    {
        data = [];
        GoLocationFileResult result = ReadFile(zipFile, false, long.MaxValue, out byte[] zip, out error);
        if (result != GoLocationFileResult.Success)
        {
            return result;
        }

        byte[] corrupt = Encoding.UTF8.GetBytes("corrupt zip file " + zipFile);
        if (!TryReadAt(zip, -ZipTailSize, ZipTailSize, out ReadOnlySpan<byte> tail) || Get4(tail) != ZipEndOfCentralDirectory)
        {
            error = corrupt;
            return GoLocationFileResult.Error;
        }

        int entryCount = Get2(tail[10..]);
        long directorySize = Get4(tail[12..]);
        long directoryOffset = Get4(tail[16..]);
        if (!TryReadAt(zip, directoryOffset, directorySize, out ReadOnlySpan<byte> directory))
        {
            error = corrupt;
            return GoLocationFileResult.Error;
        }

        for (int i = 0; i < entryCount; i++)
        {
            if (Get4(directory) != ZipCentralHeader)
            {
                break;
            }

            int method = Get2(directory[10..]);
            long size = Get4(directory[24..]);
            int nameLength = Get2(directory[28..]);
            int extraLength = Get2(directory[30..]);
            int commentLength = Get2(directory[32..]);
            long offset = Get4(directory[42..]);
            if (directory.Length < 46 + nameLength + extraLength + commentLength)
            {
                error = corrupt;
                return GoLocationFileResult.Error;
            }

            ReadOnlySpan<byte> entryName = directory.Slice(46, nameLength);
            directory = directory[(46 + nameLength + extraLength + commentLength)..];
            if (!entryName.SequenceEqual(name))
            {
                continue;
            }

            string nameText = Encoding.UTF8.GetString(name);
            if (method != 0)
            {
                error = Encoding.UTF8.GetBytes("unsupported compression for " + nameText + " in " + zipFile);
                return GoLocationFileResult.Error;
            }

            if (!TryReadAt(zip, offset, ZipLocalHeaderSize + nameLength, out ReadOnlySpan<byte> local)
                || Get4(local) != ZipLocalHeader
                || Get2(local[8..]) != method
                || Get2(local[26..]) != nameLength
                || !local.Slice(30, nameLength).SequenceEqual(name))
            {
                error = corrupt;
                return GoLocationFileResult.Error;
            }

            extraLength = Get2(local[28..]);
            if (!TryReadAt(zip, offset + ZipLocalHeaderSize + nameLength + extraLength, size, out ReadOnlySpan<byte> content))
            {
                error = corrupt;
                return GoLocationFileResult.Error;
            }

            data = content.ToArray();
            error = null;
            return GoLocationFileResult.Success;
        }

        error = null;
        return GoLocationFileResult.NotFound;
    }

    private static bool TryReadAt(byte[] file, long offset, long count, out ReadOnlySpan<byte> bytes)
    {
        long position = offset < 0 ? file.Length + offset : offset;
        if (position < 0 || count < 0 || position > file.Length || file.Length - position < count)
        {
            bytes = default;
            return count == 0 && position >= 0;
        }

        bytes = file.AsSpan((int)position, (int)count);
        return true;
    }

    private static uint Get4(ReadOnlySpan<byte> bytes)
    {
        return bytes.Length < 4 ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(bytes);
    }

    private static int Get2(ReadOnlySpan<byte> bytes)
    {
        return bytes.Length < 2 ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(bytes);
    }
}

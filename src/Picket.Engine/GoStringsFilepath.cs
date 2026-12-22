namespace Picket.Engine;

/// <summary>
/// Functions from Go 1.24's <c>path/filepath</c> package, which Sprig exposes as <c>osBase</c>, <c>osClean</c>,
/// <c>osDir</c>, <c>osExt</c>, and <c>osIsAbs</c>, and which viper uses to build its config search path.
/// </summary>
/// <remarks>
/// Go selects Unix or Windows semantics when it builds Gitleaks, so the overloads without a <c>windows</c>
/// argument follow the operating system Picket runs on. Windows semantics treat both <c>\</c> and <c>/</c> as
/// separators, recognize drive letters, UNC shares, and <c>\\?\</c>, <c>\\.\</c>, and <c>\??\</c> device
/// prefixes, and write <c>\</c> in cleaned paths.
/// </remarks>
internal static class GoStringsFilepath
{
    private const byte Slash = (byte)'/';
    private const byte Backslash = (byte)'\\';

    /// <summary>Gets whether the current operating system uses Go's Windows path semantics.</summary>
    internal static bool UsesWindowsSemantics => OperatingSystem.IsWindows();

    /// <summary>Returns the last element of a path as Go's <c>filepath.Base</c> does on this OS.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The last element.</returns>
    internal static byte[] Base(ReadOnlySpan<byte> path) => Base(path, UsesWindowsSemantics);

    /// <summary>Returns the directory of a path as Go's <c>filepath.Dir</c> does on this OS.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The directory.</returns>
    internal static byte[] Dir(ReadOnlySpan<byte> path) => Dir(path, UsesWindowsSemantics);

    /// <summary>Returns the cleaned path as Go's <c>filepath.Clean</c> does on this OS.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The cleaned path.</returns>
    internal static byte[] Clean(ReadOnlySpan<byte> path) => Clean(path, UsesWindowsSemantics);

    /// <summary>Returns the extension as Go's <c>filepath.Ext</c> does on this OS.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The extension including the dot, or empty.</returns>
    internal static byte[] Ext(ReadOnlySpan<byte> path) => Ext(path, UsesWindowsSemantics);

    /// <summary>Reports whether a path is absolute as Go's <c>filepath.IsAbs</c> does on this OS.</summary>
    /// <param name="path">The path.</param>
    /// <returns><see langword="true" /> when the path is absolute.</returns>
    internal static bool IsAbs(ReadOnlySpan<byte> path) => IsAbs(path, UsesWindowsSemantics);

    /// <summary>Returns the last element of a path as Go's <c>filepath.Base</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics.</param>
    /// <returns>The last element, <c>.</c> for an empty path, or the separator for a root.</returns>
    internal static byte[] Base(ReadOnlySpan<byte> path, bool windows)
    {
        if (path.IsEmpty)
        {
            return [(byte)'.'];
        }

        while (!path.IsEmpty && IsSeparator(path[^1], windows))
        {
            path = path[..^1];
        }

        path = path[VolumeNameLength(path, windows)..];
        int index = path.Length - 1;
        while (index >= 0 && !IsSeparator(path[index], windows))
        {
            index--;
        }

        if (index >= 0)
        {
            path = path[(index + 1)..];
        }

        return path.IsEmpty ? [windows ? Backslash : Slash] : path.ToArray();
    }

    /// <summary>Returns all but the last element of a path, cleaned, as Go's <c>filepath.Dir</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics.</param>
    /// <returns>The directory.</returns>
    internal static byte[] Dir(ReadOnlySpan<byte> path, bool windows)
    {
        int volumeLength = VolumeNameLength(path, windows);
        byte[] volume = FromSlash(path[..volumeLength], windows);
        int index = path.Length - 1;
        while (index >= volumeLength && !IsSeparator(path[index], windows))
        {
            index--;
        }

        byte[] directory = Clean(path[volumeLength..(index + 1)], windows);
        if (directory is [(byte)'.'] && volumeLength > 2)
        {
            return volume;
        }

        return [.. volume, .. directory];
    }

    /// <summary>Returns the extension of the last element as Go's <c>filepath.Ext</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics.</param>
    /// <returns>The extension including the dot, or empty.</returns>
    internal static byte[] Ext(ReadOnlySpan<byte> path, bool windows)
    {
        for (int index = path.Length - 1; index >= 0 && !IsSeparator(path[index], windows); index--)
        {
            if (path[index] == '.')
            {
                return path[index..].ToArray();
            }
        }

        return [];
    }

    /// <summary>Reports whether a path is absolute as Go's <c>filepath.IsAbs</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics.</param>
    /// <returns><see langword="true" /> when the path is absolute.</returns>
    internal static bool IsAbs(ReadOnlySpan<byte> path, bool windows)
    {
        if (!windows)
        {
            return !path.IsEmpty && path[0] == Slash;
        }

        int volumeLength = VolumeNameLength(path, windows: true);
        if (volumeLength == 0)
        {
            return false;
        }

        if (IsSeparator(path[0], windows: true) && IsSeparator(path[1], windows: true))
        {
            return true;
        }

        path = path[volumeLength..];
        return !path.IsEmpty && IsSeparator(path[0], windows: true);
    }

    /// <summary>Returns the shortest equivalent path as Go's <c>filepath.Clean</c> does on this operating system.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The cleaned path.</returns>
    internal static string Clean(string path)
    {
        return GitleaksText.Decode(Clean(GitleaksText.GetBytes(path), UsesWindowsSemantics));
    }

    /// <summary>
    /// Joins two path elements as Go's <c>filepath.Join</c> does on this operating system: empty elements are
    /// dropped, and the result is cleaned.
    /// </summary>
    /// <param name="first">The first element.</param>
    /// <param name="second">The second element.</param>
    /// <returns>The joined path, or an empty string when both elements are empty.</returns>
    internal static string Join(string first, string second)
    {
        if (first.Length == 0)
        {
            return second.Length == 0 ? string.Empty : Clean(second);
        }

        if (second.Length == 0)
        {
            return Clean(first);
        }

        if (!UsesWindowsSemantics)
        {
            return Clean(string.Concat(first, "/", second));
        }

        // path_windows.go join: after a separator, the next element's leading separators are dropped so two
        // relative elements never form a UNC path, and after a colon no separator is added, as in "C:x".
        char last = first[^1];
        if (last is '\\' or '/')
        {
            return Clean(string.Concat(first, second.TrimStart('\\', '/')));
        }

        return Clean(last == ':' ? string.Concat(first, second) : string.Concat(first, "\\", second));
    }

    /// <summary>Returns the shortest equivalent path as Go's <c>filepath.Clean</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics.</param>
    /// <returns>The cleaned path.</returns>
    internal static byte[] Clean(ReadOnlySpan<byte> path, bool windows)
    {
        ReadOnlySpan<byte> original = path;
        int volumeLength = VolumeNameLength(path, windows);
        path = path[volumeLength..];
        if (path.IsEmpty)
        {
            if (volumeLength > 1 && IsSeparator(original[0], windows) && IsSeparator(original[1], windows))
            {
                return FromSlash(original, windows);
            }

            return [.. original, (byte)'.'];
        }

        byte separator = windows ? Backslash : Slash;
        bool rooted = IsSeparator(path[0], windows);
        int length = path.Length;

        // Go's lazybuf: the output stays a prefix of the input until it first differs. Windows' postClean
        // depends on whether the buffer was ever allocated and scans the whole buffer, so this keeps both.
        byte[]? buffer = null;
        int written = 0;
        int read = 0;
        int dotDot = 0;
        if (rooted)
        {
            Append(path, ref buffer, ref written, separator);
            read = 1;
            dotDot = 1;
        }

        while (read < length)
        {
            if (IsSeparator(path[read], windows))
            {
                read++;
            }
            else if (path[read] == '.' && (read + 1 == length || IsSeparator(path[read + 1], windows)))
            {
                read++;
            }
            else if (path[read] == '.' && path[read + 1] == '.' && (read + 2 == length || IsSeparator(path[read + 2], windows)))
            {
                read += 2;
                if (written > dotDot)
                {
                    written--;
                    while (written > dotDot && !IsSeparator(buffer is null ? path[written] : buffer[written], windows))
                    {
                        written--;
                    }
                }
                else if (!rooted)
                {
                    if (written > 0)
                    {
                        Append(path, ref buffer, ref written, separator);
                    }

                    Append(path, ref buffer, ref written, (byte)'.');
                    Append(path, ref buffer, ref written, (byte)'.');
                    dotDot = written;
                }
            }
            else
            {
                if ((rooted && written != 1) || (!rooted && written != 0))
                {
                    Append(path, ref buffer, ref written, separator);
                }

                for (; read < length && !IsSeparator(path[read], windows); read++)
                {
                    Append(path, ref buffer, ref written, path[read]);
                }
            }
        }

        if (written == 0)
        {
            Append(path, ref buffer, ref written, (byte)'.');
        }

        if (windows && volumeLength == 0 && buffer is not null)
        {
            PostCleanWindows(ref buffer, ref written);
        }

        byte[] result = buffer is null
            ? original[..(volumeLength + written)].ToArray()
            : [.. original[..volumeLength], .. buffer.AsSpan(0, written)];
        return windows ? FromSlash(result, windows: true) : result;
    }

    /// <summary>
    /// Returns the length of the leading volume name as Go's <c>filepathlite.volumeNameLen</c> does.
    /// </summary>
    /// <param name="path">The path.</param>
    /// <param name="windows">Whether to use Go's Windows semantics; Unix paths have no volume.</param>
    /// <returns>The volume name length.</returns>
    internal static int VolumeNameLength(ReadOnlySpan<byte> path, bool windows)
    {
        if (!windows)
        {
            return 0;
        }

        if (path.Length >= 2 && path[1] == ':')
        {
            return 2;
        }

        if (path.IsEmpty || !IsSeparator(path[0], windows: true))
        {
            return 0;
        }

        if (HasPrefixFold(path, @"\\.\UNC"))
        {
            return UncLength(path, @"\\.\UNC\".Length);
        }

        if (HasPrefixFold(path, @"\\.") || HasPrefixFold(path, @"\\?") || HasPrefixFold(path, @"\??"))
        {
            if (path.Length == 3)
            {
                return 3;
            }

            ReadOnlySpan<byte> rest = path[4..];
            for (int index = 0; index < rest.Length; index++)
            {
                if (IsSeparator(rest[index], windows: true))
                {
                    return 4 + index;
                }
            }

            return path.Length;
        }

        if (path.Length >= 2 && IsSeparator(path[1], windows: true))
        {
            return UncLength(path, 2);
        }

        return 0;
    }

    private static bool IsSeparator(byte value, bool windows)
    {
        return value == Slash || (windows && value == Backslash);
    }

    private static void Append(ReadOnlySpan<byte> path, ref byte[]? buffer, ref int written, byte value)
    {
        if (buffer is null)
        {
            if (written < path.Length && path[written] == value)
            {
                written++;
                return;
            }

            buffer = new byte[path.Length];
            path[..written].CopyTo(buffer);
        }

        buffer[written++] = value;
    }

    private static void PostCleanWindows(ref byte[] buffer, ref int written)
    {
        // A ':' in the first element would turn a relative path such as a/../c: into a drive path.
        foreach (byte value in buffer)
        {
            if (IsSeparator(value, windows: true))
            {
                break;
            }

            if (value == ':')
            {
                buffer = [(byte)'.', Backslash, .. buffer];
                written += 2;
                return;
            }
        }

        // A leading \??\ would turn a rooted path into a device path.
        if (buffer.Length >= 3 && IsSeparator(buffer[0], windows: true) && buffer[1] == '?' && buffer[2] == '?')
        {
            buffer = [Backslash, (byte)'.', .. buffer];
            written += 2;
        }
    }

    private static bool HasPrefixFold(ReadOnlySpan<byte> path, string prefix)
    {
        if (path.Length < prefix.Length)
        {
            return false;
        }

        for (int index = 0; index < prefix.Length; index++)
        {
            byte expected = (byte)prefix[index];
            if (IsSeparator(expected, windows: true))
            {
                if (!IsSeparator(path[index], windows: true))
                {
                    return false;
                }
            }
            else if (ToUpperAscii(expected) != ToUpperAscii(path[index]))
            {
                return false;
            }
        }

        return path.Length <= prefix.Length || IsSeparator(path[prefix.Length], windows: true);
    }

    private static int UncLength(ReadOnlySpan<byte> path, int prefixLength)
    {
        int count = 0;
        for (int index = prefixLength; index < path.Length; index++)
        {
            if (IsSeparator(path[index], windows: true))
            {
                count++;
                if (count == 2)
                {
                    return index;
                }
            }
        }

        return path.Length;
    }

    private static byte ToUpperAscii(byte value)
    {
        return value is >= (byte)'a' and <= (byte)'z' ? (byte)(value - ('a' - 'A')) : value;
    }

    private static byte[] FromSlash(ReadOnlySpan<byte> path, bool windows)
    {
        byte[] result = path.ToArray();
        if (windows)
        {
            result.AsSpan().Replace(Slash, Backslash);
        }

        return result;
    }
}

namespace Picket.Report;

/// <summary>
/// Functions from Go 1.24's <c>path</c> package, which Sprig exposes as <c>base</c>, <c>dir</c>, <c>clean</c>,
/// <c>ext</c>, and <c>isAbs</c>.
/// </summary>
/// <remarks>
/// The <c>path</c> package uses forward slashes on every operating system and works on bytes, so invalid UTF-8 is
/// kept as written.
/// </remarks>
internal static class GoStringsPath
{
    private const byte Slash = (byte)'/';

    /// <summary>Returns the last element of a path as Go's <c>path.Base</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The last element, <c>.</c> for an empty path, or <c>/</c> for a path of only slashes.</returns>
    internal static byte[] Base(ReadOnlySpan<byte> path)
    {
        if (path.IsEmpty)
        {
            return [(byte)'.'];
        }

        while (!path.IsEmpty && path[^1] == Slash)
        {
            path = path[..^1];
        }

        int index = path.LastIndexOf(Slash);
        if (index >= 0)
        {
            path = path[(index + 1)..];
        }

        return path.IsEmpty ? [Slash] : path.ToArray();
    }

    /// <summary>Returns all but the last element of a path, cleaned, as Go's <c>path.Dir</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The directory.</returns>
    internal static byte[] Dir(ReadOnlySpan<byte> path)
    {
        int index = path.LastIndexOf(Slash);
        return Clean(path[..(index + 1)]);
    }

    /// <summary>Returns the extension of the last element as Go's <c>path.Ext</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The extension including the dot, or empty.</returns>
    internal static byte[] Ext(ReadOnlySpan<byte> path)
    {
        for (int index = path.Length - 1; index >= 0 && path[index] != Slash; index--)
        {
            if (path[index] == '.')
            {
                return path[index..].ToArray();
            }
        }

        return [];
    }

    /// <summary>Reports whether a path is rooted as Go's <c>path.IsAbs</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <returns><see langword="true" /> when the path starts with a slash.</returns>
    internal static bool IsAbs(ReadOnlySpan<byte> path)
    {
        return !path.IsEmpty && path[0] == Slash;
    }

    /// <summary>Returns the shortest equivalent path as Go's <c>path.Clean</c> does.</summary>
    /// <param name="path">The path.</param>
    /// <returns>The cleaned path; <c>.</c> for an empty result.</returns>
    internal static byte[] Clean(ReadOnlySpan<byte> path)
    {
        if (path.IsEmpty)
        {
            return [(byte)'.'];
        }

        bool rooted = path[0] == Slash;
        int length = path.Length;
        byte[] output = new byte[length];
        int written = 0;
        int read = 0;
        int dotDot = 0;
        if (rooted)
        {
            output[written++] = Slash;
            read = 1;
            dotDot = 1;
        }

        while (read < length)
        {
            if (path[read] == Slash)
            {
                read++;
            }
            else if (path[read] == '.' && (read + 1 == length || path[read + 1] == Slash))
            {
                read++;
            }
            else if (path[read] == '.' && path[read + 1] == '.' && (read + 2 == length || path[read + 2] == Slash))
            {
                read += 2;
                if (written > dotDot)
                {
                    written--;
                    while (written > dotDot && output[written] != Slash)
                    {
                        written--;
                    }
                }
                else if (!rooted)
                {
                    if (written > 0)
                    {
                        output[written++] = Slash;
                    }

                    output[written++] = (byte)'.';
                    output[written++] = (byte)'.';
                    dotDot = written;
                }
            }
            else
            {
                if ((rooted && written != 1) || (!rooted && written != 0))
                {
                    output[written++] = Slash;
                }

                for (; read < length && path[read] != Slash; read++)
                {
                    output[written++] = path[read];
                }
            }
        }

        return written == 0 ? [(byte)'.'] : output.AsSpan(0, written).ToArray();
    }
}

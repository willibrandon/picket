using Picket.Engine;
using System.Text;

namespace Picket.Compat;

/// <summary>
/// Builds the config search path and its error text as Gitleaks' viper 1.19 does when no config was named, so a scan
/// looks for <c>{source}/.gitleaks.toml</c>.
/// </summary>
/// <remarks>
/// <c>viper.AddConfigPath(source)</c> stores <c>absPathify(source)</c> (util.go): a leading <c>$HOME</c> becomes the
/// home directory, <c>os.ExpandEnv</c> expands environment variables, and <c>filepath.Abs</c> or
/// <c>filepath.Clean</c> makes the result absolute and clean. When no config file is found there, the error is
/// <c>Config File ".gitleaks" Not Found in "[path]"</c>, formatted with <c>%q</c> (viper.go
/// <c>ConfigFileNotFoundError</c>).
/// </remarks>
internal static class GitleaksViperConfigPath
{
    /// <summary>Returns the directory viper searches for a source, as <c>absPathify</c> does.</summary>
    /// <param name="path">The scan source.</param>
    /// <returns>The absolute, cleaned path.</returns>
    internal static string AbsPathify(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (string.Equals(path, "$HOME", StringComparison.Ordinal)
            || path.StartsWith(string.Concat("$HOME", Path.DirectorySeparatorChar.ToString()), StringComparison.Ordinal))
        {
            path = string.Concat(UserHomeDirectory(), path.AsSpan(5));
        }

        path = ExpandEnvironment(path);
        if (GoStringsFilepath.IsAbs(GitleaksText.GetBytes(path)))
        {
            return Clean(path);
        }

        // filepath.Abs: Unix joins the working directory; Windows asks GetFullPathName, as Path.GetFullPath does.
        return OperatingSystem.IsWindows()
            ? Clean(Path.GetFullPath(path.Length == 0 ? "." : path))
            : Join(GetWorkingDirectory(), path);
    }

    /// <summary>Returns the working directory as Go's <c>os.Getwd</c> does on Unix.</summary>
    /// <returns><c>$PWD</c> when it is absolute and names the working directory, otherwise <c>getcwd</c>.</returns>
    /// <remarks>
    /// Go compares the device and inode of <c>$PWD</c> and <c>.</c> (os/getwd.go); Picket compares their resolved
    /// paths, which differ only when a bind mount shows the same directory at two paths.
    /// </remarks>
    internal static string GetWorkingDirectory()
    {
        string current = Environment.CurrentDirectory;
        string? environmentPath = Environment.GetEnvironmentVariable("PWD");
        if (OperatingSystem.IsWindows() || string.IsNullOrEmpty(environmentPath) || environmentPath[0] != '/')
        {
            return current;
        }

        string? resolved = UnixPathAccess.GetRealPath(environmentPath);
        return resolved is not null && string.Equals(resolved, UnixPathAccess.GetRealPath("."), StringComparison.Ordinal)
            ? environmentPath
            : current;
    }

    /// <summary>Joins two path elements as Go's <c>filepath.Join</c> does, cleaning the result.</summary>
    /// <param name="first">The first element.</param>
    /// <param name="second">The second element, which does not start with a separator.</param>
    /// <returns>The joined, cleaned path.</returns>
    internal static string Join(string first, string second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        if (first.Length == 0)
        {
            return second.Length == 0 ? string.Empty : Clean(second);
        }

        if (second.Length == 0)
        {
            return Clean(first);
        }

        // Windows' join adds no separator after a slash or after a drive's colon (path/filepath/path_windows.go).
        bool separated = OperatingSystem.IsWindows() && first[^1] is '\\' or '/' or ':';
        return Clean(separated ? string.Concat(first, second) : string.Concat(first, Path.DirectorySeparatorChar.ToString(), second));
    }

    /// <summary>Returns viper's error when no config file is in the search path.</summary>
    /// <param name="searchPath">The search path from <see cref="AbsPathify" />.</param>
    /// <returns>The error text.</returns>
    internal static string NotFoundError(string searchPath)
    {
        // fmt.Sprintf("%s", v.configPaths) writes the one-element slice as [path], and %q quotes that.
        byte[] quoted = GoStrconv.Quote(GitleaksText.GetBytes(string.Concat("[", searchPath, "]")));
        return string.Concat("Config File \".gitleaks\" Not Found in ", GitleaksText.Decode(quoted));
    }

    /// <summary>Replaces <c>$var</c> and <c>${var}</c> as Go's <c>os.ExpandEnv</c> does.</summary>
    /// <param name="value">The text.</param>
    /// <returns>The expanded text; an unset variable expands to nothing.</returns>
    internal static string ExpandEnvironment(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        StringBuilder? builder = null;
        int copied = 0;
        for (int index = 0; index < value.Length; index++)
        {
            if (value[index] != '$' || index + 1 >= value.Length)
            {
                continue;
            }

            builder ??= new StringBuilder(value.Length * 2);
            builder.Append(value, copied, index - copied);
            (string name, int width) = GetShellName(value.AsSpan(index + 1));
            if (name.Length == 0 && width > 0)
            {
                // Invalid syntax, such as "${}" or an unclosed "${": Go drops it.
            }
            else if (name.Length == 0)
            {
                builder.Append('$');
            }
            else
            {
                builder.Append(Environment.GetEnvironmentVariable(name));
            }

            index += width;
            copied = index + 1;
        }

        return builder is null ? value : builder.Append(value, copied, value.Length - copied).ToString();
    }

    private static (string Name, int Width) GetShellName(ReadOnlySpan<char> text)
    {
        if (text[0] == '{')
        {
            if (text.Length > 2 && IsShellSpecial(text[1]) && text[2] == '}')
            {
                return (text[1].ToString(), 3);
            }

            for (int index = 1; index < text.Length; index++)
            {
                if (text[index] == '}')
                {
                    return index == 1 ? (string.Empty, 2) : (text[1..index].ToString(), index + 1);
                }
            }

            return (string.Empty, 1);
        }

        if (IsShellSpecial(text[0]))
        {
            return (text[0].ToString(), 1);
        }

        int length = 0;
        while (length < text.Length && (text[length] == '_' || char.IsAsciiLetterOrDigit(text[length])))
        {
            length++;
        }

        return (text[..length].ToString(), length);
    }

    private static bool IsShellSpecial(char value)
    {
        return value is '*' or '#' or '$' or '@' or '!' or '?' or '-' || char.IsAsciiDigit(value);
    }

    private static string UserHomeDirectory()
    {
        // viper's userHomeDir.
        if (!OperatingSystem.IsWindows())
        {
            return Environment.GetEnvironmentVariable("HOME") ?? string.Empty;
        }

        string home = string.Concat(Environment.GetEnvironmentVariable("HOMEDRIVE"), Environment.GetEnvironmentVariable("HOMEPATH"));
        return home.Length != 0 ? home : Environment.GetEnvironmentVariable("USERPROFILE") ?? string.Empty;
    }

    private static string Clean(string path)
    {
        return GitleaksText.Decode(GoStringsFilepath.Clean(GitleaksText.GetBytes(path)));
    }
}

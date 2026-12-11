namespace Picket.Engine;

/// <summary>
/// Classifies source paths by how their assignment values are written.
/// </summary>
internal static class NativeAssignmentSyntaxClassifier
{
    private static readonly string[] s_configurationExtensions =
    [
        "bash",
        "bat",
        "cfg",
        "cmd",
        "cnf",
        "conf",
        "config",
        "dockerfile",
        "env",
        "ini",
        "ksh",
        "mk",
        "properties",
        "props",
        "sh",
        "targets",
        "toml",
        "xml",
        "yaml",
        "yml",
        "zsh",
    ];

    private static readonly string[] s_configurationFileNames =
    [
        "Containerfile",
        "Dockerfile",
        "GNUmakefile",
        "Makefile",
    ];

    /// <summary>
    /// Classifies a source path.
    /// </summary>
    /// <param name="fileName">The source path, which can include archive entry separators.</param>
    /// <returns>The assignment syntax for the path; unknown paths are treated as code.</returns>
    internal static NativeAssignmentSyntax Classify(string fileName)
    {
        ReadOnlySpan<char> name = GetFileName(fileName);
        if (name.StartsWith(".env", StringComparison.OrdinalIgnoreCase))
        {
            return NativeAssignmentSyntax.Configuration;
        }

        foreach (string candidate in s_configurationFileNames)
        {
            if (name.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return NativeAssignmentSyntax.Configuration;
            }
        }

        int extensionSeparator = name.LastIndexOf('.');
        if (extensionSeparator < 0)
        {
            return NativeAssignmentSyntax.Code;
        }

        ReadOnlySpan<char> extension = name[(extensionSeparator + 1)..];
        if (extension.Equals("sql", StringComparison.OrdinalIgnoreCase))
        {
            return NativeAssignmentSyntax.Sql;
        }

        foreach (string candidate in s_configurationExtensions)
        {
            if (extension.Equals(candidate, StringComparison.OrdinalIgnoreCase))
            {
                return NativeAssignmentSyntax.Configuration;
            }
        }

        return NativeAssignmentSyntax.Code;
    }

    private static ReadOnlySpan<char> GetFileName(string path)
    {
        ReadOnlySpan<char> value = path.AsSpan();
        return value[(value.LastIndexOfAny('/', '\\', '!') + 1)..];
    }
}

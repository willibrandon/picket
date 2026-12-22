namespace Picket;

/// <summary>
/// Holds the usage text Cobra prints for each Gitleaks 8.30.1 command after a flag error, captured from the
/// pinned Gitleaks binary, with Picket's program name on the usage line.
/// </summary>
internal static class GitleaksCommandUsage
{
    private const string GlobalFlags =
        "Global Flags:\n" +
        "  -b, --baseline-path string          path to baseline with issues that can be ignored\n" +
        "  -c, --config string                 config file path\n" +
        "                                      order of precedence:\n" +
        "                                      1. --config/-c\n" +
        "                                      2. env var GITLEAKS_CONFIG\n" +
        "                                      3. env var GITLEAKS_CONFIG_TOML with the file content\n" +
        "                                      4. (target path)/.gitleaks.toml\n" +
        "                                      If none of the four options are used, then gitleaks will use the default config\n" +
        "      --diagnostics string            enable diagnostics (http OR comma-separated list: cpu,mem,trace). cpu=CPU prof, mem=memory prof, trace=exec tracing, http=serve via net/http/pprof\n" +
        "      --diagnostics-dir string        directory to store diagnostics output files when not using http mode (defaults to current directory)\n" +
        "      --enable-rule strings           only enable specific rules by id\n" +
        "      --exit-code int                 exit code when leaks have been encountered (default 1)\n" +
        "  -i, --gitleaks-ignore-path string   path to .gitleaksignore file or folder containing one (default \".\")\n" +
        "      --ignore-gitleaks-allow         ignore gitleaks:allow comments\n" +
        "  -l, --log-level string              log level (trace, debug, info, warn, error, fatal) (default \"info\")\n" +
        "      --max-archive-depth int         allow scanning into nested archives up to this depth (default \"0\", no archive traversal is done)\n" +
        "      --max-decode-depth int          allow recursive decoding up to this depth (default 5)\n" +
        "      --max-target-megabytes int      files larger than this will be skipped\n" +
        "      --no-banner                     suppress banner\n" +
        "      --no-color                      turn off color for verbose output\n" +
        "      --redact uint[=100]             redact secrets from logs and stdout. To redact only parts of the secret just apply a percent value from 0..100. For example --redact=20 (default 100%)\n" +
        "  -f, --report-format string          output format (json, csv, junit, sarif, template)\n" +
        "  -r, --report-path string            report file (use \"-\" for stdout)\n" +
        "      --report-template string        template file used to generate the report (implies --report-format=template)\n" +
        "      --timeout int                   set a timeout for gitleaks commands in seconds (default \"0\", no timeout is set)\n" +
        "  -v, --verbose                       show verbose output from scan\n";

    private const string DirectoryUsage =
        "Usage:\n" +
        "  picket dir [flags] [path]\n" +
        "\n" +
        "Aliases:\n" +
        "  dir, file, directory\n" +
        "\n" +
        "Flags:\n" +
        "      --follow-symlinks   scan files that are symlinks to other files\n" +
        "  -h, --help              help for dir\n" +
        "\n";

    private const string GitUsage =
        "Usage:\n" +
        "  picket git [flags] [repo]\n" +
        "\n" +
        "Flags:\n" +
        "  -h, --help              help for git\n" +
        "      --log-opts string   git log options\n" +
        "      --platform string   the target platform used to generate links (github, gitlab)\n" +
        "      --pre-commit        scan using git diff\n" +
        "      --staged            scan staged commits (good for pre-commit)\n" +
        "\n";

    private const string StdinUsage =
        "Usage:\n" +
        "  picket stdin [flags]\n" +
        "\n" +
        "Flags:\n" +
        "  -h, --help   help for stdin\n" +
        "\n";

    private const string DetectUsage =
        "Usage:\n" +
        "  picket detect [flags]\n" +
        "\n" +
        "Flags:\n" +
        "      --follow-symlinks                               scan files that are symlinks to other files\n" +
        "  -h, --help                                          help for detect\n" +
        "      --log-opts string                               git log options\n" +
        "      --no-git                                        treat git repo as a regular directory and scan those files, --log-opts has no effect on the scan when --no-git is set\n" +
        "      --pipe cat some_file | gitleaks detect --pipe   scan input from stdin, ex: cat some_file | gitleaks detect --pipe\n" +
        "      --platform string                               the target platform used to generate links (github, gitlab)\n" +
        "  -s, --source string                                 path to source (default \".\")\n" +
        "\n";

    private const string ProtectUsage =
        "Usage:\n" +
        "  picket protect [flags]\n" +
        "\n" +
        "Flags:\n" +
        "  -h, --help              help for protect\n" +
        "      --log-opts string   git log options\n" +
        "  -s, --source string     path to source (default \".\")\n" +
        "      --staged            detect secrets in a --staged state\n" +
        "\n";

    /// <summary>
    /// Gets the usage text for a Gitleaks command name, or <see langword="null" /> for another command.
    /// </summary>
    internal static string? Get(string command)
    {
        string? local = command switch
        {
            "dir" => DirectoryUsage,
            "git" => GitUsage,
            "stdin" => StdinUsage,
            "detect" => DetectUsage,
            "protect" => ProtectUsage,
            _ => null,
        };
        return local is null ? null : string.Concat(local, GlobalFlags);
    }
}

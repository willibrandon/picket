using Picket.Compat;
using Picket.Engine;
using System.Globalization;
using System.Text;

namespace Picket;

/// <summary>
/// Parses the arguments of Gitleaks-compatible commands as Gitleaks 8.30.1 does with Cobra 1.9.1 and pflag 1.0.6, so
/// a bad flag value, unknown flag, or extra argument prints the same error, usage, and fatal log line and exits with
/// the same code.
/// </summary>
/// <remarks>
/// Accepted arguments are rewritten into one canonical <c>--name=value</c> token per flag, followed by <c>--</c> and the
/// positional arguments, which the per-command parsers read. Values are already checked, so those parsers do not
/// need Go's integer, boolean, and CSV syntax. Picket's own flags that strict commands accept, such as
/// <c>--profile</c>, pass through unchanged.
/// </remarks>
internal static class GitleaksCommandLine
{
    private const string UnknownFlagText = "unknown flag";

    private static readonly GitleaksFlag s_help = new("help", 'h', GitleaksFlagKind.Bool, "true");

    // cmd/root.go init: persistent flags shared by every command.
    private static readonly GitleaksFlag[] s_rootFlags =
    [
        new("config", 'c', GitleaksFlagKind.String),
        new("exit-code", '\0', GitleaksFlagKind.Int),
        new("report-path", 'r', GitleaksFlagKind.String),
        new("report-format", 'f', GitleaksFlagKind.String),
        new("report-template", '\0', GitleaksFlagKind.String),
        new("baseline-path", 'b', GitleaksFlagKind.String),
        new("log-level", 'l', GitleaksFlagKind.String),
        new("verbose", 'v', GitleaksFlagKind.Bool, "true"),
        new("no-color", '\0', GitleaksFlagKind.Bool, "true"),
        new("max-target-megabytes", '\0', GitleaksFlagKind.Int),
        new("ignore-gitleaks-allow", '\0', GitleaksFlagKind.Bool, "true"),
        new("redact", '\0', GitleaksFlagKind.Uint, "100"),
        new("no-banner", '\0', GitleaksFlagKind.Bool, "true"),
        new("enable-rule", '\0', GitleaksFlagKind.StringSlice),
        new("gitleaks-ignore-path", 'i', GitleaksFlagKind.String),
        new("max-decode-depth", '\0', GitleaksFlagKind.Int),
        new("max-archive-depth", '\0', GitleaksFlagKind.Int),
        new("timeout", '\0', GitleaksFlagKind.Int),
        new("diagnostics", '\0', GitleaksFlagKind.String),
        new("diagnostics-dir", '\0', GitleaksFlagKind.String),
    ];

    // The root command also has Cobra's --version flag because rootCmd sets Version.
    private static readonly GitleaksFlag[] s_rootCommandFlags =
    [
        .. s_rootFlags,
        s_help,
        new("version", '\0', GitleaksFlagKind.Bool, "true"),
    ];

    // Visible root commands in name order, as Cobra sorts them; hidden detect and protect are never suggested.
    private static readonly string[] s_suggestedCommands =
    [
        "agent",
        "analyze",
        "baseline",
        "cache",
        "dir",
        "git",
        "help",
        "hooks",
        "revoke",
        "rules",
        "scan",
        "stdin",
        "tui",
        "verify",
        "version",
        "view",
    ];

    // Picket flags that strict git, dir, and stdin read; --profile picket selects native mode.
    private static readonly GitleaksFlag[] s_picketFlags =
    [
        new("profile", '\0', GitleaksFlagKind.String),
        new("baseline-mode", '\0', GitleaksFlagKind.String),
        new("rule-pack", '\0', GitleaksFlagKind.String),
    ];

    private static readonly GitleaksFlag[] s_directoryFlags =
    [
        new("follow-symlinks", '\0', GitleaksFlagKind.Bool, "true"),
        .. s_picketFlags,
    ];

    private static readonly GitleaksFlag[] s_gitFlags =
    [
        new("platform", '\0', GitleaksFlagKind.String),
        new("staged", '\0', GitleaksFlagKind.Bool, "true"),
        new("pre-commit", '\0', GitleaksFlagKind.Bool, "true"),
        new("log-opts", '\0', GitleaksFlagKind.String),
        .. s_picketFlags,
        new("hook-context", '\0', GitleaksFlagKind.String),
    ];

    private static readonly GitleaksFlag[] s_detectFlags =
    [
        new("no-git", '\0', GitleaksFlagKind.Bool, "true"),
        new("pipe", '\0', GitleaksFlagKind.Bool, "true"),
        new("follow-symlinks", '\0', GitleaksFlagKind.Bool, "true"),
        new("source", 's', GitleaksFlagKind.String),
        new("log-opts", '\0', GitleaksFlagKind.String),
        new("platform", '\0', GitleaksFlagKind.String),
    ];

    private static readonly GitleaksFlag[] s_protectFlags =
    [
        new("staged", '\0', GitleaksFlagKind.Bool, "true"),
        new("log-opts", '\0', GitleaksFlagKind.String),
        new("source", 's', GitleaksFlagKind.String),
    ];

    /// <summary>
    /// Checks and rewrites the arguments when they select a Gitleaks-compatible command.
    /// </summary>
    /// <param name="args">The process arguments.</param>
    /// <param name="rewritten">The arguments to run: canonical when a strict command parsed, otherwise <paramref name="args" />.</param>
    /// <returns>The exit code when parsing failed and the error was written, otherwise <see langword="null" />.</returns>
    internal static int? Preprocess(string[] args, out string[] rewritten)
    {
        rewritten = args;
        List<string> commands = StripFlags(args, s_rootCommandFlags);
        if (commands.Count == 0)
        {
            return null;
        }

        string token = commands[0];
        string? command = token switch
        {
            "dir" or "file" or "directory" => "dir",
            "git" => "git",
            "stdin" => "stdin",
            "detect" => "detect",
            "protect" => "protect",
            _ => null,
        };
        if (command is null || SelectsNativeProfile(args))
        {
            return null;
        }

        GitleaksFlag[] localFlags = command switch
        {
            "dir" => s_directoryFlags,
            "git" => s_gitFlags,
            "detect" => s_detectFlags,
            "protect" => s_protectFlags,
            _ => s_picketFlags,
        };
        GitleaksFlag[] flags = [.. localFlags, .. s_rootFlags, s_help];
        string[] commandArgs = ArgsMinusFirst(args, token, s_rootCommandFlags);
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var slices = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        var order = new List<string>();
        var positionals = new List<string>();
        string? error = Parse(commandArgs, flags, values, slices, order, positionals);
        if (error is not null)
        {
            // pflag quotes, and cobra writes, the argument bytes; .NET read each byte that is not valid UTF-8 as
            // U+FFFD. Parsing the bytes fails at the same flag, so only the error text changes.
            string[] goArgs = GoEnvironment.GetCommandLineArgs(args);
            if (!ReferenceEquals(goArgs, args))
            {
                error = Parse(ArgsMinusFirst(goArgs, token, s_rootCommandFlags), flags, [], [], [], []) ?? error;
            }

            return WriteError(command, error, new CompatibilityConsoleOptions());
        }

        if (values.TryGetValue("help", out string? help) && help.Equals("true", StringComparison.Ordinal))
        {
            rewritten = [token, "--help"];
            return null;
        }

        if (command == "git" && positionals.Count > 1)
        {
            // Cobra runs OnInitialize (Gitleaks initLog) before it checks cobra.MaximumNArgs(1).
            var consoleOptions = new CompatibilityConsoleOptions();
            if (values.TryGetValue("log-level", out string? level))
            {
                consoleOptions.LogLevel = ParseLogLevel(level);
            }

            return WriteError(command, $"accepts at most 1 arg(s), received {positionals.Count}", consoleOptions);
        }

        var result = new List<string>(order.Count + positionals.Count + 2) { token };
        foreach (string name in order)
        {
            // --help=false only turns help off again; System.CommandLine would read any help token as a request.
            if (name.Equals(s_help.Name, StringComparison.Ordinal))
            {
                continue;
            }

            if (slices.TryGetValue(name, out List<string>? items))
            {
                foreach (string item in items)
                {
                    result.Add(string.Concat("--", name, "=", item));
                }

                continue;
            }

            result.Add(string.Concat("--", name, "=", values[name]));
        }

        // Gitleaks stdin, detect, and protect accept and ignore positional arguments.
        if (command is "dir" or "git" && positionals.Count != 0)
        {
            result.Add("--");
            result.AddRange(positionals);
        }

        rewritten = [.. result];
        return null;
    }

    /// <summary>
    /// Writes Cobra's root error for an unknown command, as Gitleaks prints it with the Picket program name: the error
    /// with "Did you mean this?" suggestions, the usage hint, and a fatal log line (cobra args.go legacyArgs,
    /// command.go findSuggestions, Gitleaks cmd/root.go Execute).
    /// </summary>
    /// <param name="command">The unknown command token.</param>
    /// <param name="args">The process arguments, which hold the token's bytes.</param>
    /// <returns>The exit code.</returns>
    internal static int WriteUnknownCommand(string command, string[] args)
    {
        // Cobra quotes the argument's bytes; .NET read each byte that is not valid UTF-8 as U+FFFD.
        int index = Array.IndexOf(args, command);
        if (index >= 0)
        {
            command = GoEnvironment.GetCommandLineArgs(args)[index];
        }

        var builder = new StringBuilder();
        builder.Append("unknown command ");
        builder.Append(GitleaksText.Decode(GoStrconv.Quote(GitleaksText.GetBytes(command))));
        builder.Append(" for \"picket\"");
        bool first = true;
        foreach (string name in s_suggestedCommands)
        {
            // SuggestionsFor: Levenshtein distance of at most 2 ignoring case, or a case-insensitive prefix.
            if (LevenshteinIgnoreCase(command, name) > 2 && !name.StartsWith(command.ToLowerInvariant(), StringComparison.Ordinal))
            {
                continue;
            }

            if (first)
            {
                builder.Append("\n\nDid you mean this?\n");
                first = false;
            }

            builder.Append('\t').Append(name).Append('\n');
        }

        string message = builder.ToString();
        Console.Error.Write(string.Concat("Error: ", message, "\nRun 'picket --help' for usage.\n"));
        Console.Error.Flush();
        CompatibilityConsoleWriter.WriteFatal(new CompatibilityConsoleOptions(), message);
        return 1;
    }

    private static int LevenshteinIgnoreCase(string left, string right)
    {
        // Cobra's ld lowercases both strings with strings.ToLower and compares bytes. strings.ToLower writes U+FFFD
        // for each byte that is not valid UTF-8, as Encoding.UTF8 writes it for each escaped byte.
        byte[] s = Encoding.UTF8.GetBytes(left.ToLowerInvariant());
        byte[] t = Encoding.UTF8.GetBytes(right.ToLowerInvariant());
        int[] previous = new int[t.Length + 1];
        int[] current = new int[t.Length + 1];
        for (int j = 0; j <= t.Length; j++)
        {
            previous[j] = j;
        }

        for (int i = 1; i <= s.Length; i++)
        {
            current[0] = i;
            for (int j = 1; j <= t.Length; j++)
            {
                int cost = s[i - 1] == t[j - 1] ? 0 : 1;
                current[j] = Math.Min(Math.Min(current[j - 1] + 1, previous[j] + 1), previous[j - 1] + cost);
            }

            (previous, current) = (current, previous);
        }

        return previous[t.Length];
    }

    /// <summary>
    /// Writes a Cobra command error as Gitleaks does: the error and command usage, then exit code 126 for an
    /// unknown flag or a fatal log line and exit code 1 (cmd/root.go Execute).
    /// </summary>
    private static int WriteError(string command, string message, CompatibilityConsoleOptions consoleOptions)
    {
        StandardErrorText.Write(string.Concat("Error: ", message, "\n", GitleaksCommandUsage.Get(command), "\n"));
        if (message.Contains(UnknownFlagText, StringComparison.Ordinal))
        {
            return 126;
        }

        CompatibilityConsoleWriter.WriteFatal(consoleOptions, message);
        return 1;
    }

    private static CompatibilityLogLevel ParseLogLevel(string value)
    {
        switch (value.ToLowerInvariant())
        {
            case "trace":
                return CompatibilityLogLevel.Trace;
            case "debug":
                return CompatibilityLogLevel.Debug;
            case "info":
                return CompatibilityLogLevel.Info;
            case "warn":
                return CompatibilityLogLevel.Warn;
            case "err" or "error":
                return CompatibilityLogLevel.Error;
            case "fatal":
                return CompatibilityLogLevel.Fatal;
            default:
                CompatibilityConsoleWriter.WriteUnknownLogLevel(value);
                return CompatibilityLogLevel.Info;
        }
    }

    private static bool SelectsNativeProfile(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg.Equals("--", StringComparison.Ordinal))
            {
                return false;
            }

            if (arg.Equals("--profile", StringComparison.Ordinal) && i + 1 < args.Length)
            {
                if (args[i + 1].Equals("picket", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                i++;
            }
            else if (arg.StartsWith("--profile=", StringComparison.Ordinal)
                && arg.AsSpan("--profile=".Length).Equals("picket", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Parses flags as pflag's <c>FlagSet.parseArgs</c> does with interspersed arguments, returning the error text or
    /// <see langword="null" />.
    /// </summary>
    private static string? Parse(
        string[] args,
        GitleaksFlag[] flags,
        Dictionary<string, string> values,
        Dictionary<string, List<string>> slices,
        List<string> order,
        List<string> positionals)
    {
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg.Length < 2 || arg[0] != '-')
            {
                positionals.Add(arg);
                continue;
            }

            if (arg[1] == '-')
            {
                if (arg.Length == 2)
                {
                    positionals.AddRange(args.AsSpan(i + 1));
                    return null;
                }

                string name = arg[2..];
                if (name[0] is '-' or '=')
                {
                    return $"bad flag syntax: {arg}";
                }

                int equals = name.IndexOf('=', StringComparison.Ordinal);
                string? inlineValue = equals < 0 ? null : name[(equals + 1)..];
                if (equals >= 0)
                {
                    name = name[..equals];
                }

                GitleaksFlag? flag = FindLong(flags, name);
                if (flag is null)
                {
                    return $"unknown flag: --{name}";
                }

                string value;
                if (inlineValue is not null)
                {
                    value = inlineValue;
                }
                else if (flag.NoOptDefVal is not null)
                {
                    value = flag.NoOptDefVal;
                }
                else if (i + 1 < args.Length)
                {
                    value = args[++i];
                }
                else
                {
                    return $"flag needs an argument: {arg}";
                }

                string? setError = Set(flag, value, values, slices, order);
                if (setError is not null)
                {
                    return setError;
                }

                continue;
            }

            // A shorthand group such as -vl debug; pflag compares bytes, so letters are read from UTF-8. Its errors quote
            // the shorthands left from the failing one (flag.go parseSingleShortArg).
            byte[] shorthands = GitleaksText.GetBytes(arg[1..]);
            int position = 0;
            while (position < shorthands.Length)
            {
                byte c = shorthands[position];
                GitleaksFlag? flag = c < 0x80 ? FindShort(flags, (char)c) : null;
                if (flag is null)
                {
                    return string.Concat(
                        "unknown shorthand flag: ",
                        GitleaksText.Decode(GoStrconv.QuoteRune(c)),
                        " in -",
                        GitleaksText.Decode(shorthands.AsSpan(position)));
                }

                int remaining = shorthands.Length - position;
                string value;
                if (remaining > 2 && shorthands[position + 1] == (byte)'=')
                {
                    value = GitleaksText.Decode(shorthands.AsSpan(position + 2));
                    position = shorthands.Length;
                }
                else if (flag.NoOptDefVal is not null)
                {
                    value = flag.NoOptDefVal;
                    position++;
                }
                else if (remaining > 1)
                {
                    value = GitleaksText.Decode(shorthands.AsSpan(position + 1));
                    position = shorthands.Length;
                }
                else if (i + 1 < args.Length)
                {
                    value = args[++i];
                    position++;
                }
                else
                {
                    return string.Concat(
                        "flag needs an argument: ",
                        GitleaksText.Decode(GoStrconv.QuoteRune(c)),
                        " in -",
                        GitleaksText.Decode(shorthands.AsSpan(position)));
                }

                string? setError = Set(flag, value, values, slices, order);
                if (setError is not null)
                {
                    return setError;
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Stores a flag value as pflag's <c>FlagSet.Set</c> does, returning its <c>invalid argument</c> error text.
    /// </summary>
    private static string? Set(
        GitleaksFlag flag,
        string value,
        Dictionary<string, string> values,
        Dictionary<string, List<string>> slices,
        List<string> order)
    {
        byte[] bytes = GitleaksText.GetBytes(value);
        string canonical;
        string? reason = null;
        switch (flag.Kind)
        {
            case GitleaksFlagKind.Bool:
                canonical = GoStrconv.TryParseBool(bytes, out bool boolean, out GoNumError? boolError)
                    ? (boolean ? "true" : "false")
                    : string.Empty;
                reason = boolError?.Message;
                break;
            case GitleaksFlagKind.Int:
                if (GoStrconv.TryParseInt(bytes, 0, 64, out long integer, out GoNumError? intError))
                {
                    // Go's os.Exit passes the int to the OS, which keeps the low bits; so does the .NET exit code.
                    canonical = flag.Name.Equals("exit-code", StringComparison.Ordinal)
                        ? unchecked((int)integer).ToString(CultureInfo.InvariantCulture)
                        : integer.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    canonical = string.Empty;
                    reason = intError!.Message;
                }

                break;
            case GitleaksFlagKind.Uint:
                if (GoStrconv.TryParseUint(bytes, 0, 64, out ulong unsigned, out GoNumError? uintError))
                {
                    canonical = unsigned.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    canonical = string.Empty;
                    reason = uintError!.Message;
                }

                break;
            case GitleaksFlagKind.StringSlice:
                if (!GoCsvRecordReader.TryRead(value, out List<string>? items, out string? csvError))
                {
                    canonical = string.Empty;
                    reason = csvError;
                    break;
                }

                if (!slices.TryGetValue(flag.Name, out List<string>? existing))
                {
                    existing = [];
                    slices.Add(flag.Name, existing);
                    order.Add(flag.Name);
                }

                existing.AddRange(items);
                return null;
            default:
                canonical = value;
                break;
        }

        if (reason is not null)
        {
            return string.Concat(
                "invalid argument ",
                Quote(value),
                " for ",
                Quote(flag.ErrorName),
                " flag: ",
                reason);
        }

        if (!values.ContainsKey(flag.Name))
        {
            order.Add(flag.Name);
        }

        values[flag.Name] = canonical;
        return null;
    }

    private static string Quote(string value)
    {
        return GitleaksText.Decode(GoStrconv.Quote(GitleaksText.GetBytes(value)));
    }

    private static GitleaksFlag? FindLong(GitleaksFlag[] flags, string name)
    {
        foreach (GitleaksFlag flag in flags)
        {
            if (flag.Name.Equals(name, StringComparison.Ordinal))
            {
                return flag;
            }
        }

        return null;
    }

    private static GitleaksFlag? FindShort(GitleaksFlag[] flags, char shorthand)
    {
        foreach (GitleaksFlag flag in flags)
        {
            if (flag.Shorthand == shorthand)
            {
                return flag;
            }
        }

        return null;
    }

    private static bool HasNoOptDefVal(GitleaksFlag[] flags, string name)
    {
        return FindLong(flags, name)?.NoOptDefVal is not null;
    }

    private static bool ShortHasNoOptDefVal(GitleaksFlag[] flags, string name)
    {
        return name.Length != 0 && FindShort(flags, name[0])?.NoOptDefVal is not null;
    }

    /// <summary>
    /// Finds command names as Cobra's <c>stripFlags</c> does, skipping the value of each flag that needs one.
    /// </summary>
    private static List<string> StripFlags(string[] args, GitleaksFlag[] flags)
    {
        var commands = new List<string>();
        for (int i = 0; i < args.Length; i++)
        {
            string s = args[i];
            if (s.Equals("--", StringComparison.Ordinal))
            {
                break;
            }

            bool longWithValue = s.StartsWith("--", StringComparison.Ordinal) && !s.Contains('=', StringComparison.Ordinal)
                && !HasNoOptDefVal(flags, s[2..]);
            bool shortWithValue = s.StartsWith('-') && !s.Contains('=', StringComparison.Ordinal) && s.Length == 2
                && !ShortHasNoOptDefVal(flags, s[1..]);
            if (longWithValue || shortWithValue)
            {
                if (args.Length - (i + 1) <= 1)
                {
                    break;
                }

                i++;
                continue;
            }

            if (s.Length != 0 && !s.StartsWith('-'))
            {
                commands.Add(s);
            }
        }

        return commands;
    }

    /// <summary>
    /// Removes the command name as Cobra's <c>argsMinusFirstX</c> does.
    /// </summary>
    private static string[] ArgsMinusFirst(string[] args, string name, GitleaksFlag[] flags)
    {
        for (int pos = 0; pos < args.Length; pos++)
        {
            string s = args[pos];
            if (s.Equals("--", StringComparison.Ordinal))
            {
                break;
            }

            bool longWithValue = s.StartsWith("--", StringComparison.Ordinal) && !s.Contains('=', StringComparison.Ordinal)
                && !HasNoOptDefVal(flags, s[2..]);
            bool shortWithValue = s.StartsWith('-') && !s.Contains('=', StringComparison.Ordinal) && s.Length == 2
                && !ShortHasNoOptDefVal(flags, s[1..]);
            if (longWithValue || shortWithValue)
            {
                pos++;
                continue;
            }

            if (!s.StartsWith('-') && s.Equals(name, StringComparison.Ordinal))
            {
                return [.. args[..pos], .. args[(pos + 1)..]];
            }
        }

        return args;
    }
}

using Scout.Text.Regex;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Text;

namespace Picket.Engine;

internal static class GitleaksRegexCompiler
{
    internal const string DialectVersion = "gitleaks-go-regexp-v3";

    /// <summary>Go's ASCII <c>\b</c>, which only matches where Scout's Unicode mode allows an assertion.</summary>
    internal const string AsciiWordBoundary = "(?u:\\b|\\B)(?-u:\\b)";

    /// <summary>Go's ASCII <c>\B</c>, which only matches where Scout's Unicode mode allows an assertion.</summary>
    internal const string AsciiNotWordBoundary = "(?u:\\b|\\B)(?-u:\\B)";

    private const string AsciiDigitClass = "[0-9]";
    private const string AsciiDigitClassContent = "0-9";
    private const string AsciiNotDigitClass = "[\\x{0}-\\x{2f}\\x{3a}-\uDBFF\uDFFF]";
    private const string AsciiNotDigitClassContent = "\\x{0}-\\x{2f}\\x{3a}-\uDBFF\uDFFF";
    private const string AsciiNotWhitespaceClass = "[\\x{0}-\\x{8}\\x{b}\\x{e}-\\x{1f}\\x{21}-\uDBFF\uDFFF]";
    private const string AsciiNotWhitespaceClassContent = "\\x{0}-\\x{8}\\x{b}\\x{e}-\\x{1f}\\x{21}-\uDBFF\uDFFF";
    private const string AsciiNotWordClass = "[\\x{0}-\\x{2f}\\x{3a}-\\x{40}\\x{5b}-\\x{5e}\\x{60}\\x{7b}-\uDBFF\uDFFF]";
    private const string AsciiNotWordClassContent = "\\x{0}-\\x{2f}\\x{3a}-\\x{40}\\x{5b}-\\x{5e}\\x{60}\\x{7b}-\uDBFF\uDFFF";
    private const string AsciiWhitespaceClass = "[\\t\\n\\f\\r ]";
    private const string AsciiWhitespaceClassContent = "\\t\\n\\f\\r ";
    private const string AsciiWordClass = "[0-9A-Z_a-z]";
    private const string AsciiWordClassContent = "0-9A-Z_a-z";

    private const int DeepTreeHeight = 64;
    private const int LargeStackBytes = 64 << 20;

    private static readonly ByteRegexOptions s_options = new()
    {
        EngineMode = ByteRegexEngineMode.General,
        MatchInvalidUtf8 = true,
    };

    private static readonly ConditionalWeakTable<ByteRegex, GoRegexpGroupMap> s_groupMaps = [];

    internal static ByteRegex Compile(string pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);

        // Patterns Go accepts are written from Go's parse tree, so Go's syntax and Unicode tables decide their meaning.
        // Patterns Go rejects keep the textual rewrite and Scout's own errors.
        return GoRegexpParser.TryParse(GitleaksText.GetBytes(pattern), out GoRegexpNode? root, out _, out _)
            ? Compile(root)
            : ByteRegex.Compile(TranslateText(pattern), s_options);
    }

    /// <summary>
    /// Compiles a pattern Go has already parsed.
    /// </summary>
    /// <param name="root">The parse tree from <see cref="GoRegexpParser" />.</param>
    /// <returns>
    /// A Scout regex that matches what Go's compiled pattern matches. When its groups are not numbered as Go's are,
    /// <see cref="GetGroupMap" /> returns the map between them.
    /// </returns>
    internal static ByteRegex Compile(GoRegexpNode root)
    {
        ArgumentNullException.ThrowIfNull(root);
        return Height(root, DeepTreeHeight) < DeepTreeHeight ? CompileTree(root) : CompileTreeWithLargeStack(root);
    }

    private static ByteRegex CompileTree(GoRegexpNode root)
    {
        ByteRegex regex = ByteRegex.Compile(GoRegexpTranslator.Translate(root, out GoRegexpGroupMap? groups), s_options);
        if (groups is not null)
        {
            s_groupMaps.AddOrUpdate(regex, groups);
        }

        return regex;
    }

    // Go accepts trees up to 1000 levels deep. The translator and Scout's parser recurse once or more per level, which
    // can exhaust a 1 MB stack, the main thread's default on Windows, so deep trees are compiled on a thread whose
    // stack holds every tree Go accepts.
    private static ByteRegex CompileTreeWithLargeStack(GoRegexpNode root)
    {
        ByteRegex? regex = null;
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(
            () =>
            {
                try
                {
                    regex = CompileTree(root);
                }
                catch (Exception exception)
                {
                    failure = ExceptionDispatchInfo.Capture(exception);
                }
            },
            LargeStackBytes);
        thread.Start();
        thread.Join();
        failure?.Throw();
        return regex!;
    }

    // The tree's height when it is below limit; otherwise a value of at least limit, found without walking deeper.
    private static int Height(GoRegexpNode node, int limit)
    {
        if (limit <= 1)
        {
            return 1;
        }

        int height = 1;
        foreach (GoRegexpNode sub in node.Sub)
        {
            height = Math.Max(height, 1 + Height(sub, limit - 1));
            if (height >= limit)
            {
                break;
            }
        }

        return height;
    }

    /// <summary>
    /// Gets the map from Go's capture groups to the groups of a regex this class compiled.
    /// </summary>
    /// <param name="regex">The compiled regex.</param>
    /// <returns>The map, or <see langword="null" /> when the regex numbers its groups as Go does.</returns>
    internal static GoRegexpGroupMap? GetGroupMap(ByteRegex regex)
    {
        ArgumentNullException.ThrowIfNull(regex);
        return s_groupMaps.TryGetValue(regex, out GoRegexpGroupMap? groups) ? groups : null;
    }

    private static string TranslateText(string pattern)
    {
        StringBuilder? builder = null;
        int copyStart = 0;
        bool inClass = false;
        int classElementCount = 0;
        for (int index = 0; index < pattern.Length; index++)
        {
            char value = pattern[index];
            if (value == '\\' && index + 1 < pattern.Length)
            {
                string? replacement = GetReplacement(pattern[index + 1], inClass);
                if (replacement is not null)
                {
                    builder ??= new StringBuilder(pattern.Length + 32);
                    builder.Append(pattern, copyStart, index - copyStart);
                    builder.Append(replacement);
                    index++;
                    copyStart = index + 1;
                    if (inClass)
                    {
                        classElementCount++;
                    }

                    continue;
                }

                if (IsBracedEscape(pattern, index))
                {
                    index += 2;
                    if (inClass)
                    {
                        classElementCount++;
                    }

                    continue;
                }

                index++;
                if (inClass)
                {
                    classElementCount++;
                }

                continue;
            }

            if (!inClass && value == '{' && !IsCountedRepetition(pattern, index))
            {
                builder ??= new StringBuilder(pattern.Length + 32);
                builder.Append(pattern, copyStart, index - copyStart);
                builder.Append(@"\{");
                copyStart = index + 1;
                continue;
            }

            if (!inClass)
            {
                inClass = value == '[';
                if (inClass)
                {
                    classElementCount = 0;
                }

                continue;
            }

            if (value == '^' && classElementCount == 0)
            {
                continue;
            }

            if (value == '[' &&
                index + 1 < pattern.Length &&
                pattern[index + 1] == ':' &&
                TryFindPosixClassEnd(pattern, index + 2, out int posixClassEnd))
            {
                index = posixClassEnd;
                classElementCount++;
                continue;
            }

            if (value == ']' && classElementCount != 0)
            {
                inClass = false;
                continue;
            }


            classElementCount++;
        }

        if (builder is null)
        {
            return pattern;
        }

        builder.Append(pattern, copyStart, pattern.Length - copyStart);
        return builder.ToString();
    }

    private static bool IsCountedRepetition(string pattern, int start)
    {
        int index = start + 1;
        if (!TrySkipRepeatCount(pattern, ref index) || index >= pattern.Length)
        {
            return false;
        }

        if (pattern[index] == '}')
        {
            return true;
        }

        if (pattern[index] != ',')
        {
            return false;
        }

        index++;
        if (index >= pattern.Length)
        {
            return false;
        }

        if (pattern[index] == '}')
        {
            return true;
        }

        return TrySkipRepeatCount(pattern, ref index) &&
            index < pattern.Length &&
            pattern[index] == '}';
    }

    private static bool TrySkipRepeatCount(string pattern, ref int index)
    {
        if (index >= pattern.Length || !IsAsciiDigit(pattern[index]))
        {
            return false;
        }

        if (pattern[index] == '0' &&
            index + 1 < pattern.Length &&
            IsAsciiDigit(pattern[index + 1]))
        {
            return false;
        }

        do
        {
            index++;
        }
        while (index < pattern.Length && IsAsciiDigit(pattern[index]));

        return true;
    }

    private static bool IsAsciiDigit(char value) => value is >= '0' and <= '9';

    private static bool IsBracedEscape(string pattern, int escapeStart) =>
        escapeStart + 2 < pattern.Length &&
        pattern[escapeStart + 1] is 'p' or 'P' or 'x' &&
        pattern[escapeStart + 2] == '{';

    private static string? GetReplacement(char escaped, bool inClass)
    {
        if (inClass)
        {
            return escaped switch
            {
                'd' => AsciiDigitClassContent,
                'D' => AsciiNotDigitClassContent,
                's' => AsciiWhitespaceClassContent,
                'S' => AsciiNotWhitespaceClassContent,
                'w' => AsciiWordClassContent,
                'W' => AsciiNotWordClassContent,
                _ => null,
            };
        }

        return escaped switch
        {
            'b' => AsciiWordBoundary,
            'B' => AsciiNotWordBoundary,
            'd' => AsciiDigitClass,
            'D' => AsciiNotDigitClass,
            's' => AsciiWhitespaceClass,
            'S' => AsciiNotWhitespaceClass,
            'w' => AsciiWordClass,
            'W' => AsciiNotWordClass,
            _ => null,
        };
    }

    private static bool TryFindPosixClassEnd(string pattern, int start, out int end)
    {
        for (int index = start; index + 1 < pattern.Length; index++)
        {
            if (pattern[index] == ':' && pattern[index + 1] == ']')
            {
                end = index + 1;
                return true;
            }
        }

        end = -1;
        return false;
    }
}

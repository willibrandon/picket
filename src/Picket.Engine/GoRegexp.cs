using Scout.Text.Regex;
using System.Buffers;
using System.Text;

namespace Picket.Engine;

/// <summary>
/// A compiled regular expression with the methods and semantics of Go's <c>regexp.Regexp</c>, matched by Scout.
/// </summary>
/// <remarks>
/// <para>
/// Patterns are parsed with <see cref="GoRegexpParser" />, so exactly the patterns Go accepts compile and the others
/// fail with Go's error. Go's parse tree is then compiled with <see cref="GitleaksRegexCompiler" />. Inputs and results are Go
/// strings: byte sequences that need not be valid UTF-8, where each invalid byte matches as <c>U+FFFD</c> with a width
/// of one byte. Overloads that take .NET strings escape such bytes as <see cref="GitleaksText" /> does.
/// </para>
/// <para>
/// The iterating methods follow Go's <c>allMatches</c>, <c>replaceAll</c>, <c>Expand</c>, and <c>Split</c>, including
/// how they step over empty matches.
/// </para>
/// </remarks>
internal sealed class GoRegexp
{
    private static readonly SearchValues<byte> s_specialBytes = SearchValues.Create(@"\.+*?()|[]{}^$"u8);

    private readonly ByteRegex _regex;
    private readonly GoRegexpGroupMap? _groupMap;
    private readonly byte[] _expression;
    private readonly string[] _subexpNames;
    private readonly byte[][] _subexpNameBytes;

    private GoRegexp(ByteRegex regex, byte[] expression, string[] subexpNames)
    {
        _regex = regex;
        _groupMap = GitleaksRegexCompiler.GetGroupMap(regex);
        _expression = expression;
        _subexpNames = subexpNames;
        _subexpNameBytes = new byte[subexpNames.Length][];
        for (int i = 0; i < subexpNames.Length; i++)
        {
            _subexpNameBytes[i] = Encoding.ASCII.GetBytes(subexpNames[i]);
        }
    }

    /// <summary>Gets the source pattern bytes.</summary>
    internal ReadOnlySpan<byte> Expression => _expression;

    /// <summary>Gets the number of capturing groups, as <c>Regexp.NumSubexp</c> does.</summary>
    internal int NumSubexp => _subexpNames.Length - 1;

    /// <summary>Gets the capturing group names, as <c>Regexp.SubexpNames</c> does: element 0 is the whole match.</summary>
    internal IReadOnlyList<string> SubexpNames => _subexpNames;

    /// <summary>
    /// Compiles a pattern as <c>regexp.Compile</c> does.
    /// </summary>
    /// <param name="pattern">The pattern bytes.</param>
    /// <param name="error">The error Go reports, when the pattern does not compile.</param>
    /// <returns>The compiled regex, or <see langword="null" /> with <paramref name="error" /> set.</returns>
    /// <exception cref="NotSupportedException">Thrown when Go accepts the pattern but Scout cannot compile it.</exception>
    internal static GoRegexp? Compile(ReadOnlySpan<byte> pattern, out GoRegexpSyntaxError? error)
    {
        if (!GoRegexpParser.TryParse(pattern, out GoRegexpNode? root, out string[]? subexpNames, out error))
        {
            return null;
        }

        byte[] expression = pattern.ToArray();
        ByteRegex regex;
        try
        {
            regex = GitleaksRegexCompiler.Compile(root);
        }
        catch (ByteRegexParseException exception)
        {
            throw new NotSupportedException("Go accepts the regular expression, but Scout cannot compile its translation.", exception);
        }

        return new GoRegexp(regex, expression, subexpNames);
    }

    /// <summary>
    /// Compiles a pattern as <c>regexp.Compile</c> does.
    /// </summary>
    /// <param name="pattern">The pattern, with invalid UTF-8 bytes escaped as <see cref="GitleaksText" /> does.</param>
    /// <param name="error">The error Go reports, when the pattern does not compile.</param>
    /// <returns>The compiled regex, or <see langword="null" /> with <paramref name="error" /> set.</returns>
    /// <exception cref="NotSupportedException">Thrown when Go accepts the pattern but Scout cannot compile it.</exception>
    internal static GoRegexp? Compile(string pattern, out GoRegexpSyntaxError? error)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        return Compile(GitleaksText.GetBytes(pattern), out error);
    }

    /// <summary>Reports whether a pattern matches anywhere in the input, as <c>regexp.MatchString</c> does.</summary>
    /// <param name="pattern">The pattern bytes.</param>
    /// <param name="s">The input bytes.</param>
    /// <param name="error">The error Go reports, when the pattern does not compile.</param>
    /// <returns>Whether the pattern matches; <see langword="false" /> when it does not compile.</returns>
    internal static bool MatchString(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> s, out GoRegexpSyntaxError? error)
    {
        GoRegexp? regexp = Compile(pattern, out error);
        return regexp is not null && regexp.MatchString(s);
    }

    /// <summary>Reports whether a pattern matches anywhere in the input, as <c>regexp.MatchString</c> does.</summary>
    /// <param name="pattern">The pattern.</param>
    /// <param name="s">The input.</param>
    /// <param name="error">The error Go reports, when the pattern does not compile.</param>
    /// <returns>Whether the pattern matches; <see langword="false" /> when it does not compile.</returns>
    internal static bool MatchString(string pattern, string s, out GoRegexpSyntaxError? error)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        ArgumentNullException.ThrowIfNull(s);
        return MatchString(GitleaksText.GetBytes(pattern), GitleaksText.GetBytes(s), out error);
    }

    /// <summary>Escapes every regular expression metacharacter, as <c>regexp.QuoteMeta</c> does.</summary>
    /// <param name="s">The text bytes.</param>
    /// <returns>A pattern that matches the text literally.</returns>
    internal static byte[] QuoteMeta(ReadOnlySpan<byte> s)
    {
        int first = s.IndexOfAny(s_specialBytes);
        if (first < 0)
        {
            return s.ToArray();
        }

        var builder = new GoByteBuilder((2 * s.Length) - first);
        builder.Append(s[..first]);
        foreach (byte value in s[first..])
        {
            if (s_specialBytes.Contains(value))
            {
                builder.Append((byte)'\\');
            }

            builder.Append(value);
        }

        return builder.ToArray();
    }

    /// <summary>Escapes every regular expression metacharacter, as <c>regexp.QuoteMeta</c> does.</summary>
    /// <param name="s">The text.</param>
    /// <returns>A pattern that matches the text literally.</returns>
    internal static string QuoteMeta(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        return GitleaksText.Decode(QuoteMeta(GitleaksText.GetBytes(s)));
    }

    /// <summary>Reports whether the regex matches anywhere in the input, as <c>Regexp.MatchString</c> does.</summary>
    /// <param name="s">The input bytes.</param>
    /// <returns>Whether there is a match.</returns>
    internal bool MatchString(ReadOnlySpan<byte> s)
    {
        return _regex.IsMatch(s);
    }

    /// <summary>Reports whether the regex matches anywhere in the input, as <c>Regexp.MatchString</c> does.</summary>
    /// <param name="s">The input.</param>
    /// <returns>Whether there is a match.</returns>
    internal bool MatchString(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        return MatchString(GitleaksText.GetBytes(s));
    }

    /// <summary>Returns the leftmost match, or an empty result when there is none, as <c>Regexp.FindString</c> does.</summary>
    /// <param name="s">The input bytes.</param>
    /// <returns>The matched bytes.</returns>
    internal byte[] FindString(ReadOnlySpan<byte> s)
    {
        ByteRegexMatch? match = _regex.Find(s);
        return match.HasValue ? match.Value.Value(s).ToArray() : [];
    }

    /// <summary>Returns the leftmost match, or an empty string when there is none, as <c>Regexp.FindString</c> does.</summary>
    /// <param name="s">The input.</param>
    /// <returns>The matched text.</returns>
    internal string FindString(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        return GitleaksText.Decode(FindString(GitleaksText.GetBytes(s)));
    }

    /// <summary>Returns the start and end of the leftmost match, as <c>Regexp.FindStringIndex</c> does.</summary>
    /// <param name="s">The input bytes.</param>
    /// <returns>The byte offsets, or <see langword="null" /> when there is no match.</returns>
    internal int[]? FindStringIndex(ReadOnlySpan<byte> s)
    {
        ByteRegexMatch? match = _regex.Find(s);
        return match.HasValue ? [match.Value.Start, match.Value.End] : null;
    }

    /// <summary>
    /// Returns the leftmost match and its groups, as <c>Regexp.FindStringSubmatch</c> does: a group that did not
    /// participate is empty.
    /// </summary>
    /// <param name="s">The input bytes.</param>
    /// <returns>The match and groups, or <see langword="null" /> when there is no match.</returns>
    internal byte[][]? FindStringSubmatch(ReadOnlySpan<byte> s)
    {
        int[]? match = Execute(s, 0, captures: true);
        if (match is null)
        {
            return null;
        }

        var result = new byte[_subexpNames.Length][];
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = match[2 * i] >= 0 ? s[match[2 * i]..match[(2 * i) + 1]].ToArray() : [];
        }

        return result;
    }

    /// <summary>
    /// Returns the leftmost match and its groups, as <c>Regexp.FindStringSubmatch</c> does: a group that did not
    /// participate is empty.
    /// </summary>
    /// <param name="s">The input.</param>
    /// <returns>The match and groups, or <see langword="null" /> when there is no match.</returns>
    internal string[]? FindStringSubmatch(string s)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Decode(FindStringSubmatch(GitleaksText.GetBytes(s)));
    }

    /// <summary>
    /// Returns the offsets of the leftmost match and its groups, as <c>Regexp.FindStringSubmatchIndex</c> does: a group
    /// that did not participate has offsets of -1.
    /// </summary>
    /// <param name="s">The input bytes.</param>
    /// <returns>The start and end pairs, or <see langword="null" /> when there is no match.</returns>
    internal int[]? FindStringSubmatchIndex(ReadOnlySpan<byte> s)
    {
        return Execute(s, 0, captures: true);
    }

    /// <summary>
    /// Returns successive non-overlapping matches, as <c>Regexp.FindAllString</c> does: at most
    /// <paramref name="n" /> when it is not negative, and an empty match that abuts the previous match is skipped.
    /// </summary>
    /// <param name="s">The input bytes.</param>
    /// <param name="n">The maximum number of matches, or a negative number for all of them.</param>
    /// <returns>The matches, or <see langword="null" /> when there are none.</returns>
    internal byte[][]? FindAllString(ReadOnlySpan<byte> s, int n)
    {
        List<int[]>? matches = AllMatches(s, n, captures: false);
        if (matches is null)
        {
            return null;
        }

        var result = new byte[matches.Count][];
        for (int i = 0; i < result.Length; i++)
        {
            result[i] = s[matches[i][0]..matches[i][1]].ToArray();
        }

        return result;
    }

    /// <summary>
    /// Returns successive non-overlapping matches, as <c>Regexp.FindAllString</c> does.
    /// </summary>
    /// <param name="s">The input.</param>
    /// <param name="n">The maximum number of matches, or a negative number for all of them.</param>
    /// <returns>The matches, or <see langword="null" /> when there are none.</returns>
    internal string[]? FindAllString(string s, int n)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Decode(FindAllString(GitleaksText.GetBytes(s), n));
    }

    /// <summary>Returns the offsets of successive non-overlapping matches, as <c>Regexp.FindAllStringIndex</c> does.</summary>
    /// <param name="s">The input bytes.</param>
    /// <param name="n">The maximum number of matches, or a negative number for all of them.</param>
    /// <returns>The start and end of each match, or <see langword="null" /> when there are none.</returns>
    internal int[][]? FindAllStringIndex(ReadOnlySpan<byte> s, int n)
    {
        return AllMatches(s, n, captures: false)?.ToArray();
    }

    /// <summary>
    /// Returns the offsets of successive non-overlapping matches and their groups, as
    /// <c>Regexp.FindAllStringSubmatchIndex</c> does.
    /// </summary>
    /// <param name="s">The input bytes.</param>
    /// <param name="n">The maximum number of matches, or a negative number for all of them.</param>
    /// <returns>The start and end pairs of each match, or <see langword="null" /> when there are none.</returns>
    internal int[][]? FindAllStringSubmatchIndex(ReadOnlySpan<byte> s, int n)
    {
        return AllMatches(s, n, captures: true)?.ToArray();
    }

    /// <summary>
    /// Replaces every match with a template, as <c>Regexp.ReplaceAllString</c> does: <c>$1</c>, <c>${1}</c>,
    /// <c>$name</c>, and <c>${name}</c> expand to groups, <c>$$</c> to a dollar sign, and unknown or unmatched groups to
    /// nothing.
    /// </summary>
    /// <param name="src">The input bytes.</param>
    /// <param name="repl">The replacement template bytes.</param>
    /// <returns>The replaced bytes.</returns>
    internal byte[] ReplaceAllString(ReadOnlySpan<byte> src, ReadOnlySpan<byte> repl)
    {
        bool captures = repl.Contains((byte)'$');
        return ReplaceAll(src, repl, captures, expand: true);
    }

    /// <summary>Replaces every match with a template, as <c>Regexp.ReplaceAllString</c> does.</summary>
    /// <param name="src">The input.</param>
    /// <param name="repl">The replacement template.</param>
    /// <returns>The replaced text.</returns>
    internal string ReplaceAllString(string src, string repl)
    {
        ArgumentNullException.ThrowIfNull(src);
        ArgumentNullException.ThrowIfNull(repl);
        return GitleaksText.Decode(ReplaceAllString(GitleaksText.GetBytes(src), GitleaksText.GetBytes(repl)));
    }

    /// <summary>Replaces every match with literal bytes, as <c>Regexp.ReplaceAllLiteralString</c> does.</summary>
    /// <param name="src">The input bytes.</param>
    /// <param name="repl">The replacement bytes.</param>
    /// <returns>The replaced bytes.</returns>
    internal byte[] ReplaceAllLiteralString(ReadOnlySpan<byte> src, ReadOnlySpan<byte> repl)
    {
        return ReplaceAll(src, repl, captures: false, expand: false);
    }

    /// <summary>Replaces every match with literal text, as <c>Regexp.ReplaceAllLiteralString</c> does.</summary>
    /// <param name="src">The input.</param>
    /// <param name="repl">The replacement text.</param>
    /// <returns>The replaced text.</returns>
    internal string ReplaceAllLiteralString(string src, string repl)
    {
        ArgumentNullException.ThrowIfNull(src);
        ArgumentNullException.ThrowIfNull(repl);
        return GitleaksText.Decode(ReplaceAllLiteralString(GitleaksText.GetBytes(src), GitleaksText.GetBytes(repl)));
    }

    /// <summary>
    /// Splits the input around the matches, as <c>Regexp.Split</c> does: <paramref name="n" /> of 0 returns
    /// <see langword="null" />, a positive <paramref name="n" /> returns at most that many pieces with the last holding the
    /// rest, and a negative <paramref name="n" /> returns every piece.
    /// </summary>
    /// <param name="s">The input bytes.</param>
    /// <param name="n">The maximum number of pieces.</param>
    /// <returns>The pieces, or <see langword="null" /> when <paramref name="n" /> is 0.</returns>
    internal byte[][]? Split(ReadOnlySpan<byte> s, int n)
    {
        if (n == 0)
        {
            return null;
        }

        if (_expression.Length > 0 && s.IsEmpty)
        {
            return [[]];
        }

        List<int[]>? matches = AllMatches(s, n, captures: false);
        var pieces = new List<byte[]>(matches?.Count ?? 0);
        int begin = 0;
        int end = 0;
        if (matches is not null)
        {
            foreach (int[] match in matches)
            {
                if (n > 0 && pieces.Count >= n - 1)
                {
                    break;
                }

                end = match[0];
                if (match[1] != 0)
                {
                    pieces.Add(s[begin..end].ToArray());
                }

                begin = match[1];
            }
        }

        if (end != s.Length)
        {
            pieces.Add(s[begin..].ToArray());
        }

        return [.. pieces];
    }

    /// <summary>Splits the input around the matches, as <c>Regexp.Split</c> does.</summary>
    /// <param name="s">The input.</param>
    /// <param name="n">The maximum number of pieces.</param>
    /// <returns>The pieces, or <see langword="null" /> when <paramref name="n" /> is 0.</returns>
    internal string[]? Split(string s, int n)
    {
        ArgumentNullException.ThrowIfNull(s);
        return Decode(Split(GitleaksText.GetBytes(s), n));
    }

    // Finds the leftmost match at or after pos, with the text before pos as context, as Go's doExecute does.
    private int[]? Execute(ReadOnlySpan<byte> s, int pos, bool captures)
    {
        if (!captures)
        {
            ByteRegexMatch? match = _regex.Find(s, pos);
            return match.HasValue ? [match.Value.Start, match.Value.End] : null;
        }

        ByteRegexCaptures? groups = _regex.FindCaptures(s, pos);
        if (groups is null)
        {
            return null;
        }

        var result = new int[2 * _subexpNames.Length];
        result.AsSpan().Fill(-1);
        int count = Math.Min(GoRegexpGroupMap.GetGroupCount(_groupMap, groups), _subexpNames.Length);
        for (int i = 0; i < count; i++)
        {
            ByteRegexMatch? group = GoRegexpGroupMap.GetGroup(_groupMap, groups, i);
            if (group.HasValue)
            {
                result[2 * i] = group.Value.Start;
                result[(2 * i) + 1] = group.Value.End;
            }
        }

        return result;
    }

    // Go's allMatches: successive matches, where an empty match that abuts the previous match is skipped and the
    // search then advances one rune.
    private List<int[]>? AllMatches(ReadOnlySpan<byte> s, int n, bool captures)
    {
        if (n < 0)
        {
            n = s.Length + 1;
        }

        List<int[]>? result = null;
        int end = s.Length;
        int pos = 0;
        int count = 0;
        int previousMatchEnd = -1;
        while (count < n && pos <= end)
        {
            int[]? match = Execute(s, pos, captures);
            if (match is null)
            {
                break;
            }

            bool accept = true;
            if (match[1] == pos)
            {
                // An empty match right after a previous match is not allowed.
                if (match[0] == previousMatchEnd)
                {
                    accept = false;
                }

                GoUtf8.DecodeRune(s[pos..end], out int width);
                pos = width > 0 ? pos + width : end + 1;
            }
            else
            {
                pos = match[1];
            }

            previousMatchEnd = match[1];
            if (accept)
            {
                result ??= [];
                result.Add(match);
                count++;
            }
        }

        return result;
    }

    // Go's replaceAll: the replacement is not inserted for an empty match right after another match, and the search
    // always advances at least one rune.
    private byte[] ReplaceAll(ReadOnlySpan<byte> src, ReadOnlySpan<byte> repl, bool captures, bool expand)
    {
        var buffer = new GoByteBuilder(src.Length + 16);
        int lastMatchEnd = 0;
        int searchPos = 0;
        while (searchPos <= src.Length)
        {
            int[]? match = Execute(src, searchPos, captures);
            if (match is null)
            {
                break;
            }

            buffer.Append(src[lastMatchEnd..match[0]]);
            if (match[1] > lastMatchEnd || match[0] == 0)
            {
                if (expand)
                {
                    Expand(buffer, repl, src, match);
                }
                else
                {
                    buffer.Append(repl);
                }
            }

            lastMatchEnd = match[1];
            GoUtf8.DecodeRune(src[searchPos..], out int width);
            if (searchPos + width > match[1])
            {
                searchPos += width;
            }
            else if (searchPos + 1 > match[1])
            {
                // Only reached at the end of the input, where the width is 0.
                searchPos++;
            }
            else
            {
                searchPos = match[1];
            }
        }

        buffer.Append(src[lastMatchEnd..]);
        return buffer.ToArray();
    }

    // Go's Regexp.expand.
    private void Expand(GoByteBuilder destination, ReadOnlySpan<byte> template, ReadOnlySpan<byte> src, int[] match)
    {
        while (!template.IsEmpty)
        {
            int dollar = template.IndexOf((byte)'$');
            if (dollar < 0)
            {
                break;
            }

            destination.Append(template[..dollar]);
            template = template[(dollar + 1)..];
            if (!template.IsEmpty && template[0] == '$')
            {
                // $$ is a dollar sign.
                destination.Append((byte)'$');
                template = template[1..];
                continue;
            }

            if (!TryExtract(template, out ReadOnlySpan<byte> name, out int num, out int consumed))
            {
                // Malformed; the dollar sign is literal.
                destination.Append((byte)'$');
                continue;
            }

            template = template[consumed..];
            if (num >= 0)
            {
                if ((2 * num) + 1 < match.Length && match[2 * num] >= 0)
                {
                    destination.Append(src[match[2 * num]..match[(2 * num) + 1]]);
                }

                continue;
            }

            for (int i = 0; i < _subexpNameBytes.Length; i++)
            {
                if (name.SequenceEqual(_subexpNameBytes[i]) && (2 * i) + 1 < match.Length && match[2 * i] >= 0)
                {
                    destination.Append(src[match[2 * i]..match[(2 * i) + 1]]);
                    break;
                }
            }
        }

        destination.Append(template);
    }

    // Go's extract: a name of letters, digits, and underscores, optionally in braces, that is a group number when it
    // is all digits without a leading zero.
    private static bool TryExtract(ReadOnlySpan<byte> str, out ReadOnlySpan<byte> name, out int num, out int consumed)
    {
        name = default;
        num = 0;
        consumed = 0;
        if (str.IsEmpty)
        {
            return false;
        }

        bool brace = false;
        int offset = 0;
        if (str[0] == '{')
        {
            brace = true;
            offset = 1;
        }

        ReadOnlySpan<byte> body = str[offset..];
        int i = 0;
        while (i < body.Length)
        {
            int rune = GoUtf8.DecodeRune(body[i..], out int size);
            if (!GoUnicode.IsLetter(rune) && !GoUnicode.IsDigit(rune) && rune != '_')
            {
                break;
            }

            i += size;
        }

        if (i == 0)
        {
            // An empty name is not allowed.
            return false;
        }

        name = body[..i];
        if (brace)
        {
            if (i >= body.Length || body[i] != '}')
            {
                // A missing closing brace.
                return false;
            }

            i++;
        }

        foreach (byte digit in name)
        {
            if (digit < '0' || digit > '9' || num >= 100_000_000)
            {
                num = -1;
                break;
            }

            num = (num * 10) + digit - '0';
        }

        // Leading zeros are not allowed.
        if (name[0] == '0' && name.Length > 1)
        {
            num = -1;
        }

        consumed = offset + i;
        return true;
    }

    private static string[]? Decode(byte[][]? values)
    {
        if (values is null)
        {
            return null;
        }

        var result = new string[values.Length];
        for (int i = 0; i < values.Length; i++)
        {
            result[i] = GitleaksText.Decode(values[i]);
        }

        return result;
    }
}

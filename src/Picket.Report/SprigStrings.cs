using System.Text;

namespace Picket.Report;

/// <summary>
/// Sprig v3.3.0 string template functions, with Sprig's argument order, as Gitleaks 8.30.1 registers them from
/// <c>sprig.TxtFuncMap()</c>.
/// </summary>
/// <remarks>
/// <para>
/// The library functions behind these wrappers are on <see cref="GoStrings" />, <see cref="SprigGoutils" />,
/// <see cref="SprigXstrings" />, <see cref="SprigSemverVersion" />, and <see cref="SprigUuid" />. Sprig's path
/// functions map straight to <see cref="GoStringsPath" /> (<c>base</c>, <c>dir</c>, <c>clean</c>, <c>ext</c>,
/// <c>isAbs</c>) and <see cref="Picket.Engine.GoStringsFilepath" /> (<c>osBase</c>, <c>osClean</c>, <c>osDir</c>,
/// <c>osExt</c>, <c>osIsAbs</c>). <c>splitList</c> is <see cref="Split" />; <c>trimall</c> is
/// <see cref="TrimAll" />.
/// </para>
/// <para>
/// Go <c>int</c> arguments are <see cref="long" />. A Go panic is thrown as <see cref="SprigGoPanicException" />,
/// whose message is the text <c>text/template</c> reports after <c>error calling NAME: </c>.
/// </para>
/// </remarks>
internal static class SprigStrings
{
    /// <summary>Sprig <c>abbrev WIDTH STRING</c>: abbreviates with <c>...</c>; widths below 4 return the input.</summary>
    /// <param name="width">The maximum length in bytes.</param>
    /// <param name="value">The string.</param>
    /// <returns>The abbreviated string.</returns>
    internal static byte[] Abbrev(long width, ReadOnlySpan<byte> value)
    {
        return width < 4 ? value.ToArray() : SprigGoutils.Abbreviate(value, width, out _);
    }

    /// <summary>Sprig <c>abbrevboth LEFT RIGHT STRING</c>: abbreviates both ends.</summary>
    /// <param name="left">The left offset in bytes.</param>
    /// <param name="right">The maximum length in bytes.</param>
    /// <param name="value">The string.</param>
    /// <returns>The abbreviated string.</returns>
    internal static byte[] AbbrevBoth(long left, long right, ReadOnlySpan<byte> value)
    {
        if (right < 4 || (left > 0 && right < 7))
        {
            return value.ToArray();
        }

        return SprigGoutils.AbbreviateFull(value, left, right, out _);
    }

    /// <summary>
    /// Sprig <c>trunc COUNT STRING</c>: keeps the first COUNT bytes, or the last -COUNT bytes for a negative count.
    /// </summary>
    /// <param name="count">The byte count.</param>
    /// <param name="value">The string.</param>
    /// <returns>The truncated string.</returns>
    internal static byte[] Trunc(long count, ReadOnlySpan<byte> value)
    {
        long length = value.Length;
        if (count < 0 && length + count > 0)
        {
            return value[(int)(length + count)..].ToArray();
        }

        if (count >= 0 && length > count)
        {
            return value[..(int)count].ToArray();
        }

        return value.ToArray();
    }

    /// <summary>Sprig <c>trim STRING</c>: Go's <c>strings.TrimSpace</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The trimmed string.</returns>
    internal static byte[] Trim(ReadOnlySpan<byte> value) => GoStrings.TrimSpace(value);

    /// <summary>Sprig <c>upper STRING</c>: Go's <c>strings.ToUpper</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The upper case string.</returns>
    internal static byte[] Upper(ReadOnlySpan<byte> value) => GoStrings.ToUpper(value);

    /// <summary>Sprig <c>lower STRING</c>: Go's <c>strings.ToLower</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The lower case string.</returns>
    internal static byte[] Lower(ReadOnlySpan<byte> value) => GoStrings.ToLower(value);

    /// <summary>Sprig <c>title STRING</c>: Go's deprecated <c>strings.Title</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The title-cased string.</returns>
    internal static byte[] Title(ReadOnlySpan<byte> value) => GoStrings.Title(value);

    /// <summary>Sprig <c>untitle STRING</c>: goutils' <c>Uncapitalize</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The uncapitalized string.</returns>
    internal static byte[] Untitle(ReadOnlySpan<byte> value) => SprigGoutils.Uncapitalize(value);

    /// <summary>
    /// Sprig <c>substr START END STRING</c>: <c>s[:END]</c> when START is negative, <c>s[START:]</c> when END is
    /// negative or past the end, and <c>s[START:END]</c> otherwise.
    /// </summary>
    /// <param name="start">The start byte offset.</param>
    /// <param name="end">The end byte offset.</param>
    /// <param name="value">The string.</param>
    /// <returns>The substring.</returns>
    /// <exception cref="SprigGoPanicException">The bounds are out of range, as Go's slice expression panics.</exception>
    internal static byte[] Substr(long start, long end, ReadOnlySpan<byte> value)
    {
        long length = value.Length;
        if (start < 0)
        {
            if (end < 0 || end > length)
            {
                throw SprigGoPanicException.SliceHighOutOfRange(end, length);
            }

            return value[..(int)end].ToArray();
        }

        if (end < 0 || end > length)
        {
            if (start > length)
            {
                throw SprigGoPanicException.SliceLowOutOfRange(start, length);
            }

            return value[(int)start..].ToArray();
        }

        if (start > end)
        {
            throw SprigGoPanicException.SliceLowOutOfRange(start, end);
        }

        return value[(int)start..(int)end].ToArray();
    }

    /// <summary>Sprig <c>repeat COUNT STRING</c>: Go's <c>strings.Repeat</c>.</summary>
    /// <param name="count">The repeat count.</param>
    /// <param name="value">The string.</param>
    /// <returns>The repeated string.</returns>
    /// <exception cref="SprigGoPanicException">The count is negative or the result overflows.</exception>
    internal static byte[] Repeat(long count, ReadOnlySpan<byte> value) => GoStrings.Repeat(value, count);

    /// <summary>Sprig <c>trimAll CUTSET STRING</c> (and the deprecated <c>trimall</c>): Go's <c>strings.Trim</c>.</summary>
    /// <param name="cutset">The runes to remove.</param>
    /// <param name="value">The string.</param>
    /// <returns>The trimmed string.</returns>
    internal static byte[] TrimAll(ReadOnlySpan<byte> cutset, ReadOnlySpan<byte> value) => GoStrings.Trim(value, cutset);

    /// <summary>Sprig <c>trimSuffix SUFFIX STRING</c>.</summary>
    /// <param name="suffix">The suffix.</param>
    /// <param name="value">The string.</param>
    /// <returns>The string without the suffix.</returns>
    internal static byte[] TrimSuffix(ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> value) => GoStrings.TrimSuffix(value, suffix);

    /// <summary>Sprig <c>trimPrefix PREFIX STRING</c>.</summary>
    /// <param name="prefix">The prefix.</param>
    /// <param name="value">The string.</param>
    /// <returns>The string without the prefix.</returns>
    internal static byte[] TrimPrefix(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> value) => GoStrings.TrimPrefix(value, prefix);

    /// <summary>Sprig <c>nospace STRING</c>: goutils' <c>DeleteWhiteSpace</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The string without white space bytes.</returns>
    internal static byte[] Nospace(ReadOnlySpan<byte> value) => SprigGoutils.DeleteWhiteSpace(value);

    /// <summary>Sprig <c>initials STRING</c>: goutils' <c>Initials</c> with white space delimiters.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The initials.</returns>
    internal static byte[] Initials(ReadOnlySpan<byte> value) => SprigGoutils.Initials(value);

    /// <summary>Sprig <c>randAlphaNum COUNT</c>: random ASCII letters and digits; empty for a negative count.</summary>
    /// <param name="count">The length.</param>
    /// <returns>The random string.</returns>
    internal static byte[] RandAlphaNum(long count) => SprigGoutils.CryptoRandomAlphaNumeric(count, out _);

    /// <summary>Sprig <c>randAlpha COUNT</c>: random ASCII letters; empty for a negative count.</summary>
    /// <param name="count">The length.</param>
    /// <returns>The random string.</returns>
    internal static byte[] RandAlpha(long count) => SprigGoutils.CryptoRandomAlphabetic(count, out _);

    /// <summary>Sprig <c>randAscii COUNT</c>: random printable ASCII; empty for a negative count.</summary>
    /// <param name="count">The length.</param>
    /// <returns>The random string.</returns>
    internal static byte[] RandAscii(long count) => SprigGoutils.CryptoRandomAscii(count, out _);

    /// <summary>Sprig <c>randNumeric COUNT</c>: random ASCII digits; empty for a negative count.</summary>
    /// <param name="count">The length.</param>
    /// <returns>The random string.</returns>
    internal static byte[] RandNumeric(long count) => SprigGoutils.CryptoRandomNumeric(count, out _);

    /// <summary>Sprig <c>swapcase STRING</c>: goutils' <c>SwapCase</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The swapped string.</returns>
    internal static byte[] SwapCase(ReadOnlySpan<byte> value) => SprigGoutils.SwapCase(value);

    /// <summary>Sprig <c>shuffle STRING</c>: xstrings' <c>Shuffle</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The shuffled string.</returns>
    internal static byte[] Shuffle(ReadOnlySpan<byte> value) => SprigXstrings.Shuffle(value);

    /// <summary>Sprig <c>snakecase STRING</c>: xstrings' <c>ToSnakeCase</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] SnakeCase(ReadOnlySpan<byte> value) => SprigXstrings.ToSnakeCase(value);

    /// <summary>Sprig <c>camelcase STRING</c>: xstrings' <c>ToPascalCase</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] CamelCase(ReadOnlySpan<byte> value) => SprigXstrings.ToPascalCase(value);

    /// <summary>Sprig <c>kebabcase STRING</c>: xstrings' <c>ToKebabCase</c>.</summary>
    /// <param name="value">The string.</param>
    /// <returns>The converted string.</returns>
    internal static byte[] KebabCase(ReadOnlySpan<byte> value) => SprigXstrings.ToKebabCase(value);

    /// <summary>Sprig <c>wrap LENGTH STRING</c>: goutils' <c>Wrap</c>.</summary>
    /// <param name="length">The column to wrap at.</param>
    /// <param name="value">The string.</param>
    /// <returns>The wrapped string.</returns>
    internal static byte[] Wrap(long length, ReadOnlySpan<byte> value) => SprigGoutils.Wrap(value, length);

    /// <summary>Sprig <c>wrapWith LENGTH SEPARATOR STRING</c>: goutils' <c>WrapCustom</c> breaking long words.</summary>
    /// <param name="length">The column to wrap at.</param>
    /// <param name="separator">The line separator; empty means <c>\n</c>.</param>
    /// <param name="value">The string.</param>
    /// <returns>The wrapped string.</returns>
    internal static byte[] WrapWith(long length, ReadOnlySpan<byte> separator, ReadOnlySpan<byte> value)
    {
        return SprigGoutils.WrapCustom(value, length, separator, wrapLongWords: true);
    }

    /// <summary>Sprig <c>contains SUBSTRING STRING</c>.</summary>
    /// <param name="substring">The text to find.</param>
    /// <param name="value">The string.</param>
    /// <returns><see langword="true" /> when found.</returns>
    internal static bool Contains(ReadOnlySpan<byte> substring, ReadOnlySpan<byte> value) => GoStrings.Contains(value, substring);

    /// <summary>Sprig <c>hasPrefix PREFIX STRING</c>.</summary>
    /// <param name="prefix">The prefix.</param>
    /// <param name="value">The string.</param>
    /// <returns><see langword="true" /> when the string starts with the prefix.</returns>
    internal static bool HasPrefix(ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> value) => GoStrings.HasPrefix(value, prefix);

    /// <summary>Sprig <c>hasSuffix SUFFIX STRING</c>.</summary>
    /// <param name="suffix">The suffix.</param>
    /// <param name="value">The string.</param>
    /// <returns><see langword="true" /> when the string ends with the suffix.</returns>
    internal static bool HasSuffix(ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> value) => GoStrings.HasSuffix(value, suffix);

    /// <summary>Sprig <c>indent SPACES STRING</c>: prefixes every line with SPACES spaces.</summary>
    /// <param name="spaces">The number of spaces.</param>
    /// <param name="value">The string.</param>
    /// <returns>The indented string.</returns>
    /// <exception cref="SprigGoPanicException">The count is negative (<c>strings: negative Repeat count</c>).</exception>
    internal static byte[] Indent(long spaces, ReadOnlySpan<byte> value)
    {
        byte[] pad = GoStrings.Repeat(" "u8, spaces);
        byte[] newLine = [(byte)'\n', .. pad];
        return [.. pad, .. GoStrings.Replace(value, "\n"u8, newLine, -1)];
    }

    /// <summary>Sprig <c>nindent SPACES STRING</c>: a newline followed by <see cref="Indent" />.</summary>
    /// <param name="spaces">The number of spaces.</param>
    /// <param name="value">The string.</param>
    /// <returns>The indented string.</returns>
    /// <exception cref="SprigGoPanicException">The count is negative (<c>strings: negative Repeat count</c>).</exception>
    internal static byte[] Nindent(long spaces, ReadOnlySpan<byte> value)
    {
        return [(byte)'\n', .. Indent(spaces, value)];
    }

    /// <summary>Sprig <c>replace OLD NEW STRING</c>: Go's <c>strings.Replace</c> with no limit.</summary>
    /// <param name="oldValue">The text to replace.</param>
    /// <param name="newValue">The replacement.</param>
    /// <param name="value">The string.</param>
    /// <returns>The replaced string.</returns>
    internal static byte[] Replace(ReadOnlySpan<byte> oldValue, ReadOnlySpan<byte> newValue, ReadOnlySpan<byte> value)
    {
        return GoStrings.Replace(value, oldValue, newValue, -1);
    }

    /// <summary>Sprig <c>plural ONE MANY COUNT</c>: ONE when COUNT is 1, otherwise MANY.</summary>
    /// <param name="one">The singular text.</param>
    /// <param name="many">The plural text.</param>
    /// <param name="count">The count.</param>
    /// <returns>The chosen text.</returns>
    internal static byte[] Plural(ReadOnlySpan<byte> one, ReadOnlySpan<byte> many, long count)
    {
        return count == 1 ? one.ToArray() : many.ToArray();
    }

    /// <summary>
    /// The parts of Sprig <c>split SEPARATOR STRING</c> and <c>splitList SEPARATOR STRING</c>: Go's
    /// <c>strings.Split</c>. Sprig's <c>split</c> returns them as a <c>map[string]string</c> keyed <c>_0</c>,
    /// <c>_1</c>, and so on; <c>splitList</c> returns the <c>[]string</c>.
    /// </summary>
    /// <param name="separator">The separator.</param>
    /// <param name="value">The string.</param>
    /// <returns>The parts.</returns>
    internal static byte[][] Split(ReadOnlySpan<byte> separator, ReadOnlySpan<byte> value) => GoStrings.Split(value, separator);

    /// <summary>
    /// The parts of Sprig <c>splitn SEPARATOR COUNT STRING</c>: Go's <c>strings.SplitN</c>, which Sprig returns
    /// as a <c>map[string]string</c> keyed <c>_0</c>, <c>_1</c>, and so on.
    /// </summary>
    /// <param name="separator">The separator.</param>
    /// <param name="count">The maximum number of parts; 0 gives none and a negative count gives all.</param>
    /// <param name="value">The string.</param>
    /// <returns>The parts.</returns>
    internal static byte[][] SplitN(ReadOnlySpan<byte> separator, long count, ReadOnlySpan<byte> value) => GoStrings.SplitN(value, separator, count);

    /// <summary>Sprig <c>uuidv4</c>: a random version 4 UUID.</summary>
    /// <returns>The UUID text.</returns>
    internal static byte[] Uuidv4() => SprigUuid.NewRandomString();

    /// <summary>
    /// Sprig <c>semver VERSION</c>: Go's <c>semver.NewVersion</c>, returning a <c>*semver.Version</c> or an error.
    /// </summary>
    /// <param name="version">The version text.</param>
    /// <param name="error">The Go error text, or <see langword="null" />.</param>
    /// <returns>The version, or <see langword="null" /> on error.</returns>
    internal static SprigSemverVersion? Semver(ReadOnlySpan<byte> version, out string? error)
    {
        return SprigSemverVersion.NewVersion(version, out error);
    }

    /// <summary>
    /// Sprig <c>semverCompare CONSTRAINT VERSION</c>: parses the constraint, then the version, and checks one
    /// against the other, returning the first error.
    /// </summary>
    /// <param name="constraint">The constraint text.</param>
    /// <param name="version">The version text.</param>
    /// <param name="error">The Go error text, or <see langword="null" />.</param>
    /// <returns>Whether the version satisfies the constraint; <see langword="false" /> on error.</returns>
    internal static bool SemverCompare(ReadOnlySpan<byte> constraint, ReadOnlySpan<byte> version, out byte[]? error)
    {
        SprigSemverConstraints? constraints = SprigSemverConstraints.NewConstraint(constraint, out error);
        if (constraints is null)
        {
            return false;
        }

        SprigSemverVersion? parsed = SprigSemverVersion.NewVersion(version, out string? versionError);
        if (parsed is null)
        {
            error = Encoding.ASCII.GetBytes(versionError!);
            return false;
        }

        return constraints.Check(parsed);
    }
}

using Picket.Engine;
using Scout.Text.Regex;

namespace Picket.Report;

/// <summary>
/// Version constraints from <c>github.com/Masterminds/semver/v3</c> v3.3.0, which Sprig's <c>semverCompare</c>
/// parses with <c>semver.NewConstraint</c> and checks with <c>Constraints.Check</c>.
/// </summary>
/// <remarks>
/// The constraint grammar is defined by Go regular expressions, so they are compiled with the Go regexp dialect
/// (ASCII <c>\s</c>, leftmost-first submatches) rather than reimplemented by hand.
/// </remarks>
internal sealed class SprigSemverConstraints
{
    private const string Operators = @"=||!=|>|<|>=|=>|<=|=<|~|~>|\^";

    private const string VersionPattern =
        @"v?([0-9|x|X|\*]+)(\.[0-9|x|X|\*]+)?(\.[0-9|x|X|\*]+)?" +
        @"(-([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?" +
        @"(\+([0-9A-Za-z\-]+(\.[0-9A-Za-z\-]+)*))?";

    private static readonly ByteRegex s_constraintRegex = GitleaksRegexCompiler.Compile(
        @"^\s*(" + Operators + @")\s*(" + VersionPattern + @")\s*$");

    private static readonly ByteRegex s_rangeRegex = GitleaksRegexCompiler.Compile(
        @"\s*(" + VersionPattern + @")\s+-\s+(" + VersionPattern + @")\s*");

    private static readonly ByteRegex s_findRegex = GitleaksRegexCompiler.Compile(
        "(" + Operators + @")\s*(" + VersionPattern + ")");

    private static readonly ByteRegex s_validRegex = GitleaksRegexCompiler.Compile(
        @"^(\s*(" + Operators + @")\s*(" + VersionPattern + @")\s*)((?:\s+|,\s*)(" + Operators + @")\s*(" + VersionPattern + @")\s*)*$");

    private readonly SprigSemverConstraint[][] _constraints;

    private SprigSemverConstraints(SprigSemverConstraint[][] constraints)
    {
        _constraints = constraints;
    }

    /// <summary>
    /// Parses constraints as Go's <c>func NewConstraint(c string) (*Constraints, error)</c> does: <c>||</c>
    /// separates alternatives, spaces or commas separate required comparisons, and <c>A - B</c> is a range.
    /// </summary>
    /// <param name="value">The constraint text.</param>
    /// <param name="error">
    /// The Go error text, or <see langword="null" />. It can contain the input's bytes, as Go's
    /// <c>improper constraint: %s</c> message does.
    /// </param>
    /// <returns>The constraints, or <see langword="null" /> on error.</returns>
    internal static SprigSemverConstraints? NewConstraint(ReadOnlySpan<byte> value, out byte[]? error)
    {
        byte[] rewritten = RewriteRange(value);
        byte[][] alternatives = GoStrings.Split(rewritten, "||"u8);
        SprigSemverConstraint[][] constraints = new SprigSemverConstraint[alternatives.Length][];
        for (int alternative = 0; alternative < alternatives.Length; alternative++)
        {
            byte[] text = alternatives[alternative];
            if (!s_validRegex.IsMatch(text))
            {
                error = [.. "improper constraint: "u8, .. text];
                return null;
            }

            List<byte[]> found = [];
            int start = 0;
            while (start < text.Length && s_findRegex.Find(text, start) is ByteRegexMatch match)
            {
                found.Add(match.Value(text).ToArray());
                start = match.End;
            }

            if (found.Count == 0)
            {
                found.Add(text);
            }

            SprigSemverConstraint[] required = new SprigSemverConstraint[found.Count];
            for (int index = 0; index < found.Count; index++)
            {
                SprigSemverConstraint? parsed = ParseConstraint(found[index], out error);
                if (parsed is null)
                {
                    return null;
                }

                required[index] = parsed;
            }

            constraints[alternative] = required;
        }

        error = null;
        return new SprigSemverConstraints(constraints);
    }

    /// <summary>
    /// Reports whether a version satisfies any alternative as Go's
    /// <c>func (cs Constraints) Check(v *Version) bool</c> does.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <returns><see langword="true" /> when every comparison in some alternative passes.</returns>
    internal bool Check(SprigSemverVersion version)
    {
        ArgumentNullException.ThrowIfNull(version);
        foreach (SprigSemverConstraint[] alternative in _constraints)
        {
            bool satisfied = true;
            foreach (SprigSemverConstraint constraint in alternative)
            {
                if (!constraint.Check(version))
                {
                    satisfied = false;
                    break;
                }
            }

            if (satisfied)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Formats the constraints as Go's <c>func (cs Constraints) String() string</c> does, which is also what
    /// <c>MarshalText</c> returns.
    /// </summary>
    /// <returns>The comparisons separated by spaces, and alternatives by <c> || </c>.</returns>
    internal byte[] ToGoString()
    {
        GoByteBuilder builder = new(32);
        for (int alternative = 0; alternative < _constraints.Length; alternative++)
        {
            if (alternative > 0)
            {
                builder.Append(" || "u8);
            }

            SprigSemverConstraint[] required = _constraints[alternative];
            for (int index = 0; index < required.Length; index++)
            {
                if (index > 0)
                {
                    builder.Append((byte)' ');
                }

                builder.Append(required[index].ToGoString());
            }
        }

        return builder.ToArray();
    }

    private static byte[] RewriteRange(ReadOnlySpan<byte> value)
    {
        byte[] input = value.ToArray();
        List<(byte[] Whole, byte[] Low, byte[] High)> ranges = [];
        int start = 0;
        while (start < input.Length && s_rangeRegex.FindCaptures(input, start) is ByteRegexCaptures captures)
        {
            ByteRegexMatch whole = captures.Match;
            ranges.Add((whole.Value(input).ToArray(), Group(captures, input, 1), Group(captures, input, 11)));
            start = whole.End;
        }

        // Go replaces the first occurrence of each matched text in the progressively rewritten string.
        byte[] output = input;
        foreach ((byte[] whole, byte[] low, byte[] high) in ranges)
        {
            byte[] replacement = [.. ">= "u8, .. low, .. ", <= "u8, .. high, (byte)' '];
            output = GoStrings.Replace(output, whole, replacement, 1);
        }

        return output;
    }

    private static SprigSemverConstraint? ParseConstraint(byte[] text, out byte[]? error)
    {
        error = null;
        if (text.Length == 0)
        {
            return new SprigSemverConstraint(SprigSemverVersion.Zero(), [], [], dirty: true, minorDirty: false, patchDirty: false);
        }

        if (s_constraintRegex.FindCaptures(text, 0) is not ByteRegexCaptures match)
        {
            error = [.. "improper constraint: "u8, .. text];
            return null;
        }

        byte[] operatorText = Group(match, text, 1);
        byte[] original = Group(match, text, 2);
        byte[] major = Group(match, text, 3);
        byte[] minor = Group(match, text, 4);
        byte[] patch = Group(match, text, 5);
        byte[] prerelease = Group(match, text, 6);
        byte[] version = original;
        bool dirty = false;
        bool minorDirty = false;
        bool patchDirty = false;
        if (IsWildcard(major) || major.Length == 0)
        {
            version = [.. "0.0.0"u8, .. prerelease];
            dirty = true;
        }
        else if (IsWildcard(TrimDot(minor)) || minor.Length == 0)
        {
            minorDirty = true;
            dirty = true;
            version = [.. major, .. ".0.0"u8, .. prerelease];
        }
        else if (IsWildcard(TrimDot(patch)) || patch.Length == 0)
        {
            dirty = true;
            patchDirty = true;
            version = [.. major, .. minor, .. ".0"u8, .. prerelease];
        }

        SprigSemverVersion? parsed = SprigSemverVersion.NewVersion(version, out _);
        if (parsed is null)
        {
            error = [.. "constraint Parser Error"u8];
            return null;
        }

        return new SprigSemverConstraint(parsed, original, operatorText, dirty, minorDirty, patchDirty);
    }

    private static byte[] Group(ByteRegexCaptures captures, ReadOnlySpan<byte> input, int index)
    {
        return captures.GetGroup(index) is ByteRegexMatch group ? group.Value(input).ToArray() : [];
    }

    private static ReadOnlySpan<byte> TrimDot(ReadOnlySpan<byte> value)
    {
        return value.StartsWith("."u8) ? value[1..] : value;
    }

    private static bool IsWildcard(ReadOnlySpan<byte> value)
    {
        return value is [(byte)'x'] or [(byte)'*'] or [(byte)'X'];
    }
}

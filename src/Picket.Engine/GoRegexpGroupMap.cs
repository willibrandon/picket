using Scout.Text.Regex;

namespace Picket.Engine;

/// <summary>
/// Maps Go's capture groups onto the Scout groups of a translated pattern that writes some Go groups more than once.
/// </summary>
/// <remarks>
/// <see cref="GoRegexpTranslator" /> writes a group again when it splits a loop body into the paths that consume input
/// and the paths that do not, so one Go group can be several Scout groups. The copies are never nested in one another,
/// and a copy set later along the match path starts no earlier than an earlier copy ended, so the copy that holds Go's
/// value is the participating copy with the greatest start, then the greatest end. Copies that tie on both hold the
/// same value.
/// </remarks>
internal sealed class GoRegexpGroupMap
{
    private readonly int[][] _copies;

    /// <summary>
    /// Initializes a new instance of the <see cref="GoRegexpGroupMap" /> class.
    /// </summary>
    /// <param name="goGroupOfScoutGroup">The Go group of each Scout group, where element 0 is the whole match.</param>
    /// <param name="goGroupCount">The number of Go groups, counting the whole match as group 0.</param>
    internal GoRegexpGroupMap(int[] goGroupOfScoutGroup, int goGroupCount)
    {
        ArgumentNullException.ThrowIfNull(goGroupOfScoutGroup);

        var copies = new List<int>[goGroupCount];
        for (int i = 0; i < copies.Length; i++)
        {
            copies[i] = [];
        }

        for (int scoutGroup = 0; scoutGroup < goGroupOfScoutGroup.Length; scoutGroup++)
        {
            copies[goGroupOfScoutGroup[scoutGroup]].Add(scoutGroup);
        }

        _copies = new int[goGroupCount][];
        for (int i = 0; i < copies.Length; i++)
        {
            _copies[i] = [.. copies[i]];
        }
    }

    /// <summary>Gets the number of Go groups, counting the whole match as group 0.</summary>
    internal int GroupCount => _copies.Length;

    /// <summary>
    /// Gets the number of Go groups in a match, counting the whole match as group 0.
    /// </summary>
    /// <param name="map">The map of the pattern, or <see langword="null" /> when Scout's groups are Go's groups.</param>
    /// <param name="captures">The Scout captures.</param>
    /// <returns>The number of Go groups.</returns>
    internal static int GetGroupCount(GoRegexpGroupMap? map, ByteRegexCaptures captures)
    {
        ArgumentNullException.ThrowIfNull(captures);
        return map?.GroupCount ?? captures.GroupCount;
    }

    /// <summary>
    /// Gets a Go group of a match.
    /// </summary>
    /// <param name="map">The map of the pattern, or <see langword="null" /> when Scout's groups are Go's groups.</param>
    /// <param name="captures">The Scout captures.</param>
    /// <param name="goGroup">The Go group number.</param>
    /// <returns>The group's span, or <see langword="null" /> when the group did not participate.</returns>
    internal static ByteRegexMatch? GetGroup(GoRegexpGroupMap? map, ByteRegexCaptures captures, int goGroup)
    {
        ArgumentNullException.ThrowIfNull(captures);
        if (map is null)
        {
            return captures.GetGroup(goGroup);
        }

        ByteRegexMatch? result = null;
        foreach (int scoutGroup in map._copies[goGroup])
        {
            ByteRegexMatch? copy = captures.GetGroup(scoutGroup);
            if (copy is not ByteRegexMatch candidate)
            {
                continue;
            }

            if (result is not ByteRegexMatch best ||
                candidate.Start > best.Start ||
                (candidate.Start == best.Start && candidate.End > best.End))
            {
                result = candidate;
            }
        }

        return result;
    }
}

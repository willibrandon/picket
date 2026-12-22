namespace Picket.Engine;

/// <summary>
/// Holds the native findings whose secrets share one location, in the order the duplicate check reached them.
/// </summary>
/// <remarks>
/// <para>
/// Findings decoded from part of one encoded value are all located at the whole value, so a large blob can put
/// thousands of findings at one location. Comparing each of them with every other one is quadratic. Once a group grows
/// past a small size it indexes its members' secrets, so <see cref="GetRelatedMembers" /> returns only the members a new
/// finding could drop or be dropped by.
/// </para>
/// <para>
/// One finding can drop another only when the two report the same secret or one covers the other. At this group's
/// location that means one of: both locations are exact and equal; the trimmed secrets are equal; the group's location
/// contains the finding's and a member's secret contains the finding's; or the finding's location contains the group's
/// and the finding's secret contains a member's. The index answers each case, and substring cases are found through
/// four-character pieces of the secrets and then checked in full, so the set it returns contains every member that
/// matters, and skipping the others does not change which findings are kept.
/// </para>
/// </remarks>
/// <param name="first">The first finding at the location.</param>
internal sealed class NativeFindingPrecedenceGroup(NativeFindingPrecedenceCandidate first)
{
    /// <summary>
    /// The member count above which a group indexes its members' secrets.
    /// </summary>
    internal const int IndexThreshold = 16;

    private const int GramLength = 4;

    private readonly List<NativeFindingPrecedenceCandidate> _members = [first];
    private readonly List<int> _positions = [];
    private Dictionary<string, List<int>>? _byTrimmedSecret;
    private Dictionary<ulong, List<int>>? _containingGram;
    private Dictionary<ulong, List<int>>? _registeredGram;
    private List<int>? _shortMembers;
    private List<int>? _exactMembers;
    private int[] _marks = [];
    private int _mark;

    internal FindingSecretLocation Location { get; } = first.Location;

    internal NativeFindingPrecedenceCandidate First => _members[0];

    internal bool HasLocation(FindingSecretLocation location)
    {
        return Location.Start == location.Start && Location.End == location.End;
    }

    internal void Add(NativeFindingPrecedenceCandidate candidate)
    {
        _members.Add(candidate);
        if (_byTrimmedSecret is not null)
        {
            AddToIndex(_members.Count - 1);
        }
    }

    /// <summary>
    /// Lists the members that could drop a finding or be dropped by it, in the order they joined the group.
    /// </summary>
    /// <param name="candidate">A finding whose location overlaps the group's.</param>
    /// <param name="threshold">The member count at which the group starts using its index.</param>
    /// <param name="related">Receives the members.</param>
    internal void GetRelatedMembers(
        NativeFindingPrecedenceCandidate candidate,
        int threshold,
        List<NativeFindingPrecedenceCandidate> related)
    {
        related.Clear();
        if (_members.Count <= threshold)
        {
            related.AddRange(_members);
            return;
        }

        EnsureIndex();
        if (++_mark == int.MaxValue)
        {
            Array.Clear(_marks);
            _mark = 1;
        }

        List<int> positions = _positions;
        positions.Clear();
        FindingSecretLocation location = candidate.Location;
        if (location.IsExact && HasLocation(location))
        {
            AddPositions(_exactMembers!, positions);
        }

        if (_byTrimmedSecret!.TryGetValue(candidate.TrimmedSecret, out List<int>? sameSecret))
        {
            AddPositions(sameSecret, positions);
        }

        string secret = candidate.NormalizedSecret;
        if (Location.Contains(location))
        {
            AddMembersContaining(secret, positions);
        }

        if (location.Contains(Location))
        {
            AddMembersContainedIn(secret, positions);
        }

        positions.Sort();
        foreach (int position in positions)
        {
            related.Add(_members[position]);
        }
    }

    private void AddMembersContaining(string secret, List<int> positions)
    {
        if (secret.Length < GramLength)
        {
            for (int position = 0; position < _members.Count; position++)
            {
                AddPosition(position, positions);
            }

            return;
        }

        // Every member whose secret contains this one contains each of its pieces, so the rarest piece lists them all.
        List<int>? rarest = null;
        for (int i = 0; i + GramLength <= secret.Length; i++)
        {
            if (!_containingGram!.TryGetValue(GetGram(secret, i), out List<int>? members))
            {
                return;
            }

            if (rarest is null || members.Count < rarest.Count)
            {
                rarest = members;
            }
        }

        foreach (int position in rarest!)
        {
            if (_members[position].NormalizedSecret.Contains(secret, StringComparison.Ordinal))
            {
                AddPosition(position, positions);
            }
        }
    }

    private void AddMembersContainedIn(string secret, List<int> positions)
    {
        foreach (int position in _shortMembers!)
        {
            if (secret.Contains(_members[position].NormalizedSecret, StringComparison.Ordinal))
            {
                AddPosition(position, positions);
            }
        }

        // A member whose secret is inside this one has its registered piece inside this one too.
        for (int i = 0; i + GramLength <= secret.Length; i++)
        {
            if (!_registeredGram!.TryGetValue(GetGram(secret, i), out List<int>? members))
            {
                continue;
            }

            foreach (int position in members)
            {
                if (secret.Contains(_members[position].NormalizedSecret, StringComparison.Ordinal))
                {
                    AddPosition(position, positions);
                }
            }
        }
    }

    private void AddPositions(List<int> source, List<int> positions)
    {
        foreach (int position in source)
        {
            AddPosition(position, positions);
        }
    }

    private void AddPosition(int position, List<int> positions)
    {
        if (_marks[position] != _mark)
        {
            _marks[position] = _mark;
            positions.Add(position);
        }
    }

    private void EnsureIndex()
    {
        if (_byTrimmedSecret is not null)
        {
            return;
        }

        _byTrimmedSecret = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        _containingGram = [];
        _registeredGram = [];
        _shortMembers = [];
        _exactMembers = [];
        for (int position = 0; position < _members.Count; position++)
        {
            AddToIndex(position);
        }
    }

    private void AddToIndex(int position)
    {
        if (_marks.Length <= position)
        {
            Array.Resize(ref _marks, Math.Max(position + 1, _marks.Length * 2));
        }

        NativeFindingPrecedenceCandidate member = _members[position];
        if (member.Location.IsExact)
        {
            _exactMembers!.Add(position);
        }

        AddPosting(_byTrimmedSecret!, member.TrimmedSecret, position);
        string secret = member.NormalizedSecret;
        if (secret.Length < GramLength)
        {
            _shortMembers!.Add(position);
            return;
        }

        // Register the member under the piece the fewest earlier members contain, so a secret that contains common
        // pieces, such as a shared token prefix, does not list every member.
        ulong registered = GetGram(secret, 0);
        int registeredCount = int.MaxValue;
        for (int i = 0; i + GramLength <= secret.Length; i++)
        {
            ulong gram = GetGram(secret, i);
            int count = _containingGram!.TryGetValue(gram, out List<int>? members) ? members.Count : 0;
            if (count < registeredCount)
            {
                registered = gram;
                registeredCount = count;
            }
        }

        for (int i = 0; i + GramLength <= secret.Length; i++)
        {
            ulong gram = GetGram(secret, i);
            if (!_containingGram!.TryGetValue(gram, out List<int>? members))
            {
                members = [];
                _containingGram.Add(gram, members);
            }

            // A secret that repeats a piece lists the member once.
            if (members.Count == 0 || members[^1] != position)
            {
                members.Add(position);
            }
        }

        AddPosting(_registeredGram!, registered, position);
    }

    private static void AddPosting<TKey>(Dictionary<TKey, List<int>> index, TKey key, int position)
        where TKey : notnull
    {
        if (!index.TryGetValue(key, out List<int>? positions))
        {
            positions = [];
            index.Add(key, positions);
        }

        positions.Add(position);
    }

    private static ulong GetGram(string value, int offset)
    {
        return ((ulong)value[offset] << 48)
            | ((ulong)value[offset + 1] << 32)
            | ((ulong)value[offset + 2] << 16)
            | value[offset + 3];
    }
}

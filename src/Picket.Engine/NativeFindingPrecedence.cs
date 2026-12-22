using Picket.Rules;

namespace Picket.Engine;

/// <summary>
/// Keeps one native finding for each secret, reported by the most specific rule.
/// </summary>
/// <remarks>
/// <para>
/// Native scans compare where each secret starts and ends in the file, not the line its match starts on. A finding
/// covers another in the same file and commit when its secret location contains the other's and its secret text
/// contains the other's once escaped newlines are turned into real ones. Two findings whose secrets come from exactly
/// the same source text cover each other even when one reports the decoded value, as when a Kubernetes Secret detector
/// decodes a base64 value that another rule reports as written.
/// </para>
/// <para>
/// Rules rank from most to least specific: a rule that is not <c>generic</c> and uses a structured detector, a rule that
/// is not <c>generic</c>, a <c>generic</c> rule whose detector parses a document such as a Kubernetes Secret or JSON
/// file, a <c>generic</c> rule whose detector parses an assignment, and other <c>generic</c> rules. A finding from a
/// <c>generic</c> rule is dropped when a finding from a higher-ranked rule covers it. A finding from a rule that is not
/// <c>generic</c> is dropped only for the same secret, when the two secrets are equal apart from surrounding whitespace,
/// so a credential that contains a different token, such as <c>user:token</c> credentials, keeps both findings. Of two
/// findings of equal rank that report the same secret, the copy with fewer decode steps wins, then the one whose match lies
/// inside the other's, so a rule that matches the token itself beats one that also matches the keyword before it, and
/// then the first in rule order.
/// A rule that reports one secret more than once, as written and through decoders, keeps the copy with the fewest decode
/// steps; otherwise a rule's own findings keep the one that covers the others.
/// </para>
/// </remarks>
internal static class NativeFindingPrecedence
{
    private const int SpecificStructuredRank = 0;
    private const int SpecificRank = 1;
    private const int GenericDocumentRank = 2;
    private const int GenericAssignmentRank = 3;
    private const int GenericRank = 4;

    internal static List<Finding> Apply(List<Finding> findings, CompiledRuleSet ruleSet)
    {
        return Apply(findings, ruleSet, NativeFindingPrecedenceGroup.IndexThreshold);
    }

    /// <summary>
    /// Keeps one native finding for each secret, indexing the findings at one location once there are more than
    /// <paramref name="indexThreshold" /> of them.
    /// </summary>
    /// <param name="findings">The findings.</param>
    /// <param name="ruleSet">The rules that produced the findings.</param>
    /// <param name="indexThreshold">
    /// The number of findings at one location above which they are indexed. <see cref="int.MaxValue" /> compares every
    /// pair, which tests use to check that the index does not change the result.
    /// </param>
    /// <returns>The retained findings.</returns>
    internal static List<Finding> Apply(List<Finding> findings, CompiledRuleSet ruleSet, int indexThreshold)
    {
        ArgumentNullException.ThrowIfNull(findings);
        ArgumentNullException.ThrowIfNull(ruleSet);
        ArgumentOutOfRangeException.ThrowIfNegative(indexThreshold);

        if (findings.Count < 2)
        {
            return findings;
        }

        var candidates = new List<NativeFindingPrecedenceCandidate>(findings.Count);
        for (int i = 0; i < findings.Count; i++)
        {
            Finding finding = findings[i];
            if (finding.SecretLocation is FindingSecretLocation location)
            {
                candidates.Add(new NativeFindingPrecedenceCandidate(i, finding, location, GetRank(finding.RuleID, ruleSet)));
            }
        }

        if (candidates.Count < 2)
        {
            return findings;
        }

        // Sorting puts findings at the same location next to each other, so each location's findings form one group,
        // and the groups that are still active when a finding is reached are in the order their findings were reached.
        candidates.Sort(CompareNativeFindingPrecedenceCandidates);
        bool[]? dropped = null;
        var active = new List<NativeFindingPrecedenceGroup>();
        var related = new List<NativeFindingPrecedenceCandidate>();
        for (int i = 0; i < candidates.Count; i++)
        {
            NativeFindingPrecedenceCandidate candidate = candidates[i];
            if (active.Count != 0 && !IsSameSource(active[0].First.Finding, candidate.Finding))
            {
                active.Clear();
            }

            RemoveEndedGroups(active, candidate.Location.Start);
            for (int groupIndex = 0; groupIndex < active.Count; groupIndex++)
            {
                NativeFindingPrecedenceGroup group = active[groupIndex];
                if (!group.Location.Overlaps(candidate.Location))
                {
                    continue;
                }

                // Members the group leaves out can neither drop this finding nor be dropped by it.
                group.GetRelatedMembers(candidate, indexThreshold, related);
                for (int memberIndex = 0; memberIndex < related.Count; memberIndex++)
                {
                    // A dropped finding does not drop others, so findings that overlap always keep at least one of
                    // them, even if the rules disagree in a cycle.
                    if (dropped is not null && dropped[candidate.Index])
                    {
                        break;
                    }

                    NativeFindingPrecedenceCandidate member = related[memberIndex];
                    if (dropped is not null && dropped[member.Index])
                    {
                        continue;
                    }

                    if (Supersedes(member, candidate))
                    {
                        dropped ??= new bool[findings.Count];
                        dropped[candidate.Index] = true;
                    }
                    else if (Supersedes(candidate, member))
                    {
                        dropped ??= new bool[findings.Count];
                        dropped[member.Index] = true;
                    }
                }

                if (dropped is not null && dropped[candidate.Index])
                {
                    break;
                }
            }

            if (active.Count != 0 && active[^1].HasLocation(candidate.Location))
            {
                active[^1].Add(candidate);
            }
            else
            {
                active.Add(new NativeFindingPrecedenceGroup(candidate));
            }
        }

        if (dropped is null)
        {
            return findings;
        }

        var retainedFindings = new List<Finding>(findings.Count);
        for (int i = 0; i < findings.Count; i++)
        {
            if (!dropped[i])
            {
                retainedFindings.Add(findings[i]);
            }
        }

        return retainedFindings;
    }

    private static void RemoveEndedGroups(List<NativeFindingPrecedenceGroup> active, SourcePosition start)
    {
        int kept = 0;
        for (int i = 0; i < active.Count; i++)
        {
            if (FindingSecretLocation.Compare(active[i].Location.End, start) > 0)
            {
                active[kept++] = active[i];
            }
        }

        active.RemoveRange(kept, active.Count - kept);
    }

    private static int GetRank(string ruleId, CompiledRuleSet ruleSet)
    {
        if (!ruleSet.TryGetRule(ruleId, out SecretRule? rule))
        {
            return SecretRule.IsGitleaksGenericRuleId(ruleId) ? GenericRank : SpecificRank;
        }

        bool structured = rule.Detector.Length != 0;
        if (!rule.Generic)
        {
            return structured ? SpecificStructuredRank : SpecificRank;
        }

        if (!structured)
        {
            return GenericRank;
        }

        return IsAssignmentDetector(rule.Detector) ? GenericAssignmentRank : GenericDocumentRank;
    }

    private static bool IsAssignmentDetector(string detector)
    {
        return detector is PicketBuiltInDetectorNames.ObfuscatedCredential
            or PicketBuiltInDetectorNames.PasswordAssignment
            or PicketBuiltInDetectorNames.PasswordLiteral;
    }

    private static bool Supersedes(NativeFindingPrecedenceCandidate winner, NativeFindingPrecedenceCandidate loser)
    {
        if (string.Equals(winner.Finding.RuleID, loser.Finding.RuleID, StringComparison.Ordinal))
        {
            if (IsSameSecret(winner, loser))
            {
                return IsPreferredCopy(winner, loser);
            }

            return Covers(winner, loser) && (!Covers(loser, winner) || winner.Index < loser.Index);
        }

        if (winner.Rank < loser.Rank)
        {
            return loser.Rank >= GenericDocumentRank
                ? Covers(winner, loser)
                : IsSameSecret(winner, loser);
        }

        if (winner.Rank != loser.Rank || !IsSameSecret(winner, loser))
        {
            return false;
        }

        // Of two rules that rank alike, keep the copy as written over a decoded copy, whose match always maps to just
        // the encoded text. Then the rule whose match is the secret itself is more specific than one that also needs the
        // text around it, as when a provider token rule and curl-auth-header report the same token.
        int decodeComparison = winner.Finding.DecodePath.Count.CompareTo(loser.Finding.DecodePath.Count);
        if (decodeComparison != 0)
        {
            return decodeComparison < 0;
        }

        bool winnerMatchIsInside = MatchContains(loser.Finding, winner.Finding);
        bool loserMatchIsInside = MatchContains(winner.Finding, loser.Finding);
        return winnerMatchIsInside != loserMatchIsInside
            ? winnerMatchIsInside
            : winner.Index < loser.Index;
    }

    private static bool IsPreferredCopy(NativeFindingPrecedenceCandidate winner, NativeFindingPrecedenceCandidate loser)
    {
        // A rule that reports one secret both as written and through a decoder keeps the copy with the fewest decode
        // steps, so a decoded copy whose source range is widened by an inexact mapping cannot replace the exact one.
        int comparison = winner.Finding.DecodePath.Count.CompareTo(loser.Finding.DecodePath.Count);
        if (comparison != 0)
        {
            return comparison < 0;
        }

        if (winner.Location.IsExact != loser.Location.IsExact)
        {
            return winner.Location.IsExact;
        }

        return winner.Index < loser.Index;
    }

    private static bool MatchContains(Finding container, Finding contained)
    {
        return FindingSecretLocation.Compare(
                new SourcePosition(container.StartLine, container.StartColumn),
                new SourcePosition(contained.StartLine, contained.StartColumn)) <= 0
            && FindingSecretLocation.Compare(
                new SourcePosition(contained.EndLine, contained.EndColumn),
                new SourcePosition(container.EndLine, container.EndColumn)) <= 0;
    }

    private static bool Covers(NativeFindingPrecedenceCandidate container, NativeFindingPrecedenceCandidate contained)
    {
        return container.Location.Contains(contained.Location)
            && (container.Location.IsSameExactLocation(contained.Location)
                || container.NormalizedSecret.Contains(contained.NormalizedSecret, StringComparison.Ordinal));
    }

    private static bool IsSameSecret(NativeFindingPrecedenceCandidate left, NativeFindingPrecedenceCandidate right)
    {
        return left.Location.IsSameExactLocation(right.Location)
            || string.Equals(left.TrimmedSecret, right.TrimmedSecret, StringComparison.Ordinal);
    }

    private static bool IsSameSource(Finding left, Finding right)
    {
        return string.Equals(left.File, right.File, StringComparison.Ordinal)
            && string.Equals(left.Commit, right.Commit, StringComparison.Ordinal);
    }

    private static int CompareNativeFindingPrecedenceCandidates(NativeFindingPrecedenceCandidate left, NativeFindingPrecedenceCandidate right)
    {
        int comparison = string.CompareOrdinal(left.Finding.File, right.Finding.File);
        if (comparison != 0)
        {
            return comparison;
        }

        comparison = string.CompareOrdinal(left.Finding.Commit, right.Finding.Commit);
        if (comparison != 0)
        {
            return comparison;
        }

        comparison = FindingSecretLocation.Compare(left.Location.Start, right.Location.Start);
        if (comparison != 0)
        {
            return comparison;
        }

        comparison = FindingSecretLocation.Compare(right.Location.End, left.Location.End);
        return comparison != 0 ? comparison : left.Index.CompareTo(right.Index);
    }
}

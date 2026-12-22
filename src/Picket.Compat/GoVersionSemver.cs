// Ported from hashicorp/go-version v1.7.0 version.go.
// Copyright (c) HashiCorp, Inc.
// SPDX-License-Identifier: MPL-2.0
//
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy of the MPL was not
// distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

using System.Globalization;
using System.Text.RegularExpressions;

namespace Picket.Compat;

/// <summary>
/// Parses and compares versions as hashicorp/go-version v1.7.0 <c>NewSemver</c> and <c>Compare</c> do, which
/// Gitleaks uses for <c>minVersion</c> (config/config.go validateMinVersion).
/// </summary>
internal sealed partial class GoVersionSemver
{
    private readonly long[] _segments;
    private readonly string _pre;
    private readonly string _metadata;

    private GoVersionSemver(long[] segments, string pre, string metadata)
    {
        _segments = segments;
        _pre = pre;
        _metadata = metadata;
    }

    /// <summary>
    /// Parses a version, returning go-version's error text on failure.
    /// </summary>
    internal static GoVersionSemver? Parse(string value, out string? error)
    {
        Match match = SemverPattern().Match(value);
        if (!match.Success)
        {
            error = $"Malformed version: {value}";
            return null;
        }

        string[] parts = match.Groups[1].Value.Split('.');
        var segments = new List<long>(Math.Max(parts.Length, 3));
        foreach (string part in parts)
        {
            if (!long.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out long segment))
            {
                error = $"Error parsing version: strconv.ParseInt: parsing \"{part}\": value out of range";
                return null;
            }

            segments.Add(segment);
        }

        while (segments.Count < 3)
        {
            segments.Add(0);
        }

        string pre = match.Groups[7].Value.Length != 0 ? match.Groups[7].Value : match.Groups[4].Value;
        error = null;
        return new GoVersionSemver([.. segments], pre, match.Groups[10].Value);
    }

    /// <summary>
    /// Returns whether this version sorts before <paramref name="other" />.
    /// </summary>
    internal bool LessThan(GoVersionSemver other)
    {
        return Compare(other) < 0;
    }

    /// <summary>
    /// Formats the version as go-version's <c>String</c> does.
    /// </summary>
    public override string ToString()
    {
        string text = string.Join('.', _segments.Select(static segment => segment.ToString(CultureInfo.InvariantCulture)));
        if (_pre.Length != 0)
        {
            text = string.Concat(text, "-", _pre);
        }

        if (_metadata.Length != 0)
        {
            text = string.Concat(text, "+", _metadata);
        }

        return text;
    }

    private int Compare(GoVersionSemver other)
    {
        if (ToString().Equals(other.ToString(), StringComparison.Ordinal))
        {
            return 0;
        }

        if (_segments.AsSpan().SequenceEqual(other._segments))
        {
            if (_pre.Length == 0 && other._pre.Length == 0)
            {
                return 0;
            }

            if (_pre.Length == 0)
            {
                return 1;
            }

            if (other._pre.Length == 0)
            {
                return -1;
            }

            return ComparePrereleases(_pre, other._pre);
        }

        int highest = Math.Max(_segments.Length, other._segments.Length);
        for (int i = 0; i < highest; i++)
        {
            if (i > _segments.Length - 1)
            {
                return AllZero(other._segments.AsSpan(i)) ? 0 : -1;
            }

            if (i > other._segments.Length - 1)
            {
                return AllZero(_segments.AsSpan(i)) ? 0 : 1;
            }

            long left = _segments[i];
            long right = other._segments[i];
            if (left != right)
            {
                return left < right ? -1 : 1;
            }
        }

        return 0;
    }

    private static bool AllZero(ReadOnlySpan<long> segments)
    {
        foreach (long segment in segments)
        {
            if (segment != 0)
            {
                return false;
            }
        }

        return true;
    }

    private static int ComparePrereleases(string self, string other)
    {
        if (self.Equals(other, StringComparison.Ordinal))
        {
            return 0;
        }

        string[] selfParts = self.Split('.');
        string[] otherParts = other.Split('.');
        int biggest = Math.Max(selfParts.Length, otherParts.Length);
        for (int i = 0; i < biggest; i++)
        {
            string selfPart = i < selfParts.Length ? selfParts[i] : string.Empty;
            string otherPart = i < otherParts.Length ? otherParts[i] : string.Empty;
            int compare = ComparePart(selfPart, otherPart);
            if (compare != 0)
            {
                return compare;
            }
        }

        return 0;
    }

    private static int ComparePart(string self, string other)
    {
        if (self.Equals(other, StringComparison.Ordinal))
        {
            return 0;
        }

        bool selfNumeric = TryParseGoInt64(self, out long selfInt);
        bool otherNumeric = TryParseGoInt64(other, out long otherInt);
        if (self.Length == 0)
        {
            return otherNumeric ? -1 : 1;
        }

        if (other.Length == 0)
        {
            return selfNumeric ? 1 : -1;
        }

        if (selfNumeric && !otherNumeric)
        {
            return -1;
        }

        if (!selfNumeric && otherNumeric)
        {
            return 1;
        }

        if (!selfNumeric && !otherNumeric && string.CompareOrdinal(self, other) > 0)
        {
            return 1;
        }

        return selfInt > otherInt ? 1 : -1;
    }

    private static bool TryParseGoInt64(string value, out long result)
    {
        // strconv.ParseInt(s, 10, 64) accepts an optional sign and ASCII digits.
        return long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out result)
            && value.Length != 0 && value[0] != ' ';
    }

    // go-version SemverRegexpRaw anchored with ^ and $; \z because Go's $ matches only at the end of the text.
    [GeneratedRegex(
        @"^v?([0-9]+(\.[0-9]+)*?)(-([0-9]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)|(-([A-Za-z\-~]+[0-9A-Za-z\-~]*(\.[0-9A-Za-z\-~]+)*)))?(\+([0-9A-Za-z\-~]+(\.[0-9A-Za-z\-~]+)*))??\z",
        RegexOptions.CultureInvariant)]
    private static partial Regex SemverPattern();
}

namespace Picket.Report;

/// <summary>
/// One comparison in a <see cref="SprigSemverConstraints" />, matching Go semver's unexported <c>constraint</c>.
/// </summary>
/// <param name="version">The version compared against, with wildcards replaced by zero.</param>
/// <param name="original">The version text as written, such as <c>4.x</c>.</param>
/// <param name="operatorText">The operator as written, such as <c>&gt;=</c>, or empty.</param>
/// <param name="dirty">Whether any number was a wildcard or missing.</param>
/// <param name="minorDirty">Whether the minor number was a wildcard or missing.</param>
/// <param name="patchDirty">Whether only the patch number was a wildcard or missing.</param>
internal sealed class SprigSemverConstraint(
    SprigSemverVersion version,
    byte[] original,
    byte[] operatorText,
    bool dirty,
    bool minorDirty,
    bool patchDirty)
{
    /// <summary>Gets the constraint as written, the operator followed by the version.</summary>
    /// <returns>The constraint text.</returns>
    internal byte[] ToGoString()
    {
        return [.. operatorText, .. original];
    }

    /// <summary>
    /// Reports whether a version satisfies this comparison as Go semver's <c>constraint.check</c> does.
    /// </summary>
    /// <param name="candidate">The version.</param>
    /// <returns>The result; Go's accompanying error text is discarded as <c>Constraints.Check</c> does.</returns>
    internal bool Check(SprigSemverVersion candidate)
    {
        ArgumentNullException.ThrowIfNull(candidate);
        return operatorText switch
        {
            [] or [(byte)'='] => TildeOrEqual(candidate),
            [(byte)'!', (byte)'='] => NotEqual(candidate),
            [(byte)'>'] => GreaterThan(candidate),
            [(byte)'<'] => LessThan(candidate),
            [(byte)'>', (byte)'='] or [(byte)'=', (byte)'>'] => GreaterThanEqual(candidate),
            [(byte)'<', (byte)'='] or [(byte)'=', (byte)'<'] => LessThanEqual(candidate),
            [(byte)'~'] or [(byte)'~', (byte)'>'] => Tilde(candidate),
            [(byte)'^'] => Caret(candidate),
            _ => throw new InvalidOperationException("The constraint operator is not one Go semver accepts."),
        };
    }

    private bool RejectsPrerelease(SprigSemverVersion candidate)
    {
        // A pre-release version only satisfies constraints that name a pre-release.
        return candidate.Prerelease().Length > 0 && version.Prerelease().Length == 0;
    }

    private bool NotEqual(SprigSemverVersion candidate)
    {
        if (dirty)
        {
            if (RejectsPrerelease(candidate))
            {
                return false;
            }

            if (version.Major() != candidate.Major())
            {
                return true;
            }

            if (version.Minor() != candidate.Minor() && !minorDirty)
            {
                return true;
            }

            if (minorDirty)
            {
                return false;
            }

            if (version.Patch() != candidate.Patch() && !patchDirty)
            {
                return true;
            }

            if (patchDirty)
            {
                if (candidate.Prerelease().Length > 0 || version.Prerelease().Length > 0)
                {
                    return SprigSemverVersion.ComparePrerelease(candidate.Prerelease(), version.Prerelease()) != 0;
                }

                return false;
            }
        }

        return !candidate.Equal(version);
    }

    private bool GreaterThan(SprigSemverVersion candidate)
    {
        if (RejectsPrerelease(candidate))
        {
            return false;
        }

        if (!dirty)
        {
            return candidate.Compare(version) == 1;
        }

        if (candidate.Major() > version.Major())
        {
            return true;
        }

        if (candidate.Major() < version.Major() || minorDirty)
        {
            return false;
        }

        if (patchDirty)
        {
            return candidate.Minor() > version.Minor();
        }

        return candidate.Compare(version) == 1;
    }

    private bool LessThan(SprigSemverVersion candidate)
    {
        return !RejectsPrerelease(candidate) && candidate.Compare(version) < 0;
    }

    private bool GreaterThanEqual(SprigSemverVersion candidate)
    {
        return !RejectsPrerelease(candidate) && candidate.Compare(version) >= 0;
    }

    private bool LessThanEqual(SprigSemverVersion candidate)
    {
        if (RejectsPrerelease(candidate))
        {
            return false;
        }

        if (!dirty)
        {
            return candidate.Compare(version) <= 0;
        }

        if (candidate.Major() > version.Major())
        {
            return false;
        }

        return !(candidate.Major() == version.Major() && candidate.Minor() > version.Minor() && !minorDirty);
    }

    private bool Tilde(SprigSemverVersion candidate)
    {
        if (RejectsPrerelease(candidate) || candidate.LessThan(version))
        {
            return false;
        }

        // ~0.0.0 accepts every release.
        if (version.Major() == 0 && version.Minor() == 0 && version.Patch() == 0 && !minorDirty && !patchDirty)
        {
            return true;
        }

        if (candidate.Major() != version.Major())
        {
            return false;
        }

        return candidate.Minor() == version.Minor() || minorDirty;
    }

    private bool TildeOrEqual(SprigSemverVersion candidate)
    {
        if (RejectsPrerelease(candidate))
        {
            return false;
        }

        return dirty ? Tilde(candidate) : candidate.Equal(version);
    }

    private bool Caret(SprigSemverVersion candidate)
    {
        if (RejectsPrerelease(candidate) || candidate.LessThan(version))
        {
            return false;
        }

        if (version.Major() > 0 || minorDirty)
        {
            return candidate.Major() == version.Major();
        }

        if (candidate.Major() > 0)
        {
            return false;
        }

        if (version.Minor() > 0 || patchDirty)
        {
            return candidate.Minor() == version.Minor();
        }

        if (candidate.Minor() > 0)
        {
            return false;
        }

        return version.Patch() == candidate.Patch();
    }
}

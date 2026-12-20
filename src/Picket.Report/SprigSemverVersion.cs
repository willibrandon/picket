using Picket.Engine;
using System.Text;

namespace Picket.Report;

/// <summary>
/// A semantic version from <c>github.com/Masterminds/semver/v3</c> v3.3.0, which Sprig's <c>semver</c> function
/// returns as a <c>*semver.Version</c>.
/// </summary>
/// <remarks>
/// <para>
/// An instance stands for one Go <c>Version</c> struct. Methods that Go declares on the value receiver
/// (<c>func (v Version)</c>) never change the instance; Go's <c>IncMajor</c>, <c>IncMinor</c>, <c>IncPatch</c>,
/// <c>SetPrerelease</c>, and <c>SetMetadata</c> return a new <c>Version</c> value, not a pointer. Methods on the
/// pointer receiver (<c>func (v *Version)</c>: <see cref="Original" />, <see cref="Compare" />,
/// <see cref="Equal" />, <see cref="LessThan" />, <see cref="LessThanEqual" />, <see cref="GreaterThan" />,
/// <see cref="GreaterThanEqual" />, and <see cref="Scan" />) are only in the method set of a
/// <c>*semver.Version</c>, so Go's <c>text/template</c> cannot call them on the unaddressable <c>Version</c> a value
/// method returns.
/// </para>
/// <para>
/// Every version string holds only ASCII letters, digits, <c>.</c>, <c>-</c>, and <c>+</c>, except
/// <see cref="Original" />, which keeps the parsed input.
/// </para>
/// </remarks>
internal sealed class SprigSemverVersion
{
    /// <summary>Go's <c>semver.ErrInvalidSemVer</c> text.</summary>
    internal const string InvalidSemVerError = "Invalid Semantic Version";

    /// <summary>Go's <c>semver.ErrSegmentStartsZero</c> text.</summary>
    internal const string SegmentStartsZeroError = "Version segment starts with 0";

    /// <summary>Go's <c>semver.ErrInvalidPrerelease</c> text.</summary>
    internal const string InvalidPrereleaseError = "Invalid Prerelease string";

    /// <summary>Go's <c>semver.ErrInvalidMetadata</c> text.</summary>
    internal const string InvalidMetadataError = "Invalid Metadata string";

    private ulong _major;
    private ulong _minor;
    private ulong _patch;
    private byte[] _prerelease;
    private byte[] _metadata;
    private byte[] _original;

    private SprigSemverVersion(ulong major, ulong minor, ulong patch, byte[] prerelease, byte[] metadata, byte[] original)
    {
        _major = major;
        _minor = minor;
        _patch = patch;
        _prerelease = prerelease;
        _metadata = metadata;
        _original = original;
    }

    /// <summary>
    /// Parses a version as Go's <c>func NewVersion(v string) (*Version, error)</c> does, accepting an optional
    /// leading <c>v</c>, missing minor and patch numbers, and leading zeros in numbers.
    /// </summary>
    /// <param name="value">The version text.</param>
    /// <param name="error">The Go error text, or <see langword="null" />.</param>
    /// <returns>The version, or <see langword="null" /> on error.</returns>
    internal static SprigSemverVersion? NewVersion(ReadOnlySpan<byte> value, out string? error)
    {
        if (!TryMatchVersion(value, out Range major, out Range minor, out Range patch, out Range prerelease, out Range metadata))
        {
            error = InvalidSemVerError;
            return null;
        }

        if (!TryParseSegment(value[major], out ulong majorValue, out error)
            || !TryParseSegment(value[minor], out ulong minorValue, out error)
            || !TryParseSegment(value[patch], out ulong patchValue, out error))
        {
            return null;
        }

        ReadOnlySpan<byte> prereleaseText = value[prerelease];
        if (!prereleaseText.IsEmpty)
        {
            error = ValidatePrerelease(prereleaseText);
            if (error is not null)
            {
                return null;
            }
        }

        ReadOnlySpan<byte> metadataText = value[metadata];
        if (!metadataText.IsEmpty)
        {
            error = ValidateMetadata(metadataText);
            if (error is not null)
            {
                return null;
            }
        }

        error = null;
        return new SprigSemverVersion(
            majorValue,
            minorValue,
            patchValue,
            prereleaseText.ToArray(),
            metadataText.ToArray(),
            value.ToArray());
    }

    /// <summary>Creates a version from the fields of a Go <c>semver.Version</c> value.</summary>
    /// <param name="major">The major number.</param>
    /// <param name="minor">The minor number.</param>
    /// <param name="patch">The patch number.</param>
    /// <param name="prerelease">The pre-release text.</param>
    /// <param name="metadata">The metadata text.</param>
    /// <param name="original">The original text.</param>
    /// <returns>The version.</returns>
    internal static SprigSemverVersion FromFields(ulong major, ulong minor, ulong patch, byte[] prerelease, byte[] metadata, byte[] original)
    {
        return new SprigSemverVersion(major, minor, patch, prerelease, metadata, original);
    }

    /// <summary>Creates the version Go's <c>StrictNewVersion("0.0.0")</c> returns.</summary>
    /// <returns>Version 0.0.0.</returns>
    internal static SprigSemverVersion Zero()
    {
        return new SprigSemverVersion(0, 0, 0, [], [], "0.0.0"u8.ToArray());
    }

    /// <summary>Gets the version as Go's <c>func (v Version) String() string</c> does, without a <c>v</c> prefix.</summary>
    /// <returns>The version text.</returns>
    internal byte[] ToGoString()
    {
        GoByteBuilder builder = new(32);
        builder.AppendAscii(GoStrconv.FormatUint(_major));
        builder.Append((byte)'.');
        builder.AppendAscii(GoStrconv.FormatUint(_minor));
        builder.Append((byte)'.');
        builder.AppendAscii(GoStrconv.FormatUint(_patch));
        if (_prerelease.Length > 0)
        {
            builder.Append((byte)'-');
            builder.Append(_prerelease);
        }

        if (_metadata.Length > 0)
        {
            builder.Append((byte)'+');
            builder.Append(_metadata);
        }

        return builder.ToArray();
    }

    /// <summary>Returns <see cref="ToGoString" /> as text.</summary>
    /// <returns>The version text.</returns>
    public override string ToString()
    {
        return Encoding.ASCII.GetString(ToGoString());
    }

    /// <summary>Gets the parsed input as Go's <c>func (v *Version) Original() string</c> does (pointer receiver).</summary>
    /// <returns>The original text.</returns>
    internal byte[] Original()
    {
        return [.. _original];
    }

    /// <summary>Gets the major number as Go's <c>func (v Version) Major() uint64</c> does.</summary>
    /// <returns>The major number.</returns>
    internal ulong Major()
    {
        return _major;
    }

    /// <summary>Gets the minor number as Go's <c>func (v Version) Minor() uint64</c> does.</summary>
    /// <returns>The minor number.</returns>
    internal ulong Minor()
    {
        return _minor;
    }

    /// <summary>Gets the patch number as Go's <c>func (v Version) Patch() uint64</c> does.</summary>
    /// <returns>The patch number.</returns>
    internal ulong Patch()
    {
        return _patch;
    }

    /// <summary>Gets the pre-release as Go's <c>func (v Version) Prerelease() string</c> does.</summary>
    /// <returns>The pre-release without the leading hyphen.</returns>
    internal byte[] Prerelease()
    {
        return [.. _prerelease];
    }

    /// <summary>Gets the build metadata as Go's <c>func (v Version) Metadata() string</c> does.</summary>
    /// <returns>The metadata without the leading plus sign.</returns>
    internal byte[] Metadata()
    {
        return [.. _metadata];
    }

    /// <summary>
    /// Returns the next patch version as Go's <c>func (v Version) IncPatch() Version</c> does: a pre-release
    /// version drops its pre-release and metadata and keeps its patch number.
    /// </summary>
    /// <returns>A new <c>Version</c> value.</returns>
    internal SprigSemverVersion IncPatch()
    {
        SprigSemverVersion next = Copy();
        next._prerelease = [];
        next._metadata = [];
        if (_prerelease.Length == 0)
        {
            next._patch = _patch + 1;
        }

        next._original = next.WithOriginalPrefix(this);
        return next;
    }

    /// <summary>Returns the next minor version as Go's <c>func (v Version) IncMinor() Version</c> does.</summary>
    /// <returns>A new <c>Version</c> value.</returns>
    internal SprigSemverVersion IncMinor()
    {
        SprigSemverVersion next = Copy();
        next._prerelease = [];
        next._metadata = [];
        next._patch = 0;
        next._minor = _minor + 1;
        next._original = next.WithOriginalPrefix(this);
        return next;
    }

    /// <summary>Returns the next major version as Go's <c>func (v Version) IncMajor() Version</c> does.</summary>
    /// <returns>A new <c>Version</c> value.</returns>
    internal SprigSemverVersion IncMajor()
    {
        SprigSemverVersion next = Copy();
        next._prerelease = [];
        next._metadata = [];
        next._patch = 0;
        next._minor = 0;
        next._major = _major + 1;
        next._original = next.WithOriginalPrefix(this);
        return next;
    }

    /// <summary>
    /// Replaces the pre-release as Go's <c>func (v Version) SetPrerelease(prerelease string) (Version, error)</c>
    /// does.
    /// </summary>
    /// <param name="prerelease">The pre-release without the leading hyphen; empty removes it.</param>
    /// <param name="error">The Go error text, or <see langword="null" />.</param>
    /// <returns>A new <c>Version</c> value; on error, an unchanged copy.</returns>
    internal SprigSemverVersion SetPrerelease(ReadOnlySpan<byte> prerelease, out string? error)
    {
        SprigSemverVersion next = Copy();
        error = prerelease.IsEmpty ? null : ValidatePrerelease(prerelease);
        if (error is not null)
        {
            return next;
        }

        next._prerelease = prerelease.ToArray();
        next._original = next.WithOriginalPrefix(this);
        return next;
    }

    /// <summary>
    /// Replaces the build metadata as Go's <c>func (v Version) SetMetadata(metadata string) (Version, error)</c>
    /// does.
    /// </summary>
    /// <param name="metadata">The metadata without the leading plus sign; empty removes it.</param>
    /// <param name="error">The Go error text, or <see langword="null" />.</param>
    /// <returns>A new <c>Version</c> value; on error, an unchanged copy.</returns>
    internal SprigSemverVersion SetMetadata(ReadOnlySpan<byte> metadata, out string? error)
    {
        SprigSemverVersion next = Copy();
        error = metadata.IsEmpty ? null : ValidateMetadata(metadata);
        if (error is not null)
        {
            return next;
        }

        next._metadata = metadata.ToArray();
        next._original = next.WithOriginalPrefix(this);
        return next;
    }

    /// <summary>
    /// Compares versions as Go's <c>func (v *Version) Compare(o *Version) int</c> does, ignoring metadata and
    /// ordering a pre-release before its release.
    /// </summary>
    /// <param name="other">The other version; Go dereferences it.</param>
    /// <returns>-1, 0, or 1.</returns>
    /// <exception cref="SprigGoPanicException"><paramref name="other" /> is <see langword="null" />.</exception>
    internal int Compare(SprigSemverVersion? other)
    {
        if (other is null)
        {
            throw SprigGoPanicException.NilPointerDereference();
        }

        int result = _major.CompareTo(other._major);
        if (result == 0)
        {
            result = _minor.CompareTo(other._minor);
        }

        if (result == 0)
        {
            result = _patch.CompareTo(other._patch);
        }

        if (result != 0)
        {
            return Math.Sign(result);
        }

        if (_prerelease.Length == 0 && other._prerelease.Length == 0)
        {
            return 0;
        }

        if (_prerelease.Length == 0)
        {
            return 1;
        }

        if (other._prerelease.Length == 0)
        {
            return -1;
        }

        return ComparePrerelease(_prerelease, other._prerelease);
    }

    /// <summary>
    /// Reports whether versions are equal as Go's <c>func (v *Version) Equal(o *Version) bool</c> does; metadata
    /// is ignored and a nil version equals only another nil version.
    /// </summary>
    /// <param name="other">The other version.</param>
    /// <returns><see langword="true" /> when the versions compare equal.</returns>
    internal bool Equal(SprigSemverVersion? other)
    {
        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return other is not null && Compare(other) == 0;
    }

    /// <summary>Go's <c>func (v *Version) LessThan(o *Version) bool</c>.</summary>
    /// <param name="other">The other version; Go dereferences it.</param>
    /// <returns><see langword="true" /> when this version is lower.</returns>
    internal bool LessThan(SprigSemverVersion? other) => Compare(other) < 0;

    /// <summary>Go's <c>func (v *Version) LessThanEqual(o *Version) bool</c>.</summary>
    /// <param name="other">The other version; Go dereferences it.</param>
    /// <returns><see langword="true" /> when this version is lower or equal.</returns>
    internal bool LessThanEqual(SprigSemverVersion? other) => Compare(other) <= 0;

    /// <summary>Go's <c>func (v *Version) GreaterThan(o *Version) bool</c>.</summary>
    /// <param name="other">The other version; Go dereferences it.</param>
    /// <returns><see langword="true" /> when this version is higher.</returns>
    internal bool GreaterThan(SprigSemverVersion? other) => Compare(other) > 0;

    /// <summary>Go's <c>func (v *Version) GreaterThanEqual(o *Version) bool</c>.</summary>
    /// <param name="other">The other version; Go dereferences it.</param>
    /// <returns><see langword="true" /> when this version is higher or equal.</returns>
    internal bool GreaterThanEqual(SprigSemverVersion? other) => Compare(other) >= 0;

    /// <summary>
    /// Encodes the version as Go's <c>func (v Version) MarshalJSON() ([]byte, error)</c> does; the error is
    /// always nil.
    /// </summary>
    /// <returns>The JSON string, such as <c>"1.2.3"</c>.</returns>
    internal byte[] MarshalJSON()
    {
        return [(byte)'"', .. ToGoString(), (byte)'"'];
    }

    /// <summary>
    /// Encodes the version as Go's <c>func (v Version) MarshalText() ([]byte, error)</c> does; the error is
    /// always nil.
    /// </summary>
    /// <returns>The version text.</returns>
    internal byte[] MarshalText()
    {
        return ToGoString();
    }

    /// <summary>
    /// Returns the SQL driver value as Go's <c>func (v Version) Value() (driver.Value, error)</c> does: the
    /// <see cref="ToGoString" /> string, with a nil error.
    /// </summary>
    /// <returns>The version text.</returns>
    internal byte[] Value()
    {
        return ToGoString();
    }

    /// <summary>
    /// Replaces this version in place as Go's <c>func (v *Version) Scan(value interface{}) error</c> does.
    /// </summary>
    /// <param name="value">
    /// The text when the Go argument is a <c>string</c>; Go parses an empty string for any other argument type.
    /// </param>
    /// <returns>The Go error text, or <see langword="null" />.</returns>
    internal string? Scan(ReadOnlySpan<byte> value)
    {
        SprigSemverVersion? parsed = NewVersion(value, out string? error);
        if (parsed is null)
        {
            return error;
        }

        _major = parsed._major;
        _minor = parsed._minor;
        _patch = parsed._patch;
        _prerelease = parsed._prerelease;
        _metadata = parsed._metadata;
        _original = parsed._original;
        return null;
    }

    /// <summary>
    /// Compares pre-release strings as Go semver's <c>comparePrerelease</c> does: dot-separated parts in order,
    /// numeric parts below alphanumeric ones, and a missing part below any present one.
    /// </summary>
    /// <param name="left">The first pre-release.</param>
    /// <param name="right">The second pre-release.</param>
    /// <returns>-1, 0, or 1.</returns>
    internal static int ComparePrerelease(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        byte[][] leftParts = GoStrings.Split(left, "."u8);
        byte[][] rightParts = GoStrings.Split(right, "."u8);
        int count = Math.Max(leftParts.Length, rightParts.Length);
        for (int index = 0; index < count; index++)
        {
            ReadOnlySpan<byte> leftPart = index < leftParts.Length ? leftParts[index] : [];
            ReadOnlySpan<byte> rightPart = index < rightParts.Length ? rightParts[index] : [];
            int result = ComparePrereleasePart(leftPart, rightPart);
            if (result != 0)
            {
                return result;
            }
        }

        return 0;
    }

    private static int ComparePrereleasePart(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.SequenceEqual(right))
        {
            return 0;
        }

        if (left.IsEmpty)
        {
            return -1;
        }

        if (right.IsEmpty)
        {
            return 1;
        }

        bool rightNumber = GoStrconv.TryParseUint(right, 10, 64, out ulong rightValue, out _);
        bool leftNumber = GoStrconv.TryParseUint(left, 10, 64, out ulong leftValue, out _);
        if (!rightNumber && !leftNumber)
        {
            return left.SequenceCompareTo(right) > 0 ? 1 : -1;
        }

        if (!rightNumber)
        {
            return -1;
        }

        if (!leftNumber)
        {
            return 1;
        }

        return leftValue > rightValue ? 1 : -1;
    }

    private SprigSemverVersion Copy()
    {
        return new SprigSemverVersion(_major, _minor, _patch, _prerelease, _metadata, _original);
    }

    private byte[] WithOriginalPrefix(SprigSemverVersion source)
    {
        byte[] text = ToGoString();
        return source._original.Length > 0 && source._original[0] == 'v' ? [(byte)'v', .. text] : text;
    }

    private static bool TryParseSegment(ReadOnlySpan<byte> digits, out ulong value, out string? error)
    {
        error = null;
        if (digits.IsEmpty)
        {
            value = 0;
            return true;
        }

        if (GoStrconv.TryParseUint(digits, 10, 64, out value, out GoNumError? numberError))
        {
            return true;
        }

        error = "Error parsing version segment: " + numberError!.Message;
        return false;
    }

    private static string? ValidatePrerelease(ReadOnlySpan<byte> value)
    {
        foreach (byte[] text in GoStrings.Split(value, "."u8))
        {
            if (ContainsOnlyDigits(text))
            {
                if (text.Length > 1 && text[0] == '0')
                {
                    return SegmentStartsZeroError;
                }
            }
            else if (!ContainsOnlyIdentifierCharacters(text))
            {
                return InvalidPrereleaseError;
            }
        }

        return null;
    }

    private static string? ValidateMetadata(ReadOnlySpan<byte> value)
    {
        foreach (byte[] text in GoStrings.Split(value, "."u8))
        {
            if (!ContainsOnlyIdentifierCharacters(text))
            {
                return InvalidMetadataError;
            }
        }

        return null;
    }

    private static bool ContainsOnlyDigits(ReadOnlySpan<byte> value)
    {
        foreach (byte item in value)
        {
            if (!char.IsAsciiDigit((char)item))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsOnlyIdentifierCharacters(ReadOnlySpan<byte> value)
    {
        foreach (byte item in value)
        {
            if (!IsIdentifierCharacter(item))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsIdentifierCharacter(byte value)
    {
        return char.IsAsciiLetterOrDigit((char)value) || value == '-';
    }

    private static bool TryMatchVersion(
        ReadOnlySpan<byte> value,
        out Range major,
        out Range minor,
        out Range patch,
        out Range prerelease,
        out Range metadata)
    {
        // The anchored semVerRegex: v?([0-9]+)(\.[0-9]+)?(\.[0-9]+)?(-ident(\.ident)*)?(\+ident(\.ident)*)?
        major = minor = patch = prerelease = metadata = default;
        int index = 0;
        if (index < value.Length && value[index] == 'v')
        {
            index++;
        }

        int start = index;
        index = SkipDigits(value, index);
        if (index == start)
        {
            return false;
        }

        major = start..index;
        minor = index..index;
        patch = index..index;
        if (index < value.Length && value[index] == '.' && index + 1 < value.Length && char.IsAsciiDigit((char)value[index + 1]))
        {
            start = index + 1;
            index = SkipDigits(value, start);
            minor = start..index;
            patch = index..index;
            if (index < value.Length && value[index] == '.' && index + 1 < value.Length && char.IsAsciiDigit((char)value[index + 1]))
            {
                start = index + 1;
                index = SkipDigits(value, start);
                patch = start..index;
            }
        }

        prerelease = index..index;
        if (index < value.Length && value[index] == '-')
        {
            start = index + 1;
            if (!TrySkipIdentifiers(value, ref index))
            {
                return false;
            }

            prerelease = start..index;
        }

        metadata = index..index;
        if (index < value.Length && value[index] == '+')
        {
            start = index + 1;
            if (!TrySkipIdentifiers(value, ref index))
            {
                return false;
            }

            metadata = start..index;
        }

        return index == value.Length;
    }

    private static int SkipDigits(ReadOnlySpan<byte> value, int index)
    {
        while (index < value.Length && char.IsAsciiDigit((char)value[index]))
        {
            index++;
        }

        return index;
    }

    private static bool TrySkipIdentifiers(ReadOnlySpan<byte> value, ref int index)
    {
        // index points at the leading '-' or '+'; each dot-separated identifier needs at least one character.
        do
        {
            index++;
            int start = index;
            while (index < value.Length && IsIdentifierCharacter(value[index]))
            {
                index++;
            }

            if (index == start)
            {
                return false;
            }
        }
        while (index < value.Length && value[index] == '.');

        return true;
    }
}

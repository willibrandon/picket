namespace Picket.Report;

/// <summary>
/// An element header parsed by Go's <c>encoding/asn1</c> (its unexported <c>tagAndLength</c>).
/// </summary>
/// <param name="Class">The tag class.</param>
/// <param name="Tag">The tag number.</param>
/// <param name="Length">The content length.</param>
/// <param name="IsCompound">Whether the element is constructed.</param>
internal readonly record struct GoX509Asn1TagAndLength(int Class, int Tag, int Length, bool IsCompound)
{
    /// <summary>Formats the header as Go's <c>%+v</c> verb prints it.</summary>
    /// <returns>The text.</returns>
    internal string Format()
    {
        return string.Concat(
            "{class:",
            SprigCryptoText.Decimal(Class),
            " tag:",
            SprigCryptoText.Decimal(Tag),
            " length:",
            SprigCryptoText.Decimal(Length),
            " isCompound:",
            IsCompound ? "true" : "false",
            "}");
    }
}

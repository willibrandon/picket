namespace Picket.Report;

/// <summary>
/// The Go field types the emulated <c>encoding/asn1.Unmarshal</c> fills for the structures x509 and Sprig parse.
/// </summary>
internal enum GoX509Asn1Kind
{
    /// <summary>A Go <c>int</c> (64-bit) read from an INTEGER.</summary>
    Int,

    /// <summary>A Go <c>*big.Int</c> read from an INTEGER.</summary>
    BigInt,

    /// <summary>A Go <c>[]byte</c> read from an OCTET STRING.</summary>
    OctetString,

    /// <summary>A Go <c>asn1.ObjectIdentifier</c>.</summary>
    ObjectIdentifier,

    /// <summary>A Go <c>asn1.BitString</c>.</summary>
    BitString,

    /// <summary>A Go <c>asn1.RawValue</c>, which accepts any element.</summary>
    RawValue,

    /// <summary>A Go struct read from a SEQUENCE.</summary>
    Struct,

    /// <summary>A Go slice of structs read from a SEQUENCE OF.</summary>
    StructSlice,
}

using System.Numerics;

namespace Picket.Report;

/// <summary>
/// A value filled by the emulated <c>encoding/asn1.Unmarshal</c>. Unset fields keep Go's zero values.
/// </summary>
internal sealed class GoX509Asn1Value
{
    /// <summary>Creates the zero value of a field.</summary>
    /// <param name="field">The field.</param>
    internal GoX509Asn1Value(GoX509Asn1Field field)
    {
        Field = field;
        if (field.Kind == GoX509Asn1Kind.Struct)
        {
            Fields = new GoX509Asn1Value[field.Fields.Count];
            for (int i = 0; i < Fields.Length; i++)
            {
                Fields[i] = new GoX509Asn1Value(field.Fields[i]);
            }
        }
        else
        {
            Fields = [];
        }
    }

    /// <summary>Gets the field this value fills.</summary>
    internal GoX509Asn1Field Field { get; }

    /// <summary>Gets or sets a Go <c>int</c> value.</summary>
    internal long Int { get; set; }

    /// <summary>Gets or sets a Go <c>*big.Int</c> value; <see langword="null" /> is Go's <c>nil</c>.</summary>
    internal BigInteger? BigInt { get; set; }

    /// <summary>Gets or sets a <c>[]byte</c> value, or a BIT STRING's bytes; <see langword="null" /> is <c>nil</c>.</summary>
    internal byte[]? Bytes { get; set; }

    /// <summary>Gets or sets a BIT STRING's bit length.</summary>
    internal int BitLength { get; set; }

    /// <summary>Gets or sets an object identifier; <see langword="null" /> is <c>nil</c>.</summary>
    internal int[]? ObjectIdentifier { get; set; }

    /// <summary>Gets or sets a raw value's class.</summary>
    internal int RawClass { get; set; }

    /// <summary>Gets or sets a raw value's tag.</summary>
    internal int RawTag { get; set; }

    /// <summary>Gets or sets a raw value's complete encoding (Go's <c>RawValue.FullBytes</c>).</summary>
    internal byte[]? RawFullBytes { get; set; }

    /// <summary>Gets the struct fields.</summary>
    internal GoX509Asn1Value[] Fields { get; }

    /// <summary>Gets or sets the slice elements; <see langword="null" /> is <c>nil</c>.</summary>
    internal List<GoX509Asn1Value>? Elements { get; set; }
}

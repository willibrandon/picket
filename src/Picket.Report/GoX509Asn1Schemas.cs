namespace Picket.Report;

/// <summary>
/// The Go structures that <c>crypto/x509</c> and Sprig unmarshal private keys into, described for
/// <see cref="GoX509Asn1" />.
/// </summary>
internal static class GoX509Asn1Schemas
{
    /// <summary>Gets <c>x509.pkcs1PrivateKey</c>.</summary>
    internal static GoX509Asn1Field Pkcs1PrivateKey { get; } = GoX509Asn1Field.Struct(
        "pkcs1PrivateKey",
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.Int),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.Int),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt).AsOptional(),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt).AsOptional(),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt).AsOptional(),
        GoX509Asn1Field.SliceOf(GoX509Asn1Field.Struct(
            "pkcs1AdditionalRSAPrime",
            GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
            GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
            GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt))).AsOptional());

    /// <summary>Gets <c>x509.ecPrivateKey</c>.</summary>
    internal static GoX509Asn1Field EcPrivateKey { get; } = GoX509Asn1Field.Struct(
        "ecPrivateKey",
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.Int),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.OctetString),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.ObjectIdentifier).AsOptional().AsExplicit(0),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BitString).AsOptional().AsExplicit(1));

    /// <summary>Gets <c>x509.pkcs8</c>.</summary>
    internal static GoX509Asn1Field Pkcs8 { get; } = GoX509Asn1Field.Struct(
        "pkcs8",
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.Int),
        GoX509Asn1Field.Struct(
            "AlgorithmIdentifier",
            GoX509Asn1Field.Scalar(GoX509Asn1Kind.ObjectIdentifier),
            GoX509Asn1Field.Scalar(GoX509Asn1Kind.RawValue).AsOptional()),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.OctetString));

    /// <summary>Gets Sprig's <c>DSAKeyFormat</c>.</summary>
    internal static GoX509Asn1Field DsaKeyFormat { get; } = GoX509Asn1Field.Struct(
        "DSAKeyFormat",
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.Int),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt),
        GoX509Asn1Field.Scalar(GoX509Asn1Kind.BigInt));

    /// <summary>Gets a top-level <c>asn1.ObjectIdentifier</c>.</summary>
    internal static GoX509Asn1Field ObjectIdentifier { get; } = GoX509Asn1Field.Scalar(GoX509Asn1Kind.ObjectIdentifier);

    /// <summary>Gets a top-level <c>[]byte</c>.</summary>
    internal static GoX509Asn1Field OctetString { get; } = GoX509Asn1Field.Scalar(GoX509Asn1Kind.OctetString);
}

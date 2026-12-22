namespace Picket.Report;

/// <summary>
/// A Go struct field (or top-level value) for the emulated <c>encoding/asn1.Unmarshal</c>: its type and its
/// <c>asn1:"..."</c> tag parameters.
/// </summary>
internal sealed class GoX509Asn1Field
{
    private GoX509Asn1Field(GoX509Asn1Kind kind, string typeName)
    {
        Kind = kind;
        TypeName = typeName;
        Fields = [];
    }

    /// <summary>Gets the Go field type.</summary>
    internal GoX509Asn1Kind Kind { get; }

    /// <summary>Gets what Go's <c>reflect.Type.Name</c> returns for the field type, used in error text.</summary>
    internal string TypeName { get; }

    /// <summary>Gets whether the field is tagged <c>optional</c>.</summary>
    internal bool Optional { get; private init; }

    /// <summary>Gets whether the field is tagged <c>explicit</c>.</summary>
    internal bool Explicit { get; private init; }

    /// <summary>Gets the field's <c>tag:N</c> number, if any.</summary>
    internal int? Tag { get; private init; }

    /// <summary>Gets the struct fields, for <see cref="GoX509Asn1Kind.Struct" />.</summary>
    internal IReadOnlyList<GoX509Asn1Field> Fields { get; private init; }

    /// <summary>Gets the element struct, for <see cref="GoX509Asn1Kind.StructSlice" />.</summary>
    internal GoX509Asn1Field? Element { get; private init; }

    /// <summary>Creates a field of a scalar Go type with no tag parameters.</summary>
    /// <param name="kind">The Go type.</param>
    /// <returns>The field.</returns>
    internal static GoX509Asn1Field Scalar(GoX509Asn1Kind kind)
    {
        return new GoX509Asn1Field(kind, DefaultTypeName(kind));
    }

    /// <summary>Creates a struct field.</summary>
    /// <param name="typeName">The Go struct type name.</param>
    /// <param name="fields">The struct fields in order.</param>
    /// <returns>The field.</returns>
    internal static GoX509Asn1Field Struct(string typeName, params GoX509Asn1Field[] fields)
    {
        return new GoX509Asn1Field(GoX509Asn1Kind.Struct, typeName) { Fields = fields };
    }

    /// <summary>Creates a field holding a slice of structs.</summary>
    /// <param name="element">The element struct.</param>
    /// <returns>The field.</returns>
    internal static GoX509Asn1Field SliceOf(GoX509Asn1Field element)
    {
        return new GoX509Asn1Field(GoX509Asn1Kind.StructSlice, string.Empty) { Element = element };
    }

    /// <summary>Returns a copy tagged <c>optional</c>.</summary>
    /// <returns>The field.</returns>
    internal GoX509Asn1Field AsOptional()
    {
        return new GoX509Asn1Field(Kind, TypeName)
        {
            Optional = true,
            Explicit = Explicit,
            Tag = Tag,
            Fields = Fields,
            Element = Element,
        };
    }

    /// <summary>Returns a copy tagged <c>explicit,tag:N</c>.</summary>
    /// <param name="tag">The context-specific tag number.</param>
    /// <returns>The field.</returns>
    internal GoX509Asn1Field AsExplicit(int tag)
    {
        return new GoX509Asn1Field(Kind, TypeName)
        {
            Optional = Optional,
            Explicit = true,
            Tag = tag,
            Fields = Fields,
            Element = Element,
        };
    }

    /// <summary>Formats the field parameters as Go's <c>%+v</c> verb prints <c>fieldParameters</c>.</summary>
    /// <remarks>
    /// Go reports parameters only for a non-optional field whose tag does not match, and no such field in the
    /// structures Picket parses has a <c>tag:N</c> parameter, so the tag pointer always prints as <c>&lt;nil&gt;</c>.
    /// </remarks>
    /// <returns>The text.</returns>
    internal string FormatParameters()
    {
        return string.Concat(
            "{optional:",
            Optional ? "true" : "false",
            " explicit:",
            Explicit ? "true" : "false",
            " application:false private:false defaultValue:<nil> tag:<nil> stringType:0 timeType:0 set:false omitEmpty:false}");
    }

    private static string DefaultTypeName(GoX509Asn1Kind kind)
    {
        return kind switch
        {
            GoX509Asn1Kind.Int => "int",
            GoX509Asn1Kind.ObjectIdentifier => "ObjectIdentifier",
            GoX509Asn1Kind.BitString => "BitString",
            GoX509Asn1Kind.RawValue => "RawValue",
            _ => string.Empty,
        };
    }
}

namespace Picket.Report;

/// <summary>
/// One element of the <c>[]interface{}</c> list Sprig's certificate functions take for IP addresses and alternate
/// DNS names.
/// </summary>
/// <remarks>
/// <para>
/// Sprig converts each element with the type assertion <c>v.(string)</c>, which succeeds only when the element's
/// dynamic type is exactly Go's <c>string</c>. A named string type (such as <c>template.HTML</c>), a <c>[]byte</c>,
/// a number, a boolean, <c>nil</c>, a list, or a map fails the assertion, and Sprig returns
/// <c>error parsing ip: %v is not a string</c> (for IP addresses) or
/// <c>error processing alternate dns name: %v is not a string</c> (for DNS names) with the element formatted by Go's
/// <c>%v</c> verb.
/// </para>
/// <para>
/// The template engine converts each element: a Go <c>string</c> becomes <see cref="FromString" />, and any other
/// value becomes <see cref="FromOther" /> with the bytes <c>fmt.Sprintf("%v", value)</c> produces (for example
/// <c>1</c>, <c>1.5</c>, <c>true</c>, <c>&lt;nil&gt;</c>, or <c>[a b]</c>).
/// </para>
/// </remarks>
internal readonly struct SprigCryptoListItem
{
    private SprigCryptoListItem(byte[] value, bool isString)
    {
        Value = value;
        IsString = isString;
    }

    /// <summary>Gets whether the element is a Go <c>string</c>.</summary>
    internal bool IsString { get; }

    /// <summary>Gets the string bytes, or the <c>%v</c> text of a non-string element.</summary>
    internal byte[] Value { get; }

    /// <summary>Creates an element whose dynamic type is Go's <c>string</c>.</summary>
    /// <param name="value">The string bytes.</param>
    /// <returns>The element.</returns>
    internal static SprigCryptoListItem FromString(byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return new SprigCryptoListItem(value, isString: true);
    }

    /// <summary>Creates an element of any other dynamic type.</summary>
    /// <param name="formattedValue">The bytes Go's <c>%v</c> verb produces for the element.</param>
    /// <returns>The element.</returns>
    internal static SprigCryptoListItem FromOther(byte[] formattedValue)
    {
        ArgumentNullException.ThrowIfNull(formattedValue);
        return new SprigCryptoListItem(formattedValue, isString: false);
    }
}

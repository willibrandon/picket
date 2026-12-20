namespace Picket.Report;

/// <summary>
/// Sprig's <c>certificate</c> struct: a PEM-encoded certificate and its PEM-encoded private key.
/// </summary>
/// <remarks>
/// Templates read the fields as <c>.Cert</c> and <c>.Key</c>, and pass the value to <c>genSignedCert</c> and
/// <c>genSignedCertWithKey</c> as the signing CA. Both fields are Go strings, kept as bytes.
/// </remarks>
internal sealed class SprigCryptoCertificate
{
    /// <summary>Creates a certificate value.</summary>
    /// <param name="cert">The <c>Cert</c> field.</param>
    /// <param name="key">The <c>Key</c> field.</param>
    internal SprigCryptoCertificate(byte[] cert, byte[] key)
    {
        ArgumentNullException.ThrowIfNull(cert);
        ArgumentNullException.ThrowIfNull(key);
        Cert = cert;
        Key = key;
    }

    /// <summary>Gets the <c>Cert</c> field: the PEM-encoded certificate.</summary>
    internal byte[] Cert { get; }

    /// <summary>Gets the <c>Key</c> field: the PEM-encoded private key.</summary>
    internal byte[] Key { get; }
}

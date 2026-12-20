namespace Picket.Report;

/// <summary>
/// Sprig's <c>parsePrivateKeyPEM</c>: decodes the first PEM block and parses it by block type.
/// </summary>
internal static class SprigCryptoPrivateKeyPem
{
    private static readonly byte[] s_privateKeySuffix = SprigCryptoText.Ascii(" PRIVATE KEY");

    /// <summary>Parses a PEM-encoded private key.</summary>
    /// <param name="pem">The PEM text.</param>
    /// <returns>The key.</returns>
    /// <exception cref="GoX509Exception">Sprig returns an error.</exception>
    internal static GoX509PrivateKey Parse(ReadOnlySpan<byte> pem)
    {
        GoPemBlock block = GoPem.Decode(pem) ?? throw new GoX509Exception("no PEM data in input");
        ReadOnlySpan<byte> type = block.Type;
        if (type.SequenceEqual("PRIVATE KEY"u8))
        {
            return Wrap("decoding PEM as PKCS#8: ", block.Bytes, static der => GoX509KeyParser.ParsePkcs8PrivateKey(der));
        }

        if (!type.EndsWith(s_privateKeySuffix))
        {
            throw new GoX509Exception(SprigCryptoText.Concat("no private key data in PEM block of type ", type));
        }

        ReadOnlySpan<byte> algorithm = type[..^s_privateKeySuffix.Length];
        if (algorithm.SequenceEqual("RSA"u8))
        {
            return Wrap("parsing RSA private key from PEM: ", block.Bytes, static der => GoX509KeyParser.ParsePkcs1PrivateKey(der));
        }

        if (algorithm.SequenceEqual("EC"u8))
        {
            return Wrap("parsing EC private key from PEM: ", block.Bytes, static der => GoX509KeyParser.ParseEcPrivateKey(der));
        }

        if (algorithm.SequenceEqual("DSA"u8))
        {
            return Wrap("parsing DSA private key from PEM: ", block.Bytes, static der => GoX509KeyParser.ParseDsaKeyFormat(der));
        }

        throw new GoX509Exception(SprigCryptoText.Concat("invalid private key type ", type));
    }

    private static GoX509PrivateKey Wrap(string prefix, byte[] der, Func<byte[], GoX509PrivateKey> parse)
    {
        try
        {
            return parse(der);
        }
        catch (GoX509Exception exception)
        {
            throw GoX509Exception.Wrap(prefix, exception);
        }
    }
}

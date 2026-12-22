namespace Picket.Report;

/// <summary>
/// Registers Sprig v3.3.0's crypto functions (crypto.go) and its certificate struct type.
/// </summary>
internal static class SprigCryptoFunctions
{
    static SprigCryptoFunctions()
    {
        // crypto.go: type certificate struct { Cert string; Key string }.
        CertificateType = GoType.CreateStruct(
            "sprig.certificate",
            new GoStructField("Cert", GoType.String),
            new GoStructField("Key", GoType.String));
    }

    /// <summary>Gets the type of Sprig's certificate struct.</summary>
    public static GoType CertificateType { get; }

    /// <summary>
    /// Adds the crypto functions to a function map.
    /// </summary>
    public static void Register(Dictionary<string, GoFunction> functions)
    {
        GoType str = GoType.String;
        GoType integer = GoType.Int;
        GoType anys = SprigValues.Anys;
        GoType cert = CertificateType;
        GoFuncSignature unary = SprigValues.Sig([str], str);
        SprigFunctions.Add(functions, "sha1sum", unary, static args => Str(SprigCrypto.Sha1Sum(args[0].StringBytes)));
        SprigFunctions.Add(functions, "sha256sum", unary, static args => Str(SprigCrypto.Sha256Sum(args[0].StringBytes)));
        SprigFunctions.Add(functions, "sha512sum", unary, static args => Str(SprigCrypto.Sha512Sum(args[0].StringBytes)));
        SprigFunctions.Add(functions, "adler32sum", unary, static args => Str(SprigCrypto.Adler32Sum(args[0].StringBytes)));
        SprigFunctions.Add(functions, "bcrypt", unary, static args => Str(Call(() => SprigCrypto.Bcrypt(args[0].StringBytes))));
        SprigFunctions.Add(functions, "htpasswd", SprigValues.Sig([str, str], str), static args =>
            Str(Call(() => SprigCrypto.Htpasswd(args[0].StringBytes, args[1].StringBytes))));
        SprigFunctions.Add(functions, "genPrivateKey", unary, static args => Str(Call(() => SprigCrypto.GenPrivateKey(args[0].StringBytes))));
        SprigFunctions.Add(functions, "derivePassword", SprigValues.Sig([GoType.Uint32, str, str, str, str], str), static args =>
            Str(Call(() => SprigCrypto.DerivePassword(
                (uint)args[0].Uint,
                args[1].StringBytes,
                args[2].StringBytes,
                args[3].StringBytes,
                args[4].StringBytes))));
        SprigFunctions.Add(functions, "buildCustomCert", SprigValues.Sig([str, str], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.BuildCustomCert(args[0].StringBytes, args[1].StringBytes)));
        SprigFunctions.Add(functions, "genCA", SprigValues.Sig([str, integer], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenCA(args[0].StringBytes, args[1].Int)));
        SprigFunctions.Add(functions, "genCAWithKey", SprigValues.Sig([str, integer, str], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenCAWithKey(args[0].StringBytes, args[1].Int, args[2].StringBytes)));
        SprigFunctions.Add(functions, "genSelfSignedCert", SprigValues.Sig([str, anys, anys, integer], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenSelfSignedCert(args[0].StringBytes, ToList(args[1]), ToList(args[2]), args[3].Int)));
        SprigFunctions.Add(functions, "genSelfSignedCertWithKey", SprigValues.Sig([str, anys, anys, integer, str], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenSelfSignedCertWithKey(args[0].StringBytes, ToList(args[1]), ToList(args[2]), args[3].Int, args[4].StringBytes)));
        SprigFunctions.Add(functions, "genSignedCert", SprigValues.Sig([str, anys, anys, integer, cert], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenSignedCert(args[0].StringBytes, ToList(args[1]), ToList(args[2]), args[3].Int, ToCertificate(args[4]))));
        SprigFunctions.Add(functions, "genSignedCertWithKey", SprigValues.Sig([str, anys, anys, integer, cert, str], cert, GoType.Error), static args =>
            Cert(() => SprigCrypto.GenSignedCertWithKey(
                args[0].StringBytes,
                ToList(args[1]),
                ToList(args[2]),
                args[3].Int,
                ToCertificate(args[4]),
                args[5].StringBytes)));
        SprigFunctions.Add(functions, "encryptAES", SprigValues.Sig([str, str], str, GoType.Error), static args =>
            Str(Call(() => SprigCrypto.EncryptAes(args[0].StringBytes, args[1].StringBytes))));
        SprigFunctions.Add(functions, "decryptAES", SprigValues.Sig([str, str], str, GoType.Error), static args =>
            Str(Call(() => SprigCrypto.DecryptAes(args[0].StringBytes, args[1].StringBytes))));
        SprigFunctions.Add(functions, "randBytes", SprigValues.Sig([integer], str, GoType.Error), static args =>
            Str(Call(() => SprigCrypto.RandBytes(args[0].Int))));
    }

    private static GoValue Str(byte[] value) => GoValue.FromString(value);

    private static byte[] Call(Func<byte[]> call)
    {
        try
        {
            return call();
        }
        catch (SprigCryptoException exception)
        {
            // text/template's safeCall turns both a returned error and a recovered panic into "error calling NAME: TEXT".
            throw new GoCallException(exception.GoMessage);
        }
    }

    private static GoValue Cert(Func<SprigCryptoCertificate> call)
    {
        SprigCryptoCertificate certificate;
        try
        {
            certificate = call();
        }
        catch (SprigCryptoException exception)
        {
            throw new GoCallException(exception.GoMessage);
        }

        return GoValue.FromStruct(CertificateType, GoValue.FromString(certificate.Cert), GoValue.FromString(certificate.Key));
    }

    private static SprigCryptoCertificate ToCertificate(GoValue value)
    {
        GoStruct holder = value.Struct!;
        return new SprigCryptoCertificate(holder.Fields[0].StringBytes, holder.Fields[1].StringBytes);
    }

    private static List<SprigCryptoListItem>? ToList(GoValue value)
    {
        if (value.IsNil)
        {
            return null;
        }

        int length = value.Len();
        var items = new List<SprigCryptoListItem>(length);
        for (int i = 0; i < length; i++)
        {
            GoValue element = value.Index(i).ToInterface();

            // crypto.go getNetIPs/getAlternateDNSStrs use v.(string), which only accepts the exact string type.
            items.Add(element.IsValid && ReferenceEquals(element.Type, GoType.String)
                ? SprigCryptoListItem.FromString(element.StringBytes)
                : SprigCryptoListItem.FromOther(GoFmt.Sprint(element)));
        }

        return items;
    }
}

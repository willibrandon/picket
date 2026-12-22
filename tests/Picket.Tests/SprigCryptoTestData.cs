using Picket.Report;
using System.Globalization;
using System.Numerics;
using System.Text;

namespace Picket.Tests;

/// <summary>
/// Keys, certificates, and helpers shared by the Sprig crypto tests.
/// </summary>
/// <remarks>
/// Byte strings are written one character per byte (Latin-1), so Go strings holding UTF-8 or invalid UTF-8 keep their
/// exact bytes. The keys are throwaway test material, and the expected values were captured from Sprig v3.3.0 and Go
/// 1.24.11, the versions Gitleaks 8.30.1 builds with.
/// </remarks>
internal static class SprigCryptoTestData
{
    /// <summary>A 1024-bit RSA key (PKCS #1 DER, base64).</summary>
    internal const string RsaKey = "MIICXAIBAAKBgQDVJ4c+GWB5qRFGPeAwzuga5aI0ez39dZ5uvRoFwgLlyi/zhlA66PgOBo1a+RzvQmoa0954stsWmO3mZFARrudK6axH9LN34kI05USIFREvh2HKYbYP5vHEEYA74L2uQmPUKI2hkSH0NsanwS4Sg+n4ysXmBJfcZt3v9Lp1CgYpiwIDAQABAoGAPGNJfn9kBLOwUC0hgdJskYozLRkpU9BpxUfPwofXmFByy1RnEHmGJTsX+wkOeH5hXx5dLebGCR3kcFxFDu11WxAoqpRMTo7sDwtQMPDhYsA3ZKcJGGChdZ76oKiDIMbjRqWrsNBxCmk9QzKnF3x17FUyzFrAfiYHIvX2ABkjP8kCQQD7Nzd+udGySKA68LAMnfS5jpVb8Z+TXtH7+UXz805mdUlx2ty0z7RMyi5HJgVmCTjV/ZMBYruHWCyg90iCuf9lAkEA2Ta/IGGnPvQwq5tGhz06QgqRPnBo23E3ip/aUdTLS1LT4wWSi/emwQ3wEU7u1LMrfIJCo4H/Ueq0Uxnin5nOLwJBAMvByX078l2Mkom71s8k/u3SPErK/AdoDSE22go3+gsYbm2uev0cyrzN8CM9L3vHVxYaCjZBgqEQX4Jfj6yYeBECQDajK75UcgJG4Ds6SqpX/2B/UfuXwPh56ROok/0DfsOKqRuw2iT0/XAQNnPUHAVKsESYa3S/jV6ooAVLPJMS2CcCQCKh3tT4pNaH5rqawFBko61Y9m9ng3+G7Iddx0SjOJwV6wEaG7U4nuZAFc4HR1bo6vcYVQm31OsrVlhd/iN/i6M=";

    /// <summary><see cref="RsaKey" /> without the optional CRT values.</summary>
    internal const string RsaKeyNoCrt = "MIIBlQIBAAKBgQDVJ4c+GWB5qRFGPeAwzuga5aI0ez39dZ5uvRoFwgLlyi/zhlA66PgOBo1a+RzvQmoa0954stsWmO3mZFARrudK6axH9LN34kI05USIFREvh2HKYbYP5vHEEYA74L2uQmPUKI2hkSH0NsanwS4Sg+n4ysXmBJfcZt3v9Lp1CgYpiwIDAQABAoGAPGNJfn9kBLOwUC0hgdJskYozLRkpU9BpxUfPwofXmFByy1RnEHmGJTsX+wkOeH5hXx5dLebGCR3kcFxFDu11WxAoqpRMTo7sDwtQMPDhYsA3ZKcJGGChdZ76oKiDIMbjRqWrsNBxCmk9QzKnF3x17FUyzFrAfiYHIvX2ABkjP8kCQQD7Nzd+udGySKA68LAMnfS5jpVb8Z+TXtH7+UXz805mdUlx2ty0z7RMyi5HJgVmCTjV/ZMBYruHWCyg90iCuf9lAkEA2Ta/IGGnPvQwq5tGhz06QgqRPnBo23E3ip/aUdTLS1LT4wWSi/emwQ3wEU7u1LMrfIJCo4H/Ueq0Uxnin5nOLw==";

    /// <summary><see cref="RsaKey" /> as PKCS #8.</summary>
    internal const string RsaKeyPkcs8 = "MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBANUnhz4ZYHmpEUY94DDO6BrlojR7Pf11nm69GgXCAuXKL/OGUDro+A4GjVr5HO9CahrT3niy2xaY7eZkUBGu50rprEf0s3fiQjTlRIgVES+HYcphtg/m8cQRgDvgva5CY9QojaGRIfQ2xqfBLhKD6fjKxeYEl9xm3e/0unUKBimLAgMBAAECgYA8Y0l+f2QEs7BQLSGB0myRijMtGSlT0GnFR8/Ch9eYUHLLVGcQeYYlOxf7CQ54fmFfHl0t5sYJHeRwXEUO7XVbECiqlExOjuwPC1Aw8OFiwDdkpwkYYKF1nvqgqIMgxuNGpauw0HEKaT1DMqcXfHXsVTLMWsB+Jgci9fYAGSM/yQJBAPs3N3650bJIoDrwsAyd9LmOlVvxn5Ne0fv5RfPzTmZ1SXHa3LTPtEzKLkcmBWYJONX9kwFiu4dYLKD3SIK5/2UCQQDZNr8gYac+9DCrm0aHPTpCCpE+cGjbcTeKn9pR1MtLUtPjBZKL96bBDfARTu7Usyt8gkKjgf9R6rRTGeKfmc4vAkEAy8HJfTvyXYySibvWzyT+7dI8Ssr8B2gNITbaCjf6Cxhuba56/RzKvM3wIz0ve8dXFhoKNkGCoRBfgl+PrJh4EQJANqMrvlRyAkbgOzpKqlf/YH9R+5fA+HnpE6iT/QN+w4qpG7DaJPT9cBA2c9QcBUqwRJhrdL+NXqigBUs8kxLYJwJAIqHe1Pik1ofmuprAUGSjrVj2b2eDf4bsh13HRKM4nBXrARobtTie5kAVzgdHVujq9xhVCbfU6ytWWF3+I3+Low==";

    /// <summary>A 512-bit RSA key, which Go parses but refuses to sign with.</summary>
    internal const string Rsa512Key = "MIIBOwIBAAJBAMLhds1MsTFR4vTN35Rs31ZnLCNds9On5R0GCPLgS670mk/rnvSqyY+8wf65VOCEW2g4WBBSPhqEbItpUFu3EpECAwEAAQJACeat7tpMT7GAXWhZnqSKvaIPnQW1YuCEhHKlC79COR4/fllrRSjrxDcta31vq2/lWSs1jtpMciS9QtcmDKRTPQIhAPeasKC6hef1hbmwLUx7ooIcaXNh298wjCBOVcEF6XQ/AiEAyX0chlhe4i5tV0r4WdMXWfHWA2epp8rKsyR3rA4KhS8CIBgdkdxlrksUR6z5MsBDPmWrvL2HJ3IKeWtgFcwR9lXjAiEAukhYigDD4JuJ7a3bhLh8G2VSNx2tJfuAgjWSCtmEcnMCIQDKJuLyWJEhpOgLGeOEcLIIJM7dTGnGcgVaE0ZSkYU82w==";

    /// <summary>A P-256 key (SEC 1 DER, base64).</summary>
    internal const string EcKey = "MHcCAQEEIAhwqMUcK7q9oLJs/ej7w3TzyRZbTcVFFZ+gSEQjtW69oAoGCCqGSM49AwEHoUQDQgAEVxezbjZp4WlLCJiGG7V3RwZdxNBvn4etd6AD/T5YyFQpW741Ze2ztSOvIc/dxPqQL2kkx2ypUNox8YZMSogovw==";

    /// <summary><see cref="EcKey" /> with the generator stored as its public key.</summary>
    internal const string EcKeyWrongPublic = "MHcCAQEEIAhwqMUcK7q9oLJs/ej7w3TzyRZbTcVFFZ+gSEQjtW69oAoGCCqGSM49AwEHoUQDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";

    /// <summary>A P-256 key with private scalar 1 and no public key (hex).</summary>
    internal const string EcKeyOne = "3012020101040101a00a06082a8648ce3d030107";

    /// <summary>The SEC 1 encoding Go writes for <see cref="EcKeyOne" /> (base64).</summary>
    internal const string EcKeyOneEncoded = "MHcCAQEEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABoAoGCCqGSM49AwEHoUQDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";

    /// <summary>The RFC 8032 test 1 seed.</summary>
    internal const string Ed25519Seed = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    /// <summary><see cref="Ed25519Seed" /> as a PKCS #8 key (hex).</summary>
    internal const string Ed25519Key = "302e020100300506032b6570042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    /// <summary>An X25519 PKCS #8 key (hex), which cannot sign.</summary>
    internal const string X25519Key = "302e020100300506032b656e042204209d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    /// <summary>A DSA key with tiny parameters (Sprig's DSA format, hex), which Go parses but cannot sign with.</summary>
    internal const string DsaKey = "301202010002011702010b020104020109020103";

    /// <summary>The serial number of <see cref="CaCertificate" />.</summary>
    internal const string CaSerial = "0123456789abcdef0123456789abcdef";

    /// <summary>The serial number of <see cref="LeafCertificate" />.</summary>
    internal const string LeafSerial = "00fedcba9876543210fedcba9876543210";

    /// <summary>2025-01-02T03:04:05Z.</summary>
    internal const long NotBefore = 1735787045;

    /// <summary>2080-01-02T03:04:05Z, encoded as a GeneralizedTime.</summary>
    internal const long NotAfter = 3471390245;

    /// <summary>A CA certificate Go creates with Sprig's template for <c>CN=Picket Test CA</c> and <see cref="RsaKey" /> (DER, base64).</summary>
    internal const string CaCertificate = "MIICGjCCAYOgAwIBAgIQASNFZ4mrze8BI0VniavN7zANBgkqhkiG9w0BAQsFADAZMRcwFQYDVQQDEw5QaWNrZXQgVGVzdCBDQTAgFw0yNTAxMDIwMzA0MDVaGA8yMDgwMDEwMjAzMDQwNVowGTEXMBUGA1UEAxMOUGlja2V0IFRlc3QgQ0EwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBANUnhz4ZYHmpEUY94DDO6BrlojR7Pf11nm69GgXCAuXKL/OGUDro+A4GjVr5HO9CahrT3niy2xaY7eZkUBGu50rprEf0s3fiQjTlRIgVES+HYcphtg/m8cQRgDvgva5CY9QojaGRIfQ2xqfBLhKD6fjKxeYEl9xm3e/0unUKBimLAgMBAAGjYTBfMA4GA1UdDwEB/wQEAwICpDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUoGZ/fWqgTGDDQvcwA1AnlL94z7YwDQYJKoZIhvcNAQELBQADgYEAUVYaC/aGEpQqCHGx30vDhKLZ1TLZxM0cokL7f87OSCi03o3qU7lS+4cV0cA3PZ/KXNBcfpB2ZTBw3se78EKQLK78iJoJgQnYLfjdXfI/FjGWQcvMKpDK324ISKYTfazxkBvtiqCQT17F/7rWZ+kYMXGFiQ390YFXWym5V4IE7hQ=";

    /// <summary>
    /// A certificate Go creates for <see cref="EcKey" />, signed by <see cref="CaCertificate" />, with IP and DNS names
    /// and a validity from 1949-12-31T23:59:59Z to 2049-12-31T23:59:59Z (DER, base64).
    /// </summary>
    internal const string LeafCertificate = "MIICGjCCAYOgAwIBAgIRAP7cuph2VDIQ/ty6mHZUMhAwDQYJKoZIhvcNAQELBQAwGTEXMBUGA1UEAxMOUGlja2V0IFRlc3QgQ0EwIBgPMTk0OTEyMzEyMzU5NTlaFw00OTEyMzEyMzU5NTlaMBcxFTATBgNVBAMTDGxlYWYuZXhhbXBsZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFcXs242aeFpSwiYhhu1d0cGXcTQb5+HrXegA/0+WMhUKVu+NWXts7UjryHP3cT6kC9pJMdsqVDaMfGGTEqIKL+jgagwgaUwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjAMBgNVHRMBAf8EAjAAMB8GA1UdIwQYMBaAFKBmf31qoExgw0L3MANQJ5S/eM+2MEUGA1UdEQQ+MDyCDGxlYWYuZXhhbXBsZYIOKi5sZWFmLmV4YW1wbGWHBMAAAgGHECABDbgAAAAAAAAAAAAAAAGHBMYzZAcwDQYJKoZIhvcNAQELBQADgYEAHjEccsExMrelEz2WvPWpgg9+JyC8+eVlTEXnT+b7Maq/qGtuJeG2NmQ0AQ5vpYZ3xgKJvUaU3p0WG8UookmWEPuNRQiQpNsKuON1Aqy8mni5cwztkmzDnyfYiD/4cINk1ZALT5bBHhrk58ttrKweoYYFZuPYiGEmPZCBPKMvG6A=";

    /// <summary>A self-signed certificate with an empty subject and one DNS name, signed by <see cref="RsaKey" /> (DER, base64).</summary>
    internal const string EmptySubjectCertificate = "MIIB0TCCATqgAwIBAgIBATANBgkqhkiG9w0BAQsFADAAMB4XDTI1MDEwMjAzMDQwNVoXDTI1MDEwMzAzMDQwNVowADCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEA1SeHPhlgeakRRj3gMM7oGuWiNHs9/XWebr0aBcIC5cov84ZQOuj4DgaNWvkc70JqGtPeeLLbFpjt5mRQEa7nSumsR/Szd+JCNOVEiBURL4dhymG2D+bxxBGAO+C9rkJj1CiNoZEh9DbGp8EuEoPp+MrF5gSX3Gbd7/S6dQoGKYsCAwEAAaNbMFkwDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjAMBgNVHRMBAf8EAjAAMBoGA1UdEQEB/wQQMA6CDG9ubHkuZXhhbXBsZTANBgkqhkiG9w0BAQsFAAOBgQC/9zwTtHGvGyEAoBHZtfW8Y0SQtwsiGXpmj8gc/nJKLzUVUXNUt7beU6cYrYLhMXtQFA0+IsRMrYSje0qgvhopQgKpnEExOMO32XPUZrMRw15zEw8eNLxk3gp7wXtRT6nb4LAbx2CrSLMfWtjgRTRXEzUwxUUGb5Vb+ojVWfmOJQ==";

    /// <summary>A CA certificate for <see cref="Ed25519Seed" /> with a UTF8String common name (DER, base64).</summary>
    internal const string Ed25519Certificate = "MIIBMzCB5qADAgECAgECMAUGAytlcDARMQ8wDQYDVQQDDAZow6kgKiYwIBcNMjUwMTAyMDMwNDA1WhgPMjA4MDAxMDIwMzA0MDVaMBExDzANBgNVBAMMBmjDqSAqJjAqMAUGAytlcAMhANdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Eao2EwXzAOBgNVHQ8BAf8EBAMCAqQwHQYDVR0lBBYwFAYIKwYBBQUHAwEGCCsGAQUFBwMCMA8GA1UdEwEB/wQFMAMBAf8wHQYDVR0OBBYEFFsnqlWJF5dw5HV1sWKh3tl7i/xtMAUGAytlcANBANqL2p7KQ+RHjg1WhNvraMxEI7xr0lj14Da5+dRFtD34mPkp0oG85ScrlQmXGytvERMWTqK0W96uTGlCEK/Orwo=";

    /// <summary>The to-be-signed part of a self-signed <see cref="EcKey" /> certificate (DER, base64).</summary>
    internal const string EcdsaTbs = "MIIBAaADAgECAgEDMAoGCCqGSM49BAMCMA0xCzAJBgNVBAMTAmVjMCAXDTI1MDEwMjAzMDQwNVoYDzIwODAwMTAyMDMwNDA1WjANMQswCQYDVQQDEwJlYzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFcXs242aeFpSwiYhhu1d0cGXcTQb5+HrXegA/0+WMhUKVu+NWXts7UjryHP3cT6kC9pJMdsqVDaMfGGTEqIKL+jUDBOMA4GA1UdDwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAPBgNVHREECDAGhwQKAAAB";

    /// <summary>Gets <see cref="RsaKey" /> as PEM text.</summary>
    internal static byte[] RsaKeyPem => GoPem.Encode("RSA PRIVATE KEY", Convert.FromBase64String(RsaKey));

    /// <summary>Gets <see cref="EcKey" /> as PEM text.</summary>
    internal static byte[] EcKeyPem => GoPem.Encode("EC PRIVATE KEY", Convert.FromBase64String(EcKey));

    /// <summary>Gets <see cref="CaCertificate" /> and <see cref="RsaKey" /> as Sprig's certificate value.</summary>
    internal static SprigCryptoCertificate Ca => new(GoPem.Encode("CERTIFICATE", Convert.FromBase64String(CaCertificate)), RsaKeyPem);

    /// <summary>Converts text written one character per byte to bytes.</summary>
    /// <param name="value">The text.</param>
    /// <returns>The bytes.</returns>
    internal static byte[] Bytes(string value)
    {
        return Encoding.Latin1.GetBytes(value);
    }

    /// <summary>Converts bytes to text with one character per byte.</summary>
    /// <param name="value">The bytes.</param>
    /// <returns>The text.</returns>
    internal static string Text(byte[] value)
    {
        return Encoding.Latin1.GetString(value);
    }

    /// <summary>Parses a positive hexadecimal integer.</summary>
    /// <param name="hex">The digits.</param>
    /// <returns>The value.</returns>
    internal static BigInteger HexInteger(string hex)
    {
        return BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Decodes a Go <c>[]interface{}</c> argument written as <c>s:TEXT</c> (a string) or <c>o:TEXT</c> (another value,
    /// formatted with <c>%v</c>) items separated by <c>|</c>.
    /// </summary>
    /// <param name="encoded">The encoded list, or <see langword="null" /> for Go's <c>nil</c>.</param>
    /// <returns>The list.</returns>
    internal static List<SprigCryptoListItem>? Items(string? encoded)
    {
        if (encoded is null)
        {
            return null;
        }

        var items = new List<SprigCryptoListItem>();
        foreach (string item in encoded.Split('|'))
        {
            byte[] value = Bytes(item[2..]);
            items.Add(item.StartsWith("s:", StringComparison.Ordinal) ? SprigCryptoListItem.FromString(value) : SprigCryptoListItem.FromOther(value));
        }

        return items;
    }
}

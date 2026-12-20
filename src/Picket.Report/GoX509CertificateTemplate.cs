using System.Numerics;

namespace Picket.Report;

/// <summary>
/// The <c>x509.Certificate</c> template Sprig's <c>getBaseCertTemplate</c> builds: a random serial number, a subject
/// with only a common name, the validity period, server and client authentication, valid basic constraints, and the
/// requested DNS names and IP addresses.
/// </summary>
/// <param name="SerialNumber">The serial number.</param>
/// <param name="CommonName">The subject common name.</param>
/// <param name="DnsNames">The DNS subject alternative names.</param>
/// <param name="IPAddresses">The IP subject alternative names, as Go's 16-byte <c>net.IP</c> values.</param>
/// <param name="NotBeforeUnixSeconds">The start of the validity period, truncated to seconds.</param>
/// <param name="NotAfterUnixSeconds">The end of the validity period, truncated to seconds.</param>
/// <param name="IsCA">Whether the certificate is a CA, which adds certificate signing to the key usage.</param>
internal sealed record GoX509CertificateTemplate(
    BigInteger SerialNumber,
    byte[] CommonName,
    IReadOnlyList<byte[]> DnsNames,
    IReadOnlyList<byte[]> IPAddresses,
    long NotBeforeUnixSeconds,
    long NotAfterUnixSeconds,
    bool IsCA);

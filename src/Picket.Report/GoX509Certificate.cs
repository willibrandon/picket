namespace Picket.Report;

/// <summary>
/// The fields of a certificate parsed by <c>x509.ParseCertificate</c> that <c>x509.CreateCertificate</c> reads from
/// a parent certificate.
/// </summary>
/// <param name="RawSubject">The DER subject name.</param>
/// <param name="SubjectKeyId">The subject key identifier, or empty.</param>
/// <param name="PublicKey">The public key, or <see langword="null" /> for an algorithm Go does not parse.</param>
internal sealed record GoX509Certificate(byte[] RawSubject, byte[] SubjectKeyId, GoX509PublicKey? PublicKey);

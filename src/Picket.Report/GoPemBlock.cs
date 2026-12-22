namespace Picket.Report;

/// <summary>
/// A block decoded by Go's <c>pem.Decode</c>: its type and its base64-decoded bytes.
/// </summary>
/// <param name="Type">The type from the <c>-----BEGIN TYPE-----</c> line, as bytes.</param>
/// <param name="Bytes">The decoded contents.</param>
internal sealed record GoPemBlock(byte[] Type, byte[] Bytes);

namespace Picket.Engine;

/// <summary>
/// One key and value of a <see cref="GoJsonKind.Object" /> node.
/// </summary>
/// <param name="Key">The key bytes, which need not be valid UTF-8 when encoding.</param>
/// <param name="Value">The value.</param>
internal readonly record struct GoJsonMember(byte[] Key, GoJsonNode Value);

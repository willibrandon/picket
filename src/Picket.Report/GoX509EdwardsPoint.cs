using System.Numerics;

namespace Picket.Report;

/// <summary>A point on edwards25519 in extended coordinates (<c>x = X/Z</c>, <c>y = Y/Z</c>, <c>T = XY/Z</c>).</summary>
/// <param name="X">The X coordinate.</param>
/// <param name="Y">The Y coordinate.</param>
/// <param name="Z">The Z coordinate.</param>
/// <param name="T">The T coordinate.</param>
internal readonly record struct GoX509EdwardsPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

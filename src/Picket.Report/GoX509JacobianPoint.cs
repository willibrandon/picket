using System.Numerics;

namespace Picket.Report;

/// <summary>A point in Jacobian coordinates on a <see cref="GoX509Curve" />; <c>Z = 0</c> is infinity.</summary>
/// <param name="X">The X coordinate.</param>
/// <param name="Y">The Y coordinate.</param>
/// <param name="Z">The Z coordinate.</param>
internal readonly record struct GoX509JacobianPoint(BigInteger X, BigInteger Y, BigInteger Z);

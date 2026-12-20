using System.Numerics;

namespace Picket.Report;

/// <summary>
/// A public key as Go's <c>crypto/x509</c> represents it after parsing or deriving it from a private key.
/// </summary>
internal sealed class GoX509PublicKey
{
    private GoX509PublicKey(GoX509KeyKind kind)
    {
        Kind = kind;
        Bytes = [];
    }

    /// <summary>Gets the key type.</summary>
    internal GoX509KeyKind Kind { get; }

    /// <summary>Gets the RSA modulus.</summary>
    internal BigInteger N { get; private init; }

    /// <summary>Gets the RSA public exponent.</summary>
    internal long E { get; private init; }

    /// <summary>Gets the ECDSA curve.</summary>
    internal GoX509Curve? Curve { get; private init; }

    /// <summary>Gets the ECDSA point's x coordinate.</summary>
    internal BigInteger X { get; private init; }

    /// <summary>Gets the ECDSA point's y coordinate, or the DSA public value.</summary>
    internal BigInteger Y { get; private init; }

    /// <summary>Gets the Ed25519 or X25519 key bytes.</summary>
    internal byte[] Bytes { get; private init; }

    /// <summary>Gets the Go type name that <c>%T</c> prints for the key.</summary>
    internal string GoTypeName => Kind switch
    {
        GoX509KeyKind.Rsa => "*rsa.PublicKey",
        GoX509KeyKind.Ecdsa => "*ecdsa.PublicKey",
        GoX509KeyKind.Ed25519 => "ed25519.PublicKey",
        GoX509KeyKind.Dsa => "*dsa.PublicKey",
        _ => "*ecdh.PublicKey",
    };

    /// <summary>Creates an RSA public key.</summary>
    /// <param name="n">The modulus.</param>
    /// <param name="e">The exponent.</param>
    /// <returns>The key.</returns>
    internal static GoX509PublicKey Rsa(BigInteger n, long e)
    {
        return new GoX509PublicKey(GoX509KeyKind.Rsa) { N = n, E = e };
    }

    /// <summary>Creates an ECDSA public key.</summary>
    /// <param name="curve">The curve.</param>
    /// <param name="x">The x coordinate.</param>
    /// <param name="y">The y coordinate.</param>
    /// <returns>The key.</returns>
    internal static GoX509PublicKey Ecdsa(GoX509Curve curve, BigInteger x, BigInteger y)
    {
        return new GoX509PublicKey(GoX509KeyKind.Ecdsa) { Curve = curve, X = x, Y = y };
    }

    /// <summary>Creates an Ed25519 public key.</summary>
    /// <param name="bytes">The 32 key bytes.</param>
    /// <returns>The key.</returns>
    internal static GoX509PublicKey Ed25519(byte[] bytes)
    {
        return new GoX509PublicKey(GoX509KeyKind.Ed25519) { Bytes = bytes };
    }

    /// <summary>Creates a DSA public key.</summary>
    /// <param name="y">The public value.</param>
    /// <returns>The key.</returns>
    internal static GoX509PublicKey Dsa(BigInteger y)
    {
        return new GoX509PublicKey(GoX509KeyKind.Dsa) { Y = y };
    }

    /// <summary>Creates an X25519 public key placeholder; Sprig never uses its value.</summary>
    /// <returns>The key.</returns>
    internal static GoX509PublicKey X25519()
    {
        return new GoX509PublicKey(GoX509KeyKind.X25519);
    }

    /// <summary>Returns what Go's <c>Equal</c> method of this key type returns for another key.</summary>
    /// <param name="other">The other key, or <see langword="null" />.</param>
    /// <returns>Whether the keys are equal.</returns>
    internal bool GoEquals(GoX509PublicKey? other)
    {
        if (other is null || other.Kind != Kind)
        {
            return false;
        }

        return Kind switch
        {
            GoX509KeyKind.Rsa => N == other.N && E == other.E,
            GoX509KeyKind.Ecdsa => X == other.X && Y == other.Y && ReferenceEquals(Curve, other.Curve),
            GoX509KeyKind.Ed25519 => Bytes.AsSpan().SequenceEqual(other.Bytes),
            _ => false,
        };
    }
}

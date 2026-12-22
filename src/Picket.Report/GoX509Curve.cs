using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// A NIST prime curve (<c>y^2 = x^3 - 3x + b</c>) with the affine point semantics of Go's <c>crypto/elliptic</c>,
/// where <c>(0, 0)</c> stands for the point at infinity, and ECDSA signing.
/// </summary>
/// <remarks>
/// Arithmetic uses <see cref="BigInteger" /> and is not constant time. Sprig only signs with keys that its template
/// passes in or writes out in plain text, so timing reveals nothing the output does not already contain.
/// </remarks>
internal sealed class GoX509Curve
{
    private static readonly int[] s_p224Oid = [1, 3, 132, 0, 33];
    private static readonly int[] s_p256Oid = [1, 2, 840, 10045, 3, 1, 7];
    private static readonly int[] s_p384Oid = [1, 3, 132, 0, 34];
    private static readonly int[] s_p521Oid = [1, 3, 132, 0, 35];

    private GoX509Curve(string name, int[] oid, int bitSize, string p, string n, string b, string gx, string gy)
    {
        Name = name;
        Oid = oid;
        BitSize = bitSize;
        P = Parse(p);
        N = Parse(n);
        B = Parse(b);
        Gx = Parse(gx);
        Gy = Parse(gy);
        ByteLength = (bitSize + 7) / 8;
        OrderByteLength = (int)((N.GetBitLength() + 7) / 8);
    }

    /// <summary>Gets NIST P-224.</summary>
    internal static GoX509Curve P224 { get; } = new(
        "P-224",
        s_p224Oid,
        224,
        "ffffffffffffffffffffffffffffffff000000000000000000000001",
        "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34");

    /// <summary>Gets NIST P-256.</summary>
    internal static GoX509Curve P256 { get; } = new(
        "P-256",
        s_p256Oid,
        256,
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

    /// <summary>Gets NIST P-384.</summary>
    internal static GoX509Curve P384 { get; } = new(
        "P-384",
        s_p384Oid,
        384,
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f");

    /// <summary>Gets NIST P-521.</summary>
    internal static GoX509Curve P521 { get; } = new(
        "P-521",
        s_p521Oid,
        521,
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650");

    /// <summary>Gets the curve name.</summary>
    internal string Name { get; }

    /// <summary>Gets the named-curve object identifier.</summary>
    internal int[] Oid { get; }

    /// <summary>Gets the field size in bits.</summary>
    internal int BitSize { get; }

    /// <summary>Gets the byte length of a field element.</summary>
    internal int ByteLength { get; }

    /// <summary>Gets the byte length of a scalar (<c>(N.BitLen() + 7) / 8</c>).</summary>
    internal int OrderByteLength { get; }

    /// <summary>Gets the field prime.</summary>
    internal BigInteger P { get; }

    /// <summary>Gets the group order.</summary>
    internal BigInteger N { get; }

    /// <summary>Gets the curve constant b.</summary>
    internal BigInteger B { get; }

    /// <summary>Gets the base point's x coordinate.</summary>
    internal BigInteger Gx { get; }

    /// <summary>Gets the base point's y coordinate.</summary>
    internal BigInteger Gy { get; }

    /// <summary>Returns the curve with a named-curve OID, as x509's <c>namedCurveFromOID</c> does.</summary>
    /// <param name="oid">The OID.</param>
    /// <returns>The curve, or <see langword="null" /> when it is not P-224, P-256, P-384, or P-521.</returns>
    internal static GoX509Curve? FromOid(ReadOnlySpan<int> oid)
    {
        foreach (GoX509Curve curve in new[] { P224, P256, P384, P521 })
        {
            if (oid.SequenceEqual(curve.Oid))
            {
                return curve;
            }
        }

        return null;
    }

    /// <summary>Returns whether an affine point is on the curve, as Go's <c>Curve.IsOnCurve</c> does.</summary>
    /// <param name="x">The x coordinate.</param>
    /// <param name="y">The y coordinate.</param>
    /// <returns>Whether the point is valid.</returns>
    internal bool IsOnCurve(BigInteger x, BigInteger y)
    {
        if (x.IsZero && y.IsZero)
        {
            return false;
        }

        if (x.Sign < 0 || y.Sign < 0 || x >= P || y >= P)
        {
            return false;
        }

        BigInteger right = Mod((x * x * x) - (3 * x) + B);
        return Mod(y * y) == right;
    }

    /// <summary>Decodes an uncompressed point, as Go's <c>elliptic.Unmarshal</c> does.</summary>
    /// <param name="data">The encoding.</param>
    /// <param name="x">The x coordinate.</param>
    /// <param name="y">The y coordinate.</param>
    /// <returns>Whether the encoding is a valid point.</returns>
    internal bool TryUnmarshal(ReadOnlySpan<byte> data, out BigInteger x, out BigInteger y)
    {
        x = default;
        y = default;
        if (data.Length != 1 + (2 * ByteLength) || data[0] != 0x04)
        {
            return false;
        }

        x = new BigInteger(data.Slice(1, ByteLength), isUnsigned: true, isBigEndian: true);
        y = new BigInteger(data.Slice(1 + ByteLength, ByteLength), isUnsigned: true, isBigEndian: true);
        return IsOnCurve(x, y);
    }

    /// <summary>Encodes an affine point in uncompressed form, as Go's <c>elliptic.Marshal</c> does.</summary>
    /// <param name="x">The x coordinate.</param>
    /// <param name="y">The y coordinate.</param>
    /// <returns>The encoding.</returns>
    internal byte[] Marshal(BigInteger x, BigInteger y)
    {
        var result = new byte[1 + (2 * ByteLength)];
        result[0] = 0x04;
        WriteFixed(x, result.AsSpan(1, ByteLength));
        WriteFixed(y, result.AsSpan(1 + ByteLength, ByteLength));
        return result;
    }

    /// <summary>Multiplies the base point, returning <c>(0, 0)</c> for the point at infinity.</summary>
    /// <param name="scalar">The scalar.</param>
    /// <returns>The affine result.</returns>
    internal (BigInteger X, BigInteger Y) ScalarBaseMult(BigInteger scalar)
    {
        return ToAffine(Multiply(new GoX509JacobianPoint(Gx, Gy, BigInteger.One), scalar));
    }

    /// <summary>Signs a digest with ECDSA and encodes the signature as Go's <c>ecdsa.SignASN1</c> does.</summary>
    /// <param name="d">The private scalar, in [1, N).</param>
    /// <param name="hash">The message digest.</param>
    /// <returns>The DER <c>SEQUENCE { r, s }</c>.</returns>
    internal byte[] SignAsn1(BigInteger d, ReadOnlySpan<byte> hash)
    {
        BigInteger e = HashToInteger(hash);
        while (true)
        {
            BigInteger k = RandomScalar();
            (BigInteger x1, _) = ScalarBaseMult(k);
            BigInteger r = x1 % N;
            if (r.IsZero)
            {
                continue;
            }

            BigInteger s = BigInteger.ModPow(k, N - 2, N) * (e + (r * d)) % N;
            if (s.IsZero)
            {
                continue;
            }

            return GoX509Der.Sequence(GoX509Der.Integer(r), GoX509Der.Integer(s));
        }
    }

    /// <summary>Generates a private scalar uniformly in [1, N).</summary>
    /// <returns>The scalar.</returns>
    internal BigInteger RandomScalar()
    {
        long bits = N.GetBitLength();
        var buffer = new byte[OrderByteLength];
        while (true)
        {
            RandomNumberGenerator.Fill(buffer);
            int excess = (int)((buffer.Length * 8) - bits);
            buffer[0] &= (byte)(0xff >> excess);
            var k = new BigInteger(buffer, isUnsigned: true, isBigEndian: true);
            if (!k.IsZero && k < N)
            {
                return k;
            }
        }
    }

    /// <summary>Writes a non-negative integer big-endian into a fixed-size buffer.</summary>
    /// <param name="value">The value, which must fit.</param>
    /// <param name="destination">The buffer.</param>
    internal static void WriteFixed(BigInteger value, Span<byte> destination)
    {
        destination.Clear();
        byte[] bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (value.IsZero)
        {
            return;
        }

        bytes.CopyTo(destination[(destination.Length - bytes.Length)..]);
    }

    private BigInteger HashToInteger(ReadOnlySpan<byte> hash)
    {
        long orderBits = N.GetBitLength();
        if (hash.Length > OrderByteLength)
        {
            hash = hash[..OrderByteLength];
        }

        var e = new BigInteger(hash, isUnsigned: true, isBigEndian: true);
        long excess = (hash.Length * 8L) - orderBits;
        if (excess > 0)
        {
            e >>= (int)excess;
        }

        return e % N;
    }

    private BigInteger Mod(BigInteger value)
    {
        BigInteger result = value % P;
        return result.Sign < 0 ? result + P : result;
    }

    private GoX509JacobianPoint Multiply(GoX509JacobianPoint point, BigInteger scalar)
    {
        var result = new GoX509JacobianPoint(BigInteger.One, BigInteger.One, BigInteger.Zero);
        for (long bit = scalar.GetBitLength() - 1; bit >= 0; bit--)
        {
            result = Double(result);
            if (!(scalar >> (int)bit).IsEven)
            {
                result = Add(result, point);
            }
        }

        return result;
    }

    private GoX509JacobianPoint Double(GoX509JacobianPoint point)
    {
        if (point.Z.IsZero || point.Y.IsZero)
        {
            return new GoX509JacobianPoint(BigInteger.One, BigInteger.One, BigInteger.Zero);
        }

        BigInteger delta = Mod(point.Z * point.Z);
        BigInteger gamma = Mod(point.Y * point.Y);
        BigInteger beta = Mod(point.X * gamma);
        BigInteger alpha = Mod(3 * (point.X - delta) * (point.X + delta));
        BigInteger x3 = Mod((alpha * alpha) - (8 * beta));
        BigInteger z3 = Mod(((point.Y + point.Z) * (point.Y + point.Z)) - gamma - delta);
        BigInteger y3 = Mod((alpha * ((4 * beta) - x3)) - (8 * gamma * gamma));
        return new GoX509JacobianPoint(x3, y3, z3);
    }

    private GoX509JacobianPoint Add(GoX509JacobianPoint p, GoX509JacobianPoint q)
    {
        if (p.Z.IsZero)
        {
            return q;
        }

        if (q.Z.IsZero)
        {
            return p;
        }

        BigInteger z1z1 = Mod(p.Z * p.Z);
        BigInteger z2z2 = Mod(q.Z * q.Z);
        BigInteger u1 = Mod(p.X * z2z2);
        BigInteger u2 = Mod(q.X * z1z1);
        BigInteger s1 = Mod(p.Y * q.Z * z2z2);
        BigInteger s2 = Mod(q.Y * p.Z * z1z1);
        if (u1 == u2)
        {
            return s1 == s2 ? Double(p) : new GoX509JacobianPoint(BigInteger.One, BigInteger.One, BigInteger.Zero);
        }

        BigInteger h = Mod(u2 - u1);
        BigInteger r = Mod(s2 - s1);
        BigInteger h2 = Mod(h * h);
        BigInteger h3 = Mod(h * h2);
        BigInteger u1h2 = Mod(u1 * h2);
        BigInteger x3 = Mod((r * r) - h3 - (2 * u1h2));
        BigInteger y3 = Mod((r * (u1h2 - x3)) - (s1 * h3));
        BigInteger z3 = Mod(h * p.Z * q.Z);
        return new GoX509JacobianPoint(x3, y3, z3);
    }

    private (BigInteger X, BigInteger Y) ToAffine(GoX509JacobianPoint point)
    {
        if (point.Z.IsZero)
        {
            return (BigInteger.Zero, BigInteger.Zero);
        }

        BigInteger zInverse = BigInteger.ModPow(point.Z, P - 2, P);
        BigInteger zInverse2 = Mod(zInverse * zInverse);
        return (Mod(point.X * zInverse2), Mod(point.Y * zInverse2 * zInverse));
    }

    private static BigInteger Parse(string hex)
    {
        return BigInteger.Parse("0" + hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }
}

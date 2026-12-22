using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Picket.Report;

/// <summary>
/// The scrypt key derivation function (RFC 7914) as <c>golang.org/x/crypto/scrypt.Key</c> computes it.
/// </summary>
internal static class SprigCryptoScrypt
{
    /// <summary>Derives a key.</summary>
    /// <param name="password">The password.</param>
    /// <param name="salt">The salt.</param>
    /// <param name="n">The CPU/memory cost, a power of two greater than one.</param>
    /// <param name="r">The block size.</param>
    /// <param name="p">The parallelization.</param>
    /// <param name="keyLength">The derived key length.</param>
    /// <returns>The derived key.</returns>
    internal static byte[] DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int n, int r, int p, int keyLength)
    {
        int blockLength = 128 * r;
        byte[] b = Pbkdf2Sha256OneIteration(password, salt, p * blockLength);
        var v = new uint[32 * n * r];
        var xy = new uint[64 * r];
        for (int i = 0; i < p; i++)
        {
            Smix(b.AsSpan(i * blockLength, blockLength), r, n, v, xy);
        }

        return Pbkdf2Sha256OneIteration(password, b, keyLength);
    }

    private static byte[] Pbkdf2Sha256OneIteration(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int length)
    {
        var result = new byte[length];
        var input = new byte[salt.Length + 4];
        salt.CopyTo(input);
        Span<byte> block = stackalloc byte[32];
        for (int offset = 0, index = 1; offset < length; offset += 32, index++)
        {
            BinaryPrimitives.WriteInt32BigEndian(input.AsSpan(salt.Length), index);
            HMACSHA256.HashData(password, input, block);
            block[..Math.Min(32, length - offset)].CopyTo(result.AsSpan(offset));
        }

        return result;
    }

    private static void Smix(Span<byte> b, int r, int n, uint[] v, uint[] xy)
    {
        int length = 32 * r;
        Span<uint> x = xy.AsSpan(0, length);
        Span<uint> y = xy.AsSpan(length, length);
        Span<uint> tmp = stackalloc uint[16];
        for (int i = 0; i < length; i++)
        {
            x[i] = BinaryPrimitives.ReadUInt32LittleEndian(b[(i * 4)..]);
        }

        for (int i = 0; i < n; i += 2)
        {
            x.CopyTo(v.AsSpan(i * length, length));
            BlockMix(tmp, x, y, r);
            y.CopyTo(v.AsSpan((i + 1) * length, length));
            BlockMix(tmp, y, x, r);
        }

        for (int i = 0; i < n; i += 2)
        {
            int j = (int)(Integer(x, r) & (ulong)(n - 1));
            Xor(x, v.AsSpan(j * length, length));
            BlockMix(tmp, x, y, r);
            j = (int)(Integer(y, r) & (ulong)(n - 1));
            Xor(y, v.AsSpan(j * length, length));
            BlockMix(tmp, y, x, r);
        }

        for (int i = 0; i < length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(b[(i * 4)..], x[i]);
        }
    }

    private static ulong Integer(ReadOnlySpan<uint> b, int r)
    {
        int j = ((2 * r) - 1) * 16;
        return b[j] | ((ulong)b[j + 1] << 32);
    }

    private static void Xor(Span<uint> destination, ReadOnlySpan<uint> source)
    {
        for (int i = 0; i < destination.Length; i++)
        {
            destination[i] ^= source[i];
        }
    }

    private static void BlockMix(Span<uint> tmp, ReadOnlySpan<uint> input, Span<uint> output, int r)
    {
        input.Slice(((2 * r) - 1) * 16, 16).CopyTo(tmp);
        for (int i = 0; i < 2 * r; i += 2)
        {
            SalsaXor(tmp, input.Slice(i * 16, 16), output.Slice(i * 8, 16));
            SalsaXor(tmp, input.Slice((i * 16) + 16, 16), output.Slice((i * 8) + (r * 16), 16));
        }
    }

    private static void SalsaXor(Span<uint> tmp, ReadOnlySpan<uint> input, Span<uint> output)
    {
        Span<uint> w = stackalloc uint[16];
        for (int i = 0; i < 16; i++)
        {
            w[i] = tmp[i] ^ input[i];
        }

        uint x0 = w[0], x1 = w[1], x2 = w[2], x3 = w[3], x4 = w[4], x5 = w[5], x6 = w[6], x7 = w[7];
        uint x8 = w[8], x9 = w[9], x10 = w[10], x11 = w[11], x12 = w[12], x13 = w[13], x14 = w[14], x15 = w[15];
        for (int i = 0; i < 8; i += 2)
        {
            x4 ^= BitOperations.RotateLeft(x0 + x12, 7);
            x8 ^= BitOperations.RotateLeft(x4 + x0, 9);
            x12 ^= BitOperations.RotateLeft(x8 + x4, 13);
            x0 ^= BitOperations.RotateLeft(x12 + x8, 18);

            x9 ^= BitOperations.RotateLeft(x5 + x1, 7);
            x13 ^= BitOperations.RotateLeft(x9 + x5, 9);
            x1 ^= BitOperations.RotateLeft(x13 + x9, 13);
            x5 ^= BitOperations.RotateLeft(x1 + x13, 18);

            x14 ^= BitOperations.RotateLeft(x10 + x6, 7);
            x2 ^= BitOperations.RotateLeft(x14 + x10, 9);
            x6 ^= BitOperations.RotateLeft(x2 + x14, 13);
            x10 ^= BitOperations.RotateLeft(x6 + x2, 18);

            x3 ^= BitOperations.RotateLeft(x15 + x11, 7);
            x7 ^= BitOperations.RotateLeft(x3 + x15, 9);
            x11 ^= BitOperations.RotateLeft(x7 + x3, 13);
            x15 ^= BitOperations.RotateLeft(x11 + x7, 18);

            x1 ^= BitOperations.RotateLeft(x0 + x3, 7);
            x2 ^= BitOperations.RotateLeft(x1 + x0, 9);
            x3 ^= BitOperations.RotateLeft(x2 + x1, 13);
            x0 ^= BitOperations.RotateLeft(x3 + x2, 18);

            x6 ^= BitOperations.RotateLeft(x5 + x4, 7);
            x7 ^= BitOperations.RotateLeft(x6 + x5, 9);
            x4 ^= BitOperations.RotateLeft(x7 + x6, 13);
            x5 ^= BitOperations.RotateLeft(x4 + x7, 18);

            x11 ^= BitOperations.RotateLeft(x10 + x9, 7);
            x8 ^= BitOperations.RotateLeft(x11 + x10, 9);
            x9 ^= BitOperations.RotateLeft(x8 + x11, 13);
            x10 ^= BitOperations.RotateLeft(x9 + x8, 18);

            x12 ^= BitOperations.RotateLeft(x15 + x14, 7);
            x13 ^= BitOperations.RotateLeft(x12 + x15, 9);
            x14 ^= BitOperations.RotateLeft(x13 + x12, 13);
            x15 ^= BitOperations.RotateLeft(x14 + x13, 18);
        }

        tmp[0] = output[0] = x0 + w[0];
        tmp[1] = output[1] = x1 + w[1];
        tmp[2] = output[2] = x2 + w[2];
        tmp[3] = output[3] = x3 + w[3];
        tmp[4] = output[4] = x4 + w[4];
        tmp[5] = output[5] = x5 + w[5];
        tmp[6] = output[6] = x6 + w[6];
        tmp[7] = output[7] = x7 + w[7];
        tmp[8] = output[8] = x8 + w[8];
        tmp[9] = output[9] = x9 + w[9];
        tmp[10] = output[10] = x10 + w[10];
        tmp[11] = output[11] = x11 + w[11];
        tmp[12] = output[12] = x12 + w[12];
        tmp[13] = output[13] = x13 + w[13];
        tmp[14] = output[14] = x14 + w[14];
        tmp[15] = output[15] = x15 + w[15];
    }
}

namespace Picket.Report;

/// <summary>
/// The Blowfish cipher state with the salted key schedule bcrypt uses, matching
/// <c>golang.org/x/crypto/blowfish</c>.
/// </summary>
internal sealed class SprigCryptoBlowfish
{
    private const int S0 = SprigCryptoBlowfishTables.PLength;
    private const int S1 = S0 + 256;
    private const int S2 = S1 + 256;
    private const int S3 = S2 + 256;
    private const int StateLength = S3 + 256;

    private readonly uint[] _state = new uint[StateLength];

    /// <summary>Creates the cipher with Go's <c>NewSaltedCipher</c> for a non-empty key and a non-empty salt.</summary>
    /// <param name="key">The key.</param>
    /// <param name="salt">The salt.</param>
    internal SprigCryptoBlowfish(ReadOnlySpan<byte> key, ReadOnlySpan<byte> salt)
    {
        SprigCryptoBlowfishTables.Initial.CopyTo(_state);
        int j = 0;
        for (int i = 0; i < SprigCryptoBlowfishTables.PLength; i++)
        {
            _state[i] ^= NextWord(key, ref j);
        }

        j = 0;
        uint l = 0;
        uint r = 0;
        for (int i = 0; i < StateLength; i += 2)
        {
            l ^= NextWord(salt, ref j);
            r ^= NextWord(salt, ref j);
            EncryptBlock(ref l, ref r);
            _state[i] = l;
            _state[i + 1] = r;
        }
    }

    /// <summary>Mixes a key into the state, as Go's <c>blowfish.ExpandKey</c> does.</summary>
    /// <param name="key">The non-empty key.</param>
    internal void ExpandKey(ReadOnlySpan<byte> key)
    {
        int j = 0;
        for (int i = 0; i < SprigCryptoBlowfishTables.PLength; i++)
        {
            _state[i] ^= NextWord(key, ref j);
        }

        uint l = 0;
        uint r = 0;
        for (int i = 0; i < StateLength; i += 2)
        {
            EncryptBlock(ref l, ref r);
            _state[i] = l;
            _state[i + 1] = r;
        }
    }

    /// <summary>Encrypts one 8-byte block in place.</summary>
    /// <param name="block">The block.</param>
    internal void Encrypt(Span<byte> block)
    {
        uint l = (uint)block[0] << 24 | (uint)block[1] << 16 | (uint)block[2] << 8 | block[3];
        uint r = (uint)block[4] << 24 | (uint)block[5] << 16 | (uint)block[6] << 8 | block[7];
        EncryptBlock(ref l, ref r);
        block[0] = (byte)(l >> 24);
        block[1] = (byte)(l >> 16);
        block[2] = (byte)(l >> 8);
        block[3] = (byte)l;
        block[4] = (byte)(r >> 24);
        block[5] = (byte)(r >> 16);
        block[6] = (byte)(r >> 8);
        block[7] = (byte)r;
    }

    private static uint NextWord(ReadOnlySpan<byte> data, ref int position)
    {
        uint word = 0;
        for (int i = 0; i < 4; i++)
        {
            word = (word << 8) | data[position];
            position++;
            if (position >= data.Length)
            {
                position = 0;
            }
        }

        return word;
    }

    private void EncryptBlock(ref uint left, ref uint right)
    {
        uint[] s = _state;
        uint xl = left ^ s[0];
        uint xr = right;
        for (int i = 1; i < 17; i += 2)
        {
            xr ^= Round(s, xl) ^ s[i];
            xl ^= Round(s, xr) ^ s[i + 1];
        }

        xr ^= s[17];
        left = xr;
        right = xl;
    }

    private static uint Round(uint[] s, uint x)
    {
        return ((s[S0 + (byte)(x >> 24)] + s[S1 + (byte)(x >> 16)]) ^ s[S2 + (byte)(x >> 8)]) + s[S3 + (byte)x];
    }
}

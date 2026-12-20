using System.Buffers.Binary;

namespace Picket.Report;

/// <summary>
/// Reads big-endian TZif fields the way Go's <c>dataIO</c> does: a short read empties the reader and marks it failed.
/// </summary>
/// <param name="data">The bytes to read.</param>
internal ref struct GoTimeZoneDataReader(ReadOnlySpan<byte> data)
{
    private ReadOnlySpan<byte> _data = data;

    /// <summary>Gets whether a read ran out of data.</summary>
    internal bool Failed { get; private set; }

    /// <summary>Reads <paramref name="count" /> bytes.</summary>
    /// <param name="count">The byte count.</param>
    /// <returns>The bytes, or an empty span after a short read.</returns>
    internal ReadOnlySpan<byte> Read(long count)
    {
        if (count < 0 || _data.Length < count)
        {
            _data = default;
            Failed = true;
            return default;
        }

        ReadOnlySpan<byte> result = _data[..(int)count];
        _data = _data[(int)count..];
        return result;
    }

    /// <summary>Reads a big-endian 32-bit value.</summary>
    /// <param name="value">The value.</param>
    /// <returns><see langword="false" /> after a short read.</returns>
    internal bool TryBig4(out uint value)
    {
        ReadOnlySpan<byte> bytes = Read(4);
        if (bytes.Length < 4)
        {
            Failed = true;
            value = 0;
            return false;
        }

        value = BinaryPrimitives.ReadUInt32BigEndian(bytes);
        return true;
    }

    /// <summary>Reads a big-endian 64-bit value.</summary>
    /// <param name="value">The value.</param>
    /// <returns><see langword="false" /> after a short read.</returns>
    internal bool TryBig8(out ulong value)
    {
        bool high = TryBig4(out uint first);
        bool low = TryBig4(out uint second);
        if (!high || !low)
        {
            Failed = true;
            value = 0;
            return false;
        }

        value = ((ulong)first << 32) | second;
        return true;
    }

    /// <summary>Reads one byte.</summary>
    /// <param name="value">The byte.</param>
    /// <returns><see langword="false" /> after a short read.</returns>
    internal bool TryByte(out byte value)
    {
        ReadOnlySpan<byte> bytes = Read(1);
        if (bytes.Length < 1)
        {
            Failed = true;
            value = 0;
            return false;
        }

        value = bytes[0];
        return true;
    }

    /// <summary>Returns the unread bytes and empties the reader.</summary>
    /// <returns>The bytes.</returns>
    internal ReadOnlySpan<byte> Rest()
    {
        ReadOnlySpan<byte> rest = _data;
        _data = default;
        return rest;
    }
}

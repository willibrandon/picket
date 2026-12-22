using System.Text;

namespace Picket.Engine;

/// <summary>
/// A growable byte buffer for building Go strings, which are byte sequences that need not be valid UTF-8.
/// </summary>
internal sealed class GoByteBuilder
{
    private byte[] _buffer;
    private int _length;

    /// <summary>
    /// Creates an empty buffer.
    /// </summary>
    /// <param name="capacity">The initial capacity.</param>
    internal GoByteBuilder(int capacity = 64)
    {
        _buffer = new byte[Math.Max(capacity, 16)];
    }

    /// <summary>Gets the number of bytes written.</summary>
    internal int Length => _length;

    /// <summary>Gets a byte by index.</summary>
    /// <param name="index">The index.</param>
    internal byte this[int index] => _buffer.AsSpan(0, _length)[index];

    /// <summary>Appends one byte.</summary>
    /// <param name="value">The byte.</param>
    internal void Append(byte value)
    {
        EnsureCapacity(1);
        _buffer[_length++] = value;
    }

    /// <summary>Appends a byte span.</summary>
    /// <param name="value">The bytes.</param>
    internal void Append(ReadOnlySpan<byte> value)
    {
        EnsureCapacity(value.Length);
        value.CopyTo(_buffer.AsSpan(_length));
        _length += value.Length;
    }

    /// <summary>Appends a byte repeated <paramref name="count" /> times.</summary>
    /// <param name="value">The byte.</param>
    /// <param name="count">The repeat count.</param>
    internal void Append(byte value, int count)
    {
        if (count <= 0)
        {
            return;
        }

        EnsureCapacity(count);
        _buffer.AsSpan(_length, count).Fill(value);
        _length += count;
    }

    /// <summary>Appends ASCII text.</summary>
    /// <param name="value">Text that contains only ASCII characters.</param>
    internal void AppendAscii(string value)
    {
        EnsureCapacity(value.Length);
        foreach (char character in value)
        {
            _buffer[_length++] = (byte)character;
        }
    }

    /// <summary>Appends text encoded as UTF-8, keeping escaped bytes as written (see <see cref="GitleaksText" />).</summary>
    /// <param name="value">The text.</param>
    internal void AppendText(string value)
    {
        if (Ascii.IsValid(value))
        {
            AppendAscii(value);
            return;
        }

        Append(GitleaksText.GetBytes(value));
    }

    /// <summary>Appends a rune encoded as UTF-8; an invalid rune is written as U+FFFD.</summary>
    /// <param name="rune">The rune.</param>
    internal void AppendRune(int rune)
    {
        EnsureCapacity(GoUtf8.UtfMax);
        _length += GoUtf8.EncodeRune(_buffer.AsSpan(_length), rune);
    }

    /// <summary>Shortens the buffer.</summary>
    /// <param name="length">The new length, no greater than <see cref="Length" />.</param>
    internal void Truncate(int length)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, _length);
        _length = length;
    }

    /// <summary>Removes all bytes.</summary>
    internal void Clear()
    {
        _length = 0;
    }

    /// <summary>Returns the written bytes without copying.</summary>
    /// <returns>A span over the written bytes.</returns>
    internal ReadOnlySpan<byte> AsSpan()
    {
        return _buffer.AsSpan(0, _length);
    }

    /// <summary>Copies the written bytes.</summary>
    /// <returns>A new array.</returns>
    internal byte[] ToArray()
    {
        return _buffer.AsSpan(0, _length).ToArray();
    }

    /// <summary>Returns the bytes as text, keeping invalid UTF-8 bytes as escaped characters.</summary>
    /// <returns>The text.</returns>
    public override string ToString()
    {
        return GitleaksText.Decode(AsSpan());
    }

    private void EnsureCapacity(int additional)
    {
        int required = _length + additional;
        if (required <= _buffer.Length)
        {
            return;
        }

        int capacity = Math.Max(required, _buffer.Length * 2);
        Array.Resize(ref _buffer, capacity);
    }
}

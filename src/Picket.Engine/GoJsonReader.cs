namespace Picket.Engine;

/// <summary>
/// A cursor over a JSON document that <see cref="GoJsonScanner" /> has already accepted, for the second pass Go's
/// decoder makes to build values. It does no syntax checking of its own.
/// </summary>
internal ref struct GoJsonReader
{
    private readonly ReadOnlySpan<byte> _data;

    /// <summary>
    /// Creates a reader at the start of a valid document.
    /// </summary>
    /// <param name="data">The document.</param>
    internal GoJsonReader(ReadOnlySpan<byte> data)
    {
        _data = data;
        Position = 0;
    }

    /// <summary>Gets the index of the next byte.</summary>
    internal int Position { get; private set; }

    /// <summary>Gets the next byte.</summary>
    internal readonly byte Current => _data[Position];

    /// <summary>Moves past the next byte.</summary>
    internal void Advance()
    {
        Position++;
    }

    /// <summary>Moves past white space.</summary>
    internal void SkipSpace()
    {
        while (Position < _data.Length && GoJsonScanner.IsSpace(_data[Position]))
        {
            Position++;
        }
    }

    /// <summary>
    /// Reads the string, number, or literal name that starts at the next byte.
    /// </summary>
    /// <returns>The literal's bytes, including the quotes of a string.</returns>
    internal ReadOnlySpan<byte> ReadLiteral()
    {
        int start = Position;
        int index = start + 1;
        switch (_data[start])
        {
            case (byte)'"':
                while (_data[index] != '"')
                {
                    index += _data[index] == '\\' ? 2 : 1;
                }

                index++;
                break;
            case (byte)'t' or (byte)'n':
                index = start + 4;
                break;
            case (byte)'f':
                index = start + 5;
                break;
            default:
                while (index < _data.Length && _data[index] is (>= (byte)'0' and <= (byte)'9') or (byte)'.' or (byte)'e' or (byte)'E' or (byte)'+' or (byte)'-')
                {
                    index++;
                }

                break;
        }

        Position = index;
        return _data[start..index];
    }

    /// <summary>
    /// Reads an object key and the colon after it, leaving the reader at the start of the member value.
    /// </summary>
    /// <returns>The unquoted key.</returns>
    internal byte[] ReadKey()
    {
        SkipSpace();
        byte[] key = GoJsonDecoder.Unquote(ReadLiteral());
        SkipSpace();
        Advance();
        SkipSpace();
        return key;
    }

    /// <summary>
    /// Moves past the value that starts at the next byte, without recursion.
    /// </summary>
    internal void SkipValue()
    {
        int depth = 0;
        while (true)
        {
            SkipSpace();
            switch (_data[Position])
            {
                case (byte)'[' or (byte)'{':
                    depth++;
                    Position++;
                    continue;
                case (byte)']' or (byte)'}':
                    depth--;
                    Position++;
                    break;
                case (byte)',' or (byte)':':
                    Position++;
                    continue;
                default:
                    ReadLiteral();
                    break;
            }

            if (depth == 0)
            {
                return;
            }
        }
    }
}

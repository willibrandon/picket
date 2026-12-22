using Fragment = (int Start, System.Collections.Generic.List<int> Patches, bool Nullable);

namespace Picket.Engine;

/// <summary>
/// Models the program Go compiles for one loop body, to decide whether the loop's later iterations can be written as
/// a copy of the body.
/// </summary>
/// <remarks>
/// <para>
/// Go's matcher follows the program's choices in order and drops a thread that reaches an instruction already reached
/// at the same input position. So once an iteration has consumed input, the empty instructions it passes on its way
/// out of the body (its tail) block the next iteration from passing them at the same position, and the next iteration
/// can only start along a path (its head) that avoids them. A copy of the body has its own instructions, so in the
/// copy those heads are not blocked.
/// </para>
/// <para>
/// Such an unblocked head adds a path Go does not have, and it changes the result only when it ranks ahead of the paths
/// Go takes instead. The tail and the head part at the first choice where they differ, and up to that choice the head
/// followed the tail. When the head's branch there comes first, the same iteration could already take it without
/// wrapping around the loop, through the same instructions and with the same input left, so the added path always
/// ranks behind a path Go has that matches whenever it does. Only a choice whose first branch can finish the body
/// without consuming and whose second branch can consume, reachable both from the body's start and after the body
/// has consumed input, lets the added path rank first, as in <c>(?:a*?|b)*</c> and <c>(?:c?d??)*</c>.
/// </para>
/// <para>
/// The argument needs the body's empty instructions to have no cycle, which holds when no loop inside the body can
/// repeat without consuming input.
/// </para>
/// </remarks>
internal sealed class GoRegexpLoopBody
{
    private const int FailInstruction = 0;
    private const int MaxInstructions = 4096;
    private const byte Fail = 0;
    private const byte Consume = 1;
    private const byte Empty = 2;
    private const byte Alt = 3;
    private const byte End = 4;

    private readonly List<byte> _kinds = [Fail];
    private readonly List<int> _out = [-1];
    private readonly List<int> _arg = [-1];
    private bool _tooLarge;

    private GoRegexpLoopBody()
    {
    }

    /// <summary>
    /// Reports whether a greedy loop over the body matches as Go's does when its later iterations are a copy of the
    /// body's consuming paths.
    /// </summary>
    /// <param name="body">The simplified loop body.</param>
    /// <returns><see langword="true" /> when the copy adds no path that can rank ahead of Go's.</returns>
    internal static bool CanCopy(GoRegexpNode body)
    {
        var program = new GoRegexpLoopBody();
        Fragment fragment = program.Compile(body);
        if (program._tooLarge)
        {
            return false;
        }

        int end = program.Add(End, -1, -1);
        program.Patch(fragment.Patches, end);
        return program.HasNoEmptyCycle() && !program.HasRankedConflict(fragment.Start, end);
    }

    // Go's compiler: Out is the preferred branch of an Alt, and a patch list holds the slots to point at what follows.
    private Fragment Compile(GoRegexpNode re)
    {
        if (_kinds.Count > MaxInstructions)
        {
            _tooLarge = true;
            return NoMatch();
        }

        bool nonGreedy = (re.Flags & GoRegexpFlags.NonGreedy) != 0;
        switch (re.Op)
        {
            case GoRegexpOp.NoMatch:
                return NoMatch();

            case GoRegexpOp.Literal:
                if (re.Rune.Count == 0)
                {
                    return Instruction(Empty);
                }

                Fragment literal = Instruction(Consume);
                for (int i = 1; i < re.Rune.Count; i++)
                {
                    literal = Concat(literal, Instruction(Consume));
                }

                return literal;

            case GoRegexpOp.CharClass:
            case GoRegexpOp.AnyChar:
            case GoRegexpOp.AnyCharNotNL:
                return Instruction(Consume);

            case GoRegexpOp.Capture:
                Fragment open = Instruction(Empty);
                Fragment sub = Compile(re.Sub[0]);
                return Concat(Concat(open, sub), Instruction(Empty));

            case GoRegexpOp.Star:
                return Star(Compile(re.Sub[0]), nonGreedy);

            case GoRegexpOp.Plus:
                return Plus(Compile(re.Sub[0]), nonGreedy);

            case GoRegexpOp.Quest:
                return Quest(Compile(re.Sub[0]), nonGreedy);

            case GoRegexpOp.Repeat:
                return Repeat(re, nonGreedy);

            case GoRegexpOp.Concat:
                if (re.Sub.Count == 0)
                {
                    return Instruction(Empty);
                }

                Fragment concat = Compile(re.Sub[0]);
                for (int i = 1; i < re.Sub.Count; i++)
                {
                    concat = Concat(concat, Compile(re.Sub[i]));
                }

                return concat;

            case GoRegexpOp.Alternate:
                Fragment alternate = NoMatch();
                foreach (GoRegexpNode branch in re.Sub)
                {
                    alternate = Alternate(alternate, Compile(branch));
                }

                return alternate;

            default:
                // Empty matches and assertions; an assertion is assumed to pass, which can only add paths.
                return Instruction(Empty);
        }
    }

    // Go's Simplify writes x{n,m} as n copies followed by nested optional copies and x{n,} as n-1 copies and x+.
    private Fragment Repeat(GoRegexpNode re, bool nonGreedy)
    {
        GoRegexpNode body = re.Sub[0];
        if (re.Max == 0)
        {
            return Instruction(Empty);
        }

        if (re.Max < 0)
        {
            Fragment prefix = Instruction(Empty);
            for (int i = 0; i < re.Min - 1; i++)
            {
                prefix = Concat(prefix, Compile(body));
            }

            Fragment loop = re.Min == 0 ? Star(Compile(body), nonGreedy) : Plus(Compile(body), nonGreedy);
            return Concat(prefix, loop);
        }

        Fragment result = Instruction(Empty);
        for (int i = 0; i < re.Min; i++)
        {
            result = Concat(result, Compile(body));
        }

        if (re.Max > re.Min)
        {
            // Built inside out, as Go nests (x(x)?)?.
            Fragment suffix = Quest(Compile(body), nonGreedy);
            for (int i = re.Min + 1; i < re.Max; i++)
            {
                suffix = Quest(Concat(Compile(body), suffix), nonGreedy);
            }

            result = Concat(result, suffix);
        }

        return result;
    }

    private Fragment Instruction(byte kind)
    {
        int index = Add(kind, -1, -1);
        return (index, [index << 1], kind != Consume);
    }

    private Fragment Concat(Fragment first, Fragment second)
    {
        if (first.Start == FailInstruction || second.Start == FailInstruction)
        {
            return NoMatch();
        }

        Patch(first.Patches, second.Start);
        return (first.Start, second.Patches, first.Nullable && second.Nullable);
    }

    private Fragment Alternate(Fragment first, Fragment second)
    {
        if (first.Start == FailInstruction)
        {
            return second;
        }

        if (second.Start == FailInstruction)
        {
            return first;
        }

        int index = Add(Alt, first.Start, second.Start);
        return (index, [.. first.Patches, .. second.Patches], first.Nullable || second.Nullable);
    }

    private Fragment Quest(Fragment body, bool nonGreedy)
    {
        int index = nonGreedy ? Add(Alt, -1, body.Start) : Add(Alt, body.Start, -1);
        int skip = nonGreedy ? index << 1 : (index << 1) | 1;
        return (index, [skip, .. body.Patches], true);
    }

    private Fragment Loop(Fragment body, bool nonGreedy)
    {
        int index = nonGreedy ? Add(Alt, -1, body.Start) : Add(Alt, body.Start, -1);
        int exit = nonGreedy ? index << 1 : (index << 1) | 1;
        Patch(body.Patches, index);
        return (index, [exit], true);
    }

    private Fragment Star(Fragment body, bool nonGreedy) =>
        body.Nullable ? Quest(Plus(body, nonGreedy), nonGreedy) : Loop(body, nonGreedy);

    private Fragment Plus(Fragment body, bool nonGreedy) =>
        (body.Start, Loop(body, nonGreedy).Patches, body.Nullable);

    private static Fragment NoMatch() => (FailInstruction, [], false);

    private int Add(byte kind, int outIndex, int argIndex)
    {
        _kinds.Add(kind);
        _out.Add(outIndex);
        _arg.Add(argIndex);
        return _kinds.Count - 1;
    }

    private void Patch(List<int> patches, int target)
    {
        foreach (int patch in patches)
        {
            if ((patch & 1) == 0)
            {
                _out[patch >> 1] = target;
            }
            else
            {
                _arg[patch >> 1] = target;
            }
        }
    }

    // The instructions a thread can move to without consuming input.
    private IEnumerable<int> EmptySuccessors(int index)
    {
        switch (_kinds[index])
        {
            case Empty:
                yield return _out[index];
                break;

            case Alt:
                yield return _out[index];
                yield return _arg[index];
                break;
        }
    }

    private bool HasNoEmptyCycle()
    {
        // 0 = unvisited, 1 = on the stack, 2 = done.
        var state = new byte[_kinds.Count];
        var stack = new Stack<(int Index, IEnumerator<int> Successors)>();
        for (int root = 0; root < _kinds.Count; root++)
        {
            if (state[root] != 0)
            {
                continue;
            }

            state[root] = 1;
            stack.Push((root, EmptySuccessors(root).GetEnumerator()));
            while (stack.Count != 0)
            {
                (int index, IEnumerator<int> successors) = stack.Peek();
                if (!successors.MoveNext())
                {
                    state[index] = 2;
                    stack.Pop();
                    continue;
                }

                int next = successors.Current;
                if (next < 0)
                {
                    continue;
                }

                if (state[next] == 1)
                {
                    return false;
                }

                if (state[next] == 0)
                {
                    state[next] = 1;
                    stack.Push((next, EmptySuccessors(next).GetEnumerator()));
                }
            }
        }

        return true;
    }

    private bool HasRankedConflict(int start, int end)
    {
        bool[] head = Reach([start]);
        var consumed = new List<int>();
        var consuming = new List<int>();
        for (int i = 0; i < _kinds.Count; i++)
        {
            if (_kinds[i] == Consume)
            {
                consuming.Add(i);
                if (_out[i] >= 0)
                {
                    consumed.Add(_out[i]);
                }
            }
        }

        bool[] tail = Reach(consumed);
        bool[] reachesEnd = ReachBackward([end]);
        bool[] reachesConsume = ReachBackward(consuming);
        for (int i = 0; i < _kinds.Count; i++)
        {
            if (_kinds[i] == Alt &&
                head[i] &&
                tail[i] &&
                _out[i] >= 0 &&
                _arg[i] >= 0 &&
                reachesEnd[_out[i]] &&
                reachesConsume[_arg[i]])
            {
                return true;
            }
        }

        return false;
    }

    private bool[] Reach(List<int> roots)
    {
        var reached = new bool[_kinds.Count];
        var pending = new Stack<int>();
        foreach (int root in roots)
        {
            if (!reached[root])
            {
                reached[root] = true;
                pending.Push(root);
            }
        }

        while (pending.Count != 0)
        {
            foreach (int next in EmptySuccessors(pending.Pop()))
            {
                if (next >= 0 && !reached[next])
                {
                    reached[next] = true;
                    pending.Push(next);
                }
            }
        }

        return reached;
    }

    private bool[] ReachBackward(List<int> roots)
    {
        var predecessors = new List<int>[_kinds.Count];
        for (int i = 0; i < _kinds.Count; i++)
        {
            foreach (int next in EmptySuccessors(i))
            {
                if (next >= 0)
                {
                    (predecessors[next] ??= []).Add(i);
                }
            }
        }

        var reached = new bool[_kinds.Count];
        var pending = new Stack<int>();
        foreach (int root in roots)
        {
            if (!reached[root])
            {
                reached[root] = true;
                pending.Push(root);
            }
        }

        while (pending.Count != 0)
        {
            int index = pending.Pop();
            if (predecessors[index] is null)
            {
                continue;
            }

            foreach (int previous in predecessors[index])
            {
                if (!reached[previous])
                {
                    reached[previous] = true;
                    pending.Push(previous);
                }
            }
        }

        return reached;
    }
}

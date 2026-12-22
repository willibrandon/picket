using Picket.Engine;
using System.Runtime.CompilerServices;

namespace Picket.Report;

/// <summary>
/// Stops runaway recursion the way Go's goroutine stack limit does, without
/// overflowing the .NET stack. Templates execute on a thread whose stack holds
/// about as many nested values as a goroutine stack does, so recursion stops
/// when that stack is nearly exhausted rather than at a fixed depth.
/// </summary>
internal static class GoStackGuard
{
    /// <summary>
    /// Go's fatal error text for a goroutine that outgrows its stack.
    /// </summary>
    public const string StackOverflowMessage = "stack overflow";

    /// <summary>
    /// Throws <see cref="GoFatalException"/> with Go's <c>stack overflow</c>
    /// message when the current thread has too little stack left to recurse.
    /// The template writer gets its fatal result first, through
    /// <see cref="GoDeepStack.ReportExhausted"/>, so it need not wait for the
    /// exception to unwind every level.
    /// </summary>
    public static void Enter()
    {
        if (!RuntimeHelpers.TryEnsureSufficientExecutionStack())
        {
            GoDeepStack.ReportExhausted();
            throw new GoFatalException(StackOverflowMessage);
        }
    }
}

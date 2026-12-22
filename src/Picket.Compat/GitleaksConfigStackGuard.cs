using Picket.Engine;
using System.Runtime.CompilerServices;

namespace Picket.Compat;

/// <summary>
/// Stops the recursion in config parsing the way Go's goroutine stack limit stops Gitleaks', without overflowing the
/// .NET stack.
/// </summary>
/// <remarks>
/// go-toml, viper, and <c>fmt</c> recurse once per level of nesting in a config, so a deeply nested array, inline
/// table, or table header ends Gitleaks with Go's fatal <c>stack overflow</c> once the goroutine stack would grow past
/// its limit. <see cref="GitleaksStrictConfigLoader" /> loads configs on a thread with a large stack, and every
/// recursive step calls <see cref="Enter" />, so nesting stops when that stack is nearly exhausted instead of crashing
/// the process.
/// </remarks>
internal static class GitleaksConfigStackGuard
{
    /// <summary>
    /// Throws <see cref="GitleaksConfigStackOverflowException" /> when the current thread has too little stack left to
    /// recurse. The loader gets its stack-overflow result first, through <see cref="GoDeepStack.ReportExhausted" />, so
    /// it need not wait for the exception to unwind every level.
    /// </summary>
    internal static void Enter()
    {
        if (!RuntimeHelpers.TryEnsureSufficientExecutionStack())
        {
            GoDeepStack.ReportExhausted();
            throw new GitleaksConfigStackOverflowException();
        }
    }
}

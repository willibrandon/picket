namespace Picket.Report;

/// <summary>
/// A Go fatal runtime error such as a stack overflow. Unlike a panic,
/// text/template cannot recover it; the process ends with exit code 2.
/// </summary>
internal sealed class GoFatalException(string message) : Exception(message)
{
}

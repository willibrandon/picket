using Picket.Engine;
using System.Diagnostics.CodeAnalysis;

namespace Picket.Report;

/// <summary>
/// Writes Gitleaks <c>--report-format template</c> reports with a port of Go's text/template and the Sprig function
/// map Gitleaks 8.30.1 registers (report/template.go).
/// </summary>
/// <remarks>
/// Templates read the same <c>[]report.Finding</c> value Gitleaks passes, so field names, Go formatting, method
/// sets, and error text match. Execution runs on a thread with a large stack so deep template recursion reaches
/// Go's limits instead of overflowing the .NET stack.
/// </remarks>
public sealed class GitleaksTemplateReportWriter
{
    // A goroutine stack doubles as it grows, and runtime.newstack stops it with a fatal stack overflow when the next
    // size would pass the 1,000,000,000-byte limit, so Go recursion gets at most 512 MiB. With the same 512 MiB the
    // linux-x64 Native AOT build stops a template that calls itself inside nested actions at the same nesting as
    // Gitleaks 8.30.1. Its frames for nested values are smaller than Go's, so it prints about 900,000 nested lists
    // where Gitleaks prints about 559,000.
    private const int ExecutionStackBytes = 512 << 20;

    private readonly GoTemplate _template;

    private GitleaksTemplateReportWriter(GoTemplate template)
    {
        _template = template;
    }

    /// <summary>
    /// Parses template text as Gitleaks' <c>NewTemplateReporter</c> does.
    /// </summary>
    /// <param name="templateText">The raw template file bytes.</param>
    /// <param name="writer">The writer on success.</param>
    /// <param name="error">On failure, the Go parse error text, such as <c>template: custom:1: unexpected "}" in operand</c>,
    /// in the <see cref="GitleaksText" /> byte convention.</param>
    /// <returns><see langword="true" /> when the template parses.</returns>
    public static bool TryCreate(
        byte[] templateText,
        [NotNullWhen(true)] out GitleaksTemplateReportWriter? writer,
        [NotNullWhen(false)] out string? error)
    {
        ArgumentNullException.ThrowIfNull(templateText);
        GoTemplate? template = null;
        string? parseError = null;
        RunWithLargeStack(() =>
        {
            try
            {
                template = GitleaksTemplateFunctions.ParseTemplate(templateText);
            }
            catch (GoTemplateException exception)
            {
                parseError = GitleaksText.Decode(exception.GoMessage);
            }
        });

        if (template is null)
        {
            writer = null;
            error = parseError ?? "template: parse failed";
            return false;
        }

        writer = new GitleaksTemplateReportWriter(template);
        error = null;
        return true;
    }

    /// <summary>
    /// Executes the template over findings.
    /// </summary>
    /// <param name="findings">The findings Gitleaks would pass to the reporter.</param>
    /// <returns>The output written before any error, and the error.</returns>
    public GitleaksTemplateResult Execute(IReadOnlyList<Finding> findings)
    {
        return Execute(findings, ExecutionStackBytes);
    }

    /// <summary>
    /// Executes the template over findings on a thread with the given stack size.
    /// </summary>
    /// <param name="findings">The findings Gitleaks would pass to the reporter.</param>
    /// <param name="maxStackSize">The stack size of the thread that executes the template, in bytes.</param>
    /// <returns>The output written before any error, and the error.</returns>
    internal GitleaksTemplateResult Execute(IReadOnlyList<Finding> findings, int maxStackSize)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var output = new GoByteBuilder();
        try
        {
            // Go's fatal error ends the process with the output written so far, so the stack-overflow result is taken
            // where the stack ran out rather than after the thread unwinds.
            return GoDeepStack.Run(
                () =>
                {
                    try
                    {
                        _template.Execute(output, GitleaksTemplateData.Create(findings));
                        return new GitleaksTemplateResult(GitleaksText.Decode(output.AsSpan()), null, false);
                    }
                    catch (GoTemplateException exception)
                    {
                        return new GitleaksTemplateResult(
                            GitleaksText.Decode(output.AsSpan()),
                            GitleaksText.Decode(exception.GoMessage),
                            false);
                    }
                    catch (GoFatalException exception)
                    {
                        return new GitleaksTemplateResult(GitleaksText.Decode(output.AsSpan()), exception.Message, true);
                    }
                },
                () => new GitleaksTemplateResult(GitleaksText.Decode(output.AsSpan()), GoStackGuard.StackOverflowMessage, true),
                maxStackSize);
        }
        catch (Exception exception)
        {
            throw new InvalidOperationException("template execution failed", exception);
        }
    }

    /// <summary>
    /// Parses and executes a template, throwing on failure.
    /// </summary>
    /// <param name="findings">The findings.</param>
    /// <param name="templateText">The template text.</param>
    /// <returns>The report text.</returns>
    /// <exception cref="InvalidDataException">The template does not parse or fails while executing.</exception>
    public static string Write(IReadOnlyList<Finding> findings, string templateText)
    {
        ArgumentNullException.ThrowIfNull(templateText);
        if (!TryCreate(GitleaksText.GetBytes(templateText), out GitleaksTemplateReportWriter? writer, out string? error))
        {
            throw new InvalidDataException(error);
        }

        GitleaksTemplateResult result = writer.Execute(findings);
        if (result.Error is not null)
        {
            throw new InvalidDataException(result.Error);
        }

        return result.Output;
    }

    private static void RunWithLargeStack(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(
            () =>
            {
                try
                {
                    action();
                }
                catch (Exception exception)
                {
                    failure = exception;
                }
            },
            ExecutionStackBytes);
        thread.Start();
        thread.Join();
        if (failure is not null)
        {
            throw new InvalidOperationException("template execution failed", failure);
        }
    }
}

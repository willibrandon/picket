using Picket.Security;

namespace Picket;

internal static partial class Program
{
    private const int NativeOperationalExitCode = 2;
    private const int UnknownFlagExitCode = 126;
    private const int BinaryProbeLength = 8192;
    private const int DefaultNativeMaxArchiveDepth = Sources.ArchiveScanDefaults.DefaultMaxDepth;
    private const int DefaultNativeMaxArchiveEntries = Sources.ArchiveScanDefaults.DefaultMaxEntries;
    private const long DefaultNativeMaxArchiveBytes = Sources.ArchiveScanDefaults.DefaultMaxBytes;
    private const int DefaultNativeMaxArchiveCompressionRatio = Sources.ArchiveScanDefaults.DefaultMaxCompressionRatio;
    private const string GitleaksConfigEnvironmentVariable = "GITLEAKS_CONFIG";
    private const string GitleaksConfigTomlEnvironmentVariable = "GITLEAKS_CONFIG_TOML";
    private const string IncompleteScanMessage = "scan incomplete: one or more inputs could not be scanned";
    private const string ManagedHookMarker = "# managed by picket hooks install";
    private const string TimeoutErrorMessage = "context deadline exceeded";

    private static int GetOperationalExitCode(bool nativeMode)
    {
        return nativeMode ? NativeOperationalExitCode : 1;
    }

    private static async Task<int> Main(string[] args)
    {
        ConsoleEncodingConfigurator.Configure();

        try
        {
            return await RunCommandLineAsync(args).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
        catch (GoRuntimeExitException)
        {
            return GoRuntimeExitException.ExitCode;
        }
        catch (Exception exception)
        {
            CrashDiagnosticWriter.Write(Console.Error, exception);
            return 1;
        }
    }
}

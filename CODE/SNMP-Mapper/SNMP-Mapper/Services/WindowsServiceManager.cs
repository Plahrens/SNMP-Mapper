using System.Diagnostics;
using System.Reflection;
using System.Security.Principal;

namespace SNMP_Mapper.Services;

/// <summary>Installs/uninstalls this app as an auto-start Windows service using sc.exe.</summary>
public sealed class WindowsServiceManager
{
    public const string ServiceName = "SNMP-Mapper";

    public static string Version =>
        Assembly.GetEntryAssembly()?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown";

    public bool IsSupported => OperatingSystem.IsWindows();

    public bool IsRunningAsService => OperatingSystem.IsWindows() &&
        Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService();

    public bool IsAdministrator
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public async Task<bool> IsInstalledAsync() => IsSupported && (await ScAsync($"query \"{ServiceName}\"")).ExitCode == 0;

    public async Task<(bool Ok, string Message)> InstallAsync()
    {
        if (!IsSupported) return (false, "Windows services are only supported on Windows.");
        if (!IsAdministrator) return (false, "Administrator rights are required. Restart the app as administrator.");
        var exe = Environment.ProcessPath;
        if (exe is null || exe.EndsWith("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            return (false, "Service install requires running the published SNMP-Mapper executable.");
        var r = await ScAsync($"create \"{ServiceName}\" binPath= \"\\\"{exe}\\\"\" start= delayed-auto DisplayName= \"SNMP-Mapper\"");
        if (r.ExitCode != 0) return (false, r.Output);
        await ScAsync($"description \"{ServiceName}\" \"SNMP monitoring and network mapping web app\"");
        await ScAsync($"failure \"{ServiceName}\" reset= 86400 actions= restart/5000/restart/5000/restart/30000");
        return (true, "Service installed (automatic start). Close this instance and start the service, or reboot.");
    }

    public async Task<(bool Ok, string Message)> UninstallAsync()
    {
        if (!IsSupported) return (false, "Windows services are only supported on Windows.");
        if (!IsAdministrator) return (false, "Administrator rights are required.");
        await ScAsync($"stop \"{ServiceName}\"");
        var r = await ScAsync($"delete \"{ServiceName}\"");
        return r.ExitCode == 0 ? (true, "Service removed.") : (false, r.Output);
    }

    private static async Task<(int ExitCode, string Output)> ScAsync(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("sc.exe", args)
            {
                RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true
            })!;
            var output = await p.StandardOutput.ReadToEndAsync() + await p.StandardError.ReadToEndAsync();
            await p.WaitForExitAsync();
            return (p.ExitCode, output.Trim());
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }
}

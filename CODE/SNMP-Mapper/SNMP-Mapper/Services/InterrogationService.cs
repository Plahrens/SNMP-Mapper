using System.Net.Sockets;
using System.Text;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Full TCP port scan of a device to enumerate running services, plus Prometheus exporter detection.</summary>
public class InterrogationService(NetworkStore store, PrometheusService prom, ILogger<InterrogationService> log)
{
    public const int DefaultTimeoutMs = 400;
    public const int DefaultParallelism = 512;

    public async Task<List<DeviceService>> InterrogateAsync(Device device, CancellationToken ct,
        int timeoutMs = DefaultTimeoutMs, int parallelism = DefaultParallelism, Action<string>? progress = null)
    {
        if (device.InterrogationInFlight) return device.Services;
        device.InterrogationInFlight = true;
        var open = new System.Collections.Concurrent.ConcurrentBag<(int Port, string? Banner)>();
        int scanned = 0;
        try
        {
            await Parallel.ForEachAsync(Enumerable.Range(1, 65535),
                new ParallelOptions { MaxDegreeOfParallelism = parallelism, CancellationToken = ct },
                async (port, token) =>
                {
                    if (token.IsCancellationRequested) return;
                    var banner = await TryPortAsync(device.IpAddress, port, timeoutMs, token);
                    if (banner is not null) open.Add((port, banner.Length == 0 ? null : banner));
                    var n = Interlocked.Increment(ref scanned);
                    if (n % 4096 == 0)
                    {
                        device.InterrogationProgress = $"{n * 100 / 65535}% ({open.Count} open)";
                        progress?.Invoke(device.InterrogationProgress);
                        store.NotifyChanged();
                    }
                });

            var now = DateTime.UtcNow;
            foreach (var (port, banner) in open.OrderBy(o => o.Port))
            {
                var svc = device.Services.FirstOrDefault(s => s.Port == port);
                if (svc is null)
                {
                    svc = new DeviceService { Port = port, Name = GuessName(port, banner), DiscoveredUtc = now };
                    device.Services.Add(svc);
                }
                else if (!svc.UserDefined) svc.Name = GuessName(port, banner);
                svc.LastSeenUtc = now;
                if (banner is not null) svc.Banner = banner;
                if (svc.IsPostgres) svc.Postgres ??= new PostgresSettings();
            }

            foreach (var svc in device.Services.Where(s => open.Any(o => o.Port == s.Port) && ServiceCatalog.MaybePrometheus(s.Port)))
            {
                var url = await FindExporterUrlAsync(device.IpAddress, svc.Port, ct);
                svc.IsPrometheusExporter = url is not null;
                if (url is null) continue;
                if (!svc.UserDefined && svc.Name is "Unknown" or "HTTP" or "HTTP-Alt" or "HTTP-Proxy") svc.Name = "Prometheus exporter";
                if (string.IsNullOrWhiteSpace(device.Prometheus.Url))
                {
                    device.Prometheus.Url = url;
                    device.Prometheus.Enabled = true;
                }
            }

            device.Services = device.Services.OrderBy(s => s.Port).ToList();
            device.LastInterrogated = now;
            device.InterrogationProgress = $"Done: {open.Count} open port(s)";
            store.Save();
            store.NotifyChanged();
            return device.Services;
        }
        catch (OperationCanceledException)
        {
            device.InterrogationProgress = "Cancelled";
            return device.Services;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Interrogation of {Ip} failed", device.IpAddress);
            device.InterrogationProgress = $"Failed: {ex.Message}";
            return device.Services;
        }
        finally
        {
            device.InterrogationInFlight = false;
            store.NotifyChanged();
        }
    }

    private async Task<string?> FindExporterUrlAsync(string ip, int port, CancellationToken ct)
    {
        var schemes = port is 443 or 8443 or 9443 ? new[] { "https", "http" } : ["http", "https"];
        foreach (var scheme in schemes)
        {
            var url = $"{scheme}://{ip}:{port}/metrics";
            if (await prom.LooksLikeExporterAsync(url, ct)) return url;
        }
        return null;
    }

    private static string GuessName(int port, string? banner)
    {
        if (banner is not null)
        {
            if (banner.StartsWith("SSH-", StringComparison.Ordinal)) return "SSH";
            if (banner.Contains("FTP", StringComparison.OrdinalIgnoreCase) && banner.StartsWith("220")) return "FTP";
            if (banner.Contains("SMTP", StringComparison.OrdinalIgnoreCase) || banner.Contains("ESMTP")) return "SMTP";
            if (banner.StartsWith("+OK")) return "POP3";
            if (banner.StartsWith("* OK")) return "IMAP";
            if (banner.Contains("mysql", StringComparison.OrdinalIgnoreCase)) return "MySQL";
        }
        return ServiceCatalog.Guess(port);
    }

    /// <summary>Returns null if closed, empty string if open without banner, else the banner text.</summary>
    private static async Task<string?> TryPortAsync(string ip, int port, int timeoutMs, CancellationToken ct)
    {
        using var client = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await client.ConnectAsync(ip, port, cts.Token);
        }
        catch (Exception) { return null; } // closed, filtered, timed out or scan cancelled

        try
        {
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(300);
            var buf = new byte[256];
            var n = await client.GetStream().ReadAsync(buf, readCts.Token);
            if (n <= 0) return "";
            var text = Encoding.ASCII.GetString(buf, 0, n);
            var clean = new string(text.Where(c => c >= 32 && c < 127).ToArray()).Trim();
            return clean.Length > 120 ? clean[..120] : clean;
        }
        catch (Exception) { return ""; }
    }
}

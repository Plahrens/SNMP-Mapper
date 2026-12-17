using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

public record ProbeResult(bool Success, double? RttMs, string Detail);

/// <summary>Detects and checks devices using non-SNMP protocols: ICMP ping, TCP connect and HTTP(S) requests.</summary>
public class ReachabilityService(SnmpClient snmp, MapperPeerService peers, ILogger<ReachabilityService> log)
{
    private readonly HttpClient _http = new(new SocketsHttpHandler
    {
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(5)
    }) { Timeout = Timeout.InfiniteTimeSpan };

    private readonly HttpClient _httpStrict = new(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>Runs every enabled protocol against <paramref name="ip"/> and returns those that responded.</summary>
    public async Task<List<DetectionMethod>> DetectAsync(string ip, ProtocolSettings s, CancellationToken ct)
    {
        var tasks = new List<Task<DetectionMethod?>>();
        if (s.PingEnabled)
            tasks.Add(Wrap(PingAsync(ip, s.PingTimeoutMs), r => new DetectionMethod { Protocol = DetectionProtocol.Ping, Detail = r.Detail }));
        if (s.TcpEnabled)
            foreach (var p in s.Probes.Where(p => p.Enabled && p.Port is > 0 and < 65536).DistinctBy(p => (p.Port, p.IsWeb)))
            {
                var name = string.IsNullOrWhiteSpace(p.Name) ? p.Type.ToString() : p.Name.Trim();
                if (p.Type == ServiceProbeType.SnmpMapper)
                {
                    tasks.Add(DetectMapperAsync(ip, p.Port, Math.Max(s.HttpTimeoutMs, 1000), ct));
                    continue;
                }
                if (p.IsWeb)
                {
                    var tpl = p.UrlTemplate;
                    var url = tpl.Replace("{ip}", ip, StringComparison.OrdinalIgnoreCase);
                    tasks.Add(Wrap(HttpAsync(url, s.HttpTimeoutMs, s.HttpIgnoreCertificateErrors, ct), r => new DetectionMethod
                        { Protocol = DetectionProtocol.Http, Url = tpl, Port = p.Port, Name = name, ProbeType = p.Type, Detail = r.Detail }));
                }
                else
                    tasks.Add(Wrap(TcpAsync(ip, p.Port, s.TcpTimeoutMs, ct), r => new DetectionMethod
                        { Protocol = DetectionProtocol.Tcp, Port = p.Port, Name = name, ProbeType = p.Type, Detail = r.Detail }));
            }
        var results = await Task.WhenAll(tasks);
        return results.Where(r => r is not null).Cast<DetectionMethod>().ToList();

        static async Task<DetectionMethod?> Wrap(Task<ProbeResult> t, Func<ProbeResult, DetectionMethod> map)
        {
            var r = await t;
            return r.Success ? map(r) : null;
        }
    }

    private async Task<DetectionMethod?> DetectMapperAsync(string ip, int port, int timeoutMs, CancellationToken ct)
    {
        var info = await peers.ProbeAsync(ip, port, timeoutMs, ct);
        return info is null ? null : new DetectionMethod
        {
            Protocol = DetectionProtocol.Mapper, Port = port, Name = MapperInfo.ProductName,
            Detail = string.IsNullOrWhiteSpace(info.Name) ? MapperInfo.ProductName : info.Name
        };
    }

    /// <summary>Checks presence of a device using its stored detection methods (first success wins).</summary>
    public async Task<ProbeResult> CheckPresenceAsync(Device d, ProtocolSettings s, CancellationToken ct = default)
    {
        var methods = d.DetectedBy.Count > 0
            ? d.DetectedBy
            : [new DetectionMethod { Protocol = d.SnmpEnabled ? DetectionProtocol.Snmp : DetectionProtocol.Ping }];
        var failures = new List<string>();
        foreach (var m in methods)
        {
            var r = await CheckMethodAsync(d, m, s, ct);
            if (r.Success) return r with { Detail = $"{m.Key}: {r.Detail}" };
            failures.Add($"{m.Key}: {r.Detail}");
        }
        return new ProbeResult(false, null, string.Join("; ", failures));
    }

    public Task<ProbeResult> CheckMethodAsync(Device d, DetectionMethod m, ProtocolSettings s, CancellationToken ct = default) => m.Protocol switch
    {
        DetectionProtocol.Ping => PingAsync(d.IpAddress, s.PingTimeoutMs),
        DetectionProtocol.Tcp or DetectionProtocol.Mapper => TcpAsync(d.IpAddress, m.Port ?? 0, s.TcpTimeoutMs, ct),
        DetectionProtocol.Http => HttpAsync((m.Url ?? "http://{ip}/").Replace("{ip}", d.IpAddress, StringComparison.OrdinalIgnoreCase),
            s.HttpTimeoutMs, s.HttpIgnoreCertificateErrors, ct),
        _ => SnmpCheckAsync(d)
    };

    private async Task<ProbeResult> SnmpCheckAsync(Device d)
    {
        var sw = Stopwatch.StartNew();
        var sys = await snmp.ProbeAsync(d.IpAddress, d.Credentials);
        return sys is null ? new(false, null, "no SNMP response") : new(true, sw.Elapsed.TotalMilliseconds, "SNMP responded");
    }

    public static async Task<ProbeResult> PingAsync(string host, int timeoutMs)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host, timeoutMs);
            return reply.Status == IPStatus.Success
                ? new(true, reply.RoundtripTime, $"reply in {reply.RoundtripTime} ms, TTL {reply.Options?.Ttl}")
                : new(false, null, reply.Status.ToString());
        }
        catch (Exception ex) when (ex is PingException or SocketException or InvalidOperationException)
        {
            return new(false, null, ex.InnerException?.Message ?? ex.Message);
        }
    }

    public static async Task<ProbeResult> TcpAsync(string host, int port, int timeoutMs, CancellationToken ct)
    {
        if (port <= 0) return new(false, null, "invalid port");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var sw = Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cts.Token);
            return new(true, sw.Elapsed.TotalMilliseconds, $"port {port} open ({sw.Elapsed.TotalMilliseconds:0} ms)");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, null, $"port {port} timeout");
        }
        catch (OperationCanceledException)
        {
            return new(false, null, "cancelled");
        }
        catch (SocketException ex)
        {
            return new(false, null, $"port {port} {ex.SocketErrorCode}");
        }
    }

    public async Task<ProbeResult> HttpAsync(string url, int timeoutMs, bool ignoreCert, CancellationToken ct)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return new(false, null, "invalid URL");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        var sw = Stopwatch.StartNew();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, uri);
            using var resp = await (ignoreCert ? _http : _httpStrict).SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            var server = resp.Headers.Server.ToString();
            // Any HTTP response (even 401/404) proves something is listening.
            return new(true, sw.Elapsed.TotalMilliseconds,
                $"HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}{(string.IsNullOrEmpty(server) ? "" : $", server: {server}")}");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new(false, null, "timeout");
        }
        catch (OperationCanceledException)
        {
            return new(false, null, "cancelled");
        }
        catch (HttpRequestException ex)
        {
            return new(false, null, ex.InnerException?.Message ?? ex.Message);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.LogDebug(ex, "HTTP probe {Url} failed", url);
            return new(false, null, ex.Message);
        }
    }

    public static async Task<string?> ReverseDnsAsync(string ip)
    {
        try
        {
            var task = Dns.GetHostEntryAsync(ip);
            if (await Task.WhenAny(task, Task.Delay(1500)) != task) return null;
            var name = (await task).HostName;
            return string.IsNullOrWhiteSpace(name) || name == ip ? null : name;
        }
        catch { return null; }
    }

    /// <summary>Merges newly found detection methods into the device, keeping one entry per method key.</summary>
    public static void Merge(Device d, IEnumerable<DetectionMethod> found)
    {
        var list = d.DetectedBy.ToList();
        foreach (var m in found)
        {
            var existing = list.FindIndex(x => x.Key == m.Key);
            if (existing >= 0) list[existing].Detail = m.Detail;
            else list.Add(m);
        }
        d.DetectedBy = list;

        var now = DateTime.UtcNow;
        foreach (var m in found)
        {
            if (m.Protocol == DetectionProtocol.Ping) { d.PingMonitor.PollEnabled = true; continue; }
            if (m.Protocol == DetectionProtocol.Snmp) { d.SnmpEnabled = true; d.SnmpMonitor.PollEnabled = true; continue; }
            var port = m.Port ?? (m.Protocol == DetectionProtocol.Http && Uri.TryCreate((m.Url ?? "").Replace("{ip}", d.IpAddress, StringComparison.OrdinalIgnoreCase), UriKind.Absolute, out var u) ? u.Port : 0);
            if (port <= 0) continue;
            if (m.Protocol == DetectionProtocol.Mapper)
            {
                var ms = d.Services.FirstOrDefault(x => x.Port == port);
                if (ms is null) d.Services.Add(ms = new DeviceService { Port = port, DiscoveredUtc = now, PollEnabled = true });
                ms.Name = MapperInfo.ProductName;
                ms.UserDefined = true;
                ms.IsMapperApi = true;
                ms.MapperInstanceName = m.Detail;
                ms.LastSeenUtc = now;
                continue;
            }
            var named = !string.IsNullOrWhiteSpace(m.Name);
            var svc = d.Services.FirstOrDefault(x => x.Port == port);
            if (svc is null)
            {
                d.Services.Add(new DeviceService { Port = port, Name = named ? m.Name! : ServiceCatalog.Guess(port), UserDefined = named, Banner = m.Detail, DiscoveredUtc = now, PollEnabled = true });
            }
            else
            {
                if (named && !svc.UserDefined) { svc.Name = m.Name!; svc.UserDefined = true; }
                svc.LastSeenUtc = now;
            }
        }
        d.Services = d.Services.OrderBy(x => x.Port).ToList();
    }
}

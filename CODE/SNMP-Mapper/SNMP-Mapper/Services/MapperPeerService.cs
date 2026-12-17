using System.Net.Http.Json;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>
/// Detects other SNMP-Mapper instances and fetches their (sanitized) network data.
/// Remote data is retrieved hop-by-hop: each instance proxies the request to the next peer it knows,
/// so sub-networks behind firewalls/routers can be browsed as long as adjacent instances can reach each other.
/// </summary>
public class MapperPeerService(NetworkStore store, ILogger<MapperPeerService> log)
{
    public const string InfoPath = "/api/mapper/info";
    public const string SnapshotPath = "/api/mapper/snapshot";
    private const int MaxHops = 16;

    private readonly HttpClient _http = new(new SocketsHttpHandler
    {
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        ConnectTimeout = TimeSpan.FromSeconds(5)
    }) { Timeout = TimeSpan.FromSeconds(30) };

    public MapperInfo GetInfo() => new()
    {
        InstanceId = store.Settings.InstanceId,
        Name = Environment.MachineName,
        Version = typeof(MapperPeerService).Assembly.GetName().Version?.ToString(),
        Devices = store.Devices.Count
    };

    /// <summary>Returns the remote instance info when an SNMP-Mapper (other than this one) answers at ip:port.</summary>
    public async Task<MapperInfo?> ProbeAsync(string ip, int port, int timeoutMs, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            var info = await _http.GetFromJsonAsync<MapperInfo>($"http://{ip}:{port}{InfoPath}", cts.Token);
            if (info is null || info.Product != MapperInfo.ProductName || info.InstanceId == store.Settings.InstanceId) return null;
            return info;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    /// <summary>Builds the snapshot of this instance shared with peers (no credentials).</summary>
    public MapperSnapshot BuildSnapshot()
    {
        var snap = new MapperSnapshot { InstanceId = store.Settings.InstanceId, InstanceName = Environment.MachineName };
        foreach (var d in store.Devices)
        {
            var rd = new RemoteDevice
            {
                Id = d.Id, Name = d.Name, IpAddress = d.IpAddress, Role = d.Role, Status = d.Status, HasStatus = d.HasMonitors,
                X = d.X, Y = d.Y, Vendor = d.Vendor, SysDescr = d.SysDescr,
                IsMapperPeer = d.IsMapperPeer, MapperInstanceName = d.MapperService?.MapperInstanceName
            };
            if (d.SnmpEnabled) rd.Services.Add(new RemoteService { Name = "SNMP", Protocol = "UDP", Port = d.Port, Up = d.SnmpStats.IsUp, LastRttMs = d.SnmpStats.LastRttMs });
            if (d.HasPing) rd.Services.Add(new RemoteService { Name = "Ping", Protocol = "ICMP", Up = d.PingStats.IsUp, LastRttMs = d.PingStats.LastRttMs });
            foreach (var s in d.Services)
                rd.Services.Add(new RemoteService
                {
                    Name = s.Name, Port = s.Port, Up = s.Stats.IsUp, Description = s.Description,
                    LastRttMs = s.Stats.LastRttMs, IsMapperApi = s.IsMapperApi
                });
            snap.Devices.Add(rd);
        }
        foreach (var v in store.GetLinkViews())
            snap.Links.Add(new RemoteLink
            {
                DeviceAId = v.Link.DeviceAId, DeviceBId = v.Link.DeviceBId, PortA = v.APort, PortB = v.BPort,
                State = v.State, Health = v.Health, UtilPercent = v.UtilPercent, Medium = v.Link.Medium
            });
        return snap;
    }

    /// <summary>
    /// Resolves a snapshot along a path of device ids. The first id is a device known to this instance;
    /// the remainder is forwarded to that peer, which resolves it recursively.
    /// An empty path returns this instance's own snapshot.
    /// </summary>
    public async Task<MapperSnapshot> GetSnapshotAsync(IReadOnlyList<Guid> path, CancellationToken ct)
    {
        if (path.Count == 0) return BuildSnapshot();
        if (path.Count > MaxHops) throw new InvalidOperationException("Too many hops.");
        var dev = store.GetDevice(path[0]) ?? throw new KeyNotFoundException("Peer device not found.");
        var svc = dev.MapperService ?? throw new InvalidOperationException($"{dev.Name} is not an SNMP-Mapper peer.");
        var via = string.Join(',', path.Skip(1));
        var url = $"http://{dev.IpAddress}:{svc.Port}{SnapshotPath}{(via.Length > 0 ? "?via=" + via : "")}";
        log.LogInformation("Fetching peer snapshot {Url}", url);
        HttpResponseMessage resp;
        try { resp = await _http.GetAsync(url, ct); }
        catch (HttpRequestException ex) when (ex.InnerException is System.Net.Sockets.SocketException { SocketErrorCode: System.Net.Sockets.SocketError.ConnectionRefused })
        {
            throw new HttpRequestException($"{dev.Name} ({dev.IpAddress}:{svc.Port}) refused the connection. Check that SNMP-Mapper is running there on port {svc.Port}, " +
                "that 'Listen on all interfaces' is enabled in its Settings (then restart it), and that its firewall allows inbound TCP on that port.", ex);
        }
        using var _ = resp;
        if (!resp.IsSuccessStatusCode)
            throw new HttpRequestException($"{dev.Name} returned {(int)resp.StatusCode}: {await resp.Content.ReadAsStringAsync(ct)}");
        return await resp.Content.ReadFromJsonAsync<MapperSnapshot>(ct) ?? throw new InvalidDataException("Empty snapshot.");
    }

    public static List<Guid> ParsePath(string? via) =>
        (via ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => Guid.TryParse(s, out var g) ? g : Guid.Empty).Where(g => g != Guid.Empty).ToList();
}

using System.Collections.Concurrent;
using System.Net;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

public static class LocalSubnets
{
    /// <summary>Returns CIDR ranges (IPv4) for all active, non-loopback adapters. Prefixes shorter than /22 are narrowed to /24 around the host address.</summary>
    public static List<string> Get()
    {
        var result = new List<string>();
        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up
                    || nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Loopback
                        or System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                    var b = ua.Address.GetAddressBytes();
                    if (b[0] == 169 && b[1] == 254) continue; // APIPA
                    var prefix = Math.Max(ua.PrefixLength, 22);
                    if (ua.PrefixLength < 22) prefix = 24;
                    var ip = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
                    var mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
                    var net = ip & mask;
                    var cidr = $"{net >> 24}.{(net >> 16) & 255}.{(net >> 8) & 255}.{net & 255}/{prefix}";
                    if (!result.Contains(cidr)) result.Add(cidr);
                }
            }
        }
        catch { }
        return result;
    }
}

public class DiscoveryRequest
{
    public string Targets { get; set; } = string.Join(Environment.NewLine, LocalSubnets.Get());
    public string Communities { get; set; } = "public";
    public string Version { get; set; } = "2c";
    public int Port { get; set; } = 161;
    public bool FollowNeighbors { get; set; } = true;
    public int MaxHops { get; set; } = 3;
    public int ProbeTimeoutMs { get; set; } = 1000;
    public int Parallelism { get; set; } = 32;
    public bool UseSnmp { get; set; } = true;
    public bool UseAdditionalProtocols { get; set; } = true;
    public bool InterrogationMode { get; set; }
}

public class DiscoveryService(TopologyService topology, SnmpClient snmp, ReachabilityService reach, InterrogationService interrogator, NetworkStore store, ILogger<DiscoveryService> log)
{
    private CancellationTokenSource? _cts;
    private readonly ConcurrentQueue<string> _log = new();

    public bool IsRunning { get; private set; }
    private int _probed, _found;
    public int Probed => _probed;
    public int Total { get; private set; }
    public int Found => _found;
    public IReadOnlyList<string> Log => _log.ToArray();
    public event Action? Changed;

    private void Write(string msg)
    {
        _log.Enqueue($"{DateTime.Now:HH:mm:ss} {msg}");
        while (_log.Count > 500) _log.TryDequeue(out _);
        Changed?.Invoke();
    }

    public void Cancel() => _cts?.Cancel();

    public void Start(DiscoveryRequest req)
    {
        if (IsRunning) return;
        _cts = new CancellationTokenSource();
        IsRunning = true;
        _probed = _found = Total = 0;
        _log.Clear();
        _ = Task.Run(() => RunAsync(req, _cts.Token));
    }

    private async Task RunAsync(DiscoveryRequest req, CancellationToken ct)
    {
        try
        {
            var communities = req.Communities.Split([',', ';', ' ', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (communities.Length == 0) communities = ["public"];
            var hosts = await ExpandTargetsAsync(req.Targets);
            Write($"Discovery started: {hosts.Count} target address(es), {communities.Length} community string(s).");

            var seen = new ConcurrentDictionary<string, bool>();
            var found = new ConcurrentBag<Device>();
            var level = hosts;
            for (int hop = 0; level.Count > 0 && hop <= (req.FollowNeighbors ? req.MaxHops : 0); hop++)
            {
                ct.ThrowIfCancellationRequested();
                var batch = level.Where(h => seen.TryAdd(h, true)).ToList();
                Total += batch.Count;
                if (hop > 0) Write($"Hop {hop}: probing {batch.Count} neighbor address(es).");
                var discovered = new ConcurrentBag<Device>();

                await Parallel.ForEachAsync(batch, new ParallelOptions { MaxDegreeOfParallelism = req.Parallelism, CancellationToken = ct }, async (ip, token) =>
                {
                    if (token.IsCancellationRequested) return;
                    Device? dev;
                    try { dev = await ProbeHostAsync(ip, communities, req, token); }
                    catch (OperationCanceledException) { return; }
                    var n = Interlocked.Increment(ref _probed);
                    if (dev is not null) { discovered.Add(dev); found.Add(dev); Interlocked.Increment(ref _found); }
                    if (n % 16 == 0) Changed?.Invoke();
                });
                ct.ThrowIfCancellationRequested();

                var next = new List<string>();
                foreach (var dev in discovered.Where(d => d.SnmpEnabled))
                {
                    ct.ThrowIfCancellationRequested();
                    var neighbors = await topology.RefreshNeighborsAsync(dev);
                    if (neighbors.Count > 0) Write($"{dev.Name}: {neighbors.Count} LLDP/CDP neighbor(s).");
                    next.AddRange(neighbors.Select(n => n.RemoteManagementIp).Where(ip => ip is not null && !seen.ContainsKey(ip))!);
                }
                level = next.Distinct().ToList();
            }

            if (req.InterrogationMode && !found.IsEmpty)
            {
                var targets = found.DistinctBy(d => d.Id).ToList();
                Write($"Interrogation mode: scanning all TCP ports on {targets.Count} device(s)...");
                foreach (var d in targets)
                {
                    ct.ThrowIfCancellationRequested();
                    Write($"Interrogating {d.Name} ({d.IpAddress})...");
                    var services = await interrogator.InterrogateAsync(d, ct);
                    Write($"{d.Name}: {services.Count} service(s): {string.Join(", ", services.Select(s => $"{s.Port}/{s.Name}"))}" +
                          (d.Prometheus.Enabled ? $" - Prometheus exporter at {d.Prometheus.Url}" : ""));
                }
            }

            int links = 0;
            foreach (var d in store.Devices.Where(d => !d.IsSimulated)) links += topology.BuildLinks(d);
            store.Save();
            store.NotifyChanged();
            Write($"Discovery complete: {found.Count} device(s) found, {links} new link(s).");
        }
        catch (OperationCanceledException)
        {
            Write("Discovery cancelled.");
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Discovery failed");
            Write($"Discovery failed: {ex.Message}");
        }
        finally
        {
            IsRunning = false;
            Changed?.Invoke();
        }
    }

    private async Task<Device?> ProbeHostAsync(string ip, string[] communities, DiscoveryRequest req, CancellationToken ct)
    {
        var protocols = store.Settings.Protocols;
        foreach (var community in req.UseSnmp ? communities : [])
        {
            ct.ThrowIfCancellationRequested();
            var cred = new DeviceCredentials(community, req.Version, req.Port);
            var sys = await snmp.ProbeAsync(ip, cred, req.ProbeTimeoutMs);
            if (sys is null) continue;
            var dev = await topology.AddOrUpdateDeviceAsync(ip, cred, null, manual: false, addEvenIfUnreachable: false, ct);
            if (dev is not null)
            {
                var methods = new List<DetectionMethod> { new() { Protocol = DetectionProtocol.Snmp, Detail = $"SNMP v{cred.Version} responded" } };
                if (req.UseAdditionalProtocols) methods.AddRange(await reach.DetectAsync(ip, protocols, ct));
                ReachabilityService.Merge(dev, methods);
                store.Save();
                Write($"Found {dev.Name} ({ip}) via SNMP - {dev.Interfaces.Count} interfaces.");
                return dev;
            }
        }

        if (!req.UseAdditionalProtocols) return null;
        var found = await reach.DetectAsync(ip, protocols, ct);
        if (found.Count == 0) return null;

        var existing = store.FindDeviceByIp(ip);
        var device = existing ?? new Device { IpAddress = ip, SnmpEnabled = false, Role = GuessRole(found) };
        ReachabilityService.Merge(device, found);
        device.Status = DeviceStatus.Up;
        device.PresenceUp = true;
        device.LastPresenceCheck = DateTime.UtcNow;
        if (string.IsNullOrWhiteSpace(device.Name) || device.Name == ip)
            device.Name = (protocols.ResolveHostNames ? await ReachabilityService.ReverseDnsAsync(ip) : null) ?? ip;
        if (existing is null) store.AddDevice(device);
        else store.Save();
        Write($"Found {device.Name} ({ip}) via {string.Join(", ", found.Select(f => f.Key))}.");
        return device;
    }

    private static string GuessRole(List<DetectionMethod> found)
    {
        var ports = found.Where(f => f.Protocol == DetectionProtocol.Tcp).Select(f => f.Port).ToHashSet();
        if (ports.Contains(3389) || ports.Contains(445)) return "Server";
        return "Unknown";
    }

    public static async Task<List<string>> ExpandTargetsAsync(string targets, int limit = 4096)
    {
        var result = new List<string>();
        foreach (var raw in targets.Split([',', ';', '\n', '\r', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.Contains('/'))
            {
                var parts = raw.Split('/');
                if (!IPAddress.TryParse(parts[0], out var baseIp) || !int.TryParse(parts[1], out var prefix) || prefix is < 16 or > 32)
                    continue;
                uint ip = ToUInt(baseIp);
                uint mask = prefix == 32 ? uint.MaxValue : ~(uint.MaxValue >> prefix);
                uint net = ip & mask, bcast = net | ~mask;
                uint first = prefix >= 31 ? net : net + 1, last = prefix >= 31 ? bcast : bcast - 1;
                for (uint a = first; a <= last && result.Count < limit; a++) result.Add(FromUInt(a));
            }
            else if (raw.Contains('-'))
            {
                var parts = raw.Split('-');
                if (!IPAddress.TryParse(parts[0], out var start)) continue;
                uint s = ToUInt(start), e;
                if (IPAddress.TryParse(parts[1], out var end)) e = ToUInt(end);
                else if (byte.TryParse(parts[1], out var lastOctet)) e = (s & 0xFFFFFF00) | lastOctet;
                else continue;
                for (uint a = s; a <= e && result.Count < limit; a++) result.Add(FromUInt(a));
            }
            else if (IPAddress.TryParse(raw, out var single))
            {
                result.Add(single.ToString());
            }
            else
            {
                try
                {
                    var addrs = await Dns.GetHostAddressesAsync(raw);
                    var v4 = addrs.FirstOrDefault(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                    if (v4 is not null) result.Add(v4.ToString());
                }
                catch { /* unresolvable host name */ }
            }
        }
        return result.Distinct().ToList();
    }

    private static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    private static string FromUInt(uint a) => $"{a >> 24}.{(a >> 16) & 255}.{(a >> 8) & 255}.{a & 255}";
}

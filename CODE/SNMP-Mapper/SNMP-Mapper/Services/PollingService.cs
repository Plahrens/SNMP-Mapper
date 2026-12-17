using System.Diagnostics;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Periodically polls interface counters on all devices and refreshes neighbor tables.</summary>
public class PollingService(NetworkStore store, SnmpClient snmp, TopologyService topology, SimulationService sim,
    ReachabilityService reach, PrometheusService prom, PostgresService pg, MacResolverService macs, ILogger<PollingService> log) : BackgroundService
{
    private readonly HashSet<Guid> _scraping = [];

    public async Task ScrapeAsync(Device d, CancellationToken ct = default)
    {
        lock (_scraping) if (!_scraping.Add(d.Id)) return;
        var sw = Stopwatch.StartNew();
        try
        {
            d.Metrics = await prom.ScrapeAsync(d.Prometheus.Url, d.Metrics, ct);
            d.PrometheusStats.Record(d.Metrics.Error is null, sw.Elapsed.TotalMilliseconds, d.Metrics.Error, store.Settings.HistoryLength);
            store.NotifyChanged();
        }
        catch (Exception ex)
        {
            d.PrometheusStats.Record(false, null, ex.Message, store.Settings.HistoryLength);
            log.LogDebug(ex, "Prometheus scrape failed for {Ip}", d.IpAddress);
        }
        finally { lock (_scraping) _scraping.Remove(d.Id); }
    }

    private DateTime _lastNeighborRefresh = DateTime.UtcNow;
    private DateTime _lastMacRefresh = DateTime.UtcNow.AddMinutes(-4);

    public DateTime? LastCycle { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var started = DateTime.UtcNow;
            try
            {
                await PollAllAsync(stoppingToken);
                if (DateTime.UtcNow - _lastNeighborRefresh > TimeSpan.FromMinutes(Math.Max(1, store.Settings.NeighborRefreshMinutes)))
                {
                    _lastNeighborRefresh = DateTime.UtcNow;
                    _ = topology.RebuildTopologyAsync(stoppingToken);
                }
                if (DateTime.UtcNow - _lastMacRefresh > TimeSpan.FromMinutes(5))
                {
                    _lastMacRefresh = DateTime.UtcNow;
                    _ = macs.ResolveAllAsync(stoppingToken);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { log.LogError(ex, "Polling cycle failed"); }

            LastCycle = DateTime.UtcNow;
            store.NotifyChanged();
            var wait = TimeSpan.FromSeconds(Math.Max(1, store.Settings.PollIntervalSeconds)) - (DateTime.UtcNow - started);
            if (wait > TimeSpan.Zero) await Task.Delay(wait, stoppingToken);
        }
    }

    private async Task PollAllAsync(CancellationToken ct)
    {
        sim.Tick(DateTime.UtcNow);
        var now = DateTime.UtcNow;
        foreach (var d in store.Devices.Where(d => !d.IsSimulated && d.HasIp && d.PingMonitor.PollEnabled && !d.PingStats.InFlight
            && (d.HasPing || (!d.SnmpEnabled && d.DetectedBy.Count == 0 && d.Services.Count == 0))))
        {
            var interval = TimeSpan.FromSeconds(Math.Max(5, d.PingMonitor.IntervalSeconds));
            if (d.PingStats.LastCheck is null || now - d.PingStats.LastCheck >= interval)
                _ = PingAsync(d, ct);
        }
        foreach (var d in store.Devices.Where(d => !d.IsSimulated && d.HasIp && d.Prometheus.Enabled && !string.IsNullOrWhiteSpace(d.Prometheus.Url)))
        {
            var interval = TimeSpan.FromSeconds(Math.Max(5, d.Prometheus.IntervalSeconds));
            if (d.Metrics is null || now - d.Metrics.Scraped >= interval)
                _ = ScrapeAsync(d, ct);
        }
        foreach (var d in store.Devices.Where(d => !d.IsSimulated && d.HasIp && d.Services.Count > 0))
        {
            foreach (var s in d.Services.Where(s => s.PollEnabled && !s.Stats.InFlight
                && (s.Stats.LastCheck is null || now - s.Stats.LastCheck >= TimeSpan.FromSeconds(Math.Max(5, s.PollIntervalSeconds)))))
                _ = CheckServiceAsync(d, s, ct);
        }
        var devices = store.Devices.Where(d => !d.IsSimulated && d.HasIp && d.SnmpEnabled
            && (d.SnmpStats.LastCheck is null || now - d.SnmpStats.LastCheck >= TimeSpan.FromSeconds(Math.Max(1, d.SnmpMonitor.IntervalSeconds) - 0.5))).ToList();
        await Parallel.ForEachAsync(devices, new ParallelOptions { MaxDegreeOfParallelism = 16, CancellationToken = ct },
            async (d, _) => await PollDeviceAsync(d));
    }

    /// <summary>ICMP-pings the device and records the result as the device's Ping service.</summary>
    public async Task PingAsync(Device d, CancellationToken ct = default)
    {
        if (d.PingStats.InFlight) return;
        d.PingStats.InFlight = true;
        try
        {
            var r = await ReachabilityService.PingAsync(d.IpAddress, store.Settings.Protocols.PingTimeoutMs);
            if (ct.IsCancellationRequested) return;
            var was = d.PingStats.IsUp;
            d.PingStats.Record(r.Success, r.RttMs, r.Success ? null : r.Detail, store.Settings.HistoryLength);
            if (!d.SnmpEnabled)
            {
                d.ResponseTimeMs = r.RttMs;
                d.LastPolled = DateTime.UtcNow;
            }
            if (was != d.PingStats.IsUp) store.NotifyChanged();
        }
        catch (Exception ex) { log.LogDebug(ex, "Ping of {Ip} failed", d.IpAddress); }
        finally { d.PingStats.InFlight = false; }
    }

    /// <summary>Checks whether the device is present using the methods it was discovered with.</summary>
    public async Task CheckPresenceAsync(Device d, CancellationToken ct = default)
    {
        if (d.PresenceCheckInFlight) return;
        d.PresenceCheckInFlight = true;
        try
        {
            var r = await reach.CheckPresenceAsync(d, store.Settings.Protocols, ct);
            var changed = d.PresenceUp != r.Success;
            d.PresenceUp = r.Success;
            d.PresenceRttMs = r.RttMs;
            d.PresenceDetail = r.Detail;
            d.LastPresenceCheck = DateTime.UtcNow;
            if (!d.SnmpEnabled)
            {
                d.ResponseTimeMs = r.RttMs;
                d.LastPolled = d.LastPresenceCheck;
                d.LastError = r.Success ? null : r.Detail;
            }
            if (changed) store.NotifyChanged();
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { log.LogDebug(ex, "Presence check of {Ip} failed", d.IpAddress); }
        finally { d.PresenceCheckInFlight = false; }
    }

    /// <summary>TCP-connects to a discovered service and records availability/latency.</summary>
    public async Task CheckServiceAsync(Device d, DeviceService s, CancellationToken ct = default)
    {
        if (s.Stats.InFlight) return;
        s.Stats.InFlight = true;
        try
        {
            var timeout = Math.Max(200, store.Settings.Protocols.TcpTimeoutMs);
            using var client = new System.Net.Sockets.TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeout);
            var sw = Stopwatch.StartNew();
            string? error = null;
            try { await client.ConnectAsync(d.IpAddress, s.Port, cts.Token); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { error = $"Timed out after {timeout} ms"; }
            catch (System.Net.Sockets.SocketException ex) { error = ex.SocketErrorCode.ToString(); }
            if (ct.IsCancellationRequested) return;
            var wasUp = s.Stats.IsUp;
            s.Stats.Record(error is null, sw.Elapsed.TotalMilliseconds, error, store.Settings.HistoryLength);
            if (error is null) s.LastSeenUtc = DateTime.UtcNow;
            if (error is null && s.Postgres is { CollectMetrics: true } ps)
                s.PostgresMetrics = await pg.CollectAsync(d.IpAddress, s.Port, ps, ct);
            store.NotifyChanged();
        }
        catch (Exception ex) { log.LogDebug(ex, "Service check {Ip}:{Port} failed", d.IpAddress, s.Port); }
        finally { s.Stats.InFlight = false; }
    }

    public async Task PollDeviceAsync(Device d)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            var r = await snmp.GetAsync(d.IpAddress, d.Credentials, null, SnmpClient.SysUpTime);
            sw.Stop();
            d.ResponseTimeMs = sw.Elapsed.TotalMilliseconds;
            d.SnmpStats.Record(true, d.ResponseTimeMs, null, store.Settings.HistoryLength);
            if (r.Count > 0 && r[0].Data is Lextm.SharpSnmpLib.TimeTicks tt) d.Uptime = tt.ToTimeSpan();

            bool needFull = d.Interfaces.Count == 0;
            var data = await snmp.ReadInterfacesAsync(d, needFull);
            var now = DateTime.UtcNow;
            var list = d.Interfaces;
            if (data.Keys.Any(k => d.GetInterface(k) is null))
            {
                if (!needFull) data = await snmp.ReadInterfacesAsync(d, true);
                list = data.Values.OrderBy(x => x.IfIndex).Select(x => d.GetInterface(x.IfIndex) ?? new NetInterface { IfIndex = x.IfIndex }).ToList();
            }
            foreach (var iface in list)
            {
                if (!data.TryGetValue(iface.IfIndex, out var x)) continue;
                TopologyService.ApplyStatic(iface, x);
                bool hc = x.HcIn is not null && x.HcOut is not null;
                iface.ApplyCounters(hc ? x.HcIn!.Value : x.InOctets ?? 0, hc ? x.HcOut!.Value : x.OutOctets ?? 0,
                    x.InErrors ?? 0, x.OutErrors ?? 0, x.InDiscards ?? 0, x.OutDiscards ?? 0, hc, now, store.Settings.HistoryLength);
            }
            d.Interfaces = list;
            if (d.SnmpMonitor.FeedHealth)
                d.SnmpHealth = await snmp.ReadHostHealthAsync(d);
            d.Status = DeviceStatus.Up;
            d.LastError = null;
            d.PollFailures = 0;
            d.LastPolled = now;
        }
        catch (Exception ex)
        {
            d.PollFailures++;
            d.SnmpStats.Record(false, null, ex.Message, store.Settings.HistoryLength);
            d.LastError = ex.Message;
            d.ResponseTimeMs = null;
            if (d.PollFailures >= 2)
            {
                d.Status = DeviceStatus.Down;
                foreach (var i in d.Interfaces) i.ResetRates();
            }
            log.LogDebug("Poll of {Ip} failed: {Msg}", d.IpAddress, ex.Message);
        }
    }
}

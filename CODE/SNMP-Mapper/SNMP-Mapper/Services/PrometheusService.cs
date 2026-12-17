using System.Globalization;
using System.Net.Http;
using System.Net.Security;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Scrapes Prometheus text-format exporters (node_exporter, windows_exporter, ...) and derives system metrics.</summary>
public class PrometheusService
{
    private readonly HttpClient _http;

    public PrometheusService()
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
    }

    /// <summary>Returns true if the URL serves Prometheus text exposition format.</summary>
    public async Task<bool> LooksLikeExporterAsync(string url, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(2000);
            using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            if (!resp.IsSuccessStatusCode) return false;
            var body = await resp.Content.ReadAsStringAsync(cts.Token);
            return body.Contains("# TYPE ") || body.Contains("# HELP ");
        }
        catch { return false; }
    }

    public async Task<PrometheusSnapshot> ScrapeAsync(string url, PrometheusSnapshot? previous, CancellationToken ct)
    {
        var snap = new PrometheusSnapshot();
        try
        {
            var text = await _http.GetStringAsync(url, ct);
            Parse(text, snap, previous);
        }
        catch (Exception ex)
        {
            snap.Error = ex.Message;
            if (previous is not null)
            {
                snap.CpuIdleTotal = previous.CpuIdleTotal; snap.CpuAllTotal = previous.CpuAllTotal;
                snap.NetRxTotal = previous.NetRxTotal; snap.NetTxTotal = previous.NetTxTotal;
                snap.DiskReadTotal = previous.DiskReadTotal; snap.DiskWriteTotal = previous.DiskWriteTotal;
                snap.Nics = previous.Nics;
            }
        }
        return snap;
    }

    internal static void Parse(string text, PrometheusSnapshot s, PrometheusSnapshot? prev)
    {
        double cpuIdle = 0, cpuAll = 0, rx = 0, tx = 0;
        bool haveCpu = false, haveNet = false;
        double? memAvail = null, memFree = null, winPhysFree = null, winPhysTotal = null;
        double? bootTime = null, now = null, winUptime = null, winCsTotalMem = null;
        double fsSize = 0, fsAvail = 0; bool haveFs = false;
        double winDiskSize = 0, winDiskFree = 0; bool haveWinDisk = false;
        double diskRead = 0, diskWrite = 0; bool haveDiskIo = false;
        var cpus = new HashSet<string>();
        var fs = new Dictionary<string, PromFilesystem>();
        var nics = new Dictionary<string, PromNic>();
        PromFilesystem Fs(string labels, string key) { var m = Label(labels, key) ?? "?"; if (!fs.TryGetValue(m, out var f)) fs[m] = f = new PromFilesystem { Mount = m, Type = Label(labels, "fstype") }; return f; }
        PromNic Nic(string labels, string key) { var n = Label(labels, key) ?? "?"; if (!nics.TryGetValue(n, out var x)) nics[n] = x = new PromNic { Name = n }; return x; }

        foreach (var raw in text.AsSpan().EnumerateLines())
        {
            var line = raw.Trim();
            if (line.IsEmpty || line[0] == '#') continue;
            if (!TrySplit(line.ToString(), out var name, out var labels, out var value)) continue;
            s.SeriesCount++;
            if (s.Samples.Count < 400) s.Samples.Add(new(labels.Length > 0 ? $"{name}{{{labels}}}" : name, value));

            switch (name)
            {
                // node_exporter (Linux)
                case "node_cpu_seconds_total":
                    s.ExporterType = "node_exporter"; haveCpu = true; cpuAll += value;
                    if (Label(labels, "cpu") is { } cn) cpus.Add(cn);
                    if (labels.Contains("mode=\"idle\"")) cpuIdle += value; break;
                case "node_uname_info":
                    s.HostName = Label(labels, "nodename"); s.OsName = Label(labels, "sysname");
                    s.Kernel = Label(labels, "release"); s.Architecture = Label(labels, "machine"); break;
                case "node_os_info": s.OsName = Label(labels, "pretty_name") ?? s.OsName; break;
                case "node_disk_read_bytes_total" when IsRealDisk(labels): diskRead += value; haveDiskIo = true; break;
                case "node_disk_written_bytes_total" when IsRealDisk(labels): diskWrite += value; break;
                case "node_memory_MemTotal_bytes": s.MemTotalBytes = value; break;
                case "node_memory_MemAvailable_bytes": memAvail = value; break;
                case "node_memory_MemFree_bytes": memFree = value; break;
                case "node_load1": s.Load1 = value; break;
                case "node_boot_time_seconds": bootTime = value; break;
                case "node_time_seconds": now = value; break;
                case "node_filesystem_size_bytes" when IsRealFs(labels): fsSize += value; haveFs = true; Fs(labels, "mountpoint").SizeBytes = value; break;
                case "node_filesystem_avail_bytes" when IsRealFs(labels): fsAvail += value; Fs(labels, "mountpoint").FreeBytes = value; break;
                case "node_network_receive_bytes_total" when !labels.Contains("device=\"lo\""): rx += value; haveNet = true; Nic(labels, "device").RxTotal = value; break;
                case "node_network_transmit_bytes_total" when !labels.Contains("device=\"lo\""): tx += value; Nic(labels, "device").TxTotal = value; break;

                // windows_exporter
                case "windows_cpu_time_total":
                    s.ExporterType = "windows_exporter"; haveCpu = true; cpuAll += value;
                    if (Label(labels, "core") is { } wc) cpus.Add(wc);
                    if (labels.Contains("mode=\"idle\"")) cpuIdle += value; break;
                case "windows_cs_logical_processors": s.CpuCores = (int)value; break;
                case "windows_cs_hostname": s.HostName = Label(labels, "fqdn") ?? Label(labels, "hostname"); break;
                case "windows_os_info":
                    s.OsName = Label(labels, "product") ?? s.OsName; s.Kernel = Label(labels, "build_number") is { } b ? $"build {b}" : s.Kernel; break;
                case "windows_logical_disk_read_bytes_total" when !labels.Contains("HarddiskVolume") && !labels.Contains("_Total"): diskRead += value; haveDiskIo = true; break;
                case "windows_logical_disk_write_bytes_total" when !labels.Contains("HarddiskVolume") && !labels.Contains("_Total"): diskWrite += value; break;
                case "windows_os_physical_memory_free_bytes": winPhysFree = value; break;
                case "windows_memory_physical_free_bytes": winPhysFree = value; break;
                case "windows_os_visible_memory_bytes": winPhysTotal = value; break;
                case "windows_memory_physical_total_bytes": winPhysTotal = value; break;
                case "windows_cs_physical_memory_bytes": winCsTotalMem = value; break;
                case "windows_system_system_up_time": winUptime = value; break;
                case "windows_system_boot_time_timestamp_seconds": bootTime = value; break;
                case "windows_logical_disk_size_bytes" when !labels.Contains("HarddiskVolume"): winDiskSize += value; haveWinDisk = true; Fs(labels, "volume").SizeBytes = value; break;
                case "windows_logical_disk_free_bytes" when !labels.Contains("HarddiskVolume"): winDiskFree += value; Fs(labels, "volume").FreeBytes = value; break;
                case "windows_net_bytes_received_total": rx += value; haveNet = true; Nic(labels, "nic").RxTotal = value; break;
                case "windows_net_bytes_sent_total": tx += value; Nic(labels, "nic").TxTotal = value; break;

                // temperature
                case "node_hwmon_temp_celsius" or "node_thermal_zone_temp" or "windows_thermalzone_temperature_celsius":
                    if (value is > -50 and < 200) s.TemperatureC = Math.Max(s.TemperatureC ?? double.MinValue, value); break;

                // generic process metrics (any client library)
                case "process_start_time_seconds" when bootTime is null && s.ExporterType == "unknown": s.ExporterType = "application"; break;
            }
        }

        if (s.MemTotalBytes is { } total)
            s.MemUsedBytes = total - (memAvail ?? memFree ?? total);
        else if ((winPhysTotal ?? winCsTotalMem) is { } wt && winPhysFree is { } wf)
        { s.MemTotalBytes = wt; s.MemUsedBytes = wt - wf; }

        if (haveFs) { s.DiskTotalBytes = fsSize; s.DiskUsedBytes = fsSize - fsAvail; }
        else if (haveWinDisk) { s.DiskTotalBytes = winDiskSize; s.DiskUsedBytes = winDiskSize - winDiskFree; }

        var nowSec = now ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        if (winUptime is { } wu) s.UptimeSeconds = nowSec - wu > 0 && wu > 1e9 ? nowSec - wu : wu;
        else if (bootTime is { } bt) s.UptimeSeconds = nowSec - bt;

        if (haveCpu)
        {
            s.CpuCores ??= cpus.Count > 0 ? cpus.Count : null;
            s.CpuIdleTotal = cpuIdle; s.CpuAllTotal = cpuAll;
            if (prev?.CpuAllTotal is { } pa && prev.CpuIdleTotal is { } pi && cpuAll > pa)
                s.CpuPercent = Math.Clamp(100.0 * (1 - (cpuIdle - pi) / (cpuAll - pa)), 0, 100);
        }
        if (haveNet)
        {
            s.NetRxTotal = rx; s.NetTxTotal = tx;
            var dt = prev is null ? 0 : (s.Scraped - prev.Scraped).TotalSeconds;
            if (dt > 0 && prev!.NetRxTotal is { } prx && prev.NetTxTotal is { } ptx && rx >= prx && tx >= ptx)
            { s.NetRxBytesPerSec = (rx - prx) / dt; s.NetTxBytesPerSec = (tx - ptx) / dt; }
        }

        var interval = prev is null ? 0 : (s.Scraped - prev.Scraped).TotalSeconds;
        if (haveDiskIo)
        {
            s.DiskReadTotal = diskRead; s.DiskWriteTotal = diskWrite;
            if (interval > 0 && prev!.DiskReadTotal is { } pr && prev.DiskWriteTotal is { } pw && diskRead >= pr && diskWrite >= pw)
            { s.DiskReadBytesPerSec = (diskRead - pr) / interval; s.DiskWriteBytesPerSec = (diskWrite - pw) / interval; }
        }

        s.Filesystems = fs.Values.Where(f => f.SizeBytes > 0).OrderBy(f => f.Mount).ToList();
        foreach (var n in nics.Values)
        {
            var p = prev?.Nics.FirstOrDefault(x => x.Name == n.Name);
            if (interval > 0 && p is not null && n.RxTotal >= p.RxTotal && n.TxTotal >= p.TxTotal)
            { n.RxBytesPerSec = (n.RxTotal - p.RxTotal) / interval; n.TxBytesPerSec = (n.TxTotal - p.TxTotal) / interval; }
        }
        s.Nics = nics.Values.Where(n => n.RxTotal > 0 || n.TxTotal > 0)
            .OrderByDescending(n => (n.RxBytesPerSec ?? 0) + (n.TxBytesPerSec ?? 0)).ThenBy(n => n.Name).ToList();
    }

    private static string? Label(string labels, string key)
    {
        var token = key + "=\"";
        var i = labels.IndexOf(token, StringComparison.Ordinal);
        while (i > 0 && labels[i - 1] != ',' && labels[i - 1] != ' ') i = labels.IndexOf(token, i + 1, StringComparison.Ordinal);
        if (i < 0) return null;
        i += token.Length;
        var sb = new System.Text.StringBuilder();
        for (; i < labels.Length && labels[i] != '"'; i++)
        {
            if (labels[i] == '\\' && i + 1 < labels.Length) i++;
            sb.Append(labels[i]);
        }
        return sb.ToString();
    }

    private static bool IsRealDisk(string labels)
    {
        var d = Label(labels, "device") ?? "";
        if (d.StartsWith("loop") || d.StartsWith("ram") || d.StartsWith("dm-") || d.StartsWith("sr") || d.StartsWith("zram")) return false;
        // Skip partitions (sda1, nvme0n1p1) so whole-disk counters aren't double counted.
        if (d.StartsWith("nvme") || d.StartsWith("mmcblk")) return !d.Contains('p', StringComparison.Ordinal) || d.LastIndexOf('p') < d.LastIndexOf('n');
        return d.Length == 0 || !char.IsDigit(d[^1]);
    }

    private static bool IsRealFs(string labels) =>
        !labels.Contains("fstype=\"tmpfs\"") && !labels.Contains("fstype=\"overlay\"") &&
        !labels.Contains("fstype=\"squashfs\"") && !labels.Contains("fstype=\"devtmpfs\"") &&
        !labels.Contains("fstype=\"ramfs\"") && !labels.Contains("fstype=\"nsfs\"");

    private static bool TrySplit(string line, out string name, out string labels, out double value)
    {
        name = labels = ""; value = 0;
        int brace = line.IndexOf('{');
        string rest;
        if (brace >= 0)
        {
            int close = line.LastIndexOf('}');
            if (close < brace) return false;
            name = line[..brace];
            labels = line[(brace + 1)..close];
            rest = line[(close + 1)..].Trim();
        }
        else
        {
            int sp = line.IndexOf(' ');
            if (sp < 0) return false;
            name = line[..sp];
            rest = line[(sp + 1)..].Trim();
        }
        var valueText = rest.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (valueText is null) return false;
        return double.TryParse(valueText, NumberStyles.Float, CultureInfo.InvariantCulture, out value) && !double.IsNaN(value);
    }
}

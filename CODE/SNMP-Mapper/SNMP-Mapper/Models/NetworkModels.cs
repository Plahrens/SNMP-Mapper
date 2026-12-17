using System.Text.Json.Serialization;

namespace SNMP_Mapper.Models;

public enum DeviceStatus { Unknown, Up, Down, Warning, Critical }

public enum LinkState { Unknown, Up, Down }

public enum HealthLevel { Normal, Warning, Critical, Down, Unknown }

public record DeviceCredentials(string Community, string Version, int Port);

public class Device
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string IpAddress { get; set; } = "";
    public string Community { get; set; } = "public";
    public string SnmpVersion { get; set; } = "2c";
    public int Port { get; set; } = 161;
    public string Role { get; set; } = "Unknown";
    public string? SysDescr { get; set; }
    public string? SysObjectId { get; set; }
    public string? Location { get; set; }
    public string? Contact { get; set; }
    public string? ChassisId { get; set; }
    public string? MacAddress { get; set; }
    public string? MacSource { get; set; }
    public string? Vendor { get; set; }
    public bool IsSimulated { get; set; }
    public bool ManuallyAdded { get; set; }
    public double? X { get; set; }
    public double? Y { get; set; }
    public List<NetInterface> Interfaces { get; set; } = [];
    public List<NeighborInfo> Neighbors { get; set; } = [];
    public bool SnmpEnabled { get; set; } = true;
    public List<DetectionMethod> DetectedBy { get; set; } = [];
    public PresenceCheckSettings Presence { get; set; } = new();
    public List<DeviceService> Services { get; set; } = [];
    public DateTime? LastInterrogated { get; set; }
    public PrometheusSettings Prometheus { get; set; } = new();
    public MonitorSettings PingMonitor { get; set; } = new();
    public MonitorSettings SnmpMonitor { get; set; } = new();

    [JsonIgnore] public PrometheusSnapshot? Metrics { get; set; }
    [JsonIgnore] public DeviceHealth? SnmpHealth { get; set; }

    /// <summary>Health metrics from the highest-priority service with reporting enabled (SNMP first, then Prometheus).</summary>
    [JsonIgnore]
    public DeviceHealth? Health
    {
        get
        {
            DeviceHealth? snmpH = SnmpEnabled && SnmpMonitor.FeedHealth ? SnmpHealth : null;
            DeviceHealth? promH = Prometheus.FeedHealth && Metrics is { Error: null } m ? new DeviceHealth
            {
                Source = "Prometheus", Updated = m.Scraped, CpuPercent = m.CpuPercent, MemTotalBytes = m.MemTotalBytes,
                MemUsedBytes = m.MemUsedBytes, DiskTotalBytes = m.DiskTotalBytes, DiskUsedBytes = m.DiskUsedBytes, TemperatureC = m.TemperatureC
            } : null;
            if (snmpH is null) return promH;
            if (promH is null) return snmpH;
            return new DeviceHealth
            {
                Source = "SNMP + Prometheus", Updated = snmpH.Updated,
                CpuPercent = snmpH.CpuPercent ?? promH.CpuPercent,
                MemTotalBytes = snmpH.MemTotalBytes ?? promH.MemTotalBytes, MemUsedBytes = snmpH.MemUsedBytes ?? promH.MemUsedBytes,
                DiskTotalBytes = snmpH.DiskTotalBytes ?? promH.DiskTotalBytes, DiskUsedBytes = snmpH.DiskUsedBytes ?? promH.DiskUsedBytes,
                TemperatureC = snmpH.TemperatureC ?? promH.TemperatureC
            };
        }
    }
    [JsonIgnore] public ServiceStats SnmpStats { get; } = new();
    [JsonIgnore] public ServiceStats PingStats { get; } = new();

    /// <summary>Ping is listed as a service once the device has been found via ICMP.</summary>
    [JsonIgnore] public bool HasPing => DetectedBy.Any(m => m.Protocol == DetectionProtocol.Ping) || PingStats.Responses > 0;
    [JsonIgnore] public bool HasPrometheus => !string.IsNullOrWhiteSpace(Prometheus.Url);

    /// <summary>True when the device has no IP address (e.g. an unmanaged switch placed on the map manually).</summary>
    [JsonIgnore] public bool HasIp => !string.IsNullOrWhiteSpace(IpAddress);

    /// <summary>The SNMP-Mapper API service when another instance of this app runs on the device.</summary>
    [JsonIgnore] public DeviceService? MapperService => Services.FirstOrDefault(s => s.IsMapperApi);
    [JsonIgnore] public bool IsMapperPeer => MapperService is not null;

    /// <summary>True when at least one service/monitor exists; devices without any have no status and are excluded from counts.</summary>
    [JsonIgnore] public bool HasMonitors => IsSimulated
        || (HasIp && (SnmpEnabled || HasPing || Services.Count > 0 || (Prometheus.Enabled && HasPrometheus)));
    [JsonIgnore] public ServiceStats PrometheusStats { get; } = new();
    [JsonIgnore] public bool InterrogationInFlight { get; set; }
    [JsonIgnore] public string? InterrogationProgress { get; set; }

    [JsonIgnore] public bool? PresenceUp { get; set; }
    [JsonIgnore] public DateTime? LastPresenceCheck { get; set; }
    [JsonIgnore] public double? PresenceRttMs { get; set; }
    [JsonIgnore] public string? PresenceDetail { get; set; }
    [JsonIgnore] public bool PresenceCheckInFlight { get; set; }

    /// <summary>Raw reachability from SNMP polling (or presence check for non-SNMP devices).</summary>
    [JsonIgnore] public DeviceStatus PollStatus { get; set; } = DeviceStatus.Unknown;

    /// <summary>
    /// Overall status: Down when nothing answers, Warning when reachable but some checks
    /// (SNMP, presence, services, Prometheus) fail, Up when everything responds.
    /// Setting it sets the raw poll status.
    /// </summary>
    [JsonIgnore]
    public DeviceStatus Status
    {
        get
        {
            if (IsSimulated) return PollStatus;
            if (!HasMonitors) return DeviceStatus.Unknown;
            var results = new List<bool?>();
            if (SnmpEnabled && SnmpMonitor.PollEnabled) results.Add(SnmpStats.IsUp);
            if (HasPing && PingMonitor.PollEnabled) results.Add(PingStats.IsUp);
            results.AddRange(Services.Where(s => s.PollEnabled).Select(s => s.Stats.IsUp));
            if (Prometheus.Enabled && HasPrometheus && !Services.Any(s => s.IsPrometheusExporter))
                results.Add(PrometheusStats.IsUp);
            var known = results.Where(r => r.HasValue).Select(r => r!.Value).ToList();
            if (known.Count == 0) return PollStatus;
            if (!known.Any(r => r)) return DeviceStatus.Down;
            var status = known.All(r => r) ? DeviceStatus.Up : DeviceStatus.Warning;
            return PrometheusLevel switch
            {
                HealthLevel.Critical => DeviceStatus.Critical,
                HealthLevel.Warning => DeviceStatus.Warning,
                _ => status
            };
        }
        set => PollStatus = value;
    }

    /// <summary>Prometheus metrics currently breaching their warning/critical limits.</summary>
    [JsonIgnore]
    public List<MetricBreach> PrometheusBreaches =>
        Prometheus.Enabled && HasPrometheus && Metrics is { } m ? m.Evaluate(Prometheus.Thresholds) : [];

    /// <summary>Prometheus service state: Down when the exporter fails, otherwise the worst threshold breach.</summary>
    [JsonIgnore]
    public HealthLevel PrometheusLevel
    {
        get
        {
            if (!Prometheus.Enabled || !HasPrometheus) return HealthLevel.Unknown;
            if (PrometheusStats.IsUp is null) return HealthLevel.Unknown;
            if (PrometheusStats.IsUp == false) return HealthLevel.Down;
            var b = PrometheusBreaches;
            if (b.Any(x => x.Level == HealthLevel.Critical)) return HealthLevel.Critical;
            return b.Count > 0 ? HealthLevel.Warning : HealthLevel.Normal;
        }
    }
    [JsonIgnore] public TimeSpan? Uptime { get; set; }
    [JsonIgnore] public DateTime? LastPolled { get; set; }
    [JsonIgnore] public string? LastError { get; set; }
    [JsonIgnore] public double? ResponseTimeMs { get; set; }
    [JsonIgnore] public int PollFailures { get; set; }

    public DeviceCredentials Credentials => new(Community, SnmpVersion, Port);

    public NetInterface? GetInterface(int? ifIndex) =>
        ifIndex is null ? null : Interfaces.FirstOrDefault(i => i.IfIndex == ifIndex);
}

public record InterfaceSample(DateTime Time, double InBps, double OutBps, double InUtil, double OutUtil, double ErrorRate);

public class NetInterface
{
    public int IfIndex { get; set; }
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string? Alias { get; set; }
    public string? MacAddress { get; set; }
    /// <summary>MAC addresses the bridge learned on this port (forwarding database).</summary>
    public List<string> LearnedMacs { get; set; } = [];
    public long SpeedBps { get; set; }
    public bool AdminUp { get; set; } = true;
    public bool OperUp { get; set; }

    [JsonIgnore] public ulong InOctets { get; private set; }
    [JsonIgnore] public ulong OutOctets { get; private set; }
    [JsonIgnore] public ulong InErrors { get; private set; }
    [JsonIgnore] public ulong OutErrors { get; private set; }
    [JsonIgnore] public ulong InDiscards { get; private set; }
    [JsonIgnore] public ulong OutDiscards { get; private set; }
    [JsonIgnore] public double InBps { get; private set; }
    [JsonIgnore] public double OutBps { get; private set; }
    [JsonIgnore] public double InUtil { get; private set; }
    [JsonIgnore] public double OutUtil { get; private set; }
    [JsonIgnore] public double ErrorRate { get; private set; }
    [JsonIgnore] public double DiscardRate { get; private set; }
    [JsonIgnore] public DateTime? LastSample { get; private set; }
    [JsonIgnore] public IReadOnlyList<InterfaceSample> History { get; private set; } = [];

    public string DisplayName => string.IsNullOrWhiteSpace(Name) ? (string.IsNullOrWhiteSpace(Description) ? $"if{IfIndex}" : Description) : Name;

    public double MaxUtil => Math.Max(InUtil, OutUtil);

    public void ApplyCounters(ulong inOct, ulong outOct, ulong inErr, ulong outErr, ulong inDisc, ulong outDisc,
        bool is64Bit, DateTime now, int historyLength)
    {
        if (LastSample is { } last && now > last)
        {
            var secs = (now - last).TotalSeconds;
            InBps = Delta(InOctets, inOct, is64Bit) * 8 / secs;
            OutBps = Delta(OutOctets, outOct, is64Bit) * 8 / secs;
            ErrorRate = (Delta(InErrors, inErr, false) + Delta(OutErrors, outErr, false)) / secs;
            DiscardRate = (Delta(InDiscards, inDisc, false) + Delta(OutDiscards, outDisc, false)) / secs;
            InUtil = SpeedBps > 0 ? Math.Min(100, InBps * 100 / SpeedBps) : 0;
            OutUtil = SpeedBps > 0 ? Math.Min(100, OutBps * 100 / SpeedBps) : 0;

            var sample = new InterfaceSample(now, InBps, OutBps, InUtil, OutUtil, ErrorRate);
            var hist = History;
            var skip = Math.Max(0, hist.Count + 1 - historyLength);
            History = [.. hist.Skip(skip), sample];
        }

        InOctets = inOct;
        OutOctets = outOct;
        InErrors = inErr;
        OutErrors = outErr;
        InDiscards = inDisc;
        OutDiscards = outDisc;
        LastSample = now;
    }

    public void ResetRates()
    {
        InBps = OutBps = InUtil = OutUtil = ErrorRate = DiscardRate = 0;
    }

    private static double Delta(ulong prev, ulong cur, bool is64)
    {
        if (cur >= prev) return cur - prev;
        return is64 ? (double)(ulong.MaxValue - prev) + cur + 1 : (double)(uint.MaxValue - prev) + cur + 1;
    }
}

public class NeighborInfo
{
    public string Protocol { get; set; } = "";
    public int LocalIfIndex { get; set; }
    public string? RemoteName { get; set; }
    public string? RemoteChassisId { get; set; }
    public string? RemotePort { get; set; }
    public string? RemotePortDescription { get; set; }
    public string? RemoteManagementIp { get; set; }
    public string? RemotePlatform { get; set; }
}

public class Link
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid DeviceAId { get; set; }
    public int? IfIndexA { get; set; }
    public Guid DeviceBId { get; set; }
    public int? IfIndexB { get; set; }
    public string Source { get; set; } = "Manual";
    public string? Label { get; set; }
    public LinkMedium Medium { get; set; } = LinkMedium.Wired;
    public string? CableA { get; set; }
    public string? CableB { get; set; }
    public string? Notes { get; set; }
    public string? ExpectedType { get; set; }

    [JsonIgnore] public long? ExpectedSpeedBps => LinkTypes.SpeedOf(ExpectedType);

    public bool SameEndpoints(Link other)
    {
        static bool Eq(Guid d1, int? i1, Guid d2, int? i2) => d1 == d2 && (i1 is null || i2 is null || i1 == i2);
        return (Eq(DeviceAId, IfIndexA, other.DeviceAId, other.IfIndexA) && Eq(DeviceBId, IfIndexB, other.DeviceBId, other.IfIndexB))
            || (Eq(DeviceAId, IfIndexA, other.DeviceBId, other.IfIndexB) && Eq(DeviceBId, IfIndexB, other.DeviceAId, other.IfIndexA));
    }
}

public enum DetectionProtocol { Snmp, Ping, Tcp, Http, Mapper }

public enum LinkMedium { Wired, Fiber, Wifi }

public static class LinkTypes
{
    public static readonly (string Name, long Bps, LinkMedium Medium)[] All =
    [
        ("10BASE-T", 10_000_000, LinkMedium.Wired),
        ("100BASE-TX", 100_000_000, LinkMedium.Wired),
        ("1000BASE-T", 1_000_000_000, LinkMedium.Wired),
        ("2.5GBASE-T", 2_500_000_000, LinkMedium.Wired),
        ("5GBASE-T", 5_000_000_000, LinkMedium.Wired),
        ("10GBASE-T", 10_000_000_000, LinkMedium.Wired),
        ("1G SFP", 1_000_000_000, LinkMedium.Fiber),
        ("10G SFP+", 10_000_000_000, LinkMedium.Fiber),
        ("25G SFP28", 25_000_000_000, LinkMedium.Fiber),
        ("40G QSFP+", 40_000_000_000, LinkMedium.Fiber),
        ("100G QSFP28", 100_000_000_000, LinkMedium.Fiber),
        ("10G DAC", 10_000_000_000, LinkMedium.Wired),
        ("Wi-Fi 4 (802.11n)", 600_000_000, LinkMedium.Wifi),
        ("Wi-Fi 5 (802.11ac)", 1_300_000_000, LinkMedium.Wifi),
        ("Wi-Fi 6 (802.11ax)", 2_400_000_000, LinkMedium.Wifi),
        ("Wi-Fi 7 (802.11be)", 5_800_000_000, LinkMedium.Wifi),
    ];

    public static long? SpeedOf(string? name) =>
        All.FirstOrDefault(t => t.Name == name) is { Name: not null } t ? t.Bps : null;
}

/// <summary>A method by which a device was found and which can be reused to check that it is present.</summary>
public class DetectionMethod
{
    public DetectionProtocol Protocol { get; set; }
    public int? Port { get; set; }
    public string? Url { get; set; }
    public string? Detail { get; set; }
    public string? Name { get; set; }
    public ServiceProbeType? ProbeType { get; set; }
    public DateTime DiscoveredUtc { get; set; } = DateTime.UtcNow;

    public string Key => Protocol switch
    {
        DetectionProtocol.Tcp => $"TCP/{Port}",
        DetectionProtocol.Http => $"HTTP {Url}",
        DetectionProtocol.Mapper => $"SNMP-Mapper/{Port}",
        _ => Protocol.ToString().ToUpperInvariant()
    };
}

public enum ServiceProbeType { Tcp, Http, Https, Ssh, Telnet, Ftp, Smtp, Rdp, Dns, Ldap, Smb, Vnc, Mysql, Postgres, Mssql, Mqtt, Prometheus, SnmpMapper }

public class ServiceProbe
{
    public bool Enabled { get; set; } = true;
    public string Name { get; set; } = "";
    public int Port { get; set; }
    public ServiceProbeType Type { get; set; } = ServiceProbeType.Tcp;
    /// <summary>Request path for HTTP/HTTPS probes.</summary>
    public string Path { get; set; } = "/";

    public bool IsWeb => Type is ServiceProbeType.Http or ServiceProbeType.Https or ServiceProbeType.Prometheus;
    public string Scheme => Type == ServiceProbeType.Https ? "https" : "http";
    public string UrlTemplate => $"{Scheme}://{{ip}}:{Port}{(Path.StartsWith('/') ? Path : "/" + Path)}";

    public static int DefaultPort(ServiceProbeType t) => t switch
    {
        ServiceProbeType.Http => 80, ServiceProbeType.Https => 443, ServiceProbeType.Ssh => 22,
        ServiceProbeType.Telnet => 23, ServiceProbeType.Ftp => 21, ServiceProbeType.Smtp => 25,
        ServiceProbeType.Rdp => 3389, ServiceProbeType.Dns => 53, ServiceProbeType.Ldap => 389,
        ServiceProbeType.Smb => 445, ServiceProbeType.Vnc => 5900, ServiceProbeType.Mysql => 3306,
        ServiceProbeType.Postgres => 5432, ServiceProbeType.Mssql => 1433, ServiceProbeType.Mqtt => 1883,
        ServiceProbeType.Prometheus => 9100, ServiceProbeType.SnmpMapper => 8011, _ => 0
    };
}

public class PresenceCheckSettings
{
    public bool Enabled { get; set; } = true;
    public int IntervalSeconds { get; set; } = 30;
}

public class ProtocolSettings
{
    public bool PingEnabled { get; set; } = true;
    public int PingTimeoutMs { get; set; } = 1000;
    public bool TcpEnabled { get; set; }
    public int TcpTimeoutMs { get; set; } = 1000;
    public int HttpTimeoutMs { get; set; } = 2000;
    public bool HttpIgnoreCertificateErrors { get; set; } = true;
    public bool ResolveHostNames { get; set; } = true;

    /// <summary>Service probes (TCP connect / HTTP / HTTPS ...) run when TcpEnabled is on.</summary>
    public List<ServiceProbe> Probes { get; set; } =
    [
        new() { Name = "SSH", Port = 22, Type = ServiceProbeType.Ssh },
        new() { Name = "Telnet", Port = 23, Type = ServiceProbeType.Telnet },
        new() { Name = "Web", Port = 80, Type = ServiceProbeType.Http },
        new() { Name = "Secure web", Port = 443, Type = ServiceProbeType.Https },
        new() { Name = "Remote Desktop", Port = 3389, Type = ServiceProbeType.Rdp },
        new() { Name = "SNMP-Mapper", Port = 8011, Type = ServiceProbeType.SnmpMapper },
    ];
}

public class ThresholdSettings
{
    public ProtocolSettings Protocols { get; set; } = new();
    public double WarningPercent { get; set; } = 60;
    public double CriticalPercent { get; set; } = 85;
    public double ErrorRateWarning { get; set; } = 1;
    public int PollIntervalSeconds { get; set; } = 5;
    public int HistoryLength { get; set; } = 180;
    public int NeighborRefreshMinutes { get; set; } = 10;
    public int SnmpTimeoutMs { get; set; } = 2000;
    /// <summary>HTTP port the web UI listens on (default 8011). Requires restart.</summary>
    public int WebPort { get; set; } = 8011;
    /// <summary>Listen on all network interfaces instead of localhost only.</summary>
    public bool WebListenAllInterfaces { get; set; }
    /// <summary>Unique id of this SNMP-Mapper instance (used so peers don't discover themselves).</summary>
    public Guid InstanceId { get; set; } = Guid.NewGuid();
    /// <summary>Allow other SNMP-Mapper instances to read this instance's network data via /api/mapper/*.</summary>
    public bool ShareWithPeers { get; set; } = true;
}

public sealed class LinkView
{
    public required Link Link { get; init; }
    public Device? A { get; init; }
    public Device? B { get; init; }
    public NetInterface? IfA { get; init; }
    public NetInterface? IfB { get; init; }
    public LinkState State { get; init; }
    public double AtoBbps { get; init; }
    public double BtoAbps { get; init; }
    public double UtilPercent { get; init; }
    public long SpeedBps { get; init; }
    public double ErrorRate { get; init; }
    public HealthLevel Health { get; init; }

    public string AName => A?.Name ?? "?";
    public string BName => B?.Name ?? "?";
    public string APort => IfA?.DisplayName ?? (Link.IfIndexA?.ToString() ?? "-");
    public string BPort => IfB?.DisplayName ?? (Link.IfIndexB?.ToString() ?? "-");

    /// <summary>History expressed as A→B (out) and B→A (in) from A's perspective.</summary>
    public IReadOnlyList<InterfaceSample> History
    {
        get
        {
            if (IfA is not null) return IfA.History;
            if (IfB is not null)
                return IfB.History.Select(s => s with { InBps = s.OutBps, OutBps = s.InBps, InUtil = s.OutUtil, OutUtil = s.InUtil }).ToList();
            return [];
        }
    }
}

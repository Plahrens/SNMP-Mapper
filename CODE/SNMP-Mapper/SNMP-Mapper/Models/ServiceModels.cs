namespace SNMP_Mapper.Models;

/// <summary>A TCP service found listening on a device.</summary>
public class DeviceService
{
    public int Port { get; set; }
    public string Name { get; set; } = "Unknown";
    /// <summary>True once the user overrides the guessed service type; re-interrogation won't overwrite it.</summary>
    public bool UserDefined { get; set; }
    public string? Banner { get; set; }
    public DateTime DiscoveredUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastSeenUtc { get; set; } = DateTime.UtcNow;
    public bool IsPrometheusExporter { get; set; }
    /// <summary>True when this port hosts another SNMP-Mapper instance whose data can be browsed.</summary>
    public bool IsMapperApi
    {
        get => _isMapperApi || string.Equals(Name, MapperInfo.ProductName, StringComparison.OrdinalIgnoreCase);
        set => _isMapperApi = value;
    }
    private bool _isMapperApi;
    /// <summary>Instance name reported by the remote SNMP-Mapper.</summary>
    public string? MapperInstanceName { get; set; }
    public string? Description { get; set; }
    public bool PollEnabled { get; set; } = true;
    public int PollIntervalSeconds { get; set; } = 30;
    public PostgresSettings? Postgres { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public PostgresSnapshot? PostgresMetrics { get; set; }
    [System.Text.Json.Serialization.JsonIgnore] public ServiceStats Stats { get; } = new();

    public bool IsPostgres => Port == 5432 || Name.Contains("postgres", StringComparison.OrdinalIgnoreCase);
}

public class PostgresSettings
{
    public string Username { get; set; } = "postgres";
    public string Password { get; set; } = "";
    public string Database { get; set; } = "postgres";
    public bool UseSsl { get; set; }
    public bool CollectMetrics { get; set; }
}

public class PostgresSnapshot
{
    public DateTime Collected { get; set; } = DateTime.UtcNow;
    public string? Error { get; set; }
    public string? Version { get; set; }
    public bool InRecovery { get; set; }
    public TimeSpan? Uptime { get; set; }
    public long TotalSizeBytes { get; set; }
    public int Connections { get; set; }
    public int MaxConnections { get; set; }
    public int ActiveQueries { get; set; }
    public long SharedBuffersBytes { get; set; }
    public double? CacheHitPercent { get; set; }
    public long Commits { get; set; }
    public long Rollbacks { get; set; }
    public long Deadlocks { get; set; }
    public double? LongestQuerySeconds { get; set; }
    public List<(string Name, long SizeBytes, int Connections)> Databases { get; set; } = [];
}

/// <summary>Host health metrics reported to the parent device by a monitoring service.</summary>
public class DeviceHealth
{
    public string Source { get; set; } = "";
    public DateTime Updated { get; set; } = DateTime.UtcNow;
    public double? CpuPercent { get; set; }
    public double? MemTotalBytes { get; set; }
    public double? MemUsedBytes { get; set; }
    public double? DiskTotalBytes { get; set; }
    public double? DiskUsedBytes { get; set; }
    public double? TemperatureC { get; set; }
    public double? MemPercent => MemTotalBytes > 0 && MemUsedBytes is { } u ? u * 100 / MemTotalBytes : null;
    public double? DiskPercent => DiskTotalBytes > 0 && DiskUsedBytes is { } u ? u * 100 / DiskTotalBytes : null;
}

/// <summary>Polling settings for a built-in device check (ping, SNMP).</summary>
public class MonitorSettings
{
    public bool PollEnabled { get; set; } = true;
    public string? Description { get; set; }
    public int IntervalSeconds { get; set; } = 30;
    public bool FeedHealth { get; set; } = true;
}

/// <summary>Runtime (non-persisted) availability statistics for a monitored service.</summary>
public class ServiceStats
{
    public record Sample(DateTime Time, double? RttMs);

    private readonly object _lock = new();
    private readonly List<Sample> _history = [];

    public DateTime MonitoringSince { get; } = DateTime.UtcNow;
    public long Queries { get; private set; }
    public long Responses { get; private set; }
    public long Failures => Queries - Responses;
    public int ConsecutiveFailures { get; private set; }
    public DateTime? LastCheck { get; private set; }
    public DateTime? LastResponse { get; private set; }
    public DateTime? UpSince { get; private set; }
    public DateTime? DownSince { get; private set; }
    public double? LastRttMs { get; private set; }
    public string? LastError { get; private set; }
    public bool InFlight { get; set; }

    public bool? IsUp => LastCheck is null ? null : ConsecutiveFailures == 0;
    public double? AvailabilityPercent => Queries == 0 ? null : Responses * 100.0 / Queries;
    public IReadOnlyList<Sample> History { get { lock (_lock) return _history.ToArray(); } }

    public double? AvgRttMs
    {
        get { lock (_lock) { var v = _history.Where(s => s.RttMs is not null).Select(s => s.RttMs!.Value).ToList(); return v.Count == 0 ? null : v.Average(); } }
    }

    public void Record(bool ok, double? rttMs, string? error, int historyLength = 120)
    {
        var now = DateTime.UtcNow;
        lock (_lock)
        {
            Queries++;
            LastCheck = now;
            if (ok)
            {
                Responses++;
                LastResponse = now;
                LastRttMs = rttMs;
                LastError = null;
                if (ConsecutiveFailures > 0 || UpSince is null) UpSince = now;
                ConsecutiveFailures = 0;
                DownSince = null;
            }
            else
            {
                LastError = error;
                if (ConsecutiveFailures == 0) DownSince = now;
                ConsecutiveFailures++;
                UpSince = null;
            }
            _history.Add(new Sample(now, ok ? rttMs : null));
            if (_history.Count > historyLength) _history.RemoveRange(0, _history.Count - historyLength);
        }
    }
}

public class PrometheusSettings
{
    public bool Enabled { get; set; }
    public string Url { get; set; } = "";
    public int IntervalSeconds { get; set; } = 30;
    public string? Description { get; set; }
    public bool FeedHealth { get; set; } = true;
}

public class PrometheusSnapshot
{
    public DateTime Scraped { get; set; } = DateTime.UtcNow;
    public string? Error { get; set; }
    public string ExporterType { get; set; } = "unknown";
    public double? CpuPercent { get; set; }
    public double? MemTotalBytes { get; set; }
    public double? MemUsedBytes { get; set; }
    public double? DiskTotalBytes { get; set; }
    public double? DiskUsedBytes { get; set; }
    public double? Load1 { get; set; }
    public double? UptimeSeconds { get; set; }
    public double? NetRxBytesPerSec { get; set; }
    public double? NetTxBytesPerSec { get; set; }
    public double? TemperatureC { get; set; }
    public int SeriesCount { get; set; }
    /// <summary>Raw samples (name{labels} -> value), capped for UI display.</summary>
    public List<KeyValuePair<string, double>> Samples { get; set; } = [];

    // Counters kept between scrapes for rate calculations.
    public double? CpuIdleTotal { get; set; }
    public double? CpuAllTotal { get; set; }
    public double? NetRxTotal { get; set; }
    public double? NetTxTotal { get; set; }
}

public static class ServiceCatalog
{
    private static readonly Dictionary<int, string> Known = new()
    {
        [20] = "FTP-Data", [21] = "FTP", [22] = "SSH", [23] = "Telnet", [25] = "SMTP", [53] = "DNS",
        [67] = "DHCP", [69] = "TFTP", [80] = "HTTP", [88] = "Kerberos", [110] = "POP3", [111] = "RPCbind",
        [119] = "NNTP", [123] = "NTP", [135] = "MS-RPC", [139] = "NetBIOS", [143] = "IMAP", [161] = "SNMP",
        [179] = "BGP", [389] = "LDAP", [443] = "HTTPS", [445] = "SMB", [465] = "SMTPS", [514] = "Syslog",
        [515] = "LPD", [548] = "AFP", [554] = "RTSP", [587] = "SMTP-Submission", [631] = "IPP",
        [636] = "LDAPS", [853] = "DNS-over-TLS", [873] = "rsync", [902] = "VMware", [993] = "IMAPS",
        [995] = "POP3S", [1080] = "SOCKS", [1194] = "OpenVPN", [1433] = "MS-SQL", [1521] = "Oracle",
        [1723] = "PPTP", [1883] = "MQTT", [2049] = "NFS", [2375] = "Docker", [2376] = "Docker-TLS",
        [2379] = "etcd", [3000] = "Grafana", [3128] = "Squid", [3268] = "LDAP-GC", [3306] = "MySQL",
        [3389] = "RDP", [4369] = "EPMD", [5000] = "UPnP/Flask", [5060] = "SIP", [5432] = "PostgreSQL",
        [5672] = "AMQP", [5900] = "VNC", [5985] = "WinRM", [5986] = "WinRM-HTTPS", [6379] = "Redis",
        [6443] = "Kubernetes-API", [8000] = "HTTP-Alt", [8006] = "Proxmox", [8011] = MapperInfo.ProductName, [8080] = "HTTP-Proxy",
        [8081] = "HTTP-Alt", [8086] = "InfluxDB", [8123] = "Home Assistant", [8443] = "HTTPS-Alt",
        [8883] = "MQTTS", [9000] = "HTTP-Alt", [9090] = "Prometheus", [9091] = "Pushgateway",
        [9093] = "Alertmanager", [9100] = "Prometheus node_exporter", [9182] = "Prometheus windows_exporter",
        [9200] = "Elasticsearch", [9256] = "Prometheus process_exporter", [9443] = "HTTPS-Alt",
        [10250] = "Kubelet", [11211] = "Memcached", [27017] = "MongoDB",
    };

    public static IReadOnlyList<string> CommonNames { get; } =
        Known.Values.Append("Prometheus exporter").Append("Unknown").Distinct().Order().ToList();

    public static string Guess(int port) => Known.TryGetValue(port, out var n) ? n : "Unknown";

    /// <summary>Ports worth probing for a Prometheus /metrics endpoint.</summary>
    public static bool MaybePrometheus(int port) =>
        port is 80 or 443 or 8080 or 9090 or (>= 9100 and <= 9999);
}

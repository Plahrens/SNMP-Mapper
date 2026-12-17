using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

public static class Fmt
{
    public static string Bps(double bps)
    {
        string[] units = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
        int u = 0;
        while (bps >= 1000 && u < units.Length - 1) { bps /= 1000; u++; }
        return $"{bps:0.##} {units[u]}";
    }

    public static string Speed(long bps) => bps <= 0 ? "-" : Bps(bps);

    public static string Pct(double p) => $"{p:0.0}%";

    public static string Bytes(double? b)
    {
        if (b is not { } v) return "-";
        string[] u = ["B", "KB", "MB", "GB", "TB", "PB"];
        int i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return $"{v:0.#} {u[i]}";
    }

    public static string Uptime(TimeSpan? t) => t is { } v ? $"{(int)v.TotalDays}d {v.Hours:00}h {v.Minutes:00}m" : "-";

    public static string Ago(DateTime? utc) => utc is { } v ? $"{Math.Max(0, (DateTime.UtcNow - v).TotalSeconds):0}s ago" : "never";

    public static string HealthColor(HealthLevel h) => h switch
    {
        HealthLevel.Normal => "#28a745",
        HealthLevel.Warning => "#f0ad00",
        HealthLevel.Critical => "#dc3545",
        HealthLevel.Down => "#6c1d1d",
        _ => "#9aa0a6"
    };

    public static string HealthBadge(HealthLevel h) => h switch
    {
        HealthLevel.Normal => "bg-success",
        HealthLevel.Warning => "bg-warning text-dark",
        HealthLevel.Critical => "bg-danger",
        HealthLevel.Down => "bg-dark",
        _ => "bg-secondary"
    };

    public static string StatusBadge(DeviceStatus s) => s switch
    {
        DeviceStatus.Up => "bg-success",
        DeviceStatus.Down => "bg-danger",
        DeviceStatus.Warning => "bg-warning text-dark",
        DeviceStatus.Critical => "bg-danger bg-gradient border border-warning",
        _ => "bg-secondary"
    };

    public static string LevelBadge(HealthLevel l) => l switch
    {
        HealthLevel.Normal => "bg-success",
        HealthLevel.Warning => "bg-warning text-dark",
        HealthLevel.Critical => "bg-danger bg-gradient border border-warning",
        HealthLevel.Down => "bg-danger",
        _ => "bg-secondary"
    };

    public static string LevelText(HealthLevel l) => l switch
    {
        HealthLevel.Normal => "Up", HealthLevel.Unknown => "?", _ => l.ToString()
    };

    public static string RoleIcon(string role) => role switch
    {
        "Router" => "R",
        "Switch" => "S",
        "Firewall" => "F",
        "Server" => "H",
        "AccessPoint" => "W",
        "VirtualMachine" => "V",
        "PC" => "P",
        _ => "?"
    };
}

public static class MapLayout
{
    /// <summary>Fruchterman-Reingold force-directed layout.</summary>
    public static void Compute(IReadOnlyList<Device> devices, IReadOnlyList<Link> links, double width, double height, bool all)
    {
        if (devices.Count == 0) return;
        var rnd = new Random(42);
        var pos = devices.ToDictionary(d => d.Id, d => (all || d.X is null || d.Y is null)
            ? (x: width / 2 + (rnd.NextDouble() - 0.5) * width * 0.6, y: height / 2 + (rnd.NextDouble() - 0.5) * height * 0.6, free: true)
            : (x: d.X!.Value, y: d.Y!.Value, free: false));
        if (!pos.Values.Any(p => p.free)) return;

        var edges = links.Where(l => pos.ContainsKey(l.DeviceAId) && pos.ContainsKey(l.DeviceBId))
            .Select(l => (l.DeviceAId, l.DeviceBId)).Distinct().ToList();
        double k = Math.Sqrt(width * height / devices.Count) * 0.75;
        double temp = width / 8;
        var ids = pos.Keys.ToList();

        for (int iter = 0; iter < 400; iter++)
        {
            var disp = ids.ToDictionary(id => id, _ => (dx: 0.0, dy: 0.0));
            for (int i = 0; i < ids.Count; i++)
                for (int j = i + 1; j < ids.Count; j++)
                {
                    var (a, b) = (pos[ids[i]], pos[ids[j]]);
                    double dx = a.x - b.x, dy = a.y - b.y, dist = Math.Max(0.01, Math.Sqrt(dx * dx + dy * dy));
                    double f = k * k / dist;
                    disp[ids[i]] = (disp[ids[i]].dx + dx / dist * f, disp[ids[i]].dy + dy / dist * f);
                    disp[ids[j]] = (disp[ids[j]].dx - dx / dist * f, disp[ids[j]].dy - dy / dist * f);
                }
            foreach (var (u, v) in edges)
            {
                var (a, b) = (pos[u], pos[v]);
                double dx = a.x - b.x, dy = a.y - b.y, dist = Math.Max(0.01, Math.Sqrt(dx * dx + dy * dy));
                double f = dist * dist / k;
                disp[u] = (disp[u].dx - dx / dist * f, disp[u].dy - dy / dist * f);
                disp[v] = (disp[v].dx + dx / dist * f, disp[v].dy + dy / dist * f);
            }
            foreach (var id in ids)
            {
                var p = pos[id];
                if (!p.free) continue;
                var (dx, dy) = disp[id];
                // gentle gravity toward center
                dx += (width / 2 - p.x) * 0.02;
                dy += (height / 2 - p.y) * 0.02;
                double len = Math.Max(0.01, Math.Sqrt(dx * dx + dy * dy));
                double step = Math.Min(len, temp);
                pos[id] = (Math.Clamp(p.x + dx / len * step, 40, width - 40), Math.Clamp(p.y + dy / len * step, 40, height - 40), true);
            }
            temp *= 0.985;
        }

        foreach (var d in devices)
        {
            d.X = Math.Round(pos[d.Id].x, 1);
            d.Y = Math.Round(pos[d.Id].y, 1);
        }
    }
}

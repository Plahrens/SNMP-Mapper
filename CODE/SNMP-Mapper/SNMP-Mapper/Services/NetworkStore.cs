using System.Text.Json;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

public class NetworkStore
{
    private readonly object _lock = new();
    private readonly string _path;
    private readonly ILogger<NetworkStore> _log;
    private List<Device> _devices = [];
    private List<Link> _links = [];
    private List<MapAnnotation> _annotations = [];
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public ThresholdSettings Settings { get; private set; } = new();

    public event Action? Changed;

    public NetworkStore(IWebHostEnvironment env, ILogger<NetworkStore> log)
    {
        _log = log;
        _path = Path.Combine(env.ContentRootPath, "App_Data", "network.json");
        Load();
    }

    public IReadOnlyList<Device> Devices { get { lock (_lock) return _devices.ToArray(); } }
    public IReadOnlyList<Link> Links { get { lock (_lock) return _links.ToArray(); } }
    public IReadOnlyList<MapAnnotation> Annotations { get { lock (_lock) return _annotations.ToArray(); } }

    public void AddAnnotation(MapAnnotation a)
    {
        lock (_lock) _annotations.Add(a);
        Save();
        NotifyChanged();
    }

    public void RemoveAnnotation(Guid id)
    {
        lock (_lock) _annotations.RemoveAll(a => a.Id == id);
        Save();
        NotifyChanged();
    }

    public Device? GetDevice(Guid id) { lock (_lock) return _devices.FirstOrDefault(d => d.Id == id); }

    public Device? FindDeviceByIp(string ip) { lock (_lock) return _devices.FirstOrDefault(d => d.IpAddress == ip); }

    public void AddDevice(Device device)
    {
        lock (_lock) _devices.Add(device);
        Save();
        NotifyChanged();
    }

    public void RemoveDevice(Guid id)
    {
        lock (_lock)
        {
            _devices.RemoveAll(d => d.Id == id);
            _links.RemoveAll(l => l.DeviceAId == id || l.DeviceBId == id);
        }
        Save();
        NotifyChanged();
    }

    public bool AddLink(Link link)
    {
        lock (_lock)
        {
            var existing = _links.FirstOrDefault(l => l.SameEndpoints(link));
            if (existing is not null)
            {
                // Fill in missing interface info from a better-informed source.
                if (existing.DeviceAId == link.DeviceAId)
                {
                    existing.IfIndexA ??= link.IfIndexA;
                    existing.IfIndexB ??= link.IfIndexB;
                }
                else
                {
                    existing.IfIndexA ??= link.IfIndexB;
                    existing.IfIndexB ??= link.IfIndexA;
                }
                return false;
            }
            _links.Add(link);
        }
        Save();
        NotifyChanged();
        return true;
    }

    public void RemoveLink(Guid id)
    {
        lock (_lock) _links.RemoveAll(l => l.Id == id);
        Save();
        NotifyChanged();
    }

    public void UpdateSettings(ThresholdSettings settings)
    {
        Settings = settings;
        Save();
        NotifyChanged();
    }

    public void Clear()
    {
        lock (_lock)
        {
            _devices = [];
            _links = [];
        }
        Save();
        NotifyChanged();
    }

    public void NotifyChanged()
    {
        var handlers = Changed;
        if (handlers is null) return;
        foreach (Action h in handlers.GetInvocationList())
        {
            try { h(); } catch (Exception ex) { _log.LogDebug(ex, "Change handler failed"); }
        }
    }

    public IReadOnlyList<LinkView> GetLinkViews()
    {
        var devices = Devices.ToDictionary(d => d.Id);
        return Links.Select(l => BuildView(l, devices)).ToList();
    }

    public LinkView? GetLinkView(Guid id)
    {
        var link = Links.FirstOrDefault(l => l.Id == id);
        return link is null ? null : BuildView(link, Devices.ToDictionary(d => d.Id));
    }

    public IReadOnlyList<LinkView> GetLinkViewsForDevice(Guid deviceId) =>
        GetLinkViews().Where(v => v.Link.DeviceAId == deviceId || v.Link.DeviceBId == deviceId).ToList();

    private LinkView BuildView(Link link, Dictionary<Guid, Device> devices)
    {
        devices.TryGetValue(link.DeviceAId, out var a);
        devices.TryGetValue(link.DeviceBId, out var b);
        var ifA = a?.GetInterface(link.IfIndexA);
        var ifB = b?.GetInterface(link.IfIndexB);

        LinkState state;
        if (a?.Status == DeviceStatus.Down || b?.Status == DeviceStatus.Down) state = LinkState.Down;
        else if ((ifA is not null && !ifA.OperUp) || (ifB is not null && !ifB.OperUp)) state = LinkState.Down;
        else if (ifA is null && ifB is null) state = LinkState.Unknown;
        else if ((ifA?.LastSample ?? ifB?.LastSample) is null) state = LinkState.Unknown;
        else state = LinkState.Up;

        double aToB = ifA?.OutBps ?? ifB?.InBps ?? 0;
        double bToA = ifA?.InBps ?? ifB?.OutBps ?? 0;
        long speed = Math.Max(ifA?.SpeedBps ?? 0, ifB?.SpeedBps ?? 0);
        if (ifA is not null && ifB is not null && ifA.SpeedBps > 0 && ifB.SpeedBps > 0) speed = Math.Min(ifA.SpeedBps, ifB.SpeedBps);
        double util = speed > 0 ? Math.Min(100, Math.Max(aToB, bToA) * 100 / speed) : 0;
        if (state != LinkState.Up) util = state == LinkState.Down ? 0 : util;
        double errors = (ifA?.ErrorRate ?? 0) + (ifB?.ErrorRate ?? 0);

        var s = Settings;
        HealthLevel health = state switch
        {
            LinkState.Down => HealthLevel.Down,
            LinkState.Unknown => HealthLevel.Unknown,
            _ when util >= s.CriticalPercent => HealthLevel.Critical,
            _ when util >= s.WarningPercent || errors >= s.ErrorRateWarning => HealthLevel.Warning,
            _ => HealthLevel.Normal
        };

        return new LinkView
        {
            Link = link, A = a, B = b, IfA = ifA, IfB = ifB, State = state,
            AtoBbps = aToB, BtoAbps = bToA, SpeedBps = speed, UtilPercent = util, ErrorRate = errors, Health = health
        };
    }

    public HealthLevel InterfaceHealth(NetInterface iface)
    {
        if (!iface.AdminUp) return HealthLevel.Unknown;
        if (!iface.OperUp) return HealthLevel.Down;
        if (iface.MaxUtil >= Settings.CriticalPercent) return HealthLevel.Critical;
        if (iface.MaxUtil >= Settings.WarningPercent || iface.ErrorRate >= Settings.ErrorRateWarning) return HealthLevel.Warning;
        return HealthLevel.Normal;
    }

    public void Save()
    {
        try
        {
            PersistModel model;
            lock (_lock) model = new PersistModel { Devices = _devices.ToList(), Links = _links.ToList(), Annotations = _annotations.ToList(), Settings = Settings };
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var json = JsonSerializer.Serialize(model, JsonOpts);
            lock (_path) File.WriteAllText(_path, json);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to save network data");
        }
    }

    /// <summary>Serializes the complete persisted state (devices, links, map annotations, settings).</summary>
    public byte[] ExportBackup()
    {
        PersistModel model;
        lock (_lock) model = new PersistModel { Devices = _devices.ToList(), Links = _links.ToList(), Annotations = _annotations.ToList(), Settings = Settings };
        return JsonSerializer.SerializeToUtf8Bytes(model, JsonOpts);
    }

    /// <summary>Replaces all state with the contents of a backup file. Returns a summary.</summary>
    public async Task<string> ImportBackupAsync(Stream json)
    {
        var model = await JsonSerializer.DeserializeAsync<PersistModel>(json)
            ?? throw new InvalidDataException("File did not contain a backup.");
        if (model.Devices is null && model.Links is null && model.Annotations is null)
            throw new InvalidDataException("File is not a SNMP-Mapper backup.");
        lock (_lock)
        {
            _devices = model.Devices ?? [];
            _links = model.Links ?? [];
            _annotations = model.Annotations ?? [];
            if (model.Settings is not null) Settings = model.Settings;
        }
        Save();
        NotifyChanged();
        return $"Restored {_devices.Count} devices, {_links.Count} links, {_annotations.Count} map annotations.";
    }

    private void Load()
    {
        try
        {
            if (!File.Exists(_path)) return;
            var model = JsonSerializer.Deserialize<PersistModel>(File.ReadAllText(_path));
            if (model is null) return;
            _devices = model.Devices ?? [];
            _links = model.Links ?? [];
            _annotations = model.Annotations ?? [];
            Settings = model.Settings ?? new();
            EnsureDefaultProbes(Settings);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Failed to load network data");
        }
    }

    /// <summary>Adds probes introduced in newer versions (e.g. SNMP-Mapper peer discovery) to existing settings.</summary>
    private static void EnsureDefaultProbes(ThresholdSettings settings)
    {
        var probes = settings.Protocols.Probes;
        if (!probes.Any(p => p.Type == ServiceProbeType.SnmpMapper))
            probes.Add(new ServiceProbe { Name = "SNMP-Mapper", Port = ServiceProbe.DefaultPort(ServiceProbeType.SnmpMapper), Type = ServiceProbeType.SnmpMapper });
    }

    /// <summary>Reads persisted settings before DI is built (used for web host configuration).</summary>
    public static ThresholdSettings? ReadSettings(string contentRoot)
    {
        try
        {
            var path = Path.Combine(contentRoot, "App_Data", "network.json");
            if (!File.Exists(path)) return null;
            return JsonSerializer.Deserialize<PersistModel>(File.ReadAllText(path))?.Settings;
        }
        catch { return null; }
    }

    private sealed class PersistModel
    {
        public List<Device>? Devices { get; set; }
        public List<Link>? Links { get; set; }
        public List<MapAnnotation>? Annotations { get; set; }
        public ThresholdSettings? Settings { get; set; }
    }
}

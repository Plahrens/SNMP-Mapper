using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Generates a demo network with synthetic traffic so the app can be explored without SNMP devices.</summary>
public class SimulationService(NetworkStore store)
{
    private sealed class Profile
    {
        public double BaseAtoB, BaseBtoA, Phase, Amplitude;
        public bool ErrorProne;
        public int DownTicks;
    }

    private sealed class Counters { public ulong In, Out, InErr, OutErr; }

    private readonly Dictionary<Guid, Profile> _profiles = [];
    private readonly Dictionary<(Guid, int), Counters> _counters = [];
    private readonly Random _rnd = new();
    private readonly DateTime _start = DateTime.UtcNow;

    public void CreateDemoNetwork()
    {
        var devices = new List<Device>();
        var links = new List<Link>();
        Device Dev(string name, string role, string ip, string descr)
        {
            var d = new Device { Name = name, Role = role, IpAddress = ip, IsSimulated = true, SysDescr = descr, Location = "Demo Lab", ChassisId = RandomMac() };
            devices.Add(d);
            return d;
        }
        void Connect(Device a, Device b, long speed)
        {
            var ia = AddIf(a, speed);
            var ib = AddIf(b, speed);
            links.Add(new Link { DeviceAId = a.Id, IfIndexA = ia.IfIndex, DeviceBId = b.Id, IfIndexB = ib.IfIndex, Source = "LLDP" });
        }

        const long G1 = 1_000_000_000, G10 = 10_000_000_000, G40 = 40_000_000_000;
        var fw = Dev("fw-edge-01", "Firewall", "10.0.0.1", "Simulated Firewall OS 9.1");
        var c1 = Dev("core-rtr-01", "Router", "10.0.0.2", "Simulated Router IOS-XE 17.9");
        var c2 = Dev("core-rtr-02", "Router", "10.0.0.3", "Simulated Router IOS-XE 17.9");
        var dists = Enumerable.Range(1, 3).Select(i => Dev($"dist-sw-0{i}", "Switch", $"10.0.1.{i}", "Simulated Switch NX-OS 10.2")).ToList();
        var accs = Enumerable.Range(1, 6).Select(i => Dev($"acc-sw-0{i}", "Switch", $"10.0.2.{i}", "Simulated Access Switch 16.12")).ToList();
        var srv = Dev("vm-cluster-01", "Server", "10.0.3.10", "Simulated Linux 6.8 hypervisor");

        Connect(fw, c1, G10);
        Connect(fw, c2, G10);
        Connect(c1, c2, G40);
        Connect(c1, c2, G40);
        foreach (var d in dists) { Connect(d, c1, G10); Connect(d, c2, G10); }
        for (int i = 0; i < accs.Count; i++)
        {
            Connect(accs[i], dists[i / 2], G1);
            if (i % 2 == 0) Connect(accs[i], dists[(i / 2 + 1) % dists.Count], G1);
        }
        Connect(srv, dists[0], G10);
        Connect(srv, dists[0], G10);
        Connect(srv, dists[1], G10);

        foreach (var d in devices)
        {
            AddIf(d, G1, oper: false);
            store.AddDevice(d);
        }
        foreach (var l in links) store.AddLink(l);
    }

    private string RandomMac() => string.Join(":", Enumerable.Range(0, 6).Select(_ => _rnd.Next(256).ToString("x2")));

    private NetInterface AddIf(Device d, long speed, bool oper = true)
    {
        var idx = d.Interfaces.Count + 1;
        var prefix = speed >= 40_000_000_000 ? "Fo1/0/" : speed >= 10_000_000_000 ? "Te1/0/" : "Gi1/0/";
        var iface = new NetInterface
        {
            IfIndex = idx, Name = prefix + idx, Description = $"{(speed >= 10_000_000_000 ? "TenGigabit" : "Gigabit")}Ethernet1/0/{idx}",
            SpeedBps = speed, OperUp = oper, AdminUp = true, MacAddress = RandomMac()
        };
        d.Interfaces = [.. d.Interfaces, iface];
        return iface;
    }

    public void Tick(DateTime now)
    {
        var settings = store.Settings;
        var devices = store.Devices.Where(d => d.IsSimulated).ToDictionary(d => d.Id);
        if (devices.Count == 0) return;
        var t = (now - _start).TotalSeconds;
        var touched = new HashSet<(Guid, int)>();
        double secs = Math.Max(1, settings.PollIntervalSeconds);

        foreach (var link in store.Links)
        {
            if (!devices.TryGetValue(link.DeviceAId, out var a) || !devices.TryGetValue(link.DeviceBId, out var b)) continue;
            var ia = a.GetInterface(link.IfIndexA);
            var ib = b.GetInterface(link.IfIndexB);
            if (ia is null || ib is null) continue;

            if (!_profiles.TryGetValue(link.Id, out var p))
            {
                var hot = _rnd.NextDouble() < 0.2;
                _profiles[link.Id] = p = new Profile
                {
                    BaseAtoB = hot ? 0.55 + _rnd.NextDouble() * 0.3 : 0.05 + _rnd.NextDouble() * 0.4,
                    BaseBtoA = 0.05 + _rnd.NextDouble() * 0.45,
                    Phase = _rnd.NextDouble() * Math.PI * 2,
                    Amplitude = 0.05 + _rnd.NextDouble() * 0.2,
                    ErrorProne = _rnd.NextDouble() < 0.1
                };
            }

            if (p.DownTicks > 0) p.DownTicks--;
            else if (_rnd.NextDouble() < 0.002) p.DownTicks = _rnd.Next(4, 15);
            bool up = p.DownTicks == 0;
            ia.OperUp = ib.OperUp = up;

            double Load(double baseLoad) => Math.Clamp(baseLoad + p.Amplitude * Math.Sin(t / 45 + p.Phase) + (_rnd.NextDouble() - 0.5) * 0.08, 0, 1);
            var speed = Math.Min(ia.SpeedBps, ib.SpeedBps);
            ulong aToB = up ? (ulong)(Load(p.BaseAtoB) * speed / 8 * secs) : 0;
            ulong bToA = up ? (ulong)(Load(p.BaseBtoA) * speed / 8 * secs) : 0;
            ulong errs = up && p.ErrorProne ? (ulong)_rnd.Next(0, (int)(6 * secs)) : 0;

            var ca = C(a.Id, ia.IfIndex);
            var cb = C(b.Id, ib.IfIndex);
            ca.Out += aToB; cb.In += aToB;
            ca.In += bToA; cb.Out += bToA;
            cb.InErr += errs;
            touched.Add((a.Id, ia.IfIndex));
            touched.Add((b.Id, ib.IfIndex));
        }

        foreach (var d in devices.Values)
        {
            d.Status = DeviceStatus.Up;
            d.LastPolled = now;
            d.LastError = null;
            d.Uptime = TimeSpan.FromDays(42) + (now - _start);
            d.ResponseTimeMs = 2 + _rnd.NextDouble() * 8;
            foreach (var i in d.Interfaces)
            {
                if (!touched.Contains((d.Id, i.IfIndex))) i.OperUp = false;
                var c = C(d.Id, i.IfIndex);
                i.ApplyCounters(c.In, c.Out, c.InErr, c.OutErr, 0, 0, true, now, settings.HistoryLength);
            }
        }
    }

    private Counters C(Guid id, int idx)
    {
        if (!_counters.TryGetValue((id, idx), out var c)) _counters[(id, idx)] = c = new Counters();
        return c;
    }
}

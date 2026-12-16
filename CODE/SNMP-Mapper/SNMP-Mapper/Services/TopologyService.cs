using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Builds device inventory and infers links from LLDP/CDP neighbor tables.</summary>
public class TopologyService(NetworkStore store, SnmpClient snmp, ILogger<TopologyService> log)
{
    public async Task<Device?> AddOrUpdateDeviceAsync(string ip, DeviceCredentials cred, string? name, bool manual,
        bool addEvenIfUnreachable, CancellationToken ct = default)
    {
        var existing = store.FindDeviceByIp(ip);
        var dev = existing ?? new Device { IpAddress = ip, ManuallyAdded = manual };
        dev.Community = cred.Community;
        dev.SnmpVersion = cred.Version;
        dev.Port = cred.Port;

        var ok = await RefreshDeviceAsync(dev, ct);
        if (!ok && existing is null && !addEvenIfUnreachable) return null;
        if (ok) dev.SnmpEnabled = true;

        if (!string.IsNullOrWhiteSpace(name)) dev.Name = name.Trim();
        if (string.IsNullOrWhiteSpace(dev.Name)) dev.Name = ip;

        if (existing is null) store.AddDevice(dev);
        else { store.Save(); store.NotifyChanged(); }
        return dev;
    }

    /// <summary>Reads system info, interfaces and LLDP chassis id.</summary>
    public async Task<bool> RefreshDeviceAsync(Device dev, CancellationToken ct = default)
    {
        if (dev.IsSimulated) return true;
        var sys = await snmp.ProbeAsync(dev.IpAddress, dev.Credentials);
        if (sys is null)
        {
            dev.Status = DeviceStatus.Down;
            dev.LastError = "No SNMP response";
            return false;
        }
        ct.ThrowIfCancellationRequested();
        dev.Status = DeviceStatus.Up;
        dev.LastError = null;
        if (!string.IsNullOrWhiteSpace(sys.Name) && (string.IsNullOrWhiteSpace(dev.Name) || dev.Name == dev.IpAddress)) dev.Name = sys.Name;
        dev.SysDescr = sys.Descr;
        dev.SysObjectId = sys.ObjectId;
        dev.Uptime = sys.Uptime;
        dev.Contact = sys.Contact;
        dev.Location = sys.Location;
        dev.Role = GuessRole(sys.Descr);

        try
        {
            var data = await snmp.ReadInterfacesAsync(dev, full: true);
            var list = new List<NetInterface>();
            foreach (var x in data.Values.OrderBy(x => x.IfIndex))
            {
                var iface = dev.GetInterface(x.IfIndex) ?? new NetInterface { IfIndex = x.IfIndex };
                ApplyStatic(iface, x);
                list.Add(iface);
            }
            dev.Interfaces = list;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Failed reading interfaces from {Ip}", dev.IpAddress);
        }
        dev.ChassisId = await snmp.GetLldpChassisIdAsync(dev) ?? dev.ChassisId;
        return true;
    }

    public static void ApplyStatic(NetInterface iface, InterfaceData x)
    {
        if (x.Descr is not null) iface.Description = x.Descr;
        if (x.Name is not null) iface.Name = x.Name;
        if (x.Alias is not null) iface.Alias = x.Alias;
        if (x.Mac is not null) iface.MacAddress = x.Mac;
        if (x.HighSpeedMbps is > 0) iface.SpeedBps = x.HighSpeedMbps.Value * 1_000_000;
        else if (x.Speed is > 0) iface.SpeedBps = x.Speed.Value;
        if (x.Admin is not null) iface.AdminUp = x.Admin == 1;
        if (x.Oper is not null) iface.OperUp = x.Oper == 1;
    }

    public async Task<List<NeighborInfo>> RefreshNeighborsAsync(Device dev)
    {
        if (dev.IsSimulated || !dev.SnmpEnabled) return dev.Neighbors;
        var neighbors = new List<NeighborInfo>();
        try { neighbors.AddRange(await snmp.GetLldpNeighborsAsync(dev)); }
        catch (Exception ex) { log.LogDebug(ex, "LLDP walk failed on {Ip}", dev.IpAddress); }
        try { neighbors.AddRange(await snmp.GetCdpNeighborsAsync(dev)); }
        catch (Exception ex) { log.LogDebug(ex, "CDP walk failed on {Ip}", dev.IpAddress); }
        dev.Neighbors = neighbors;
        return neighbors;
    }

    public Device? ResolveNeighbor(NeighborInfo n)
    {
        var devices = store.Devices;
        static string Short(string? s) => (s ?? "").Split('.')[0].Split('(')[0].Trim();
        return devices.FirstOrDefault(d => n.RemoteChassisId is not null && string.Equals(d.ChassisId, n.RemoteChassisId, StringComparison.OrdinalIgnoreCase))
            ?? devices.FirstOrDefault(d => n.RemoteManagementIp is not null && d.IpAddress == n.RemoteManagementIp)
            ?? devices.FirstOrDefault(d => !string.IsNullOrEmpty(n.RemoteName) &&
                   (string.Equals(d.Name, n.RemoteName, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(Short(d.Name), Short(n.RemoteName), StringComparison.OrdinalIgnoreCase)))
            ?? devices.FirstOrDefault(d => n.RemoteChassisId is not null &&
                   d.Interfaces.Any(i => string.Equals(i.MacAddress, n.RemoteChassisId, StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>Creates links for neighbors of <paramref name="dev"/> that exist in inventory.</summary>
    public int BuildLinks(Device dev)
    {
        int added = 0;
        foreach (var n in dev.Neighbors)
        {
            var remote = ResolveNeighbor(n);
            if (remote is null || remote.Id == dev.Id) continue;
            var remoteIf = remote.Interfaces.FirstOrDefault(i => SnmpClient.Matches(i, n.RemotePort))
                ?? remote.Interfaces.FirstOrDefault(i => SnmpClient.Matches(i, n.RemotePortDescription));
            var link = new Link
            {
                DeviceAId = dev.Id,
                IfIndexA = dev.GetInterface(n.LocalIfIndex)?.IfIndex ?? n.LocalIfIndex,
                DeviceBId = remote.Id,
                IfIndexB = remoteIf?.IfIndex,
                Source = n.Protocol
            };
            if (store.AddLink(link)) added++;
        }
        return added;
    }

    public async Task<int> RebuildTopologyAsync(CancellationToken ct = default)
    {
        var devices = store.Devices.Where(d => !d.IsSimulated && d.SnmpEnabled).ToList();
        foreach (var d in devices)
        {
            ct.ThrowIfCancellationRequested();
            await RefreshNeighborsAsync(d);
        }
        var added = devices.Sum(BuildLinks);
        store.Save();
        store.NotifyChanged();
        return added;
    }

    public static string GuessRole(string? descr)
    {
        var s = (descr ?? "").ToLowerInvariant();
        if (s.Contains("firewall") || s.Contains("asa") || s.Contains("fortigate") || s.Contains("pan-os") || s.Contains("sonicwall")) return "Firewall";
        if (s.Contains("switch") || s.Contains("catalyst") || s.Contains("nexus") || s.Contains("procurve") || s.Contains("aruba")) return "Switch";
        if (s.Contains("router") || s.Contains("ios xr") || s.Contains("junos") || s.Contains("routeros") || s.Contains("isr")) return "Router";
        if (s.Contains("access point") || s.Contains("wireless")) return "AccessPoint";
        if (s.Contains("linux") || s.Contains("windows")) return "Server";
        return "Unknown";
    }
}

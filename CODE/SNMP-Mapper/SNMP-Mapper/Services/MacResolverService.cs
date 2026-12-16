using System.Net;
using System.Runtime.InteropServices;
using Lextm.SharpSnmpLib;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

/// <summary>Resolves device MAC addresses from router ARP tables (SNMP) and the local ARP cache, plus OUI vendor lookup.</summary>
public class MacResolverService(NetworkStore store, SnmpClient snmp, IWebHostEnvironment env, ILogger<MacResolverService> log)
{
    private const string IpNetToPhysicalPhys = "1.3.6.1.2.1.4.35.1.4";
    private const string IpNetToMediaPhys = "1.3.6.1.2.1.4.22.1.2";

    private Dictionary<string, string>? _oui;
    private int _running;

    public async Task ResolveAllAsync(CancellationToken ct = default)
    {
        if (Interlocked.Exchange(ref _running, 1) == 1) return;
        try
        {
            var map = new Dictionary<string, (string Mac, string Source)>();
            foreach (var r in store.Devices.Where(d => !d.IsSimulated && d.SnmpEnabled).ToList())
            {
                if (ct.IsCancellationRequested) return;
                try
                {
                    foreach (var (ip, mac) in await ReadArpTableAsync(r))
                        map.TryAdd(ip, (mac, $"ARP table of {r.Name}"));
                }
                catch (Exception ex) { log.LogDebug(ex, "ARP walk failed on {Ip}", r.IpAddress); }
            }

            var changed = false;
            foreach (var d in store.Devices.Where(d => !d.IsSimulated).ToList())
            {
                string? mac = null, source = null;
                if (map.TryGetValue(d.IpAddress, out var hit)) (mac, source) = hit;
                else if (OperatingSystem.IsWindows() && await Task.Run(() => LocalArp(d.IpAddress), ct) is { } local) (mac, source) = (local, "Local ARP");
                if (mac is null) continue;

                var vendor = LookupVendor(mac);
                if (d.MacAddress != mac || d.MacSource != source || (vendor is not null && d.Vendor != vendor))
                {
                    d.MacAddress = mac;
                    d.MacSource = source;
                    if (vendor is not null) d.Vendor = vendor;
                    changed = true;
                }
            }
            if (changed) { store.Save(); store.NotifyChanged(); }

            await ReadForwardingTablesAsync(ct);
            CreateMacLinks();
        }
        finally { Interlocked.Exchange(ref _running, 0); }
    }

    private const string Dot1dTpFdbPort = "1.3.6.1.2.1.17.4.3.1.2";
    private const string Dot1qTpFdbPort = "1.3.6.1.2.1.17.7.1.2.2.1.2";
    private const string Dot1dBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2";

    /// <summary>Ports that learned more MACs than this are treated as uplinks/trunks and are not auto-linked.</summary>
    private const int MaxEdgePortMacs = 3;

    /// <summary>Walks bridge forwarding tables so each interface knows which MACs were learned behind it.</summary>
    private async Task ReadForwardingTablesAsync(CancellationToken ct)
    {
        foreach (var sw in store.Devices.Where(d => !d.IsSimulated && d.SnmpEnabled && d.Interfaces.Count > 0).ToList())
        {
            if (ct.IsCancellationRequested) return;
            try
            {
                var portToIf = new Dictionary<int, int>();
                foreach (var (idx, data) in await snmp.WalkColumnAsync(sw.IpAddress, sw.Credentials, Dot1dBasePortIfIndex))
                    if (int.TryParse(idx, out var bp) && data is Integer32 i) portToIf[bp] = i.ToInt32();

                var learned = new Dictionary<int, HashSet<string>>();
                void Add(string[] macParts, ISnmpData data)
                {
                    if (macParts.Length != 6 || data is not Integer32 p) return;
                    var bp = p.ToInt32();
                    var ifIndex = portToIf.TryGetValue(bp, out var x) ? x : bp;
                    var raw = macParts.Select(s => byte.TryParse(s, out var b) ? b : (byte)0).ToArray();
                    if (Format(raw) is not { } mac) return;
                    (learned.TryGetValue(ifIndex, out var set) ? set : learned[ifIndex] = []).Add(mac);
                }
                foreach (var (idx, data) in await snmp.WalkColumnAsync(sw.IpAddress, sw.Credentials, Dot1qTpFdbPort))
                    Add(idx.Split('.')[1..], data);   // vlan.mac
                if (learned.Count == 0)
                    foreach (var (idx, data) in await snmp.WalkColumnAsync(sw.IpAddress, sw.Credentials, Dot1dTpFdbPort))
                        Add(idx.Split('.'), data);    // mac
                if (learned.Count == 0) continue;

                foreach (var iface in sw.Interfaces)
                    iface.LearnedMacs = learned.TryGetValue(iface.IfIndex, out var s) ? [.. s.Order()] : [];
            }
            catch (Exception ex) { log.LogDebug(ex, "FDB walk failed on {Ip}", sw.IpAddress); }
        }
    }

    /// <summary>Creates links where a port learned the MAC of another known device or interface.</summary>
    private void CreateMacLinks()
    {
        var devices = store.Devices.ToList();
        var owners = new Dictionary<string, (Device Dev, int? IfIndex)>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in devices)
        {
            foreach (var i in d.Interfaces.Where(i => !string.IsNullOrEmpty(i.MacAddress) && i.MacAddress != "00:00:00:00:00:00"))
                owners.TryAdd(i.MacAddress!, (d, i.IfIndex));
            if (!string.IsNullOrEmpty(d.MacAddress)) owners.TryAdd(d.MacAddress, (d, null));
        }

        foreach (var sw in devices)
            foreach (var port in sw.Interfaces.Where(i => i.LearnedMacs.Count is > 0 and <= MaxEdgePortMacs))
            {
                var remotes = port.LearnedMacs
                    .Select(m => owners.TryGetValue(m, out var o) ? o : default)
                    .Where(o => o.Dev is not null && o.Dev.Id != sw.Id)
                    .DistinctBy(o => o.Dev.Id).ToList();
                if (remotes.Count != 1) continue;   // ambiguous (e.g. an unmanaged switch behind the port)
                var (dev, ifIndex) = remotes[0];
                if (store.AddLink(new Link { DeviceAId = sw.Id, IfIndexA = port.IfIndex, DeviceBId = dev.Id, IfIndexB = ifIndex, Source = "MAC" }))
                    log.LogInformation("Auto-linked {A} {Port} to {B} by MAC", sw.Name, port.DisplayName, dev.Name);
            }
    }

    private async Task<List<(string Ip, string Mac)>> ReadArpTableAsync(Device r)
    {
        var result = new List<(string, string)>();
        var rows = await snmp.WalkColumnAsync(r.IpAddress, r.Credentials, IpNetToPhysicalPhys);
        foreach (var (idx, data) in rows)
        {
            // index: ifIndex.addrType.len.a.b.c.d  (IPv4 = type 1, len 4)
            var p = idx.Split('.');
            if (p.Length == 7 && p[1] == "1" && p[2] == "4" && data is OctetString o && Format(o.GetRaw()) is { } mac)
                result.Add((string.Join('.', p[3..]), mac));
        }
        if (result.Count > 0) return result;

        rows = await snmp.WalkColumnAsync(r.IpAddress, r.Credentials, IpNetToMediaPhys);
        foreach (var (idx, data) in rows)
        {
            // index: ifIndex.a.b.c.d
            var p = idx.Split('.');
            if (p.Length == 5 && data is OctetString o && Format(o.GetRaw()) is { } mac)
                result.Add((string.Join('.', p[1..]), mac));
        }
        return result;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref uint physAddrLen);

    private static string? LocalArp(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr) || addr.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        try
        {
            var mac = new byte[6];
            uint len = 6;
            var dest = BitConverter.ToUInt32(addr.GetAddressBytes(), 0);
            return SendARP(dest, 0, mac, ref len) == 0 && len == 6 ? Format(mac) : null;
        }
        catch { return null; }
    }

    private static string? Format(byte[] raw) =>
        raw.Length == 6 && raw.Any(b => b != 0) && !raw.All(b => b == 0xff) ? SnmpClient.Hex(raw) : null;

    public string? LookupVendor(string? mac)
    {
        if (string.IsNullOrEmpty(mac) || mac.Length < 8) return null;
        var bytes = mac.Replace(":", "").Replace("-", "");
        if (bytes.Length < 6) return null;
        // Locally administered (randomized) addresses have no vendor.
        if ((Convert.ToByte(bytes[..2], 16) & 0x02) != 0) return "Randomized / locally administered";
        _oui ??= LoadOui();
        return _oui.TryGetValue(bytes[..6].ToUpperInvariant(), out var v) ? v : null;
    }

    /// <summary>Loads an IEEE oui.txt (or "AABBCC Vendor" lines) from App_Data if present.</summary>
    private Dictionary<string, string> LoadOui()
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var path = Path.Combine(env.ContentRootPath, "App_Data", "oui.txt");
        if (!File.Exists(path)) return dict;
        try
        {
            foreach (var line in File.ReadLines(path))
            {
                var hex = line.IndexOf("(base 16)", StringComparison.Ordinal);
                string key, name;
                if (hex > 0) { key = line[..hex].Trim(); name = line[(hex + 9)..].Trim(); }
                else
                {
                    var t = line.Trim();
                    if (t.Length < 8 || t.StartsWith('#')) continue;
                    var sp = t.IndexOfAny([' ', '\t', ',']);
                    if (sp < 6) continue;
                    key = t[..sp].Replace(":", "").Replace("-", ""); name = t[(sp + 1)..].Trim();
                }
                if (key.Length == 6 && name.Length > 0) dict.TryAdd(key, name);
            }
        }
        catch (Exception ex) { log.LogWarning(ex, "Could not load OUI file {Path}", path); }
        return dict;
    }
}

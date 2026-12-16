using System.Net;
using System.Net.Sockets;
using System.Text;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using SNMP_Mapper.Models;

namespace SNMP_Mapper.Services;

public record SystemInfo(string? Name, string? Descr, string? ObjectId, TimeSpan? Uptime, string? Contact, string? Location);

public class InterfaceData
{
    public int IfIndex;
    public string? Descr, Name, Alias, Mac;
    public long? Speed, HighSpeedMbps;
    public int? Admin, Oper;
    public ulong? InOctets, OutOctets, HcIn, HcOut, InErrors, OutErrors, InDiscards, OutDiscards;
}

/// <summary>Thin async wrapper around SharpSnmpLib with helpers for the standard MIBs used for network mapping.</summary>
public class SnmpClient(NetworkStore store, ILogger<SnmpClient> log)
{
    public const string SysDescr = "1.3.6.1.2.1.1.1.0";
    public const string SysObjectId = "1.3.6.1.2.1.1.2.0";
    public const string SysUpTime = "1.3.6.1.2.1.1.3.0";
    public const string SysContact = "1.3.6.1.2.1.1.4.0";
    public const string SysName = "1.3.6.1.2.1.1.5.0";
    public const string SysLocation = "1.3.6.1.2.1.1.6.0";

    private const string IfEntry = "1.3.6.1.2.1.2.2.1";
    private const string IfXEntry = "1.3.6.1.2.1.31.1.1.1";
    private const string LldpLocChassisId = "1.0.8802.1.1.2.1.3.2.0";
    private const string LldpLocPortEntry = "1.0.8802.1.1.2.1.3.7.1";
    private const string LldpRemEntry = "1.0.8802.1.1.2.1.4.1.1";
    private const string LldpRemManAddrEntry = "1.0.8802.1.1.2.1.4.2.1";
    private const string CdpCacheEntry = "1.3.6.1.4.1.9.9.23.1.2.1.1";

    private int Timeout => store.Settings.SnmpTimeoutMs;

    private static VersionCode Ver(DeviceCredentials c) => c.Version == "1" ? VersionCode.V1 : VersionCode.V2;

    private static async Task<IPEndPoint> EndpointAsync(string host, int port)
    {
        if (!IPAddress.TryParse(host, out var ip))
        {
            var addrs = await Dns.GetHostAddressesAsync(host);
            ip = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.First();
        }
        return new IPEndPoint(ip, port);
    }

    public async Task<IList<Variable>> GetAsync(string host, DeviceCredentials cred, int? timeoutMs, params string[] oids)
    {
        var ep = await EndpointAsync(host, cred.Port);
        var vars = oids.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
        var result = await TryGetAsync(ep, cred, vars, timeoutMs ?? Timeout);
        return result ?? throw new System.TimeoutException($"SNMP request to {ep} timed out or returned an error.");
    }

    private static int _requestId = Environment.TickCount & 0x7FFFFFFF;

    /// <summary>
    /// SNMP GET over a raw UDP socket that returns null on timeout instead of throwing.
    /// Messenger.Get throws a TimeoutException for every unresponsive host, which floods the debugger
    /// with first-chance exceptions during discovery and presence checks.
    /// </summary>
    private static async Task<IList<Variable>?> TryGetAsync(IPEndPoint ep, DeviceCredentials cred, IList<Variable> vars, int timeoutMs)
    {
        var id = Interlocked.Increment(ref _requestId) & 0x7FFFFFFF;
        var request = new GetRequestMessage(id, Ver(cred), new OctetString(cred.Community), vars);
        using var socket = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try { await socket.SendToAsync(request.ToBytes(), SocketFlags.None, ep); }
        catch (SocketException) { return null; }

        var buffer = new byte[65535];
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline)
        {
            if (!socket.Poll(0, SelectMode.SelectRead))
            {
                await Task.Delay(20);
                continue;
            }
            EndPoint from = new IPEndPoint(ep.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);
            int n;
            try { n = socket.ReceiveFrom(buffer, ref from); }
            catch (SocketException) { return null; } // e.g. ICMP port unreachable
            IList<ISnmpMessage> messages;
            try { messages = MessageFactory.ParseMessages(buffer, 0, n, new Lextm.SharpSnmpLib.Security.UserRegistry()); }
            catch (Exception) { continue; }
            foreach (var m in messages)
            {
                if (m is not ResponseMessage resp || resp.RequestId() != id) continue;
                var pdu = resp.Pdu();
                return pdu.ErrorStatus.ToInt32() == 0 ? pdu.Variables : null;
            }
        }
        return null;
    }

    public async Task<List<Variable>> WalkAsync(string host, DeviceCredentials cred, string root)
    {
        var ep = await EndpointAsync(host, cred.Port);
        var list = new List<Variable>();
        var t = Timeout;
        var error = await Task.Run<Exception?>(() =>
        {
            try
            {
                if (Ver(cred) == VersionCode.V1)
                    Messenger.Walk(VersionCode.V1, ep, new OctetString(cred.Community), new ObjectIdentifier(root), list, t, WalkMode.WithinSubtree);
                else
                    Messenger.BulkWalk(VersionCode.V2, ep, new OctetString(cred.Community), OctetString.Empty,
                        new ObjectIdentifier(root), list, t, 20, WalkMode.WithinSubtree, null, null);
                return null;
            }
            catch (Exception ex) { return ex; }
        });
        if (error is ErrorException ee)
            log.LogDebug("Walk {Root} on {Host} returned error: {Msg}", root, host, ee.Message);
        else if (error is not null)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(error);
        return list;
    }

    /// <summary>Walks a table column and returns values keyed by the OID index suffix.</summary>
    public async Task<Dictionary<string, ISnmpData>> WalkColumnAsync(string host, DeviceCredentials cred, string columnOid)
    {
        var result = new Dictionary<string, ISnmpData>();
        var prefix = columnOid + ".";
        foreach (var v in await WalkAsync(host, cred, columnOid))
        {
            var id = v.Id.ToString();
            if (id.StartsWith(prefix) && !IsNoValue(v.Data))
                result[id[prefix.Length..]] = v.Data;
        }
        return result;
    }

    public async Task<SystemInfo?> ProbeAsync(string host, DeviceCredentials cred, int? timeoutMs = null)
    {
        try
        {
            // Probing unresponsive hosts is normal during discovery; catch inside the worker
            // so timeouts don't surface as user-unhandled exceptions in the debugger.
            var ep = await EndpointAsync(host, cred.Port);
            var vars = new[] { SysDescr, SysObjectId, SysUpTime, SysContact, SysName, SysLocation }
                .Select(o => new Variable(new ObjectIdentifier(o))).ToList();
            var t = timeoutMs ?? Timeout;
            var r = await TryGetAsync(ep, cred, vars, t);
            if (r is null) return null;
            string? S(int i) => i < r.Count && !IsNoValue(r[i].Data) ? Text(r[i].Data) : null;
            TimeSpan? up = r.Count > 2 && r[2].Data is TimeTicks tt ? tt.ToTimeSpan() : null;
            return new SystemInfo(S(4), S(0), S(1), up, S(3), S(5));
        }
        catch (Exception ex) when (ex is Lextm.SharpSnmpLib.Messaging.TimeoutException or SocketException or ErrorException or SnmpException)
        {
            return null;
        }
    }

    /// <summary>Reads CPU, memory and disk usage via HOST-RESOURCES-MIB. Returns null when unsupported.</summary>
    public async Task<DeviceHealth?> ReadHostHealthAsync(Device d)
    {
        try
        {
            var c = d.Credentials;
            var cpu = await WalkColumnAsync(d.IpAddress, c, "1.3.6.1.2.1.25.3.3.1.2");
            var types = await WalkColumnAsync(d.IpAddress, c, "1.3.6.1.2.1.25.2.3.1.2");
            if (cpu.Count == 0 && types.Count == 0) return null;
            var units = await WalkColumnAsync(d.IpAddress, c, "1.3.6.1.2.1.25.2.3.1.4");
            var sizes = await WalkColumnAsync(d.IpAddress, c, "1.3.6.1.2.1.25.2.3.1.5");
            var used = await WalkColumnAsync(d.IpAddress, c, "1.3.6.1.2.1.25.2.3.1.6");
            var h = new DeviceHealth { Source = "SNMP" };
            if (cpu.Count > 0) h.CpuPercent = cpu.Values.Average(v => (double)ToULong(v));
            double memT = 0, memU = 0, diskT = 0, diskU = 0;
            foreach (var (idx, t) in types)
            {
                if (!units.TryGetValue(idx, out var u) || !sizes.TryGetValue(idx, out var sz) || !used.TryGetValue(idx, out var us)) continue;
                double unit = ToULong(u), total = ToULong(sz) * unit, inUse = ToULong(us) * unit;
                var type = Text(t);
                if (type.EndsWith(".25.2.1.2")) { memT += total; memU += inUse; }       // hrStorageRam
                else if (type.EndsWith(".25.2.1.4")) { diskT += total; diskU += inUse; } // hrStorageFixedDisk
            }
            if (memT > 0) { h.MemTotalBytes = memT; h.MemUsedBytes = memU; }
            if (diskT > 0) { h.DiskTotalBytes = diskT; h.DiskUsedBytes = diskU; }
            return h;
        }
        catch (Exception ex)
        {
            log.LogDebug("Host resources read from {Ip} failed: {Msg}", d.IpAddress, ex.Message);
            return null;
        }
    }

    public async Task<string?> GetLldpChassisIdAsync(Device d)
    {
        try
        {
            var r = await GetAsync(d.IpAddress, d.Credentials, null, LldpLocChassisId);
            return r.Count > 0 && !IsNoValue(r[0].Data) ? Text(r[0].Data) : null;
        }
        catch { return null; }
    }

    public async Task<Dictionary<int, InterfaceData>> ReadInterfacesAsync(Device d, bool full)
    {
        var c = d.Credentials;
        var h = d.IpAddress;
        var map = new Dictionary<int, InterfaceData>();
        InterfaceData Get(string idx)
        {
            var i = int.Parse(idx);
            if (!map.TryGetValue(i, out var x)) map[i] = x = new InterfaceData { IfIndex = i };
            return x;
        }
        async Task Col(string oid, Action<InterfaceData, ISnmpData> set)
        {
            foreach (var (idx, data) in await WalkColumnAsync(h, c, oid))
                if (int.TryParse(idx, out _)) set(Get(idx), data);
        }

        await Col(IfEntry + ".8", (x, v) => x.Oper = (int)ToULong(v));
        await Col(IfEntry + ".7", (x, v) => x.Admin = (int)ToULong(v));
        await Col(IfEntry + ".14", (x, v) => x.InErrors = ToULong(v));
        await Col(IfEntry + ".20", (x, v) => x.OutErrors = ToULong(v));
        await Col(IfEntry + ".13", (x, v) => x.InDiscards = ToULong(v));
        await Col(IfEntry + ".19", (x, v) => x.OutDiscards = ToULong(v));
        await Col(IfEntry + ".5", (x, v) => x.Speed = (long)ToULong(v));
        if (c.Version != "1")
        {
            await Col(IfXEntry + ".6", (x, v) => x.HcIn = ToULong(v));
            await Col(IfXEntry + ".10", (x, v) => x.HcOut = ToULong(v));
            await Col(IfXEntry + ".15", (x, v) => x.HighSpeedMbps = (long)ToULong(v));
        }
        if (map.Values.Any(x => x.HcIn is null))
        {
            await Col(IfEntry + ".10", (x, v) => x.InOctets = ToULong(v));
            await Col(IfEntry + ".16", (x, v) => x.OutOctets = ToULong(v));
        }
        if (full)
        {
            await Col(IfEntry + ".2", (x, v) => x.Descr = Text(v));
            await Col(IfEntry + ".6", (x, v) => x.Mac = v is OctetString o ? Hex(o.GetRaw()) : null);
            await Col(IfXEntry + ".1", (x, v) => x.Name = Text(v));
            await Col(IfXEntry + ".18", (x, v) => x.Alias = Text(v));
        }
        return map;
    }

    public async Task<List<NeighborInfo>> GetLldpNeighborsAsync(Device d)
    {
        var c = d.Credentials;
        var h = d.IpAddress;
        var result = new Dictionary<string, NeighborInfo>();
        NeighborInfo Get(string idx)
        {
            // idx = timeMark.localPortNum.remIndex
            if (!result.TryGetValue(idx, out var n))
            {
                var parts = idx.Split('.');
                result[idx] = n = new NeighborInfo { Protocol = "LLDP", LocalIfIndex = parts.Length > 1 ? int.Parse(parts[1]) : 0 };
            }
            return n;
        }
        async Task Col(string col, Action<NeighborInfo, ISnmpData> set)
        {
            foreach (var (idx, v) in await WalkColumnAsync(h, c, $"{LldpRemEntry}.{col}"))
                if (idx.Split('.').Length == 3) set(Get(idx), v);
        }

        await Col("5", (n, v) => n.RemoteChassisId = Text(v));
        if (result.Count == 0) return [];
        await Col("7", (n, v) => n.RemotePort = Text(v));
        await Col("8", (n, v) => n.RemotePortDescription = Text(v));
        await Col("9", (n, v) => n.RemoteName = Text(v));
        await Col("10", (n, v) => n.RemotePlatform = Text(v));

        // Management addresses are encoded in the index: timeMark.localPort.remIndex.subtype.len.addr...
        foreach (var (idx, _) in await WalkColumnAsync(h, c, LldpRemManAddrEntry + ".3"))
        {
            var p = idx.Split('.');
            if (p.Length >= 9 && p[3] == "1" && p[4] == "4")
            {
                var key = string.Join('.', p.Take(3));
                if (result.TryGetValue(key, out var n) && n.RemoteManagementIp is null)
                    n.RemoteManagementIp = string.Join('.', p.Skip(5).Take(4));
            }
        }

        // Map LLDP local port numbers to ifIndex when they differ.
        var locPortIds = await WalkColumnAsync(h, c, LldpLocPortEntry + ".3");
        var locPortDesc = await WalkColumnAsync(h, c, LldpLocPortEntry + ".4");
        foreach (var n in result.Values)
        {
            var key = n.LocalIfIndex.ToString();
            var names = new[] { locPortIds.GetValueOrDefault(key), locPortDesc.GetValueOrDefault(key) }
                .Where(x => x is not null).Select(x => Text(x!)).ToList();
            var match = d.Interfaces.FirstOrDefault(i => names.Any(nm => Matches(i, nm)));
            if (match is not null) n.LocalIfIndex = match.IfIndex;
        }
        return result.Values.ToList();
    }

    public async Task<List<NeighborInfo>> GetCdpNeighborsAsync(Device d)
    {
        var c = d.Credentials;
        var h = d.IpAddress;
        var result = new Dictionary<string, NeighborInfo>();
        NeighborInfo Get(string idx)
        {
            if (!result.TryGetValue(idx, out var n))
                result[idx] = n = new NeighborInfo { Protocol = "CDP", LocalIfIndex = int.Parse(idx.Split('.')[0]) };
            return n;
        }
        async Task Col(string col, Action<NeighborInfo, ISnmpData> set)
        {
            foreach (var (idx, v) in await WalkColumnAsync(h, c, $"{CdpCacheEntry}.{col}"))
                if (idx.Split('.').Length == 2) set(Get(idx), v);
        }
        await Col("6", (n, v) => n.RemoteName = Text(v));
        if (result.Count == 0) return [];
        await Col("4", (n, v) =>
        {
            if (v is OctetString o && o.GetRaw().Length == 4) n.RemoteManagementIp = new IPAddress(o.GetRaw()).ToString();
        });
        await Col("7", (n, v) => n.RemotePort = Text(v));
        await Col("8", (n, v) => n.RemotePlatform = Text(v));
        return result.Values.ToList();
    }

    public static bool Matches(NetInterface i, string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        return string.Equals(i.Name, name, StringComparison.OrdinalIgnoreCase)
            || string.Equals(i.Description, name, StringComparison.OrdinalIgnoreCase)
            || string.Equals(i.Alias, name, StringComparison.OrdinalIgnoreCase)
            || string.Equals(i.MacAddress, name, StringComparison.OrdinalIgnoreCase)
            || (i.IfIndex.ToString() == name);
    }

    public static bool IsNoValue(ISnmpData d) =>
        d.TypeCode is SnmpType.NoSuchInstance or SnmpType.NoSuchObject or SnmpType.EndOfMibView or SnmpType.Null;

    public static ulong ToULong(ISnmpData d) => d switch
    {
        Counter64 c => c.ToUInt64(),
        Counter32 c => c.ToUInt32(),
        Gauge32 g => g.ToUInt32(),
        Integer32 i => (ulong)Math.Max(0, i.ToInt32()),
        TimeTicks t => t.ToUInt32(),
        _ => ulong.TryParse(d.ToString(), out var v) ? v : 0
    };

    public static string Text(ISnmpData d)
    {
        if (d is OctetString o)
        {
            var raw = o.GetRaw();
            var trimmed = raw.Length > 0 && raw[^1] == 0 ? raw[..^1] : raw;
            if (trimmed.All(b => b >= 0x20 && b < 0x7F || b is 0x0A or 0x0D or 0x09))
                return Encoding.ASCII.GetString(trimmed).Trim();
            return Hex(raw);
        }
        return d.ToString() ?? "";
    }

    public static string Hex(byte[] raw) => string.Join(":", raw.Select(b => b.ToString("x2")));
}

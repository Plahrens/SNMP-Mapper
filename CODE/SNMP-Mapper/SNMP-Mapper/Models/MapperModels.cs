namespace SNMP_Mapper.Models;

/// <summary>Identity returned by /api/mapper/info so other instances can recognize this app.</summary>
public class MapperInfo
{
    public const string ProductName = "SNMP-Mapper";
    public string Product { get; set; } = ProductName;
    public Guid InstanceId { get; set; }
    public string Name { get; set; } = "";
    public string? Version { get; set; }
    public int Devices { get; set; }
}

/// <summary>Read-only, credential-free view of an instance's network shared with peers.</summary>
public class MapperSnapshot
{
    public Guid InstanceId { get; set; }
    public string InstanceName { get; set; } = "";
    public DateTime GeneratedUtc { get; set; } = DateTime.UtcNow;
    public List<RemoteDevice> Devices { get; set; } = [];
    public List<RemoteLink> Links { get; set; } = [];
}

public class RemoteDevice
{
    public Guid Id { get; set; }
    public string Name { get; set; } = "";
    public string IpAddress { get; set; } = "";
    public string Role { get; set; } = "Unknown";
    public DeviceStatus Status { get; set; }
    public bool HasStatus { get; set; }
    public double? X { get; set; }
    public double? Y { get; set; }
    public string? Vendor { get; set; }
    public string? SysDescr { get; set; }
    public bool IsMapperPeer { get; set; }
    public string? MapperInstanceName { get; set; }
    public List<RemoteService> Services { get; set; } = [];
}

public class RemoteService
{
    public string Name { get; set; } = "";
    public string Protocol { get; set; } = "TCP";
    public int? Port { get; set; }
    public bool? Up { get; set; }
    public string? Description { get; set; }
    public double? LastRttMs { get; set; }
    public bool IsMapperApi { get; set; }
}

public class RemoteLink
{
    public Guid DeviceAId { get; set; }
    public Guid DeviceBId { get; set; }
    public string? PortA { get; set; }
    public string? PortB { get; set; }
    public LinkState State { get; set; }
    public HealthLevel Health { get; set; }
    public double UtilPercent { get; set; }
    public LinkMedium Medium { get; set; }
}

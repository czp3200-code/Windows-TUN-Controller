namespace WindowsTunController.Audit.Models;

public sealed record NetworkSnapshot(
    int SchemaVersion,
    DateTimeOffset CapturedAtUtc,
    string CollectorVersion,
    string OperatingSystem,
    IReadOnlyList<CapabilityStatus> Coverage,
    IReadOnlyList<NetworkAdapterSnapshot> Adapters,
    IReadOnlyList<CollectionError> Errors);

public sealed record CapabilityStatus(
    string Capability,
    string Status,
    string Detail);

public sealed record NetworkAdapterSnapshot(
    string Id,
    string Name,
    string Description,
    string NetworkInterfaceType,
    string OperationalStatus,
    long SpeedBitsPerSecond,
    int? Ipv4Index,
    int? Ipv6Index,
    int? Mtu,
    bool? DhcpEnabled,
    IReadOnlyList<string> UnicastAddresses,
    IReadOnlyList<string> GatewayAddresses,
    IReadOnlyList<string> DnsServers);

public sealed record CollectionError(
    string Scope,
    string ErrorType,
    string Message);

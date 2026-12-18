namespace WindowsTunController.Audit.Models;

public sealed record NetworkSnapshot(
    int SchemaVersion,
    DateTimeOffset CapturedAtUtc,
    string CollectorVersion,
    string OperatingSystem,
    IReadOnlyList<CapabilityStatus> Coverage,
    IReadOnlyList<NetworkAdapterSnapshot> Adapters,
    IReadOnlyList<IpRouteSnapshot> Routes,
    IReadOnlyList<IpInterfaceMetricSnapshot> InterfaceMetrics,
    IReadOnlyList<BestRouteQuerySnapshot> BestRouteQueries,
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
    IReadOnlyList<string> DnsServers,
    ulong? InterfaceLuid,
    uint? NativeInterfaceIndex,
    string IdentityStatus,
    IReadOnlyList<string> IdentityErrors);

public sealed record CollectionError(
    string Scope,
    string ErrorType,
    string Message);

public sealed record IpRouteSnapshot(
    string AddressFamily,
    string DestinationPrefix,
    string NextHop,
    ulong InterfaceLuid,
    uint InterfaceIndex,
    byte SitePrefixLength,
    uint ValidLifetimeSeconds,
    uint PreferredLifetimeSeconds,
    uint RouteMetricOffset,
    int Protocol,
    bool Loopback,
    bool AutoconfigureAddress,
    bool Publish,
    bool Immortal,
    uint AgeSeconds,
    int Origin,
    uint? InterfaceMetric,
    ulong? CombinedMetric);

public sealed record IpInterfaceMetricSnapshot(
    string AddressFamily,
    ulong InterfaceLuid,
    uint InterfaceIndex,
    uint Metric,
    bool UseAutomaticMetric,
    uint NlMtu);

public sealed record BestRouteQuerySnapshot(
    string DestinationAddress,
    string AddressFamily,
    string SelectionScope,
    ulong InterfaceLuid,
    uint InterfaceIndex,
    string Status,
    string? BestSourceAddress,
    IpRouteSnapshot? BestRoute,
    uint? ErrorCode,
    string? ErrorMessage);

public sealed record NetworkChangeEvent(
    string Source,
    int NotificationType,
    bool IsInitialNotification,
    string? AddressFamily,
    ulong? InterfaceLuid,
    uint? InterfaceIndex,
    string? DestinationPrefix,
    string? NextHop,
    DateTimeOffset ObservedAtUtc,
    string? ErrorMessage);

public sealed record SnapshotDifference(
    string Kind,
    string ChangeType,
    string Key,
    string? BeforeJson,
    string? AfterJson);

public sealed record NetworkSnapshotDiff(
    DateTimeOffset ComparedAtUtc,
    DateTimeOffset PreviousSnapshotAtUtc,
    DateTimeOffset CurrentSnapshotAtUtc,
    IReadOnlyList<NetworkChangeEvent> Signals,
    IReadOnlyList<SnapshotDifference> Differences)
{
    public bool HasChanges => Differences.Count > 0;
}

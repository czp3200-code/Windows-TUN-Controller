using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.Versioning;
using WindowsTunController.Audit.Models;
using WindowsTunController.Audit.Native;

namespace WindowsTunController.Audit;

public sealed class NetworkSnapshotCollector
{
    public NetworkSnapshot Collect(IReadOnlyList<IPAddress>? bestRouteDestinations = null, uint? bestRouteInterfaceIndex = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Windows TUN Controller audit collection is supported on Windows only.");
        }

        var adapters = new List<NetworkAdapterSnapshot>();
        var errors = new List<CollectionError>();

        NetworkInterface[] interfaces;
        var interfaceEnumerationSucceeded = true;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (Exception ex)
        {
            errors.Add(ToError("network-interfaces", ex));
            interfaceEnumerationSucceeded = false;
            interfaces = [];
        }

        foreach (var networkInterface in interfaces)
        {
            try
            {
                adapters.Add(CaptureAdapter(networkInterface));
            }
            catch (Exception ex)
            {
                errors.Add(ToError($"adapter:{networkInterface.Id}", ex));
            }
        }

        var nativeData = new NativeNetworkDataCollector().Collect(bestRouteDestinations, bestRouteInterfaceIndex);
        var associatedAdapters = adapters.Select(adapter =>
        {
            var identity = AdapterIdentityResolver.Resolve(
                adapter.Id,
                adapter.Ipv4Index,
                adapter.Ipv6Index,
                nativeData.InterfaceMetrics);
            foreach (var identityError in identity.Errors)
                errors.Add(new CollectionError($"adapter-identity:{adapter.Id}", identity.Status, identityError));

            return adapter with
            {
                InterfaceLuid = identity.InterfaceLuid,
                NativeInterfaceIndex = identity.NativeInterfaceIndex,
                IdentityStatus = identity.Status,
                IdentityErrors = identity.Errors
            };
        }).ToArray();

        var identitySuccessCount = associatedAdapters.Count(adapter => adapter.IdentityStatus == "collected");
        var identityPartialCount = associatedAdapters.Count(adapter => adapter.IdentityStatus == "partial");
        var identityFailureCount = associatedAdapters.Length - identitySuccessCount - identityPartialCount;
        var adapterCaptureFailureCount = errors.Count(error =>
            error.Scope.StartsWith("adapter:", StringComparison.Ordinal));
        var managedCollectionStatus = GetManagedCollectionStatus(
            interfaceEnumerationSucceeded, adapters.Count, adapterCaptureFailureCount);
        var identityStatus = GetIdentityAssociationStatus(
            interfaceEnumerationSucceeded,
            associatedAdapters.Length,
            adapterCaptureFailureCount,
            identitySuccessCount,
            identityPartialCount,
            identityFailureCount);

        return new NetworkSnapshot(
            SchemaVersion: 1,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            CollectorVersion: "0.1.0",
            OperatingSystem: Environment.OSVersion.VersionString,
            Coverage:
            [
                new("network-adapters", managedCollectionStatus,
                    $"Enumerated adapters using System.Net.NetworkInformation: {adapters.Count} captured, {adapterCaptureFailureCount} failed."),
                new("adapter-identity-association", identityStatus,
                    $"GUID to LUID to Interface Index association: {identitySuccessCount} collected, {identityPartialCount} partial, {identityFailureCount} failed."),
                new("unicast-addresses", managedCollectionStatus,
                    "Captured addresses and prefix lengths exposed by the managed API."),
                new("gateway-addresses", managedCollectionStatus,
                    "Captured gateway addresses exposed by the managed API."),
                new("dns-server-configuration", managedCollectionStatus,
                    "Captured per-interface DNS server addresses exposed by the managed API."),
                new("wfp-inventory", "not-implemented",
                    "WFP enumeration is deliberately outside this initial read-only collector."),
                .. nativeData.Coverage
            ],
            Adapters: associatedAdapters,
            Routes: nativeData.Routes,
            InterfaceMetrics: nativeData.InterfaceMetrics,
            BestRouteQueries: nativeData.BestRouteQueries,
            Errors: errors.Concat(nativeData.Errors).ToArray());
    }

    internal static string GetManagedCollectionStatus(
        bool enumerationSucceeded,
        int capturedAdapterCount,
        int adapterCaptureFailureCount)
    {
        if (!enumerationSucceeded)
            return capturedAdapterCount > 0 ? "partial" : "error";

        if (adapterCaptureFailureCount > 0)
            return capturedAdapterCount > 0 ? "partial" : "error";

        return capturedAdapterCount == 0 ? "empty" : "collected";
    }

    internal static string GetIdentityAssociationStatus(
        bool enumerationSucceeded,
        int capturedAdapterCount,
        int adapterCaptureFailureCount,
        int identitySuccessCount,
        int identityPartialCount,
        int identityFailureCount)
    {
        if (!enumerationSucceeded)
            return capturedAdapterCount > 0 ? "partial" : "error";

        if (capturedAdapterCount == 0)
            return adapterCaptureFailureCount > 0 ? "error" : "empty";

        if (adapterCaptureFailureCount > 0)
            return "partial";

        return identityFailureCount > 0
            ? identitySuccessCount + identityPartialCount > 0 ? "partial" : "error"
            : identityPartialCount > 0 ? "partial" : "collected";
    }

    [SupportedOSPlatform("windows")]
    private static NetworkAdapterSnapshot CaptureAdapter(NetworkInterface networkInterface)
    {
        var properties = networkInterface.GetIPProperties();

        int? ipv4Index = null;
        int? ipv6Index = null;
        int? mtu = null;
        bool? dhcpEnabled = null;

        try
        {
            ipv4Index = properties.GetIPv4Properties()?.Index;
            dhcpEnabled = properties.GetIPv4Properties()?.IsDhcpEnabled;
        }
        catch (NetworkInformationException)
        {
            // Some interface types do not expose IPv4 properties.
        }

        try
        {
            ipv6Index = properties.GetIPv6Properties()?.Index;
        }
        catch (NetworkInformationException)
        {
            // Some interface types do not expose IPv6 properties.
        }

        try
        {
            mtu = properties.GetIPv4Properties()?.Mtu;
        }
        catch (NetworkInformationException)
        {
            // MTU remains unknown when the interface does not expose IPv4 properties.
        }

        var unicast = properties.UnicastAddresses
            .Select(address => $"{address.Address}/{address.PrefixLength}")
            .ToArray();

        var gateways = properties.GatewayAddresses
            .Select(gateway => gateway.Address.ToString())
            .ToArray();

        var dnsServers = properties.DnsAddresses
            .Select(address => address.ToString())
            .ToArray();

        return new NetworkAdapterSnapshot(
            Id: networkInterface.Id,
            Name: networkInterface.Name,
            Description: networkInterface.Description,
            NetworkInterfaceType: networkInterface.NetworkInterfaceType.ToString(),
            OperationalStatus: networkInterface.OperationalStatus.ToString(),
            SpeedBitsPerSecond: networkInterface.Speed,
            Ipv4Index: ipv4Index,
            Ipv6Index: ipv6Index,
            Mtu: mtu,
            DhcpEnabled: dhcpEnabled,
            UnicastAddresses: unicast,
            GatewayAddresses: gateways,
            DnsServers: dnsServers,
            InterfaceLuid: null,
            NativeInterfaceIndex: null,
            IdentityStatus: "not-checked",
            IdentityErrors: []);
    }

    private static CollectionError ToError(string scope, Exception exception) =>
        new(scope, exception.GetType().FullName ?? exception.GetType().Name, exception.Message);
}

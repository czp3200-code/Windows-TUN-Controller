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
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (Exception ex)
        {
            errors.Add(ToError("network-interfaces", ex));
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

        return new NetworkSnapshot(
            SchemaVersion: 1,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            CollectorVersion: "0.1.0",
            OperatingSystem: Environment.OSVersion.VersionString,
            Coverage:
            [
                new("network-adapters", "collected",
                    "Enumerated adapters using System.Net.NetworkInformation."),
                new("unicast-addresses", "collected",
                    "Captured addresses and prefix lengths exposed by the managed API."),
                new("gateway-addresses", "collected",
                    "Captured gateway addresses exposed by the managed API."),
                new("dns-server-configuration", "collected",
                    "Captured per-interface DNS server addresses exposed by the managed API."),
                new("wfp-inventory", "not-implemented",
                    "WFP enumeration is deliberately outside this initial read-only collector."),
                .. nativeData.Coverage
            ],
            Adapters: adapters,
            Routes: nativeData.Routes,
            InterfaceMetrics: nativeData.InterfaceMetrics,
            BestRouteQueries: nativeData.BestRouteQueries,
            Errors: errors.Concat(nativeData.Errors).ToArray());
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
            DnsServers: dnsServers);
    }

    private static CollectionError ToError(string scope, Exception exception) =>
        new(scope, exception.GetType().FullName ?? exception.GetType().Name, exception.Message);
}

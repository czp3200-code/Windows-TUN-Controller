using System.Text.Json;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit;

internal static class NetworkSnapshotDiffer
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    internal static NetworkSnapshotDiff Compare(
        NetworkSnapshot previous,
        NetworkSnapshot current,
        IReadOnlyList<NetworkChangeEvent>? signals = null)
    {
        ArgumentNullException.ThrowIfNull(previous);
        ArgumentNullException.ThrowIfNull(current);

        var differences = new List<SnapshotDifference>();

        AddCollectionDifferences(
            "adapter",
            previous.Adapters,
            current.Adapters,
            item => item.Id,
            SerializeAdapter,
            differences);

        AddCollectionDifferences(
            "route",
            previous.Routes,
            current.Routes,
            item => string.Join("|",
                item.AddressFamily,
                item.DestinationPrefix,
                item.NextHop,
                item.InterfaceLuid,
                item.InterfaceIndex,
                item.Protocol,
                item.Origin),
            SerializeRoute,
            differences);

        AddCollectionDifferences(
            "interface-metric",
            previous.InterfaceMetrics,
            current.InterfaceMetrics,
            item => $"{item.AddressFamily}|{item.InterfaceLuid}|{item.InterfaceIndex}",
            Serialize,
            differences);

        AddCollectionDifferences(
            "best-route-query",
            previous.BestRouteQueries,
            current.BestRouteQueries,
            item => $"{item.DestinationAddress}|{item.SelectionScope}|{item.InterfaceLuid}|{item.InterfaceIndex}",
            Serialize,
            differences);

        AddCollectionDifferences(
            "coverage",
            previous.Coverage,
            current.Coverage,
            item => item.Capability,
            Serialize,
            differences);

        AddCollectionDifferences(
            "error",
            previous.Errors,
            current.Errors,
            item => $"{item.Scope}|{item.ErrorType}",
            Serialize,
            differences);

        if (previous.SchemaVersion != current.SchemaVersion)
        {
            differences.Add(new SnapshotDifference(
                "snapshot",
                "changed",
                "schemaVersion",
                Serialize(previous.SchemaVersion),
                Serialize(current.SchemaVersion)));
        }

        return new NetworkSnapshotDiff(
            DateTimeOffset.UtcNow,
            previous.CapturedAtUtc,
            current.CapturedAtUtc,
            signals?.ToArray() ?? [],
            differences.OrderBy(item => item.Kind, StringComparer.Ordinal)
                .ThenBy(item => item.Key, StringComparer.Ordinal)
                .ThenBy(item => item.ChangeType, StringComparer.Ordinal)
                .ToArray());
    }

    private static void AddCollectionDifferences<T>(
        string kind,
        IReadOnlyList<T> previous,
        IReadOnlyList<T> current,
        Func<T, string> keySelector,
        Func<T, string> serializer,
        ICollection<SnapshotDifference> differences)
    {
        var previousMap = BuildMap(previous, keySelector, serializer);
        var currentMap = BuildMap(current, keySelector, serializer);

        foreach (var pair in previousMap)
        {
            if (!currentMap.TryGetValue(pair.Key, out var currentJson))
            {
                differences.Add(new SnapshotDifference(
                    kind, "removed", pair.Key, pair.Value, null));
                continue;
            }

            if (!StringComparer.Ordinal.Equals(pair.Value, currentJson))
            {
                differences.Add(new SnapshotDifference(
                    kind, "changed", pair.Key, pair.Value, currentJson));
            }
        }

        foreach (var pair in currentMap)
        {
            if (!previousMap.ContainsKey(pair.Key))
            {
                differences.Add(new SnapshotDifference(
                    kind, "added", pair.Key, null, pair.Value));
            }
        }
    }

    private static Dictionary<string, string> BuildMap<T>(
        IEnumerable<T> items,
        Func<T, string> keySelector,
        Func<T, string> serializer)
    {
        return items
            .GroupBy(keySelector, StringComparer.Ordinal)
            .ToDictionary(
                group => group.Key,
                group =>
                {
                    var serializedItems = group
                        .Select(serializer)
                        .OrderBy(value => value, StringComparer.Ordinal)
                        .ToArray();

                    // A duplicate identity is a multiset. Keep its payload parseable as JSON
                    // rather than joining multiple JSON documents with a newline.
                    return serializedItems.Length == 1
                        ? serializedItems[0]
                        : $"[{string.Join(",", serializedItems)}]";
                },
                StringComparer.Ordinal);
    }

    private static string SerializeRoute(IpRouteSnapshot route) =>
        JsonSerializer.Serialize(new
        {
            route.AddressFamily,
            route.DestinationPrefix,
            route.NextHop,
            route.InterfaceLuid,
            route.InterfaceIndex,
            route.SitePrefixLength,
            route.RouteMetricOffset,
            route.Protocol,
            route.Loopback,
            route.AutoconfigureAddress,
            route.Publish,
            route.Immortal,
            route.Origin,
            route.InterfaceMetric,
            route.CombinedMetric
        }, JsonOptions);

    private static string SerializeAdapter(NetworkAdapterSnapshot adapter) =>
        JsonSerializer.Serialize(new
        {
            adapter.Id,
            adapter.Name,
            adapter.Description,
            adapter.NetworkInterfaceType,
            adapter.OperationalStatus,
            adapter.SpeedBitsPerSecond,
            adapter.Ipv4Index,
            adapter.Ipv6Index,
            adapter.Mtu,
            adapter.DhcpEnabled,
            UnicastAddresses = adapter.UnicastAddresses.OrderBy(value => value, StringComparer.Ordinal),
            GatewayAddresses = adapter.GatewayAddresses.OrderBy(value => value, StringComparer.Ordinal),
            DnsServers = adapter.DnsServers.OrderBy(value => value, StringComparer.Ordinal)
        }, JsonOptions);

    private static string Serialize<T>(T value) => JsonSerializer.Serialize(value, JsonOptions);
}

using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NetworkSnapshotDifferTests
{
    [TestMethod]
    public void Reports_route_and_interface_metric_changes()
    {
        var previous = CreateSnapshot(
            routes: [CreateRoute(routeMetric: 5, interfaceMetric: 10)],
            metrics: [new IpInterfaceMetricSnapshot("ipv4", 1, 1, 10, false, 1500)]);
        var current = CreateSnapshot(
            routes: [CreateRoute(routeMetric: 7, interfaceMetric: 11)],
            metrics: [new IpInterfaceMetricSnapshot("ipv4", 1, 1, 11, false, 1500)]);

        var diff = NetworkSnapshotDiffer.Compare(previous, current);

        Assert.IsTrue(diff.HasChanges);
        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "route" && item.ChangeType == "changed"));
        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "interface-metric" && item.ChangeType == "changed"));
    }

    [TestMethod]
    public void Route_age_and_remaining_lifetimes_do_not_create_state_differences()
    {
        var previous = CreateSnapshot(
            routes: [CreateRoute(5, 10, ageSeconds: 20, validLifetimeSeconds: 600, preferredLifetimeSeconds: 300)]);
        var current = CreateSnapshot(
            routes: [CreateRoute(5, 10, ageSeconds: 21, validLifetimeSeconds: 599, preferredLifetimeSeconds: 299)]);

        var diff = NetworkSnapshotDiffer.Compare(previous, current);

        Assert.IsFalse(diff.HasChanges);
        Assert.AreEqual(0, diff.Differences.Count);
    }

    [TestMethod]
    public void Adapter_address_order_does_not_create_a_false_difference()
    {
        var first = CreateAdapter(["10.0.0.1", "10.0.0.2"], ["192.0.2.1", "192.0.2.2"]);
        var reordered = CreateAdapter(["10.0.0.2", "10.0.0.1"], ["192.0.2.2", "192.0.2.1"]);

        var diff = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(adapters: [first]),
            CreateSnapshot(adapters: [reordered]));

        Assert.IsFalse(diff.HasChanges);
        Assert.AreEqual(0, diff.Differences.Count);
    }

    [TestMethod]
    public void Preserves_notification_signals_when_snapshot_state_is_unchanged()
    {
        var previous = CreateSnapshot();
        var current = CreateSnapshot(capturedAt: previous.CapturedAtUtc.AddSeconds(1));
        var signal = new NetworkChangeEvent(
            "route", 1, false, "ipv4", 1, 1, "10.0.0.0/24", "0.0.0.0",
            DateTimeOffset.UtcNow, null);

        var diff = NetworkSnapshotDiffer.Compare(previous, current, [signal]);

        Assert.IsFalse(diff.HasChanges);
        Assert.AreEqual(1, diff.Signals.Count);
        Assert.AreSame(signal, diff.Signals[0]);
    }

    [TestMethod]
    public void Reports_added_and_removed_adapters()
    {
        var adapter = CreateAdapter(["10.0.0.1"], []);

        var added = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(),
            CreateSnapshot(adapters: [adapter]));
        var removed = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(adapters: [adapter]),
            CreateSnapshot());

        Assert.AreEqual("added", added.Differences.Single().ChangeType);
        Assert.AreEqual("removed", removed.Differences.Single().ChangeType);
    }

    [TestMethod]
    public void Duplicate_route_identity_is_compared_as_an_order_independent_multiset()
    {
        var first = CreateRoute(routeMetric: 5, interfaceMetric: 10);
        var second = CreateRoute(routeMetric: 7, interfaceMetric: 10);

        var original = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(routes: [first, second]),
            CreateSnapshot(routes: [second, first]));
        var changed = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(routes: [first, second]),
            CreateSnapshot(routes: [first, CreateRoute(routeMetric: 8, interfaceMetric: 10)]));

        Assert.IsFalse(original.HasChanges);
        Assert.AreEqual(0, original.Differences.Count);
        var routeDifference = changed.Differences.Single(item => item.Kind == "route" && item.ChangeType == "changed");
        using var beforePayload = JsonDocument.Parse(routeDifference.BeforeJson!);
        using var afterPayload = JsonDocument.Parse(routeDifference.AfterJson!);
        Assert.AreEqual(JsonValueKind.Array, beforePayload.RootElement.ValueKind);
        Assert.AreEqual(JsonValueKind.Array, afterPayload.RootElement.ValueKind);
        Assert.AreEqual(2, beforePayload.RootElement.GetArrayLength());
        Assert.AreEqual(2, afterPayload.RootElement.GetArrayLength());
        CollectionAssert.AreEqual(
            new uint[] { 5, 7 },
            beforePayload.RootElement.EnumerateArray()
                .Select(item => item.GetProperty("routeMetricOffset").GetUInt32())
                .Order()
                .ToArray());
        CollectionAssert.AreEqual(
            new uint[] { 5, 8 },
            afterPayload.RootElement.EnumerateArray()
                .Select(item => item.GetProperty("routeMetricOffset").GetUInt32())
                .Order()
                .ToArray());
        Assert.AreEqual(1, changed.Differences.Count(item => item.Kind == "route" && item.ChangeType == "changed"));
    }

    [TestMethod]
    public void Reports_best_route_coverage_error_and_schema_changes()
    {
        var previous = CreateSnapshot(
            coverage: [new CapabilityStatus("best-route-query", "collected", "ok")],
            bestRouteQueries:
            [
                new BestRouteQuerySnapshot("203.0.113.8", "ipv4", "interface-luid+index", 1, 1,
                    "collected", "192.0.2.10", CreateRoute(5, 10), null, null)
            ],
            errors: [new CollectionError("routes", "NativeCall", "old message")]);
        var current = CreateSnapshot(
            schemaVersion: 2,
            coverage: [new CapabilityStatus("best-route-query", "partial", "degraded")],
            bestRouteQueries:
            [
                new BestRouteQuerySnapshot("203.0.113.8", "ipv4", "interface-luid+index", 1, 1,
                    "error", null, null, 123, "query failed")
            ],
            errors: [new CollectionError("routes", "NativeCall", "new message")]);

        var diff = NetworkSnapshotDiffer.Compare(previous, current);

        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "best-route-query" && item.ChangeType == "changed"));
        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "coverage" && item.ChangeType == "changed"));
        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "error" && item.ChangeType == "changed"));
        Assert.AreEqual(1, diff.Differences.Count(item => item.Kind == "snapshot" && item.Key == "schemaVersion"));
    }

    [TestMethod]
    public void Reports_non_fact_coverage_and_best_route_status_transitions_without_inventing_routes()
    {
        var statuses = new[]
        {
            "stale",
            "missing",
            "error",
            "unsupported",
            "not-implemented",
            "empty",
            "partial"
        };
        var previousCoverage = statuses
            .Select((_, index) => new CapabilityStatus($"capability-{index}", "collected", "baseline"))
            .ToArray();
        var currentCoverage = statuses
            .Select((status, index) => new CapabilityStatus($"capability-{index}", status, "updated"))
            .ToArray();
        var previousQuery = new BestRouteQuerySnapshot(
            "203.0.113.9", "ipv4", "interface-luid+index", 1, 1,
            "collected", "192.0.2.10", CreateRoute(5, 10), null, null);
        var currentQuery = new BestRouteQuerySnapshot(
            "203.0.113.9", "ipv4", "interface-luid+index", 1, 1,
            "unsupported", null, null, null, "query unsupported");

        var diff = NetworkSnapshotDiffer.Compare(
            CreateSnapshot(coverage: previousCoverage, bestRouteQueries: [previousQuery]),
            CreateSnapshot(coverage: currentCoverage, bestRouteQueries: [currentQuery]));

        Assert.AreEqual(statuses.Length,
            diff.Differences.Count(item => item.Kind == "coverage" && item.ChangeType == "changed"));
        Assert.AreEqual(1,
            diff.Differences.Count(item => item.Kind == "best-route-query" && item.ChangeType == "changed"));
        Assert.AreEqual(0, diff.Differences.Count(item => item.Kind == "route"));
        Assert.IsFalse(diff.Differences.Any(item => item.Kind == "route" && item.ChangeType == "added"));
    }

    private static NetworkSnapshot CreateSnapshot(
        IReadOnlyList<NetworkAdapterSnapshot>? adapters = null,
        IReadOnlyList<IpRouteSnapshot>? routes = null,
        IReadOnlyList<IpInterfaceMetricSnapshot>? metrics = null,
        IReadOnlyList<CapabilityStatus>? coverage = null,
        DateTimeOffset? capturedAt = null,
        IReadOnlyList<BestRouteQuerySnapshot>? bestRouteQueries = null,
        IReadOnlyList<CollectionError>? errors = null,
        int schemaVersion = 1) =>
        new(
            schemaVersion,
            capturedAt ?? DateTimeOffset.UtcNow,
            "0.1.0",
            "Windows",
            coverage ?? [],
            adapters ?? [],
            routes ?? [],
            metrics ?? [],
            bestRouteQueries ?? [],
            errors ?? []);

    private static NetworkAdapterSnapshot CreateAdapter(
        IReadOnlyList<string> addresses,
        IReadOnlyList<string> dns) =>
        new(
            "adapter-1",
            "Ethernet",
            "Test adapter",
            "Ethernet",
            "Up",
            1_000_000_000,
            10,
            10,
            1500,
            false,
            addresses,
            [],
            dns);

    private static IpRouteSnapshot CreateRoute(
        uint routeMetric,
        uint interfaceMetric,
        uint ageSeconds = 0,
        uint validLifetimeSeconds = uint.MaxValue,
        uint preferredLifetimeSeconds = uint.MaxValue) =>
        new(
            "ipv4",
            "0.0.0.0/0",
            "192.0.2.1",
            1,
            1,
            0,
            validLifetimeSeconds,
            preferredLifetimeSeconds,
            routeMetric,
            3,
            false,
            false,
            false,
            false,
            ageSeconds,
            0,
            interfaceMetric,
            (ulong)routeMetric + interfaceMetric);
}

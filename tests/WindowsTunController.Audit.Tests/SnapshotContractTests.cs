using System.Text.Json;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class SnapshotContractTests
{
    [TestMethod]
    public void Snapshot_serializes_schema_and_unimplemented_capabilities_explicitly()
    {
        var snapshot = new NetworkSnapshot(
            SchemaVersion: 1,
            CapturedAtUtc: DateTimeOffset.Parse("2026-12-13T00:00:00Z"),
            CollectorVersion: "0.1.0",
            OperatingSystem: "Windows Test",
            Coverage:
            [
                new("network-adapters", "collected", "test"),
                new("ipv4-ipv6-routes", "not-implemented", "pending")
            ],
            Adapters: [],
            Routes: [],
            InterfaceMetrics: [],
            BestRouteQueries: [],
            Errors: []);

        using var document = JsonDocument.Parse(JsonSerializer.Serialize(snapshot, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        }));

        var root = document.RootElement;
        Assert.AreEqual(1, root.GetProperty("schemaVersion").GetInt32());
        Assert.AreEqual(0, root.GetProperty("adapters").GetArrayLength());
        Assert.AreEqual(0, root.GetProperty("errors").GetArrayLength());

        var routeCapability = root.GetProperty("coverage")
            .EnumerateArray()
            .Single(item => item.GetProperty("capability").GetString() == "ipv4-ipv6-routes");

        Assert.AreEqual("not-implemented", routeCapability.GetProperty("status").GetString());
    }

    [TestMethod]
    public void Collector_refuses_to_run_on_non_windows_hosts()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("This guard test is intended for non-Windows CI hosts.");
        }

        Assert.ThrowsException<PlatformNotSupportedException>(
            () => new NetworkSnapshotCollector().Collect());
    }
}

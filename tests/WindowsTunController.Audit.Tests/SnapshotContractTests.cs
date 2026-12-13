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
            Errors: []);

        var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });

        StringAssert.Contains(json, "\"schemaVersion\":1");
        StringAssert.Contains(json, "\"ipv4-ipv6-routes\",\"status\":\"not-implemented\"");
        StringAssert.Contains(json, "\"adapters\":[]");
        StringAssert.Contains(json, "\"errors\":[]");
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

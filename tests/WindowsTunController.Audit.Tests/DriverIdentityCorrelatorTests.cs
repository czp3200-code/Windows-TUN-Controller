using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Diagnostics;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class DriverIdentityCorrelatorTests
{
    [TestMethod]
    public void Resolves_exact_device_driver_service_and_process_identity_keys()
    {
        var result = Resolve(
            [new AdapterIdentityInput("TUN", @"ROOT\TUN\0001")],
            [new PnpDeviceIdentityInput(@"root\tun\0001", "tunservice")],
            [new SignedDriverIdentityInput(@"ROOT\TUN\0001", "Friendly name", "oem1.inf")],
            [new SystemDriverIdentityInput("tunservice")],
            [new DriverAssociationIdentityInput(@"ROOT\TUN\0001", "tunservice")],
            [new ServiceIdentityInput("tunservice", 424, "Running")],
            [new ProcessIdentityInput(424, "20261218120000.000000+000")]);

        Assert.AreEqual("verified", Edge(result, @"network-adapter:ROOT\TUN\0001", @"pnp-device:root\tun\0001").Status);
        Assert.AreEqual("verified", Edge(result, @"pnp-device:root\tun\0001", @"signed-driver:ROOT\TUN\0001:oem1.inf").Status);
        Assert.AreEqual("verified", Edge(result, @"pnp-device:root\tun\0001", "system-driver:tunservice").Status);
        Assert.AreEqual("verified", Edge(result, "service:tunservice", "process:424:20261218120000.000000+000").Status);
    }

    [TestMethod]
    public void Missing_and_duplicate_device_ids_are_not_guessed()
    {
        var result = Resolve(
            [new AdapterIdentityInput("missing", "ROOT\\MISSING"), new AdapterIdentityInput("duplicate", "ROOT\\DUP")],
            [new PnpDeviceIdentityInput("ROOT\\DUP", null), new PnpDeviceIdentityInput("root\\dup", null)],
            [], [], [], [], []);

        Assert.AreEqual("missing", Edge(result, @"network-adapter:ROOT\MISSING", "pnp-device").Status);
        Assert.AreEqual("ambiguous", Edge(result, @"network-adapter:ROOT\DUP", "pnp-device").Status);
    }

    [TestMethod]
    public void Duplicate_signed_driver_packages_and_associations_are_ambiguous()
    {
        var result = Resolve(
            [],
            [new PnpDeviceIdentityInput("ROOT\\DUP", null)],
            [new SignedDriverIdentityInput("ROOT\\DUP", "A", "a.inf"),
             new SignedDriverIdentityInput("root\\dup", "B", "b.inf")],
            [new SystemDriverIdentityInput("drv-a"), new SystemDriverIdentityInput("drv-b")],
            [new DriverAssociationIdentityInput("ROOT\\DUP", "drv-a"),
             new DriverAssociationIdentityInput("ROOT\\DUP", "drv-b")],
            [], []);

        Assert.AreEqual("ambiguous", Edge(result, @"pnp-device:ROOT\DUP", "signed-driver").Status);
        Assert.AreEqual("ambiguous", Edge(result, @"pnp-device:ROOT\DUP", "system-driver").Status);
    }

    [TestMethod]
    public void Multiple_services_may_share_one_process_instance()
    {
        var result = Resolve([], [], [], [], [],
            [new ServiceIdentityInput("svc-a", 88, "Running"), new ServiceIdentityInput("svc-b", 88, "Running")],
            [new ProcessIdentityInput(88, "creation-a")]);

        Assert.AreEqual("verified", Edge(result, "service:svc-a", "process:88:creation-a").Status);
        Assert.AreEqual("verified", Edge(result, "service:svc-b", "process:88:creation-a").Status);
    }

    [TestMethod]
    public void Stopped_service_with_zero_pid_is_not_applicable()
    {
        var result = Resolve([], [], [], [], [],
            [new ServiceIdentityInput("stopped", 0, "Stopped")], []);

        Assert.AreEqual("not-applicable", Edge(result, "service:stopped", "process").Status);
    }

    [TestMethod]
    public void Reused_pid_candidates_are_ambiguous_and_missing_creation_time_is_partial()
    {
        var result = Resolve([], [], [], [], [],
            [new ServiceIdentityInput("reused", 77, "Running"),
             new ServiceIdentityInput("unknown-generation", 78, "Running")],
            [new ProcessIdentityInput(77, "generation-a"), new ProcessIdentityInput(77, "generation-b"),
             new ProcessIdentityInput(78, null)]);

        Assert.AreEqual("ambiguous", Edge(result, "service:reused", "process:77").Status);
        Assert.AreEqual("partial", Edge(result, "service:unknown-generation", "process:78:creation-time-missing").Status);
    }

    [TestMethod]
    public void Unresolved_native_association_reference_is_partial_not_verified()
    {
        var result = Resolve([], [new PnpDeviceIdentityInput("ROOT\\X", null)], [], [],
            [new DriverAssociationIdentityInput("ROOT\\X", null, "unresolved")], [], []);

        Assert.AreEqual("partial", Edge(result, @"pnp-device:ROOT\X", "system-driver").Status);
    }

    [TestMethod]
    public void Unresolved_association_without_device_key_prevents_false_missing_claims()
    {
        var result = Resolve([], [new PnpDeviceIdentityInput("ROOT\\X", null)], [], [],
            [new DriverAssociationIdentityInput(null, null, "unresolved")], [], []);

        Assert.AreEqual("partial", Edge(result, @"pnp-device:ROOT\\X", "system-driver").Status);
    }

    private static IdentityCorrelationResult Resolve(
        IEnumerable<AdapterIdentityInput> adapters,
        IEnumerable<PnpDeviceIdentityInput> devices,
        IEnumerable<SignedDriverIdentityInput> signedDrivers,
        IEnumerable<SystemDriverIdentityInput> systemDrivers,
        IEnumerable<DriverAssociationIdentityInput> associations,
        IEnumerable<ServiceIdentityInput> services,
        IEnumerable<ProcessIdentityInput> processes) =>
        DriverIdentityCorrelator.Resolve(adapters, devices, signedDrivers, systemDrivers, associations, services, processes);

    private static IdentityCorrelationEdge Edge(IdentityCorrelationResult result, string source, string target) =>
        result.Edges.Single(edge => edge.Source == source && edge.Target == target);
}

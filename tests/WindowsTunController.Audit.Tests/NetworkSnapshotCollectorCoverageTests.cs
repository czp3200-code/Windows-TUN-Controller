using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NetworkSnapshotCollectorCoverageTests
{
    [TestMethod]
    public void Failed_interface_enumeration_is_not_reported_as_collected()
    {
        Assert.AreEqual(
            "error",
            NetworkSnapshotCollector.GetManagedCollectionStatus(false, 0, 0));
        Assert.AreEqual(
            "error",
            NetworkSnapshotCollector.GetIdentityAssociationStatus(false, 0, 0, 0, 0, 0));
    }

    [TestMethod]
    public void Successful_empty_enumeration_is_reported_as_empty()
    {
        Assert.AreEqual(
            "empty",
            NetworkSnapshotCollector.GetManagedCollectionStatus(true, 0, 0));
        Assert.AreEqual(
            "empty",
            NetworkSnapshotCollector.GetIdentityAssociationStatus(true, 0, 0, 0, 0, 0));
    }

    [TestMethod]
    public void Partial_adapter_capture_is_not_reported_as_complete()
    {
        Assert.AreEqual(
            "partial",
            NetworkSnapshotCollector.GetManagedCollectionStatus(true, 2, 1));
        Assert.AreEqual(
            "partial",
            NetworkSnapshotCollector.GetIdentityAssociationStatus(true, 2, 1, 2, 0, 0));
    }

    [TestMethod]
    public void All_adapter_capture_failures_are_reported_as_error()
    {
        Assert.AreEqual(
            "error",
            NetworkSnapshotCollector.GetManagedCollectionStatus(true, 0, 2));
        Assert.AreEqual(
            "error",
            NetworkSnapshotCollector.GetIdentityAssociationStatus(true, 0, 2, 0, 0, 0));
    }
}

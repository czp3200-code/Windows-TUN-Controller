using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Native;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class NetworkChangeMonitorTests
{
    [TestMethod]
    public void Stop_before_start_is_safe_and_idempotent()
    {
        using var monitor = new NetworkChangeMonitor();

        var first = monitor.Stop();
        var second = monitor.Stop();

        Assert.IsTrue(first.IsStopped, first.ErrorMessage);
        Assert.IsTrue(second.IsStopped, second.ErrorMessage);
    }

    [TestMethod]
    public void Start_and_cancel_route_and_interface_notifications_on_windows()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start(requestInitialNotifications: true);

        Assert.IsTrue(
            monitor.WaitForInitialNotifications(TimeSpan.FromSeconds(10)),
            "Both initial registration callbacks were not received.");

        Assert.IsTrue(monitor.WaitForChange(TimeSpan.Zero), "Queued callback events did not signal the watcher.");

        var events = monitor.DrainEvents();
        var initialEvents = events.Where(item => item.IsInitialNotification).ToArray();

        Assert.AreEqual(4, initialEvents.Length, "Expected one initial callback per address family for each registration.");
        Assert.AreEqual(2, initialEvents.Count(item => item.Source == "route"));
        Assert.AreEqual(2, initialEvents.Count(item => item.Source == "interface"));
        Assert.IsTrue(initialEvents.All(item => item.NotificationType == 3));
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
        Assert.AreEqual((uint)0, stop.RouteCancelStatus);
        Assert.AreEqual((uint)0, stop.InterfaceCancelStatus);
    }

    [TestMethod]
    public void Monitor_rejects_a_second_start()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();

        Assert.ThrowsException<InvalidOperationException>(() => monitor.Start());

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }
}

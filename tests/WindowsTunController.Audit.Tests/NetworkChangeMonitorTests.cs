using System.Reflection;
using System.Runtime.InteropServices;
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
    public void Repeated_registration_and_cancellation_cycles_complete()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        for (var cycle = 0; cycle < 3; cycle++)
        {
            using var monitor = new NetworkChangeMonitor();
            monitor.Start(requestInitialNotifications: true);

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();

            Assert.IsTrue(
                monitor.WaitForInitialNotifications(TimeSpan.FromSeconds(10)),
                $"Initial callbacks were not received in cycle {cycle}.");

            var stop = monitor.Stop();
            Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
            Assert.AreEqual((uint)0, stop.RouteCancelStatus);
            Assert.AreEqual((uint)0, stop.InterfaceCancelStatus);
        }
    }

    [TestMethod]
    public void Concurrent_stop_calls_are_idempotent()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start(requestInitialNotifications: true);
        Assert.IsTrue(monitor.WaitForInitialNotifications(TimeSpan.FromSeconds(10)));

        var stopTasks = Enumerable.Range(0, 4)
            .Select(_ => Task.Run(monitor.Stop))
            .ToArray();
        Task.WaitAll(stopTasks);

        var results = stopTasks.Select(task => task.Result).ToArray();
        Assert.IsTrue(results.All(result => result.IsStopped));
        Assert.AreEqual(
            1,
            results.Count(result => result.RouteCancelStatus == 0 && result.InterfaceCancelStatus == 0),
            "Exactly one caller should perform both native cancellations.");
    }

    [TestMethod]
    public void Repeated_concurrent_cancellation_survives_gc_pressure()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        for (var cycle = 0; cycle < 10; cycle++)
        {
            using var monitor = new NetworkChangeMonitor();
            monitor.Start(requestInitialNotifications: true);

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();

            Assert.IsTrue(
                monitor.WaitForInitialNotifications(TimeSpan.FromSeconds(10)),
                $"Initial callbacks were not received in stress cycle {cycle}.");

            var events = monitor.DrainEvents();
            var initialEvents = events.Where(item => item.IsInitialNotification).ToArray();
            Assert.AreEqual(
                4,
                initialEvents.Length,
                $"Expected four initial callbacks in stress cycle {cycle}.");
            Assert.AreEqual(0, monitor.CallbackErrorCount);

            var stopTasks = Enumerable.Range(0, 4)
                .Select(_ => Task.Run(monitor.Stop))
                .ToArray();
            Task.WaitAll(stopTasks);

            var results = stopTasks.Select(task => task.Result).ToArray();
            Assert.IsTrue(
                results.All(result => result.IsStopped),
                $"A concurrent Stop caller failed in stress cycle {cycle}.");
            Assert.AreEqual(
                1,
                results.Count(result => result.RouteCancelStatus == 0 && result.InterfaceCancelStatus == 0),
                $"Native cancellation was not performed exactly once in stress cycle {cycle}.");

            GC.Collect();
            GC.WaitForPendingFinalizers();
            GC.Collect();
        }
    }

    [TestMethod]
    public void Stop_drains_an_active_callback_and_ignores_late_callbacks()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();

        var handleField = typeof(NetworkChangeMonitor).GetField(
            "_contextHandle",
            BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.IsNotNull(handleField);
        var handle = (GCHandle)handleField.GetValue(monitor)!;
        var callerContext = GCHandle.ToIntPtr(handle);

        var resolveContext = typeof(NetworkChangeMonitor).GetMethod(
            "ResolveContext",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(resolveContext);
        var callbackContext = resolveContext.Invoke(null, [callerContext]);
        Assert.IsNotNull(callbackContext);

        var exitCallback = callbackContext.GetType().GetMethod(
            "ExitCallback",
            BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.IsNotNull(exitCallback);

        var registryField = typeof(NetworkChangeMonitor).GetField(
            "CallbackContexts",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(registryField);
        var registry = registryField.GetValue(null);
        Assert.IsNotNull(registry);
        var containsKey = registry.GetType().GetMethod("ContainsKey");
        Assert.IsNotNull(containsKey);

        var stopTask = Task.Run(monitor.Stop);
        try
        {
            Assert.IsTrue(
                SpinWait.SpinUntil(
                    () => !(bool)containsKey.Invoke(registry, [callerContext])!,
                    TimeSpan.FromSeconds(10)),
                "Stop did not remove the callback context from the registry.");
            Assert.IsFalse(
                stopTask.IsCompleted,
                "Stop returned before the active callback lease was released.");
        }
        finally
        {
            exitCallback.Invoke(callbackContext, null);
        }

        Assert.IsTrue(stopTask.Wait(TimeSpan.FromSeconds(10)), "Stop did not finish after the active callback exited.");
        var stop = stopTask.Result;
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
        Assert.IsNull(resolveContext.Invoke(null, [callerContext]));

        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        routeCallback.Invoke(null, [callerContext, IntPtr.Zero, 0]);

        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(interfaceCallback);
        interfaceCallback.Invoke(null, [callerContext, IntPtr.Zero, 0]);
        Assert.AreEqual(0, monitor.CallbackErrorCount);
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

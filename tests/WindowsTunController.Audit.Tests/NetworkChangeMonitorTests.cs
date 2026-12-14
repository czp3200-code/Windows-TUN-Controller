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
        Assert.IsTrue(initialEvents.All(item =>
            item.AddressFamily is null &&
            item.InterfaceLuid is null &&
            item.InterfaceIndex is null &&
            item.DestinationPrefix is null &&
            item.NextHop is null),
            "Initial notifications have null native rows and must not fabricate route/interface facts.");
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
        Assert.AreEqual((uint)0, stop.RouteCancelStatus);
        Assert.AreEqual((uint)0, stop.InterfaceCancelStatus);
    }

    [TestMethod]
    public void Initial_notification_barrier_requires_both_registration_callback_counts()
    {
        var contextType = typeof(NetworkChangeMonitor).GetNestedType(
            "CallbackContext",
            BindingFlags.NonPublic);
        Assert.IsNotNull(contextType);
        var context = Activator.CreateInstance(contextType, nonPublic: true)
            ?? throw new AssertFailedException("Could not create callback context.");

        try
        {
            var configure = contextType.GetMethod(
                "ConfigureInitialNotifications",
                BindingFlags.Instance | BindingFlags.NonPublic);
            var mark = contextType.GetMethod(
                "MarkInitialNotificationReceived",
                BindingFlags.Instance | BindingFlags.NonPublic);
            var wait = contextType.GetMethod(
                "WaitForInitialNotifications",
                BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.IsNotNull(configure);
            Assert.IsNotNull(mark);
            Assert.IsNotNull(wait);

            configure.Invoke(context, [true]);
            mark.Invoke(context, ["route"]);
            mark.Invoke(context, ["route"]);
            mark.Invoke(context, ["route"]); // Duplicate route callback cannot satisfy interface registration.
            Assert.IsFalse((bool)wait.Invoke(context, [TimeSpan.Zero])!);

            mark.Invoke(context, ["interface"]);
            Assert.IsFalse((bool)wait.Invoke(context, [TimeSpan.Zero])!);

            mark.Invoke(context, ["interface"]);
            Assert.IsTrue((bool)wait.Invoke(context, [TimeSpan.Zero])!);
        }
        finally
        {
            ((IDisposable)context).Dispose();
        }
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
    public void Route_callback_projects_native_row_fields_into_event()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        const ulong interfaceLuid = 0x0102030405060708UL;
        const uint interfaceIndex = 42;
        var row = new NativeMibIpForwardRow2
        {
            InterfaceLuid = new NativeNetLuid { Value = interfaceLuid },
            InterfaceIndex = interfaceIndex,
            DestinationPrefix = new NativeIpAddressPrefix
            {
                Prefix = NativeNetworkDataCollector.ToSockaddrInet(
                    System.Net.IPAddress.Parse("203.0.113.0")),
                PrefixLength = 24
            },
            NextHop = NativeNetworkDataCollector.ToSockaddrInet(
                System.Net.IPAddress.Parse("192.0.2.1"))
        };

        var rowPointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpForwardRow2>());
        try
        {
            Marshal.StructureToPtr(row, rowPointer, fDeleteOld: false);
            var callback = typeof(NetworkChangeMonitor).GetMethod(
                "OnRouteChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            Assert.IsNotNull(callback);
            callback.Invoke(null, [callerContext, rowPointer, 2]);
        }
        finally
        {
            Marshal.FreeHGlobal(rowPointer);
        }

        var change = monitor.DrainEvents().Single();
        Assert.AreEqual("route", change.Source);
        Assert.AreEqual(2, change.NotificationType);
        Assert.IsFalse(change.IsInitialNotification);
        Assert.AreEqual("ipv4", change.AddressFamily);
        Assert.AreEqual(interfaceLuid, change.InterfaceLuid);
        Assert.AreEqual(interfaceIndex, change.InterfaceIndex);
        Assert.AreEqual("203.0.113.0/24", change.DestinationPrefix);
        Assert.AreEqual("192.0.2.1", change.NextHop);
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Interface_callback_projects_native_identity_fields_into_event()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        const ulong interfaceLuid = 0x0102030405060708UL;
        const uint interfaceIndex = 42;
        var rowPointer = Marshal.AllocHGlobal(24);
        try
        {
            Marshal.WriteInt16(rowPointer, 0, (short)IpHelperNativeMethods.AddressFamilyIpv4);
            Marshal.WriteInt64(rowPointer, 8, unchecked((long)interfaceLuid));
            Marshal.WriteInt32(rowPointer, 16, unchecked((int)interfaceIndex));

            var callback = typeof(NetworkChangeMonitor).GetMethod(
                "OnInterfaceChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            Assert.IsNotNull(callback);
            callback.Invoke(null, [callerContext, rowPointer, 2]);
        }
        finally
        {
            Marshal.FreeHGlobal(rowPointer);
        }

        var change = monitor.DrainEvents().Single();
        Assert.AreEqual("interface", change.Source);
        Assert.AreEqual(2, change.NotificationType);
        Assert.IsFalse(change.IsInitialNotification);
        Assert.AreEqual("ipv4", change.AddressFamily);
        Assert.AreEqual(interfaceLuid, change.InterfaceLuid);
        Assert.AreEqual(interfaceIndex, change.InterfaceIndex);
        Assert.IsNull(change.DestinationPrefix);
        Assert.IsNull(change.NextHop);
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Route_callback_projects_ipv6_native_row_fields_into_event()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        const ulong interfaceLuid = 0x1112131415161718UL;
        const uint interfaceIndex = 43;
        var row = new NativeMibIpForwardRow2
        {
            InterfaceLuid = new NativeNetLuid { Value = interfaceLuid },
            InterfaceIndex = interfaceIndex,
            DestinationPrefix = new NativeIpAddressPrefix
            {
                Prefix = NativeNetworkDataCollector.ToSockaddrInet(
                    System.Net.IPAddress.Parse("2001:db8::")),
                PrefixLength = 64
            },
            NextHop = NativeNetworkDataCollector.ToSockaddrInet(
                System.Net.IPAddress.Parse("fe80::1%43"))
        };

        var rowPointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpForwardRow2>());
        try
        {
            Marshal.StructureToPtr(row, rowPointer, fDeleteOld: false);
            var callback = typeof(NetworkChangeMonitor).GetMethod(
                "OnRouteChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            Assert.IsNotNull(callback);
            callback.Invoke(null, [callerContext, rowPointer, 2]);
        }
        finally
        {
            Marshal.FreeHGlobal(rowPointer);
        }

        var change = monitor.DrainEvents().Single();
        Assert.AreEqual("route", change.Source);
        Assert.AreEqual("ipv6", change.AddressFamily);
        Assert.AreEqual(interfaceLuid, change.InterfaceLuid);
        Assert.AreEqual(interfaceIndex, change.InterfaceIndex);
        Assert.AreEqual("2001:db8::/64", change.DestinationPrefix);
        Assert.AreEqual("fe80::1%43", change.NextHop);
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Interface_callback_projects_ipv6_identity_fields_into_event()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        const ulong interfaceLuid = 0x1112131415161718UL;
        const uint interfaceIndex = 43;
        var rowPointer = Marshal.AllocHGlobal(24);
        try
        {
            Marshal.WriteInt16(rowPointer, 0, (short)IpHelperNativeMethods.AddressFamilyIpv6);
            Marshal.WriteInt64(rowPointer, 8, unchecked((long)interfaceLuid));
            Marshal.WriteInt32(rowPointer, 16, unchecked((int)interfaceIndex));

            var callback = typeof(NetworkChangeMonitor).GetMethod(
                "OnInterfaceChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            Assert.IsNotNull(callback);
            callback.Invoke(null, [callerContext, rowPointer, 2]);
        }
        finally
        {
            Marshal.FreeHGlobal(rowPointer);
        }

        var change = monitor.DrainEvents().Single();
        Assert.AreEqual("interface", change.Source);
        Assert.AreEqual("ipv6", change.AddressFamily);
        Assert.AreEqual(interfaceLuid, change.InterfaceLuid);
        Assert.AreEqual(interfaceIndex, change.InterfaceIndex);
        Assert.IsNull(change.DestinationPrefix);
        Assert.IsNull(change.NextHop);
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Unknown_notification_types_are_counted_and_not_enqueued()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);

        routeCallback.Invoke(null, [callerContext, IntPtr.Zero, 99]);
        interfaceCallback.Invoke(null, [callerContext, IntPtr.Zero, -1]);

        Assert.AreEqual(2, monitor.CallbackErrorCount);
        Assert.AreEqual(0, monitor.DrainEvents().Count);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Route_callback_rejects_invalid_prefix_length_and_mismatched_next_hop_family()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);
        var callback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(callback);

        var invalidRows = new[]
        {
            new NativeMibIpForwardRow2
            {
                DestinationPrefix = new NativeIpAddressPrefix
                {
                    Prefix = NativeNetworkDataCollector.ToSockaddrInet(
                        System.Net.IPAddress.Parse("203.0.113.0")),
                    PrefixLength = 33
                },
                NextHop = NativeNetworkDataCollector.ToSockaddrInet(
                    System.Net.IPAddress.Parse("192.0.2.1"))
            },
            new NativeMibIpForwardRow2
            {
                DestinationPrefix = new NativeIpAddressPrefix
                {
                    Prefix = NativeNetworkDataCollector.ToSockaddrInet(
                        System.Net.IPAddress.Parse("2001:db8::")),
                    PrefixLength = 64
                },
                NextHop = NativeNetworkDataCollector.ToSockaddrInet(
                    System.Net.IPAddress.Parse("192.0.2.1"))
            }
        };

        foreach (var row in invalidRows)
        {
            var rowPointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpForwardRow2>());
            try
            {
                Marshal.StructureToPtr(row, rowPointer, fDeleteOld: false);
                callback.Invoke(null, [callerContext, rowPointer, 2]);
            }
            finally
            {
                Marshal.FreeHGlobal(rowPointer);
            }
        }

        Assert.AreEqual(2, monitor.CallbackErrorCount);
        Assert.AreEqual(0, monitor.DrainEvents().Count);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Null_row_callbacks_preserve_initial_signals_without_inventing_network_facts()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);

        routeCallback.Invoke(null, [callerContext, IntPtr.Zero, 3]);
        interfaceCallback.Invoke(null, [callerContext, IntPtr.Zero, 3]);

        var events = monitor.DrainEvents();
        Assert.AreEqual(2, events.Count);
        var routeEvent = events.Single(item => item.Source == "route");
        Assert.IsTrue(routeEvent.IsInitialNotification);
        Assert.AreEqual(3, routeEvent.NotificationType);
        Assert.IsNull(routeEvent.AddressFamily);
        Assert.IsNull(routeEvent.InterfaceLuid);
        Assert.IsNull(routeEvent.InterfaceIndex);
        Assert.IsNull(routeEvent.DestinationPrefix);
        Assert.IsNull(routeEvent.NextHop);

        var interfaceEvent = events.Single(item => item.Source == "interface");
        Assert.IsTrue(interfaceEvent.IsInitialNotification);
        Assert.AreEqual(3, interfaceEvent.NotificationType);
        Assert.IsNull(interfaceEvent.AddressFamily);
        Assert.IsNull(interfaceEvent.InterfaceLuid);
        Assert.IsNull(interfaceEvent.InterfaceIndex);
        Assert.IsNull(interfaceEvent.DestinationPrefix);
        Assert.IsNull(interfaceEvent.NextHop);
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Callback_burst_preserves_all_events_behind_a_coalesced_wakeup()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);
        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);

        for (var index = 0; index < 128; index++)
        {
            var callback = index % 2 == 0 ? routeCallback : interfaceCallback;
            if (index % 2 == 0)
            {
                InvokeRouteCallback(callback, callerContext, 2);
            }
            else
            {
                InvokeInterfaceCallback(callback, callerContext, 2);
            }
        }

        Assert.IsTrue(monitor.WaitForChange(TimeSpan.Zero));
        Assert.IsFalse(
            monitor.WaitForChange(TimeSpan.Zero),
            "Repeated AutoResetEvent.Set calls should coalesce into one wakeup.");
        var events = monitor.DrainEvents();
        Assert.AreEqual(128, events.Count);
        Assert.AreEqual(64, events.Count(item => item.Source == "route"));
        Assert.AreEqual(64, events.Count(item => item.Source == "interface"));
        Assert.IsTrue(events.All(item => !item.IsInitialNotification));
        Assert.IsTrue(events.All(item => item.AddressFamily == "ipv4"));
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Concurrent_route_and_interface_callback_burst_races_safely_with_stop()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);
        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);

        InvokeRouteCallback(routeCallback, callerContext, 2);
        InvokeInterfaceCallback(interfaceCallback, callerContext, 2);
        Assert.AreEqual(2, monitor.DrainEvents().Count);

        using var startGate = new ManualResetEventSlim(false);
        var callbackTasks = Enumerable.Range(0, 128)
            .Select(index => Task.Run(() =>
            {
                startGate.Wait();
                if (index % 2 == 0)
                {
                    InvokeRouteCallback(routeCallback, callerContext, 2);
                }
                else
                {
                    InvokeInterfaceCallback(interfaceCallback, callerContext, 2);
                }
            }))
            .ToArray();
        var stopTasks = Enumerable.Range(0, 4)
            .Select(_ => Task.Run(() =>
            {
                startGate.Wait();
                return monitor.Stop();
            }))
            .ToArray();

        startGate.Set();
        Task.WaitAll(callbackTasks.Cast<Task>().Concat(stopTasks).ToArray());

        var stopResults = stopTasks.Select(task => task.Result).ToArray();
        Assert.IsTrue(stopResults.All(result => result.IsStopped));
        Assert.AreEqual(
            1,
            stopResults.Count(result => result.RouteCancelStatus == 0 && result.InterfaceCancelStatus == 0));
        Assert.AreEqual(0, monitor.CallbackErrorCount);

        var racedEvents = monitor.DrainEvents();
        Assert.IsTrue(racedEvents.Count <= 128);
        Assert.IsTrue(racedEvents.All(item => item.Source is "route" or "interface"));
        Assert.IsTrue(racedEvents.All(item => item.NotificationType == 2));
    }

    [TestMethod]
    public void Invalid_route_row_is_counted_and_unknown_interface_family_is_preserved()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);

        var invalidRoute = new NativeMibIpForwardRow2
        {
            DestinationPrefix = new NativeIpAddressPrefix
            {
                Prefix = new NativeSockaddrInet { Family = 0 }
            },
            NextHop = new NativeSockaddrInet { Family = 0 }
        };
        var routePointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpForwardRow2>());
        var unknownFamilyInterface = new NativeMibIpInterfaceRow
        {
            Family = 0,
            InterfaceLuid = new NativeNetLuid { Value = 0x0102030405060708UL },
            InterfaceIndex = 77,
            ZoneIndices = new uint[16]
        };
        var interfacePointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpInterfaceRow>());
        try
        {
            Marshal.StructureToPtr(invalidRoute, routePointer, fDeleteOld: false);
            Marshal.StructureToPtr(unknownFamilyInterface, interfacePointer, fDeleteOld: false);

            var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
                "OnRouteChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
                "OnInterfaceChange",
                BindingFlags.Static | BindingFlags.NonPublic);
            Assert.IsNotNull(routeCallback);
            Assert.IsNotNull(interfaceCallback);

            routeCallback.Invoke(null, [callerContext, routePointer, 2]);
            interfaceCallback.Invoke(null, [callerContext, interfacePointer, 2]);
        }
        finally
        {
            Marshal.FreeHGlobal(routePointer);
            Marshal.FreeHGlobal(interfacePointer);
        }

        Assert.AreEqual(1, monitor.CallbackErrorCount);
        var events = monitor.DrainEvents();
        Assert.AreEqual(1, events.Count);
        Assert.AreEqual("interface", events[0].Source);
        Assert.AreEqual("unknown:0", events[0].AddressFamily);
        Assert.AreEqual(0x0102030405060708UL, events[0].InterfaceLuid);
        Assert.AreEqual((uint)77, events[0].InterfaceIndex);

        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    [TestMethod]
    public void Callback_context_drains_active_leases_and_ignores_late_callbacks()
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

        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);
        InvokeRouteCallback(routeCallback, callerContext, 0);
        InvokeInterfaceCallback(interfaceCallback, callerContext, 0);
        var callbackEvents = monitor.DrainEvents();
        Assert.AreEqual(2, callbackEvents.Count);
        Assert.AreEqual(1, callbackEvents.Count(item => item.Source == "route"));
        Assert.AreEqual(1, callbackEvents.Count(item => item.Source == "interface"));

        var resolveContext = typeof(NetworkChangeMonitor).GetMethod(
            "ResolveContext",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(resolveContext);
        var callbackContext = resolveContext.Invoke(null, [callerContext]);
        Assert.IsNotNull(callbackContext);

        var contextType = callbackContext.GetType();
        var stopAccepting = contextType.GetMethod(
            "StopAcceptingCallbacks",
            BindingFlags.Instance | BindingFlags.NonPublic);
        var waitForDrain = contextType.GetMethod(
            "WaitForCallbacksToDrain",
            BindingFlags.Instance | BindingFlags.NonPublic);
        var exitCallback = contextType.GetMethod(
            "ExitCallback",
            BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.IsNotNull(stopAccepting);
        Assert.IsNotNull(waitForDrain);
        Assert.IsNotNull(exitCallback);

        stopAccepting.Invoke(callbackContext, null);
        Assert.IsNull(resolveContext.Invoke(null, [callerContext]));

        var drainTask = Task.Run(() => waitForDrain.Invoke(callbackContext, null));
        Assert.IsFalse(
            drainTask.Wait(TimeSpan.FromMilliseconds(100)),
            "Callback drain completed while an active lease was still held.");

        exitCallback.Invoke(callbackContext, null);
        var drainedWithoutRecovery = drainTask.Wait(TimeSpan.FromSeconds(5));
        if (!drainedWithoutRecovery)
        {
            // Release one unexpected extra lease so a double-acquire regression fails cleanly.
            exitCallback.Invoke(callbackContext, null);
            Assert.IsTrue(drainTask.Wait(TimeSpan.FromSeconds(5)), "Callback drain did not recover after releasing the extra lease.");
        }

        Assert.IsTrue(drainedWithoutRecovery, "Callback context retained an unexpected extra lease.");

        var stopTask = Task.Run(monitor.Stop);
        if (!stopTask.Wait(TimeSpan.FromSeconds(5)))
        {
            // Recover one leaked callback lease so a regression fails without hanging disposal.
            exitCallback.Invoke(callbackContext, null);
        }

        Assert.IsTrue(stopTask.Wait(TimeSpan.FromSeconds(5)), "Stop did not finish after callback leases drained.");
        var stop = stopTask.Result;
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
        Assert.IsNull(resolveContext.Invoke(null, [callerContext]));

        routeCallback.Invoke(null, [callerContext, IntPtr.Zero, 0]);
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
    [TestMethod]
    public void Non_initial_callbacks_with_null_rows_are_counted_and_not_enqueued()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Native IP Helper notification registration requires Windows.");
        }

        using var monitor = new NetworkChangeMonitor();
        monitor.Start();
        var callerContext = GetCallerContext(monitor);
        var routeCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnRouteChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        var interfaceCallback = typeof(NetworkChangeMonitor).GetMethod(
            "OnInterfaceChange",
            BindingFlags.Static | BindingFlags.NonPublic);
        Assert.IsNotNull(routeCallback);
        Assert.IsNotNull(interfaceCallback);

        routeCallback.Invoke(null, [callerContext, IntPtr.Zero, 2]);
        interfaceCallback.Invoke(null, [callerContext, IntPtr.Zero, 2]);

        Assert.AreEqual(2, monitor.CallbackErrorCount);
        Assert.AreEqual(0, monitor.DrainEvents().Count);
        var stop = monitor.Stop();
        Assert.IsTrue(stop.IsStopped, stop.ErrorMessage);
    }

    private static void InvokeRouteCallback(MethodInfo callback, IntPtr callerContext, int notificationType)
    {
        var row = new NativeMibIpForwardRow2
        {
            InterfaceLuid = new NativeNetLuid { Value = 0x0102030405060708UL },
            InterfaceIndex = 42,
            DestinationPrefix = new NativeIpAddressPrefix
            {
                Prefix = NativeNetworkDataCollector.ToSockaddrInet(System.Net.IPAddress.Parse("203.0.113.0")),
                PrefixLength = 24
            },
            NextHop = NativeNetworkDataCollector.ToSockaddrInet(System.Net.IPAddress.Parse("192.0.2.1"))
        };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpForwardRow2>());
        try
        {
            Marshal.StructureToPtr(row, pointer, fDeleteOld: false);
            callback.Invoke(null, [callerContext, pointer, notificationType]);
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
        }
    }

    private static void InvokeInterfaceCallback(MethodInfo callback, IntPtr callerContext, int notificationType)
    {
        var row = new NativeMibIpInterfaceRow
        {
            Family = IpHelperNativeMethods.AddressFamilyIpv4,
            InterfaceLuid = new NativeNetLuid { Value = 0x0102030405060708UL },
            InterfaceIndex = 42,
            ZoneIndices = new uint[16]
        };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<NativeMibIpInterfaceRow>());
        try
        {
            Marshal.StructureToPtr(row, pointer, fDeleteOld: false);
            callback.Invoke(null, [callerContext, pointer, notificationType]);
        }
        finally
        {
            Marshal.FreeHGlobal(pointer);
        }
    }

    private static IntPtr GetCallerContext(NetworkChangeMonitor monitor)
    {
        var handleField = typeof(NetworkChangeMonitor).GetField(
            "_contextHandle",
            BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.IsNotNull(handleField);
        var handle = (GCHandle)handleField.GetValue(monitor)!;
        return GCHandle.ToIntPtr(handle);
    }
}

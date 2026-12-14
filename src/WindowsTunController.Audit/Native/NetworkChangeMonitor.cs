using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.InteropServices;
using WindowsTunController.Audit.Models;

namespace WindowsTunController.Audit.Native;

internal sealed class NetworkChangeMonitor : IDisposable
{
    private const int MibParameterNotification = 0;
    private const int MibAddInstanceNotification = 1;
    private const int MibDeleteInstanceNotification = 2;
    private const int MibInitialNotification = 3;

    private static readonly IpHelperNativeMethods.IpForwardChangeCallback RouteCallback = OnRouteChange;
    private static readonly IpHelperNativeMethods.IpInterfaceChangeCallback InterfaceCallback = OnInterfaceChange;
    private static readonly ConcurrentDictionary<IntPtr, CallbackContext> CallbackContexts = new();

    private readonly CallbackContext _context = new();
    private readonly object _lifecycleGate = new();
    private GCHandle _contextHandle;
    private int _contextHandleAllocated;
    private int _contextDisposed;
    private IntPtr _routeNotificationHandle;
    private IntPtr _interfaceNotificationHandle;
    private int _started;
    private int _disposed;

    internal int CallbackErrorCount => _context.CallbackErrorCount;

    internal void Start(bool requestInitialNotifications = false)
    {
        lock (_lifecycleGate)
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Network change notifications are supported on Windows only.");
            }

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
            if (Volatile.Read(ref _contextDisposed) != 0)
            {
                throw new InvalidOperationException("A stopped network change monitor cannot be restarted.");
            }

            if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
            {
                throw new InvalidOperationException("This network change monitor can only be started once.");
            }

            _context.ConfigureInitialNotifications(requestInitialNotifications);
            _contextHandle = GCHandle.Alloc(_context, GCHandleType.Normal);
            Volatile.Write(ref _contextHandleAllocated, 1);
            var callerContext = GCHandle.ToIntPtr(_contextHandle);

            try
            {
                if (!CallbackContexts.TryAdd(callerContext, _context))
                {
                    throw new InvalidOperationException("Could not register the notification callback context.");
                }

                var routeStatus = IpHelperNativeMethods.NotifyRouteChange2(
                    IpHelperNativeMethods.AddressFamilyUnspecified,
                    RouteCallback,
                    callerContext,
                    requestInitialNotifications,
                    out var routeHandle);

                if (routeHandle != IntPtr.Zero)
                {
                    Interlocked.Exchange(ref _routeNotificationHandle, routeHandle);
                }

                if (routeStatus != 0)
                {
                    throw new Win32Exception(
                        unchecked((int)routeStatus),
                        $"NotifyRouteChange2 returned {routeStatus}.");
                }

                if (routeHandle == IntPtr.Zero)
                {
                    throw new InvalidDataException("NotifyRouteChange2 succeeded without returning a notification handle.");
                }

                var interfaceStatus = IpHelperNativeMethods.NotifyIpInterfaceChange(
                    IpHelperNativeMethods.AddressFamilyUnspecified,
                    InterfaceCallback,
                    callerContext,
                    requestInitialNotifications,
                    out var interfaceHandle);

                if (interfaceHandle != IntPtr.Zero)
                {
                    Interlocked.Exchange(ref _interfaceNotificationHandle, interfaceHandle);
                }

                if (interfaceStatus != 0)
                {
                    throw new Win32Exception(
                        unchecked((int)interfaceStatus),
                        $"NotifyIpInterfaceChange returned {interfaceStatus}.");
                }

                if (interfaceHandle == IntPtr.Zero)
                {
                    throw new InvalidDataException("NotifyIpInterfaceChange succeeded without returning a notification handle.");
                }
            }
            catch (Exception registrationException)
            {
                var cleanup = Stop();
                if (!cleanup.IsStopped)
                {
                    throw new AggregateException(
                        "Notification registration failed and cleanup did not fully complete.",
                        registrationException,
                        new InvalidOperationException(cleanup.ErrorMessage));
                }

                throw;
            }
        }
    }

    internal bool WaitForInitialNotifications(TimeSpan timeout) =>
        _context.WaitForInitialNotifications(timeout);

    internal bool WaitForChange(TimeSpan timeout) => _context.WaitForChange(timeout);

    internal IReadOnlyList<NetworkChangeEvent> DrainEvents()
    {
        var events = new List<NetworkChangeEvent>();
        while (_context.Events.TryDequeue(out var item))
        {
            events.Add(item);
        }

        return events;
    }

    internal NetworkChangeStopResult Stop()
    {
        lock (_lifecycleGate)
        {
            uint? routeStatus = null;
            uint? interfaceStatus = null;
            var errors = new List<string>();

            var routeHandle = Interlocked.Exchange(ref _routeNotificationHandle, IntPtr.Zero);
            if (routeHandle != IntPtr.Zero)
            {
                try
                {
                    routeStatus = IpHelperNativeMethods.CancelMibChangeNotify2(routeHandle);
                    if (routeStatus != 0)
                    {
                        Interlocked.CompareExchange(ref _routeNotificationHandle, routeHandle, IntPtr.Zero);
                        errors.Add($"CancelMibChangeNotify2(route) returned {routeStatus}.");
                    }
                }
                catch (Exception exception)
                {
                    Interlocked.CompareExchange(ref _routeNotificationHandle, routeHandle, IntPtr.Zero);
                    errors.Add($"CancelMibChangeNotify2(route) threw {exception.GetType().Name}: {exception.Message}");
                }
            }

            var interfaceHandle = Interlocked.Exchange(ref _interfaceNotificationHandle, IntPtr.Zero);
            if (interfaceHandle != IntPtr.Zero)
            {
                try
                {
                    interfaceStatus = IpHelperNativeMethods.CancelMibChangeNotify2(interfaceHandle);
                    if (interfaceStatus != 0)
                    {
                        Interlocked.CompareExchange(ref _interfaceNotificationHandle, interfaceHandle, IntPtr.Zero);
                        errors.Add($"CancelMibChangeNotify2(interface) returned {interfaceStatus}.");
                    }
                }
                catch (Exception exception)
                {
                    Interlocked.CompareExchange(ref _interfaceNotificationHandle, interfaceHandle, IntPtr.Zero);
                    errors.Add($"CancelMibChangeNotify2(interface) threw {exception.GetType().Name}: {exception.Message}");
                }
            }

            var stopped =
                Volatile.Read(ref _routeNotificationHandle) == IntPtr.Zero &&
                Volatile.Read(ref _interfaceNotificationHandle) == IntPtr.Zero;

            if (stopped && Volatile.Read(ref _contextDisposed) == 0)
            {
                // Stop new callback entries, then wait for callbacks that already acquired
                // a lease before disposing callback-owned synchronization objects.
                lock (CallbackContexts)
                {
                    if (Volatile.Read(ref _contextHandleAllocated) == 1)
                    {
                        CallbackContexts.TryRemove(GCHandle.ToIntPtr(_contextHandle), out _);
                    }

                    // Serialize registry lookup + callback lease acquisition with shutdown.
                    // No callback can acquire a new lease after the registry entry is removed.
                    _context.StopAcceptingCallbacks();
                }

                // Wait outside the registry lock so callback exits and diagnostics cannot
                // be blocked by shutdown while accepted callback leases drain.
                _context.WaitForCallbacksToDrain();

                if (Interlocked.Exchange(ref _contextHandleAllocated, 0) == 1)
                {
                    _contextHandle.Free();
                }

                _context.Dispose();
                Volatile.Write(ref _contextDisposed, 1);
            }

            return new NetworkChangeStopResult(
                stopped,
                routeStatus,
                interfaceStatus,
                errors.Count == 0 ? null : string.Join(" ", errors));
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        var result = Stop();
        if (!result.IsStopped)
        {
            Volatile.Write(ref _disposed, 0);
            throw new InvalidOperationException(
                result.ErrorMessage ?? "Network change notification registrations were not fully cancelled.");
        }
    }

    private static void OnRouteChange(IntPtr callerContext, IntPtr rowPointer, int notificationType)
    {
        var context = ResolveContext(callerContext);
        if (context is null)
        {
            return;
        }

        try
        {
            ValidateNotificationType(notificationType);
            NetworkChangeEvent changeEvent;
            if (rowPointer == IntPtr.Zero && notificationType != MibInitialNotification)
            {
                throw new InvalidDataException("A non-initial route notification must include its native row.");
            }

            if (rowPointer == IntPtr.Zero)
            {
                changeEvent = new NetworkChangeEvent(
                    "route",
                    notificationType,
                    notificationType == MibInitialNotification,
                    null, null, null, null, null,
                    DateTimeOffset.UtcNow,
                    null);
            }
            else
            {
                var row = Marshal.PtrToStructure<NativeMibIpForwardRow2>(rowPointer);
                NativeNetworkDataCollector.ValidatePrefixLength(
                    row.DestinationPrefix.Prefix.Family,
                    row.DestinationPrefix.PrefixLength);
                var destination = NativeNetworkDataCollector.ToIpAddress(row.DestinationPrefix.Prefix);
                var nextHop = NativeNetworkDataCollector.ToIpAddress(row.NextHop);
                if (destination.AddressFamily != nextHop.AddressFamily)
                {
                    throw new InvalidDataException("Route destination prefix and next-hop address families differ.");
                }

                changeEvent = new NetworkChangeEvent(
                    "route",
                    notificationType,
                    notificationType == MibInitialNotification,
                    GetFamilyName(row.DestinationPrefix.Prefix.Family),
                    row.InterfaceLuid.Value,
                    row.InterfaceIndex,
                    $"{destination}/{row.DestinationPrefix.PrefixLength}",
                    nextHop.ToString(),
                    DateTimeOffset.UtcNow,
                    null);
            }

            context.Enqueue(changeEvent);
            if (notificationType == MibInitialNotification)
            {
                context.MarkInitialNotificationReceived("route");
            }
        }
        catch
        {
            context.RecordCallbackError();
        }
        finally
        {
            context.ExitCallback();
        }
    }

    private static void OnInterfaceChange(IntPtr callerContext, IntPtr rowPointer, int notificationType)
    {
        var context = ResolveContext(callerContext);
        if (context is null)
        {
            return;
        }

        try
        {
            ValidateNotificationType(notificationType);
            NetworkChangeEvent changeEvent;
            if (rowPointer == IntPtr.Zero && notificationType != MibInitialNotification)
            {
                throw new InvalidDataException("A non-initial interface notification must include its native row.");
            }

            if (rowPointer == IntPtr.Zero)
            {
                changeEvent = new NetworkChangeEvent(
                    "interface",
                    notificationType,
                    notificationType == MibInitialNotification,
                    null, null, null, null, null,
                    DateTimeOffset.UtcNow,
                    null);
            }
            else
            {
                var family = unchecked((ushort)Marshal.ReadInt16(rowPointer, 0));
                var interfaceLuid = unchecked((ulong)Marshal.ReadInt64(rowPointer, 8));
                var interfaceIndex = unchecked((uint)Marshal.ReadInt32(rowPointer, 16));
                changeEvent = new NetworkChangeEvent(
                    "interface",
                    notificationType,
                    notificationType == MibInitialNotification,
                    GetFamilyName(family),
                    interfaceLuid,
                    interfaceIndex,
                    null,
                    null,
                    DateTimeOffset.UtcNow,
                    null);
            }

            context.Enqueue(changeEvent);
            if (notificationType == MibInitialNotification)
            {
                context.MarkInitialNotificationReceived("interface");
            }
        }
        catch
        {
            context.RecordCallbackError();
        }
        finally
        {
            context.ExitCallback();
        }
    }

    private static CallbackContext? ResolveContext(IntPtr callerContext)
    {
        if (callerContext == IntPtr.Zero)
        {
            return null;
        }

        lock (CallbackContexts)
        {
            if (!CallbackContexts.TryGetValue(callerContext, out var context) ||
                !context.TryEnterCallback())
            {
                return null;
            }

            return context;
        }
    }

    private static void ValidateNotificationType(int notificationType)
    {
        if (notificationType is < MibParameterNotification or > MibInitialNotification)
        {
            throw new InvalidDataException($"Unsupported MIB notification type: {notificationType}.");
        }
    }

    private static string GetFamilyName(ushort family) => family switch
    {
        IpHelperNativeMethods.AddressFamilyIpv4 => "ipv4",
        IpHelperNativeMethods.AddressFamilyIpv6 => "ipv6",
        _ => $"unknown:{family}"
    };

    private sealed class CallbackContext : IDisposable
    {
        private readonly ManualResetEventSlim _initialNotificationsReceived = new(false);
        private readonly AutoResetEvent _changeAvailable = new(false);
        private readonly object _callbackGate = new();
        private int _routeInitialNotificationsRemaining;
        private int _interfaceInitialNotificationsRemaining;
        private int _initialNotificationsRequested;
        private int _activeCallbacks;
        private bool _acceptingCallbacks = true;
        private int _callbackErrorCount;

        internal ConcurrentQueue<NetworkChangeEvent> Events { get; } = new();
        internal int CallbackErrorCount => Volatile.Read(ref _callbackErrorCount);

        internal void ConfigureInitialNotifications(bool requested)
        {
            Volatile.Write(ref _initialNotificationsRequested, requested ? 1 : 0);
            // AF_UNSPEC produces two initial callbacks per registration (IPv4 and IPv6).
            // MibInitialNotification rows are NULL, so family identity is unavailable here;
            // keep independent counts for route and interface registrations.
            Volatile.Write(ref _routeInitialNotificationsRemaining, requested ? 2 : 0);
            Volatile.Write(ref _interfaceInitialNotificationsRemaining, requested ? 2 : 0);
        }

        internal bool WaitForInitialNotifications(TimeSpan timeout) =>
            Volatile.Read(ref _initialNotificationsRequested) != 0 &&
            _initialNotificationsReceived.Wait(timeout);

        internal bool WaitForChange(TimeSpan timeout) => _changeAvailable.WaitOne(timeout);

        internal void Enqueue(NetworkChangeEvent changeEvent)
        {
            Events.Enqueue(changeEvent);
            _changeAvailable.Set();
        }

        internal void MarkInitialNotificationReceived(string source)
        {
            if (Volatile.Read(ref _initialNotificationsRequested) == 0)
            {
                return;
            }

            if (source == "route")
            {
                Interlocked.Decrement(ref _routeInitialNotificationsRemaining);
            }
            else if (source == "interface")
            {
                Interlocked.Decrement(ref _interfaceInitialNotificationsRemaining);
            }
            else
            {
                return;
            }

            if (Volatile.Read(ref _routeInitialNotificationsRemaining) <= 0 &&
                Volatile.Read(ref _interfaceInitialNotificationsRemaining) <= 0)
            {
                _initialNotificationsReceived.Set();
            }
        }

        internal bool TryEnterCallback()
        {
            lock (_callbackGate)
            {
                if (!_acceptingCallbacks)
                {
                    return false;
                }

                _activeCallbacks++;
                return true;
            }
        }

        internal void ExitCallback()
        {
            lock (_callbackGate)
            {
                _activeCallbacks--;
                if (_activeCallbacks == 0)
                {
                    System.Threading.Monitor.PulseAll(_callbackGate);
                }
            }
        }

        internal void StopAcceptingCallbacks()
        {
            lock (_callbackGate)
            {
                _acceptingCallbacks = false;
            }
        }

        internal void WaitForCallbacksToDrain()
        {
            lock (_callbackGate)
            {
                while (_activeCallbacks > 0)
                {
                    System.Threading.Monitor.Wait(_callbackGate);
                }
            }
        }

        internal void RecordCallbackError() => Interlocked.Increment(ref _callbackErrorCount);

        public void Dispose()
        {
            _initialNotificationsReceived.Dispose();
            _changeAvailable.Dispose();
        }
    }
}

internal sealed record NetworkChangeStopResult(
    bool IsStopped,
    uint? RouteCancelStatus,
    uint? InterfaceCancelStatus,
    string? ErrorMessage);

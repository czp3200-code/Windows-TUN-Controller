using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsTunController.Audit;
using WindowsTunController.Audit.Models;
using WindowsTunController.Audit.Native;
using WindowsTunController.Audit.Diagnostics;

if (args.Length > 0 && args[0] == "--diagnostics-bundle")
{
    string? bundleOutput = null;
    string? controllerLogs = null;
    var days = 7;
    var noZip = false;
    for (var i = 1; i < args.Length; i++)
    {
        switch (args[i])
        {
            case "--output-dir" when i + 1 < args.Length && bundleOutput is null:
                bundleOutput = Path.GetFullPath(args[++i]);
                break;
            case "--days" when i + 1 < args.Length:
                if (!int.TryParse(args[++i], out days) || days is < 1 or > 30)
                {
                    Console.Error.WriteLine("--days must be between 1 and 30.");
                    Environment.ExitCode = 2;
                    return;
                }
                break;
            case "--controller-log-path" when i + 1 < args.Length && controllerLogs is null:
                controllerLogs = Path.GetFullPath(args[++i]);
                break;
            case "--no-zip":
                noZip = true;
                break;
            default:
                Console.Error.WriteLine($"Invalid diagnostics argument: {args[i]}. Use --help.");
                Environment.ExitCode = 2;
                return;
        }
    }

    bundleOutput ??= Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
        "TUN-Diagnostics-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
    try
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Full diagnostics collection is supported on Windows only.");
        var result = new DiagnosticsBundleCollector().Collect(bundleOutput, days, controllerLogs, !noZip);
        Console.WriteLine($"Summary: {result.SummaryPath}");
        Console.WriteLine($"Manifest: {result.ManifestPath}");
        Console.WriteLine($"Errors: {result.ErrorsPath}");
        Console.WriteLine($"Collection records: {result.CollectionRecords}; errors: {result.ErrorCount}");
        if (File.Exists(result.ErrorsPath))
        {
            foreach (var error in File.ReadLines(result.ErrorsPath).Where(line => line != "No collection errors were reported."))
                Console.Error.WriteLine($"Collection error: {error}");
        }
        if (result.ZipPath is not null) Console.WriteLine($"ZIP: {result.ZipPath}");
        Console.WriteLine("No system network configuration was modified. No logs were uploaded.");
        return;
    }
    catch (Exception exception)
    {
        Console.Error.WriteLine($"Diagnostics collection failed: {exception.GetType().Name}: {exception.Message}");
        Environment.ExitCode = 1;
        return;
    }
}

var jsonOptions = new JsonSerializerOptions
{
    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    Converters = { new JsonStringEnumConverter() }
};

if (args.Length > 0 && (args[0] is "--help" or "-h"))
{
    Console.WriteLine("WindowsTunController.Audit [--output <path>] [--watch] [--watch-for-seconds <seconds>] [--interface-index <index>] [--best-route <destination-ip>]...");
    Console.WriteLine("WindowsTunController.Audit --diagnostics-bundle [--output-dir <path>] [--days 1..30] [--controller-log-path <path>] [--no-zip]");
    Console.WriteLine("Collects a read-only snapshot of Windows adapters, addresses, gateways, DNS, IPv4/IPv6 routes and interface metrics.");
    Console.WriteLine("Each --best-route query is evaluated separately for matching interfaces; --interface-index can limit the query to one interface.");
    Console.WriteLine("GetBestRoute2 results are interface-constrained, not a global route winner.");
    Console.WriteLine("--watch starts read-only route/interface notifications and writes a baseline followed by JSONL snapshot diffs until Ctrl+C.");
    Console.WriteLine("--watch-for-seconds <seconds> optionally stops watch mode after a bounded interval.");
    Console.WriteLine("With --watch, --output appends JSONL records. Without --watch, --output writes one snapshot.");
    Console.WriteLine("The application does not modify network configuration.");
    return;
}

string? outputPath = null;
uint? bestRouteInterfaceIndex = null;
var bestRouteDestinations = new List<IPAddress>();
var watch = false;
int? watchForSeconds = null;

for (var index = 0; index < args.Length; index++)
{
    switch (args[index])
    {
        case "--output":
            if (outputPath is not null || index + 1 >= args.Length)
            {
                Console.Error.WriteLine("Invalid --output argument. Use --help.");
                Environment.ExitCode = 2;
                return;
            }

            outputPath = Path.GetFullPath(args[++index]);
            break;

        case "--watch":
            if (watch)
            {
                Console.Error.WriteLine("--watch may only be specified once.");
                Environment.ExitCode = 2;
                return;
            }

            watch = true;
            break;

        case "--watch-for-seconds":
            if (watchForSeconds is not null ||
                index + 1 >= args.Length ||
                !int.TryParse(args[++index], out var seconds) ||
                seconds <= 0 ||
                seconds > 86_400)
            {
                Console.Error.WriteLine("Invalid --watch-for-seconds argument. Supply a value from 1 to 86400.");
                Environment.ExitCode = 2;
                return;
            }

            watchForSeconds = seconds;
            break;

        case "--interface-index":
            if (bestRouteInterfaceIndex is not null ||
                index + 1 >= args.Length ||
                !uint.TryParse(args[++index], out var interfaceIndex) ||
                interfaceIndex == 0)
            {
                Console.Error.WriteLine("Invalid --interface-index argument. Supply one non-zero interface index.");
                Environment.ExitCode = 2;
                return;
            }

            bestRouteInterfaceIndex = interfaceIndex;
            break;

        case "--best-route":
            if (index + 1 >= args.Length || !IPAddress.TryParse(args[++index], out var destination))
            {
                Console.Error.WriteLine("Invalid --best-route destination. Supply an IPv4 or IPv6 address.");
                Environment.ExitCode = 2;
                return;
            }

            bestRouteDestinations.Add(destination);
            break;

        default:
            Console.Error.WriteLine($"Invalid argument: {args[index]}. Use --help.");
            Environment.ExitCode = 2;
            return;
    }
}

try
{
    if (bestRouteInterfaceIndex is not null && bestRouteDestinations.Count == 0)
    {
        Console.Error.WriteLine("--interface-index requires at least one --best-route destination.");
        Environment.ExitCode = 2;
        return;
    }

    if (watchForSeconds is not null && !watch)
    {
        Console.Error.WriteLine("--watch-for-seconds requires --watch.");
        Environment.ExitCode = 2;
        return;
    }

    if (watch)
    {
        RunWatch(
            outputPath,
            bestRouteDestinations.Count == 0 ? null : bestRouteDestinations,
            bestRouteInterfaceIndex,
            watchForSeconds is null ? null : TimeSpan.FromSeconds(watchForSeconds.Value),
            jsonOptions);
        return;
    }

    var snapshot = new NetworkSnapshotCollector().Collect(
        bestRouteDestinations.Count == 0 ? null : bestRouteDestinations,
        bestRouteInterfaceIndex);
    var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions(jsonOptions)
    {
        WriteIndented = true
    });

    if (outputPath is null)
    {
        Console.WriteLine(json);
    }
    else
    {
        var directory = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(outputPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        Console.WriteLine($"Snapshot written: {outputPath}");
    }
}
catch (PlatformNotSupportedException exception)
{
    Console.Error.WriteLine(exception.Message);
    Environment.ExitCode = 3;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"Audit failed: {exception.GetType().Name}: {exception.Message}");
    Environment.ExitCode = 1;
}

static void RunWatch(
    string? outputPath,
    IReadOnlyList<IPAddress>? bestRouteDestinations,
    uint? bestRouteInterfaceIndex,
    TimeSpan? watchDuration,
    JsonSerializerOptions jsonOptions)
{
    using var monitor = new NetworkChangeMonitor();
    using var cancellation = new CancellationTokenSource();
    if (watchDuration is not null)
    {
        cancellation.CancelAfter(watchDuration.Value);
    }

    StreamWriter? fileWriter = null;

    ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
    {
        eventArgs.Cancel = true;
        cancellation.Cancel();
    };

    Console.CancelKeyPress += cancelHandler;
    try
    {
        monitor.Start(requestInitialNotifications: false);

        TextWriter writer = Console.Out;
        if (outputPath is not null)
        {
            var directory = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            fileWriter = new StreamWriter(
                new FileStream(outputPath, FileMode.Append, FileAccess.Write, FileShare.Read),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true
            };
            writer = fileWriter;
        }

        var collector = new NetworkSnapshotCollector();
        var previous = collector.Collect(bestRouteDestinations, bestRouteInterfaceIndex);
        WriteRecord(writer, new
        {
            type = "baseline",
            recordedAtUtc = DateTimeOffset.UtcNow,
            snapshot = previous
        }, jsonOptions);

        Console.Error.WriteLine("Read-only network watch started. Press Ctrl+C to stop.");

        var earlySignals = DrainSignals(monitor);
        if (earlySignals.Count > 0)
        {
            var current = collector.Collect(bestRouteDestinations, bestRouteInterfaceIndex);
            var diff = NetworkSnapshotDiffer.Compare(previous, current, earlySignals);
            WriteRecord(writer, new { type = "diff", diff }, jsonOptions);
            previous = current;
        }

        while (!cancellation.IsCancellationRequested)
        {
            if (!monitor.WaitForChange(TimeSpan.FromMilliseconds(500)))
            {
                continue;
            }

            var signals = DrainSignals(monitor);
            if (signals.Count == 0)
            {
                continue;
            }

            var debounce = Stopwatch.StartNew();
            while (debounce.Elapsed < TimeSpan.FromMilliseconds(250) &&
                   monitor.WaitForChange(TimeSpan.FromMilliseconds(50)))
            {
                signals.AddRange(DrainSignals(monitor));
            }

            var current = collector.Collect(bestRouteDestinations, bestRouteInterfaceIndex);
            var diff = NetworkSnapshotDiffer.Compare(previous, current, signals);
            WriteRecord(writer, new { type = "diff", diff }, jsonOptions);
            previous = current;
        }

        var stop = monitor.Stop();
        if (!stop.IsStopped)
        {
            throw new InvalidOperationException(
                stop.ErrorMessage ?? "Network notification cancellation did not complete.");
        }

        var finalSignals = DrainSignals(monitor);
        var finalSnapshot = collector.Collect(bestRouteDestinations, bestRouteInterfaceIndex);
        var finalDiff = NetworkSnapshotDiffer.Compare(previous, finalSnapshot, finalSignals);
        if (finalSignals.Count > 0 || finalDiff.HasChanges)
        {
            WriteRecord(writer, new { type = "diff", diff = finalDiff }, jsonOptions);
        }

        var callbackErrors = monitor.CallbackErrorCount;
        Console.Error.WriteLine($"Network callback errors: {callbackErrors}");
        if (callbackErrors > 0)
        {
            throw new InvalidOperationException(
                $"Network change callback reported {callbackErrors} error(s); watch output may be incomplete.");
        }

        Console.Error.WriteLine("Read-only network watch stopped.");
    }
    finally
    {
        Console.CancelKeyPress -= cancelHandler;
        fileWriter?.Dispose();
    }
}

static List<NetworkChangeEvent> DrainSignals(NetworkChangeMonitor monitor) =>
    monitor.DrainEvents()
        .Where(item => !item.IsInitialNotification)
        .ToList();

static void WriteRecord(TextWriter writer, object record, JsonSerializerOptions options)
{
    writer.WriteLine(JsonSerializer.Serialize(record, options));
    writer.Flush();
}

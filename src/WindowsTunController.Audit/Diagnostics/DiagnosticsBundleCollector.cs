using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO.Compression;
using System.Management;
using System.Security.Principal;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;

namespace WindowsTunController.Audit.Diagnostics;

[SupportedOSPlatform("windows")]
public sealed class DiagnosticsBundleCollector
{
    private readonly List<CollectionRecord> _manifest = [];
    private readonly List<string> _errors = [];
    private readonly DateTimeOffset _startedAt = DateTimeOffset.UtcNow;

    public DiagnosticsBundleResult Collect(
        string outputDirectory,
        int days = 7,
        string? controllerLogPath = null,
        bool createZip = true)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Full diagnostics collection is supported on Windows only.");
        if (days is < 1 or > 30)
            throw new ArgumentOutOfRangeException(nameof(days), "Days must be between 1 and 30.");

        var root = Path.GetFullPath(outputDirectory);
        Directory.CreateDirectory(root);
        foreach (var folder in new[] { "system", "events", "network", "runtime", "drivers", "wer" })
            Directory.CreateDirectory(Path.Combine(root, folder));

        WritePrivacyNotice(root);
        CollectWmi(root, "system/os-and-computer.txt", "SELECT Caption,Version,BuildNumber,OSArchitecture,SerialNumber,InstallDate,LastBootUpTime FROM Win32_OperatingSystem");
        CollectWmi(root, "system/computer-system.txt", "SELECT Manufacturer,Model,SystemType,TotalPhysicalMemory,Domain,PartOfDomain FROM Win32_ComputerSystem");
        CollectWmi(root, "system/bios.txt", "SELECT Manufacturer,SMBIOSBIOSVersion,ReleaseDate,BIOSVersion FROM Win32_BIOS");
        CollectWmi(root, "system/hotfixes.txt", "SELECT HotFixID,Description,InstalledOn,InstalledBy FROM Win32_QuickFixEngineering");
        CollectWmi(root, "system/display-adapters.txt", "SELECT Name,DriverVersion,DriverDate,Status,PNPDeviceID FROM Win32_VideoController");
        CollectWmi(root, "runtime/processes.txt", "SELECT Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath,CommandLine FROM Win32_Process");
        CollectWmi(root, "runtime/services.txt", "SELECT Name,DisplayName,State,StartMode,StartName,PathName,ProcessId FROM Win32_Service");
        CollectWmi(root, "drivers/system-drivers.txt",
            "SELECT Name,DisplayName,State,StartMode,PathName,ServiceType FROM Win32_SystemDriver");
        CollectWmi(root, "drivers/signed-pnp-drivers.txt",
            "SELECT DeviceID,DeviceName,Manufacturer,DriverProviderName,DriverVersion,DriverDate,InfName,IsSigned,Signer FROM Win32_PnPSignedDriver");
        CollectCommand(root, "drivers/driverquery.txt", "driverquery.exe", "/v");

        CollectEvents(root, "System", days);
        CollectEvents(root, "Application", days);
        CollectReliability(root, days);
        CollectNetworkReadOnly(root);
        CollectIdentityCorrelation(root);
        CollectNativeSnapshot(root);
        CollectWerInventory(root, days);
        if (!string.IsNullOrWhiteSpace(controllerLogPath))
            CopyControllerArtifacts(root, controllerLogPath);
        else
            Record("ControllerArtifacts", "NOT_FOUND", "", "No explicit controller log directory supplied; no global search performed.");

        WriteManifestAndErrors(root);
        var summaryPath = WriteSummary(root, days);
        string? zipPath = null;
        if (createZip)
        {
            zipPath = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + ".zip";
            try
            {
                if (File.Exists(zipPath)) File.Delete(zipPath);
                ZipFile.CreateFromDirectory(root, zipPath, CompressionLevel.Optimal, includeBaseDirectory: true);
            }
            catch (Exception ex)
            {
                AddError("ZIP", ex);
                Record("ZIP", "FAILED", zipPath, ex.Message);
                zipPath = null;
                WriteManifestAndErrors(root);
                summaryPath = WriteSummary(root, days);
            }
        }

        return new DiagnosticsBundleResult(root, summaryPath, Path.Combine(root, "manifest.csv"),
            Path.Combine(root, "collection-errors.txt"), zipPath, _manifest.Count, _errors.Count);
    }

    private void CollectWmi(string root, string relativePath, string query)
    {
        var target = Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));
        try
        {
            using var searcher = new ManagementObjectSearcher(query);
            using var results = searcher.Get();
            var rows = new List<Dictionary<string, object?>>();
            foreach (ManagementObject item in results)
            {
                using (item)
                {
                    var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                    foreach (PropertyData property in item.Properties)
                        row[property.Name] = Normalize(property.Value);
                    rows.Add(row);
                }
            }
            File.WriteAllText(target, JsonSerializer.Serialize(rows, JsonOptions), Utf8);
            Record(relativePath, "SUCCESS", target, $"Records={rows.Count}");
        }
        catch (Exception ex) { Fail(relativePath, target, ex); }
    }

    private void CollectIdentityCorrelation(string root)
    {
        var target = Path.Combine(root, "drivers", "identity-correlation.json");
        try
        {
            var adapterRows = ReadWmiRows("SELECT Name,PNPDeviceID FROM Win32_NetworkAdapter");
            var deviceRows = ReadWmiRows("SELECT DeviceID,Service,ClassGuid,HardwareID,Present,Status,ConfigManagerErrorCode FROM Win32_PnPEntity");
            var signedRows = ReadWmiRows("SELECT DeviceID,DeviceName,Manufacturer,DriverProviderName,DriverVersion,DriverDate,InfName,IsSigned,Signer FROM Win32_PnPSignedDriver");
            var systemRows = ReadWmiRows("SELECT Name,DisplayName,State,StartMode,PathName,ServiceType FROM Win32_SystemDriver");
            var serviceRows = ReadWmiRows("SELECT Name,DisplayName,State,StartMode,StartName,PathName,ProcessId FROM Win32_Service");
            var processRows = ReadWmiRows("SELECT Name,ProcessId,ParentProcessId,CreationDate,ExecutablePath FROM Win32_Process");

            var associationRows = new List<DriverAssociationIdentityInput>();
            var associationEvidence = new List<Dictionary<string, object?>>();
            using (var searcher = new ManagementObjectSearcher(
                "SELECT Antecedent,Dependent FROM Win32_SystemDriverPNPEntity"))
            using (var results = searcher.Get())
            {
                foreach (ManagementObject item in results)
                {
                    using (item)
                    {
                        var antecedent = GetWmiReferencePath(item["Antecedent"]);
                        var dependent = GetWmiReferencePath(item["Dependent"]);
                        var deviceId = ExtractWmiObjectPathKey(antecedent, "DeviceID");
                        var driverName = ExtractWmiObjectPathKey(dependent, "Name");
                        var status = deviceId is not null && driverName is not null ? "resolved" : "unresolved";
                        associationRows.Add(new DriverAssociationIdentityInput(deviceId, driverName, status));
                        associationEvidence.Add(new Dictionary<string, object?>
                        {
                            ["antecedentObjectPath"] = antecedent,
                            ["dependentObjectPath"] = dependent,
                            ["deviceId"] = deviceId,
                            ["driverName"] = driverName,
                            ["referenceStatus"] = status
                        });
                    }
                }
            }

            File.WriteAllText(Path.Combine(root, "drivers", "pnp-devices.json"),
                JsonSerializer.Serialize(deviceRows, JsonOptions), Utf8);
            File.WriteAllText(Path.Combine(root, "drivers", "pnp-system-driver-associations.json"),
                JsonSerializer.Serialize(associationEvidence, JsonOptions), Utf8);

            var correlation = DriverIdentityCorrelator.Resolve(
                adapterRows.Select(row => new AdapterIdentityInput(Text(row, "Name") ?? "(unnamed)", Text(row, "PNPDeviceID"))),
                deviceRows.Select(row => new PnpDeviceIdentityInput(Text(row, "DeviceID") ?? "", Text(row, "Service"))),
                signedRows.Select(row => new SignedDriverIdentityInput(Text(row, "DeviceID") ?? "", Text(row, "DeviceName"), Text(row, "InfName"))),
                systemRows.Select(row => new SystemDriverIdentityInput(Text(row, "Name") ?? "")),
                associationRows,
                serviceRows.Select(row => new ServiceIdentityInput(Text(row, "Name") ?? "", Number(row, "ProcessId"), Text(row, "State") ?? "")),
                processRows.Select(row => new ProcessIdentityInput(Number(row, "ProcessId"), Text(row, "CreationDate"))));

            File.WriteAllText(target, JsonSerializer.Serialize(correlation, JsonOptions), Utf8);
            var verified = correlation.Edges.Count(edge => edge.Status == "verified");
            var unresolved = correlation.Edges.Count(edge => edge.Status is "missing" or "ambiguous" or "partial" or "error");
            Record("DriverIdentityCorrelation", "SUCCESS", target,
                $"Edges={correlation.Edges.Count}; Verified={verified}; MissingOrAmbiguousOrPartial={unresolved}; associationReferences={associationRows.Count}. Status counts describe evidence, not device health.");
        }
        catch (Exception ex) { Fail("DriverIdentityCorrelation", target, ex); }
    }

    private static List<Dictionary<string, object?>> ReadWmiRows(string query)
    {
        using var searcher = new ManagementObjectSearcher(query);
        using var results = searcher.Get();
        var rows = new List<Dictionary<string, object?>>();
        foreach (ManagementObject item in results)
        {
            using (item)
            {
                var row = new Dictionary<string, object?>(StringComparer.OrdinalIgnoreCase);
                foreach (PropertyData property in item.Properties)
                    row[property.Name] = Normalize(property.Value);
                rows.Add(row);
            }
        }
        return rows;
    }

    private static string? Text(IReadOnlyDictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out var value) ? value?.ToString() : null;

    private static uint Number(IReadOnlyDictionary<string, object?> row, string key) =>
        uint.TryParse(Text(row, key), out var value) ? value : 0;

    private static string? GetWmiReferencePath(object? value) => value switch
    {
        null => null,
        ManagementPath path => path.Path,
        ManagementObject managementObject => managementObject.Path.Path,
        ManagementBaseObject reference =>
            reference["__RELPATH"]?.ToString() ?? reference["__PATH"]?.ToString(),
        string text => text,
        _ => null
    };

    private static string? ExtractWmiObjectPathKey(string? objectPath, string key)
    {
        if (string.IsNullOrWhiteSpace(objectPath)) return null;
        var marker = key + "=";
        var markerIndex = objectPath.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (markerIndex < 0) return null;
        var index = markerIndex + marker.Length;
        if (index >= objectPath.Length || objectPath[index] != '"') return null;
        index++;
        var value = new StringBuilder();
        while (index < objectPath.Length)
        {
            var current = objectPath[index++];
            if (current == '"') return value.ToString();
            if (current == '\\' && index < objectPath.Length)
            {
                var escaped = objectPath[index++];
                if (escaped is '\\' or '"') value.Append(escaped);
                else value.Append('\\').Append(escaped);
            }
            else value.Append(current);
        }
        return null;
    }

    private void CollectEvents(string root, string logName, int days)
    {
        var start = DateTimeOffset.UtcNow.AddDays(-days);
        var milliseconds = Math.Max(1L, (long)(DateTimeOffset.UtcNow - start).TotalMilliseconds);
        var xpath = $"*[System[TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]";
        ReadEventLog(root, logName, logName + "-events.csv", xpath, 5000);
        var ids = "EventID=41 or EventID=6008 or EventID=1001 or EventID=4101 or EventID=1000 or EventID=1026 or EventID=7031 or EventID=7034 or EventID=219 or EventID=4201";
        var criticalXPath = $"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]";
        ReadEventLog(root, logName, logName + "-critical-events.csv", criticalXPath, 3000);
    }

    private void ReadEventLog(string root, string logName, string fileName, string xpath, int limit)
    {
        var target = Path.Combine(root, "events", fileName);
        try
        {
            var query = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);
            var rows = new List<string> { "TimeCreated,Id,Level,Provider,Machine,ProcessId,ThreadId,Message" };
            for (var count = 0; count < limit; count++)
            {
                using var item = reader.ReadEvent();
                if (item is null) break;
                string message;
                try { message = item.FormatDescription() ?? ""; }
                catch (EventLogException ex) { message = "[Message unavailable: " + ex.Message + "]"; }
                rows.Add(string.Join(",", new[]
                {
                    Csv(item.TimeCreated?.ToUniversalTime().ToString("O") ?? ""),
                    Csv(item.Id.ToString()), Csv(item.LevelDisplayName ?? ""),
                    Csv(item.ProviderName ?? ""), Csv(item.MachineName ?? ""),
                    Csv(item.ProcessId?.ToString() ?? ""), Csv(item.ThreadId?.ToString() ?? ""), Csv(message)
                }));
            }
            File.WriteAllText(target, string.Join(Environment.NewLine, rows) + Environment.NewLine, Utf8);
            Record("Events:" + logName + ":" + fileName, "SUCCESS", target, $"Records={Math.Max(0, rows.Count - 1)}; limit={limit}");
        }
        catch (Exception ex)
        {
            // Keep the bundle shape deterministic even when a Windows image does not
            // expose a requested event channel (for example, Application on a runner).
            // The empty CSV is explicitly paired with a FAILED manifest/error record;
            // it must never be interpreted as evidence that no events occurred.
            try
            {
                const string header = "TimeCreated,Id,Level,Provider,Machine,ProcessId,ThreadId,Message";
                File.WriteAllText(target, header + Environment.NewLine, Utf8);
            }
            catch (Exception writeException)
            {
                AddError("Events:" + logName + ":" + fileName + ":Placeholder", writeException);
            }

            Fail("Events:" + logName + ":" + fileName, target, ex);
        }
    }

    private void CollectReliability(string root, int days)
    {
        var target = Path.Combine(root, "events", "reliability-history.json");
        try
        {
            var cutoff = DateTime.Now.AddDays(-days);
            using var searcher = new ManagementObjectSearcher(
                "SELECT TimeGenerated,SourceName,ProductName,EventIdentifier,Message FROM Win32_ReliabilityRecords");
            using var results = searcher.Get();
            var rows = new List<Dictionary<string, object?>>();
            foreach (ManagementObject item in results)
            {
                using (item)
                {
                    var raw = item["TimeGenerated"]?.ToString();
                    DateTime time;
                    try { time = ManagementDateTimeConverter.ToDateTime(raw ?? ""); }
                    catch { continue; }
                    if (time < cutoff) continue;
                    rows.Add(new Dictionary<string, object?>
                    {
                        ["timeGenerated"] = time,
                        ["sourceName"] = item["SourceName"]?.ToString(),
                        ["productName"] = item["ProductName"]?.ToString(),
                        ["eventIdentifier"] = item["EventIdentifier"],
                        ["message"] = item["Message"]?.ToString()
                    });
                }
            }
            File.WriteAllText(target, JsonSerializer.Serialize(rows, JsonOptions), Utf8);
            Record("ReliabilityHistory", "SUCCESS", target, $"Records={rows.Count}");
        }
        catch (Exception ex) { Fail("ReliabilityHistory", target, ex); }
    }

    private void CollectNativeSnapshot(string root)
    {
        var target = Path.Combine(root, "network", "network-snapshot.json");
        try
        {
            var snapshot = new NetworkSnapshotCollector().Collect();
            File.WriteAllText(target, JsonSerializer.Serialize(snapshot, JsonOptions), Utf8);
            var status = snapshot.Errors.Count == 0 ? "SUCCESS" : "PARTIAL";
            foreach (var error in snapshot.Errors)
                _errors.Add($"NativeNetworkSnapshot/{error.Scope}: {error.ErrorType}: {error.Message}");
            Record("NativeNetworkSnapshot", status, target,
                $"Adapters={snapshot.Adapters.Count}; Routes={snapshot.Routes.Count}; InterfaceMetrics={snapshot.InterfaceMetrics.Count}; Errors={snapshot.Errors.Count}");
        }
        catch (Exception ex) { Fail("NativeNetworkSnapshot", target, ex); }
    }

    private void CollectNetworkReadOnly(string root)
    {
        CollectCommand(root, "network/ipconfig-all.txt", "ipconfig.exe", "/all");
        CollectCommand(root, "network/route-print.txt", "route.exe", "print");
        CollectCommand(root, "network/netsh-ipv4-interfaces.txt", "netsh.exe", "interface ipv4 show interfaces");
        CollectCommand(root, "network/netsh-ipv6-interfaces.txt", "netsh.exe", "interface ipv6 show interfaces");
        CollectWmi(root, "network/network-adapters.txt",
            "SELECT Name,NetConnectionID,NetConnectionStatus,MACAddress,PNPDeviceID,Speed,PhysicalAdapter FROM Win32_NetworkAdapter");
        Record("network-state", "PARTIAL", Path.Combine(root, "network"),
            "Collected read-only command output and adapter inventory. The native Snapshot collector remains the authoritative structured source for addresses, DNS, routes and metrics.");
    }

    private void CollectCommand(string root, string relativePath, string fileName, string arguments)
    {
        var target = Path.Combine(root, relativePath.Replace('/', Path.DirectorySeparatorChar));
        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo(fileName, arguments)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                }
            };
            process.Start();
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(30_000))
            {
                process.Kill(entireProcessTree: true);
                throw new TimeoutException($"{fileName} exceeded the 30 second collection limit.");
            }
            Task.WaitAll(stdout, stderr);
            File.WriteAllText(target, stdout.Result + (string.IsNullOrWhiteSpace(stderr.Result) ? "" : Environment.NewLine + "[stderr]" + Environment.NewLine + stderr.Result), Utf8);
            if (process.ExitCode == 0) Record(relativePath, "SUCCESS", target, $"ExitCode=0; Command={fileName} {arguments}");
            else
            {
                var detail = $"ExitCode={process.ExitCode}; Command={fileName} {arguments}";
                _errors.Add(relativePath + ": " + detail);
                Record(relativePath, "PARTIAL", target, detail);
            }
        }
        catch (Exception ex) { Fail(relativePath, target, ex); }
    }

    private void CollectWerInventory(string root, int days)
    {
        var target = Path.Combine(root, "wer", "report-file-inventory.csv");
        try
        {
            var roots = new[]
            {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "WER", "ReportArchive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Windows", "WER", "ReportQueue"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Windows", "WER", "ReportArchive"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft", "Windows", "WER", "ReportQueue")
            };
            var lines = new List<string> { "FullName,Length,CreationTime,LastWriteTime" };
            foreach (var directory in roots)
            {
                if (!Directory.Exists(directory)) continue;
                foreach (var file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        var info = new FileInfo(file);
                        if (info.LastWriteTimeUtc < DateTime.UtcNow.AddDays(-days)) continue;
                        lines.Add(string.Join(",", Csv(info.FullName), Csv(info.Length.ToString()),
                            Csv(info.CreationTimeUtc.ToString("O")), Csv(info.LastWriteTimeUtc.ToString("O"))));
                    }
                    catch (IOException ex) { _errors.Add("WER inventory item: " + ex.Message); }
                    catch (UnauthorizedAccessException ex) { _errors.Add("WER inventory item: " + ex.Message); }
                }
            }
            File.WriteAllText(target, string.Join(Environment.NewLine, lines) + Environment.NewLine, Utf8);
            Record("WerInventory", "SUCCESS", target, $"Records={lines.Count - 1}; metadata only; no dump payloads copied.");
        }
        catch (Exception ex) { Fail("WerInventory", target, ex); }
    }

    private void CopyControllerArtifacts(string root, string controllerLogPath)
    {
        var targetRoot = Path.Combine(root, "controller-artifacts");
        try
        {
            var sourceRoot = Path.GetFullPath(controllerLogPath);
            if (!Directory.Exists(sourceRoot)) throw new DirectoryNotFoundException("Controller log directory does not exist.");
            var normalizedRoot = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var normalizedSource = sourceRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (string.Equals(sourceRoot, root, StringComparison.OrdinalIgnoreCase) ||
                normalizedSource.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase) ||
                normalizedRoot.StartsWith(normalizedSource, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Controller log source and diagnostics output directories must not overlap.");
            Directory.CreateDirectory(targetRoot);
            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".log", ".json", ".txt", ".csv", ".evtx" };
            var copied = 0;
            foreach (var file in Directory.EnumerateFiles(sourceRoot, "*", SearchOption.AllDirectories))
            {
                var info = new FileInfo(file);
                if (!allowed.Contains(info.Extension) || info.Length > 20 * 1024 * 1024 ||
                    System.Text.RegularExpressions.Regex.IsMatch(info.Name, "(secret|token|credential|password|\\.env|private.?key)", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                    continue;
                var relative = Path.GetRelativePath(sourceRoot, file);
                var destination = Path.GetFullPath(Path.Combine(targetRoot, relative));
                if (!destination.StartsWith(targetRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    continue;
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(file, destination, overwrite: true);
                copied++;
            }
            Record("ControllerArtifacts", "SUCCESS", targetRoot, $"Copied={copied}; allow-listed extensions; max 20 MiB per file.");
        }
        catch (Exception ex) { Fail("ControllerArtifacts", targetRoot, ex); }
    }

    private void WritePrivacyNotice(string root)
    {
        const string notice = """
TUN DIAGNOSTICS - PRIVACY AND SAFETY
This archive may contain usernames, machine names, installed software, process command lines,
network adapter names, MAC/IP addresses, DNS servers, routes, event messages, and application paths.
Review the archive before sharing it. Do not post it publicly.
This collector does not upload or transmit data. It only reads system state and writes files
under the selected output directory. No network settings, adapters, routes, services, processes,
drivers, firewall rules, or system logs are changed. No TUN session is started or stopped.
WER collection is metadata-only; dump payloads are not copied.
Run elevated only if fuller visibility is needed. A failed/empty collection is not evidence that
the corresponding fault did not occur.
""";
        File.WriteAllText(Path.Combine(root, "README-PRIVACY.txt"), notice, Utf8);
        Record("PrivacyNotice", "SUCCESS", Path.Combine(root, "README-PRIVACY.txt"), "Written.");
    }

    private void WriteManifestAndErrors(string root)
    {
        var manifest = new List<string> { "Time,Name,Status,Path,Detail" };
        manifest.AddRange(_manifest.Select(x => string.Join(",", Csv(x.Time), Csv(x.Name), Csv(x.Status), Csv(x.Path), Csv(x.Detail))));
        File.WriteAllText(Path.Combine(root, "manifest.csv"), string.Join(Environment.NewLine, manifest) + Environment.NewLine, Utf8);
        File.WriteAllText(Path.Combine(root, "collection-errors.txt"),
            _errors.Count == 0 ? "No collection errors were reported." + Environment.NewLine : string.Join(Environment.NewLine, _errors) + Environment.NewLine, Utf8);
    }

    private string WriteSummary(string root, int days)
    {
        var path = Path.Combine(root, "00-summary.txt");
        var counts = _manifest.GroupBy(x => x.Status).OrderBy(x => x.Key)
            .Select(x => $"{x.Key}: {x.Count()}");
        var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        var elevated = principal.IsInRole(WindowsBuiltInRole.Administrator);
        var text = new StringBuilder()
            .AppendLine("TUN diagnostic collection")
            .AppendLine($"Started: {_startedAt:O}")
            .AppendLine($"Completed: {DateTimeOffset.UtcNow:O}")
            .AppendLine($"WindowDays: {days}")
            .AppendLine($"Output: {root}")
            .AppendLine($".NET: {Environment.Version}")
            .AppendLine($"Elevated: {elevated}")
            .AppendLine()
            .AppendLine("Collection status counts (not a statement about whether a fault occurred):")
            .AppendLine(string.Join(Environment.NewLine, counts))
            .AppendLine()
            .AppendLine("Review README-PRIVACY.txt before sharing.")
            .ToString();
        File.WriteAllText(path, text, Utf8);
        return path;
    }

    private void Fail(string name, string path, Exception ex)
    {
        AddError(name, ex);
        Record(name, "FAILED", path, ex.GetType().Name + ": " + ex.Message);
    }

    private void AddError(string name, Exception ex) => _errors.Add($"{name}: {ex.GetType().Name}: {ex.Message}");
    private void Record(string name, string status, string path, string detail) =>
        _manifest.Add(new CollectionRecord(DateTimeOffset.UtcNow.ToString("O"), name, status, path, detail));

    private static object? Normalize(object? value) => value switch
    {
        null => null,
        byte[] bytes => Convert.ToHexString(bytes),
        Array array => array.Cast<object?>().Select(Normalize).ToArray(),
        _ => value.ToString() ?? value
    };

    private static string Csv(string value) => "\"" + value.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
    private static readonly Encoding Utf8 = new UTF8Encoding(false);
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private sealed record CollectionRecord(string Time, string Name, string Status, string Path, string Detail);
}

public sealed record DiagnosticsBundleResult(
    string OutputDirectory,
    string SummaryPath,
    string ManifestPath,
    string ErrorsPath,
    string? ZipPath,
    int CollectionRecords,
    int ErrorCount);

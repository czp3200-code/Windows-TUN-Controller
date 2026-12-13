using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsTunController.Audit;

if (args.Length > 0 && (args[0] is "--help" or "-h"))
{
    Console.WriteLine("WindowsTunController.Audit [--output <path>]");
    Console.WriteLine("Collects a read-only snapshot of Windows adapters, addresses, gateways, DNS, IPv4/IPv6 routes and interface metrics.");
    Console.WriteLine("The initial version does not modify network configuration.");
    return;
}

string? outputPath = null;
if (args.Length == 2 && args[0] == "--output")
{
    outputPath = Path.GetFullPath(args[1]);
}
else if (args.Length != 0)
{
    Console.Error.WriteLine("Invalid arguments. Use --help.");
    Environment.ExitCode = 2;
    return;
}

try
{
    var snapshot = new NetworkSnapshotCollector().Collect();
    var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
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

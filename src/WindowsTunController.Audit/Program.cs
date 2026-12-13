using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WindowsTunController.Audit;

if (args.Length > 0 && (args[0] is "--help" or "-h"))
{
    Console.WriteLine("WindowsTunController.Audit [--output <path>] [--best-route <destination-ip>]...");
    Console.WriteLine("Collects a read-only snapshot of Windows adapters, addresses, gateways, DNS, IPv4/IPv6 routes and interface metrics.");
    Console.WriteLine("Each --best-route query is evaluated separately for every interface in the matching address family.");
    Console.WriteLine("GetBestRoute2 requires an interface index or LUID; these results are interface-constrained, not a global route winner.");
    Console.WriteLine("The application does not modify network configuration.");
    return;
}

string? outputPath = null;
var bestRouteDestinations = new List<IPAddress>();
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
    var snapshot = new NetworkSnapshotCollector().Collect(
        bestRouteDestinations.Count == 0 ? null : bestRouteDestinations);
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

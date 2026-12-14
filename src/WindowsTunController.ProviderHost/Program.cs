using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Https;

var builder = WebApplication.CreateBuilder(args);

var portText = builder.Configuration["ProviderHost:Port"] ?? "7443";
if (!int.TryParse(portText, out var port) || port is < 1024 or > 65535)
{
    throw new InvalidOperationException("ProviderHost:Port must be between 1024 and 65535.");
}

var serverCertificatePath = RequiredSetting(builder.Configuration, "ProviderHost:ServerCertificatePath");
var serverCertificatePassword = RequiredSetting(builder.Configuration, "ProviderHost:ServerCertificatePassword");
var clientRootPath = RequiredSetting(builder.Configuration, "ProviderHost:ClientRootCertificatePath");
var clientPrincipals = builder.Configuration
    .GetSection("ProviderHost:ClientPrincipals")
    .GetChildren()
    .ToDictionary(
        item => NormalizeThumbprint(item.Key),
        item => ValidatePrincipal(item.Value),
        StringComparer.OrdinalIgnoreCase);

if (clientPrincipals.Count == 0)
{
    throw new InvalidOperationException("At least one explicit ProviderHost:ClientPrincipals thumbprint-to-principal mapping is required.");
}

var serverCertificate = X509CertificateLoader.LoadPkcs12FromFile(
    serverCertificatePath,
    serverCertificatePassword,
    X509KeyStorageFlags.EphemeralKeySet);
var clientRoot = X509CertificateLoader.LoadCertificateFromFile(clientRootPath);
var rootConstraints = clientRoot.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
var rootKeyUsage = clientRoot.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
if (rootConstraints is null || !rootConstraints.CertificateAuthority ||
    rootKeyUsage is null || !rootKeyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
{
    throw new InvalidOperationException("The configured client trust root must be a CA certificate with keyCertSign usage.");
}

if (!serverCertificate.HasPrivateKey || !serverCertificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
        .Any(extension => extension.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.1")))
{
    throw new InvalidOperationException("The configured HTTPS server certificate must contain a private key and server-auth EKU.");
}

builder.WebHost.ConfigureKestrel(options =>
{
    options.AddServerHeader = false;
    options.Limits.MaxRequestBodySize = 65_536;
    options.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
    options.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
    options.Listen(IPAddress.Loopback, port, listen =>
    {
        listen.UseHttps(https =>
        {
            https.ServerCertificate = serverCertificate;
            https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
            https.CheckCertificateRevocation = true;
            https.ClientCertificateValidation = (certificate, _, _) =>
                certificate is not null && ValidateClientCertificate(certificate, clientRoot);
        });
    });
});

var app = builder.Build();

app.Use(async (context, next) =>
{
    if (context.Request.Path == "/health")
    {
        await next(context);
        return;
    }

    var certificate = await context.Connection.GetClientCertificateAsync(context.RequestAborted);
    if (certificate is null ||
        !clientPrincipals.TryGetValue(NormalizeThumbprint(certificate.Thumbprint), out var principal))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await context.Response.WriteAsJsonAsync(new { error = "client_identity_not_mapped" }, context.RequestAborted);
        return;
    }

    context.Items["provider.principal"] = principal;
    await next(context);
});

app.MapGet("/health", () => Results.Ok(new { status = "ok", service = "provider-host", mode = "storage-and-signer-unconfigured" }));

// These routes deliberately fail closed until the PostgreSQL runtime adapter,
// receipt signer, and independent checkpoint witness are implemented and tested.
var api = app.MapGroup("/v1/scopes/{scopeId}");
api.MapGet("/checkpoint", () => Results.Problem(
    title: "Provider not configured",
    detail: "The authority storage, signer, and freshness witness are not configured.",
    statusCode: StatusCodes.Status503ServiceUnavailable,
    type: "urn:windows-tun-controller:provider-not-configured"));
api.MapPost("/operations", () => Results.Problem(
    title: "Provider not configured",
    detail: "No operation can be accepted until the authority storage, signer, and freshness witness are configured.",
    statusCode: StatusCodes.Status503ServiceUnavailable,
    type: "urn:windows-tun-controller:provider-not-configured"));
api.MapGet("/operations/{operationId}", () => Results.Problem(
    title: "Provider not configured",
    detail: "Operation resolution is unavailable until the authority storage and signer are configured.",
    statusCode: StatusCodes.Status503ServiceUnavailable,
    type: "urn:windows-tun-controller:provider-not-configured"));

app.Run();

static string RequiredSetting(IConfiguration configuration, string key)
{
    var value = configuration[key];
    if (string.IsNullOrWhiteSpace(value))
    {
        throw new InvalidOperationException($"Required configuration '{key}' is missing.");
    }

    return value;
}

static string NormalizeThumbprint(string? thumbprint)
{
    if (string.IsNullOrWhiteSpace(thumbprint))
    {
        return string.Empty;
    }

    return new string(thumbprint.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
}

static string ValidatePrincipal(string? principal)
{
    if (string.IsNullOrWhiteSpace(principal) ||
        principal.Length > 256 ||
        principal.Any(character => char.IsControl(character)))
    {
        throw new InvalidOperationException("Every client certificate mapping must have a bounded, non-empty principal ID.");
    }

    return principal;
}

static bool ValidateClientCertificate(X509Certificate2 certificate, X509Certificate2 trustedRoot)
{
    if (DateTime.UtcNow < certificate.NotBefore.ToUniversalTime() ||
        DateTime.UtcNow > certificate.NotAfter.ToUniversalTime())
    {
        return false;
    }

    var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
    if (eku is null || !eku.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"))
    {
        return false;
    }

    using var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(trustedRoot);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
    chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
    chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
    chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
    chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
    return chain.Build(certificate);
}

public partial class Program { }

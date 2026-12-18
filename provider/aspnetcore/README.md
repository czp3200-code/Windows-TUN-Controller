# Provider Host Foundation (development-only)

This project is a transport/authentication foundation, **not a functioning revocation authority**.

## Current behavior

- ASP.NET Core / .NET 10.
- Kestrel binds only to IPv4 loopback (127.0.0.1); the listener cannot be configured to bind a public interface.
- TLS requires a client certificate at handshake time.
- Client certificates are checked for validity, client-auth EKU, a configured custom root, and online revocation.
- A certificate is mapped to a provider principal only through an explicit SHA-1 certificate thumbprint mapping in configuration. The request body cannot choose the principal.
- Request bodies are capped at 64 KiB; header and keep-alive timeouts are bounded.
- `/health` returns only a static process health value.
- Protocol endpoints return HTTP 503. No request is committed, no checkpoint is signed, and no operation is reported as successful.

## Required configuration

Set these values through a protected environment/configuration provider; never commit private keys or passwords:

- `ProviderHost__Port` (optional, default 7443; 1024–65535)
- `ProviderHost__ServerCertificatePath` — HTTPS server PFX path
- `ProviderHost__ServerCertificatePassword` — PFX password
- `ProviderHost__ClientRootCertificatePath` — trusted client CA certificate
- `ProviderHost__ClientPrincipals__<CERT_THUMBPRINT>` — exact immutable principal ID for each allowed client certificate

The HTTPS certificate must have a private key and server-auth EKU. Client certificates must chain to the configured root, be time-valid, have client-auth EKU, and pass online revocation checking. Missing or invalid configuration stops startup.

## Run

Use a development-only certificate set and a loopback-only test machine. The process is not intended for service installation or production deployment.

```powershell
dotnet run --project src/WindowsTunController.ProviderHost/WindowsTunController.ProviderHost.csproj
```

## Explicitly not implemented

- PostgreSQL/Npgsql adapter or non-owner runtime-role provisioning.
- Protocol-v1 strict request DTO parsing and SQL status mapping.
- Commit/replay semantics and durable event reconstruction.
- Receipt signer, KMS/HSM custody, key rotation/revocation distribution.
- Independent monotonic checkpoint witness.
- Independently authenticated approval provisioning.
- End-to-end acceptance tests against a separately administered authority.

Do not route production traffic to this host. The 503 responses are intentional fail-closed behavior until the missing authority components are implemented and independently tested.

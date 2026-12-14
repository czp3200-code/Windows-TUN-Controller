using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WindowsTunController.Audit.Evidence;

public sealed record EvidenceRevocationOperationResponseV1(
    string Status,
    EvidenceRevocationEventV1? Event,
    EvidenceRevocationReceiptV1? Receipt,
    string? DenialCode);

public sealed class EvidenceRevocationOutcomeUnknownException : IOException
{
    public EvidenceRevocationOutcomeUnknownException(string operationId, Exception innerException)
        : base($"The provider outcome for operation '{operationId}' is unknown. Resolve this exact operation ID before retrying.", innerException)
    {
        OperationId = operationId;
    }

    public string OperationId { get; }
}

/// <summary>
/// Bounded asynchronous HTTP client for protocol v1. The supplied HttpClient must
/// already enforce the deployment's transport identity policy (normally mTLS).
/// This client never treats timeout as rejection or success and never creates a
/// replacement operation ID during recovery.
/// </summary>
public sealed class EvidenceRevocationProviderAsyncClientV1
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 32
    };

    private readonly HttpClient _httpClient;
    private readonly Uri _baseUri;
    private readonly EvidenceRevocationProviderTrustV1 _trust;
    private readonly TimeSpan _requestTimeout;
    private readonly int _maximumResponseBytes;

    public EvidenceRevocationProviderAsyncClientV1(
        HttpClient httpClient,
        Uri baseUri,
        EvidenceRevocationProviderTrustV1 trust,
        TimeSpan requestTimeout,
        int maximumResponseBytes = 1_048_576)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(baseUri);
        ArgumentNullException.ThrowIfNull(trust);
        if (!baseUri.IsAbsoluteUri ||
            !string.Equals(baseUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(baseUri.UserInfo) ||
            !string.IsNullOrEmpty(baseUri.Query) ||
            !string.IsNullOrEmpty(baseUri.Fragment))
        {
            throw new ArgumentException("Provider base URI must be an absolute HTTPS URI without user info, query, or fragment.", nameof(baseUri));
        }

        if (requestTimeout <= TimeSpan.Zero || requestTimeout > TimeSpan.FromMinutes(2))
        {
            throw new ArgumentOutOfRangeException(nameof(requestTimeout), "Request timeout must be greater than zero and at most two minutes.");
        }

        if (maximumResponseBytes is < 1024 or > 16_777_216)
        {
            throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        }

        _httpClient = httpClient;
        _baseUri = baseUri.AbsoluteUri.EndsWith("/", StringComparison.Ordinal)
            ? baseUri
            : new Uri(baseUri.AbsoluteUri + "/", UriKind.Absolute);
        _trust = trust;
        _requestTimeout = requestTimeout;
        _maximumResponseBytes = maximumResponseBytes;
    }

    public async Task<EvidenceRevocationCheckpointV1> ReadCheckpointAsync(
        string scopeId,
        DateTimeOffset trustedNow,
        TimeSpan allowedClockSkew,
        TimeSpan maximumLifetime,
        CancellationToken cancellationToken = default)
    {
        ValidateIdentifier(scopeId, nameof(scopeId));
        using var deadline = CreateDeadline(cancellationToken);
        using var response = await SendAsync(
            HttpMethod.Get,
            $"v1/scopes/{Uri.EscapeDataString(scopeId)}/checkpoint",
            null,
            deadline.Token).ConfigureAwait(false);
        await EnsureSuccessAsync(response, deadline.Token).ConfigureAwait(false);
        var checkpoint = await ReadJsonAsync<EvidenceRevocationCheckpointV1>(response, deadline.Token).ConfigureAwait(false);
        if (!_trust.VerifyCheckpoint(checkpoint, scopeId, trustedNow, allowedClockSkew, maximumLifetime))
        {
            throw new CryptographicException("Provider checkpoint failed identity, freshness, key-status, or signature verification.");
        }

        return checkpoint;
    }

    public async Task<EvidenceRevocationOperationResponseV1> SubmitRevocationAsync(
        EvidenceRevocationRequestV1 request,
        CancellationToken cancellationToken = default)
    {
        ValidateRequest(request);
        var json = JsonSerializer.Serialize(new
        {
            protocolVersion = request.ProtocolVersion,
            operationId = request.OperationId,
            scopeId = request.ScopeId,
            keyId = request.KeyId,
            reasonCode = request.ReasonCode,
            expectedSequence = request.ExpectedSequence,
            expectedHistoryHash = request.ExpectedHistoryHash,
            requestNonce = request.RequestNonce,
            requestedAt = DateTimeOffset.UtcNow,
            authorizationContext = request.AuthorizationReferences
        }, JsonOptions);
        using var deadline = CreateDeadline(cancellationToken);
        try
        {
            using var response = await SendAsync(
                HttpMethod.Post,
                $"v1/scopes/{Uri.EscapeDataString(request.ScopeId)}/operations",
                json,
                deadline.Token).ConfigureAwait(false);

            if (response.StatusCode == HttpStatusCode.Conflict)
            {
                throw new InvalidOperationException("Provider rejected the expected checkpoint or operation ID as a conflict. No local state may be promoted.");
            }

            if (response.StatusCode == HttpStatusCode.Forbidden || response.StatusCode == HttpStatusCode.Unauthorized)
            {
                throw new UnauthorizedAccessException("Provider authorization failed. The request was not accepted.");
            }

            await EnsureSuccessAsync(response, deadline.Token).ConfigureAwait(false);
            var result = await ReadJsonAsync<EvidenceRevocationOperationResponseV1>(response, deadline.Token).ConfigureAwait(false);
            VerifyCommittedResult(request, result);
            return result;
        }
        catch (OperationCanceledException exception)
        {
            throw new EvidenceRevocationOutcomeUnknownException(request.OperationId, exception);
        }
        catch (HttpRequestException exception) when (
            exception.StatusCode is null || (int)exception.StatusCode >= 500)
        {
            throw new EvidenceRevocationOutcomeUnknownException(request.OperationId, exception);
        }
    }

    public async Task<EvidenceRevocationOperationResponseV1> ResolveOperationAsync(
        EvidenceRevocationRequestV1 originalRequest,
        CancellationToken cancellationToken = default)
    {
        ValidateRequest(originalRequest);
        using var deadline = CreateDeadline(cancellationToken);
        using var response = await SendAsync(
            HttpMethod.Get,
            $"v1/scopes/{Uri.EscapeDataString(originalRequest.ScopeId)}/operations/{Uri.EscapeDataString(originalRequest.OperationId)}",
            null,
            deadline.Token).ConfigureAwait(false);
        await EnsureSuccessAsync(response, deadline.Token).ConfigureAwait(false);
        var result = await ReadJsonAsync<EvidenceRevocationOperationResponseV1>(response, deadline.Token).ConfigureAwait(false);

        if (string.Equals(result.Status, "committed", StringComparison.Ordinal))
        {
            VerifyCommittedResult(originalRequest, result);
        }
        else if (result.Status is not ("denied" or "not-found" or "pending"))
        {
            throw new InvalidDataException("Provider returned an unknown operation status.");
        }

        return result;
    }

    private void VerifyCommittedResult(
        EvidenceRevocationRequestV1 request,
        EvidenceRevocationOperationResponseV1 result)
    {
        if (!string.Equals(result.Status, "committed", StringComparison.Ordinal) ||
            result.Event is null ||
            result.Receipt is null)
        {
            throw new InvalidDataException("Provider did not return a complete committed operation.");
        }

        var committedEvent = result.Event;
        if (!string.Equals(committedEvent.ProviderId, _trust.ProviderId, StringComparison.Ordinal) ||
            !string.Equals(committedEvent.ProviderId, result.Receipt.ProviderId, StringComparison.Ordinal) ||
            !string.Equals(committedEvent.ScopeId, request.ScopeId, StringComparison.Ordinal) ||
            !string.Equals(committedEvent.OperationId, request.OperationId, StringComparison.Ordinal) ||
            !string.Equals(committedEvent.KeyId, request.KeyId, StringComparison.Ordinal) ||
            !string.Equals(committedEvent.ReasonCode, request.ReasonCode, StringComparison.Ordinal) ||
            committedEvent.ExpectedSequence != request.ExpectedSequence ||
            !string.Equals(committedEvent.ExpectedHistoryHash, request.ExpectedHistoryHash, StringComparison.Ordinal) ||
            result.Receipt.PriorSequence != request.ExpectedSequence ||
            !string.Equals(result.Receipt.PriorHistoryHash, request.ExpectedHistoryHash, StringComparison.Ordinal))
        {
            throw new CryptographicException("Provider event does not match the submitted operation and prior checkpoint.");
        }

        var eventDigest = EvidenceRevocationProviderProtocolV1.ComputeEventDigest(committedEvent);
        if (!string.Equals(
                Convert.ToHexString(eventDigest).ToLowerInvariant(),
                result.Receipt.EventDigest,
                StringComparison.Ordinal))
        {
            throw new CryptographicException("Provider receipt does not bind the returned canonical event.");
        }

        if (!_trust.VerifyReceipt(
                result.Receipt,
                request.ScopeId,
                request.OperationId,
                request.ExpectedSequence,
                request.ExpectedHistoryHash))
        {
            throw new CryptographicException("Provider receipt failed identity, checkpoint, key-status, history-chain, or signature verification.");
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method,
        string relativePath,
        string? json,
        CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(method, new Uri(_baseUri, relativePath));
        request.Headers.Accept.ParseAdd("application/json");
        if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        try
        {
            return await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken).ConfigureAwait(false);
        }
        catch (TaskCanceledException)
        {
            throw;
        }
    }

    private async Task EnsureSuccessAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var body = await ReadBodyAsync(response, cancellationToken).ConfigureAwait(false);
        throw new HttpRequestException(
            $"Provider returned HTTP {(int)response.StatusCode} ({response.StatusCode}). Response body: {body}",
            null,
            response.StatusCode);
    }

    private async Task<T> ReadJsonAsync<T>(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var bytes = await ReadBytesAsync(response, cancellationToken).ConfigureAwait(false);
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 32
        });
        RejectDuplicateProperties(document.RootElement);
        return JsonSerializer.Deserialize<T>(bytes, JsonOptions)
            ?? throw new InvalidDataException("Provider returned a null JSON response.");
    }

    private async Task<string> ReadBodyAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        var bytes = await ReadBytesAsync(response, cancellationToken).ConfigureAwait(false);
        return Encoding.UTF8.GetString(bytes);
    }

    private async Task<byte[]> ReadBytesAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is long length && length > _maximumResponseBytes)
        {
            throw new InvalidDataException("Provider response exceeds the configured size limit.");
        }

        await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var destination = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (destination.Length + read > _maximumResponseBytes)
            {
                throw new InvalidDataException("Provider response exceeds the configured size limit.");
            }

            destination.Write(buffer, 0, read);
        }

        return destination.ToArray();
    }

    private static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name))
                {
                    throw new InvalidDataException($"Provider JSON contains duplicate property '{property.Name}'.");
                }

                RejectDuplicateProperties(property.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                RejectDuplicateProperties(item);
            }
        }
    }

    private CancellationTokenSource CreateDeadline(CancellationToken cancellationToken)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_requestTimeout);
        return deadline;
    }

    private void ValidateRequest(EvidenceRevocationRequestV1 request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!string.Equals(request.ProviderId, _trust.ProviderId, StringComparison.Ordinal))
        {
            throw new ArgumentException("Request provider ID does not match the pinned provider identity.", nameof(request));
        }

        _ = EvidenceRevocationProviderProtocolV1.ComputeRequestDigest(request);
    }

    private static void ValidateIdentifier(string value, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, parameterName);
        if (value.Length > 1024 || value.Any(character => character == '\0' || character > 0x7f))
        {
            throw new ArgumentException("Protocol v1 identifiers must be bounded ASCII.", parameterName);
        }
    }
}

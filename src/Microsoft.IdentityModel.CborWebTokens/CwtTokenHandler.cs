// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental;

/// <summary>Reads and validates the experimental COSE_Sign1 CWT profile.</summary>
/// <remarks>
/// Validation follows <c>JsonWebTokenHandler</c>: it uses <see cref="TokenValidationParameters.ConfigurationManager"/>
/// when set, refreshes the configuration only for recoverable failures, and retries with eligible
/// last-known-good configurations. The same <see cref="BaseConfiguration"/> goes to key resolution, issuer validation,
/// signing-key validation and secondary-signature validation in each attempt.
/// <see cref="TokenValidationParameters.TokenReplayValidator"/> and <see cref="ITokenReplayCache"/>
/// receive the base64url-encoded SHA-256 digest of the COSE <c>Sig_structure</c>, not the encoded CWT.
/// Treat this value as an opaque replay identifier, not a token to parse.
/// Requires canonical base64url transport. Encryption, COSE_Mac0 and token creation are not supported.
/// This is not a complete RFC 8392 implementation.
/// Signing keys must be immutable after first use: rotate by supplying a new key object, not by
/// replacing the key material of an existing <see cref="System.Security.Cryptography.ECDsa"/>,
/// RSA or ML-DSA object (for example with <c>ImportParameters</c> or <c>GenerateKey</c>).
/// The handler remembers the curve of each <see cref="System.Security.Cryptography.ECDsa"/> object that it checks.
/// </remarks>
internal sealed class CwtTokenHandler : TokenHandler
{
    /// <summary>
    /// Initializes a handler. <see cref="TokenHandler.MaximumTokenSizeInBytes"/> has the JWT default,
    /// <see cref="TokenValidationParameters.DefaultMaximumTokenSizeInBytes"/>, and limits the number of base64url characters.
    /// </summary>
    public CwtTokenHandler()
    {
    }

    private int _maximumDepth = CwtSecurityToken.DefaultMaximumDepth;

    /// <summary>Overrides Microsoft private-label mapping when reading a token. Set before use.</summary>
    internal CwtClaimMapper? ClaimMapper { get; set; }

    /// <summary>
    /// Gets or sets the maximum nesting depth of CBOR arrays and maps in the claims payload. The claims map is depth 1.
    /// The default is <see cref="CwtSecurityToken.DefaultMaximumDepth"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is less than 1.</exception>
    public int MaximumDepth
    {
        get => _maximumDepth;
        set => _maximumDepth = value < 1
            ? throw LogHelper.LogExceptionMessage(new ArgumentOutOfRangeException(nameof(value), "The maximum depth must be at least 1."))
            : value;
    }

    /// <inheritdoc/>
    public override SecurityToken ReadToken(string token) => ReadCwtToken(token);

    /// <summary>Parses an unvalidated CWT, preserving its original COSE signature input.</summary>
    /// <param name="token">The canonical base64url-encoded COSE message.</param>
    /// <returns>The parsed token; parsing alone does not authenticate it.</returns>
    /// <exception cref="ArgumentNullException">The token is null or empty.</exception>
    /// <exception cref="SecurityTokenMalformedException">The token exceeds limits or does not match the profile.</exception>
    public CwtSecurityToken ReadCwtToken(string token)
    {
        if (string.IsNullOrEmpty(token))
            throw LogHelper.LogArgumentNullException(nameof(token));

        if (token.Length > MaximumTokenSizeInBytes)
            throw LogHelper.LogExceptionMessage(new SecurityTokenMalformedException("CWT exceeds the handler size limit."));

        try
        {
            return CwtSecurityToken.Read(token, MaximumDepth, ClaimMapper);
        }
        catch (Exception ex) when (ex is FormatException or CborContentException or InvalidOperationException
            or ArgumentException or CryptographicException or OverflowException or System.Text.Json.JsonException)
        {
            throw LogHelper.LogExceptionMessage(new SecurityTokenMalformedException(
                $"CWT does not match the experimental profile: {ex.Message}", ex));
        }
    }

    /// <inheritdoc/>
    public override Task<TokenValidationResult> ValidateTokenAsync(string token, TokenValidationParameters validationParameters)
    {
        if (validationParameters is null)
            return FailureAsync(LogHelper.LogArgumentNullException(nameof(validationParameters)));
        if (string.IsNullOrEmpty(token))
            return FailureAsync(LogHelper.LogArgumentNullException(nameof(token)));

        try
        {
            if (token.Length > MaximumTokenSizeInBytes)
                throw new SecurityTokenMalformedException("CWT exceeds the handler size limit.");
            var parsed = validationParameters.TokenReader is { } reader
                ? reader(token, validationParameters) as CwtSecurityToken
                    ?? throw new SecurityTokenMalformedException("TokenReader must return a CwtSecurityToken.")
                : ReadCwtToken(token);
            return ValidateTokenAsync(parsed, validationParameters);
        }
#pragma warning disable CA1031 // Match JsonWebTokenHandler: read failures become invalid results.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return FailureAsync(ex);
        }
    }

    /// <inheritdoc/>
    public override async Task<TokenValidationResult> ValidateTokenAsync(SecurityToken token, TokenValidationParameters validationParameters)
    {
        if (token is null)
            return InvalidResult(LogHelper.LogArgumentNullException(nameof(token)));
        if (validationParameters is null)
            return InvalidResult(LogHelper.LogArgumentNullException(nameof(validationParameters)));
        if (token is not CwtSecurityToken cwt)
            return InvalidResult(new ArgumentException("Expected a CwtSecurityToken.", nameof(token)));

        // The handler changes the refresh flags during validation, so it uses a copy of the caller's parameters.
        return await ValidateParsedTokenAsync(cwt, validationParameters, boundIssuer: null, cloneParameters: true).ConfigureAwait(false);
    }

    // Takes ownership of a per-request clone. Callers must not reuse it across validations.
    internal Task<TokenValidationResult> ValidateWithOwnedParametersAsync(CwtSecurityToken token, TokenValidationParameters parameters)
        => ValidateParsedTokenAsync(token, parameters, boundIssuer: null, cloneParameters: false);

    /// <summary>
    /// Validates a CWT with a policy that binds one issuer to its signing keys and audiences.
    /// </summary>
    /// <param name="token">The base64url-encoded CWT.</param>
    /// <param name="policy">The issuer, audiences and keys that the token must match.</param>
    /// <returns>The validation result. Validation failures are returned in the result, not thrown.</returns>
    /// <remarks>
    /// The token <c>iss</c> must be equal to <see cref="CwtValidationPolicy.Issuer"/>. Only <see cref="CwtValidationPolicy.SigningKeys"/>,
    /// or the keys of a configuration whose issuer is equal to <see cref="CwtValidationPolicy.Issuer"/>, can verify the signature.
    /// Configuration refresh and last-known-good recovery operate as for <see cref="TokenValidationParameters"/>.
    /// </remarks>
    public async Task<TokenValidationResult> ValidateTokenAsync(string token, CwtValidationPolicy policy)
    {
        if (policy is null)
            return InvalidResult(LogHelper.LogArgumentNullException(nameof(policy)));
        if (string.IsNullOrEmpty(token))
            return InvalidResult(LogHelper.LogArgumentNullException(nameof(token)));

        CwtSecurityToken cwt;
        TokenValidationParameters parameters;
        try
        {
            cwt = ReadCwtToken(token);
            parameters = policy.CreateValidationParameters();
        }
#pragma warning disable CA1031 // Match JsonWebTokenHandler: read failures become invalid results.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return InvalidResult(ex);
        }

        // Reject another issuer before metadata retrieval: a refresh cannot make the token valid.
        if (!string.Equals(cwt.Issuer, policy.Issuer, StringComparison.Ordinal))
            return InvalidResult(new SecurityTokenInvalidIssuerException("The CWT issuer is not the policy issuer.") { InvalidIssuer = cwt.Issuer });

        return await ValidateParsedTokenAsync(cwt, parameters, policy.Issuer, cloneParameters: false).ConfigureAwait(false);
    }

    private async Task<TokenValidationResult> ValidateParsedTokenAsync(
        CwtSecurityToken cwt, TokenValidationParameters callerParameters, string? boundIssuer, bool cloneParameters)
    {
        // The token properties report the most recent validation, also when the caller reuses a parsed token.
        cwt.SigningKey = null!;
        cwt.SecondarySigningKey = null;
        try
        {
            CheckLimits(cwt);
            var parameters = cloneParameters ? callerParameters.Clone() : callerParameters;
            RequireSupportedParameters(parameters);
            var result = await ValidateWithConfigurationAsync(cwt, parameters, callerParameters, boundIssuer).ConfigureAwait(false);
            if (!result.IsValid && callerParameters.IncludeTokenOnFailedValidation)
                result.TokenOnFailedValidation = cwt;

            return result;
        }
#pragma warning disable CA1031 // Match JsonWebTokenHandler: callback failures become invalid results.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            var result = InvalidResult(ex);
            if (callerParameters.IncludeTokenOnFailedValidation)
                result.TokenOnFailedValidation = cwt;

            return result;
        }
    }

    private void CheckLimits(CwtSecurityToken token)
    {
        if (token.ClaimMapper != ClaimMapper)
            throw new SecurityTokenValidationException("The CWT was read with a different claim mapper.");
        if (token.EncodedToken.Length > MaximumTokenSizeInBytes || token.PayloadDepth > MaximumDepth)
            throw new SecurityTokenMalformedException("CWT exceeds the handler size or depth limit.");
        if (token.TryGetPayloadValue<object>("cnf", out _))
            throw new SecurityTokenValidationException("Confirmation claims require proof-of-possession validation, which this handler does not support.");
    }

    // Mirrors JsonWebTokenHandler.ValidateTokenAsync(JsonWebToken, TokenValidationParameters).
    private async Task<TokenValidationResult> ValidateWithConfigurationAsync(
        CwtSecurityToken cwt, TokenValidationParameters parameters, TokenValidationParameters callerParameters, string? boundIssuer)
    {
        // Only reuse signature input across attempts when the token cannot change.
        var signatureInput = parameters.TransformBeforeSignatureValidation is null
            ? CoseSign1Reader.CreateSignatureInput(cwt.ProtectedHeaders.Span, cwt.Payload.Span)
            : null;
        var configurationManager = parameters.ConfigurationManager;
        BaseConfiguration? currentConfiguration = null;
        if (configurationManager is not null)
        {
            try
            {
                currentConfiguration = await configurationManager.GetBaseConfigurationAsync(CancellationToken.None).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // As in JsonWebTokenHandler: static keys and issuers can still validate the token.
            catch (Exception ex)
#pragma warning restore CA1031
            {
                if (LogHelper.IsEnabled(Abstractions.EventLogLevel.Warning))
                    LogHelper.LogWarning(LogHelper.FormatInvariant(
                        Tokens.LogMessages.IDX10261, configurationManager.MetadataAddress, ex.ToString()));
            }
        }

        var result = await TryValidateAsync(cwt, parameters, callerParameters, currentConfiguration, boundIssuer, signatureInput).ConfigureAwait(false);
        if (configurationManager is null)
            return result;

        if (result.IsValid)
        {
            if (currentConfiguration is not null)
                configurationManager.LastKnownGoodConfiguration = currentConfiguration;

            return result;
        }

        if (!TokenUtilities.IsRecoverableException(result.Exception, configContainsDecryptionKeys: false))
            return result;

        // Refresh only when a configuration was retrieved: a retrieval failure has already been seen.
        if (currentConfiguration is not null)
        {
            TelemetryClient.IncrementConfigurationRefreshRequestCounter(
                configurationManager.MetadataAddress,
                TelemetryConstants.Protocols.Lkg,
                TelemetryConstants.Protocols.ConfigurationSourceUnknown);

            configurationManager.RequestRefresh();
            parameters.RefreshBeforeValidation = true;
            var lastConfiguration = currentConfiguration;
            currentConfiguration = await configurationManager.GetBaseConfigurationAsync(CancellationToken.None).ConfigureAwait(false);

            // Retry only with a configuration that is not the one already used.
            if (!ReferenceEquals(lastConfiguration, currentConfiguration))
            {
                result = await TryValidateAsync(cwt, parameters, callerParameters, currentConfiguration, boundIssuer, signatureInput).ConfigureAwait(false);
                if (result.IsValid)
                {
                    configurationManager.LastKnownGoodConfiguration = currentConfiguration;
                    return result;
                }
            }
        }

        if (configurationManager.UseLastKnownGoodConfiguration
            && TokenUtilities.IsRecoverableException(result.Exception, configContainsDecryptionKeys: false))
        {
            parameters.RefreshBeforeValidation = false;
            parameters.ValidateWithLKG = true;
            var recoverableException = result.Exception;
            var recoverableError = (recoverableException as SecurityTokenException)?.ValidationError;
            var secondaryKeyId = recoverableError?.ConfigurationRecoveryKeyId;

            foreach (var lkgConfiguration in configurationManager.GetValidLkgConfigurations())
            {
                if (secondaryKeyId is not null
                    ? TokenUtilities.IsRecoverableSecondarySignatureConfiguration(
                        secondaryKeyId, currentConfiguration!, lkgConfiguration, recoverableError!.ConfigurationRecoveryUsesSignatureValidator)
                    : !lkgConfiguration.Equals(currentConfiguration)
                        && IsRecoverableConfiguration(cwt.KeyId, currentConfiguration, lkgConfiguration, recoverableException, parameters))
                {
                    result = await TryValidateAsync(cwt, parameters, callerParameters, lkgConfiguration, boundIssuer, signatureInput).ConfigureAwait(false);
                    if (result.IsValid)
                        return result;

                    if (result.Exception is SecurityTokenException { ValidationError.IsConfigurationIndependent: true })
                        break;
                }
            }
        }

        return result;
    }

    // TokenUtilities.IsRecoverableConfiguration requires a current configuration. When retrieval failed,
    // an LKG configuration can repair the failure if it has a candidate key or an issuer.
    private static bool IsRecoverableConfiguration(
        string keyId, BaseConfiguration? currentConfiguration, BaseConfiguration lkgConfiguration, Exception exception,
        TokenValidationParameters parameters)
    {
        if (keyId.Length == 0 && exception is SecurityTokenSignatureKeyNotFoundException)
            return parameters.IssuerSigningKeyResolverUsingConfiguration is not null
                || (parameters.TryAllIssuerSigningKeys && lkgConfiguration.SigningKeys.Count != 0);

        if (currentConfiguration is not null)
            return TokenUtilities.IsRecoverableConfiguration(keyId, currentConfiguration, lkgConfiguration, exception);

        return exception switch
        {
            SecurityTokenInvalidIssuerException => lkgConfiguration.Issuer is not null,
            SecurityTokenSignatureKeyNotFoundException or SecurityTokenInvalidSignatureException
                => lkgConfiguration.SigningKeys.Any(key => key.KeyId == keyId),
            _ => false,
        };
    }

    private async Task<TokenValidationResult> TryValidateAsync(
        CwtSecurityToken cwt,
        TokenValidationParameters parameters,
        TokenValidationParameters callerParameters,
        BaseConfiguration? configuration,
        string? boundIssuer,
        byte[]? signatureInput)
    {
        try
        {
            if (parameters.TransformBeforeSignatureValidation is { } transform)
            {
                cwt = transform(cwt, parameters) as CwtSecurityToken
                    ?? throw new SecurityTokenMalformedException("TransformBeforeSignatureValidation must return a CwtSecurityToken.");
                CheckLimits(cwt);
                signatureInput = null;
            }

            signatureInput ??= CoseSign1Reader.CreateSignatureInput(cwt.ProtectedHeaders.Span, cwt.Payload.Span);
            return await ValidateAsync(cwt, parameters, callerParameters, configuration, boundIssuer, signatureInput).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // As in JsonWebTokenHandler: each attempt returns a result so that recovery can inspect it.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return InvalidResult(ex);
        }
    }

    private async Task<TokenValidationResult> ValidateAsync(
        CwtSecurityToken cwt,
        TokenValidationParameters parameters,
        TokenValidationParameters callerParameters,
        BaseConfiguration? configuration,
        string? boundIssuer,
        byte[] signatureInput)
    {
        cwt.SigningKey = null!;
        cwt.SecondarySigningKey = null;

        // A policy accepts only the configuration of its issuer, so another issuer's keys never verify the token.
        // The failure is recoverable: a refreshed or last-known-good configuration of the policy issuer can still apply.
        if (boundIssuer is not null && configuration is not null && !string.Equals(configuration.Issuer, boundIssuer, StringComparison.Ordinal))
            throw new SecurityTokenInvalidIssuerException("The configuration issuer is not the policy issuer.") { InvalidIssuer = configuration.Issuer };

        var customSignature = parameters.SignatureValidatorUsingConfiguration is not null || parameters.SignatureValidator is not null;
        var signatureLast = parameters.ValidateSignatureLast && !customSignature;
        if (customSignature)
        {
            var validated = parameters.SignatureValidatorUsingConfiguration is { } validator
                ? validator(cwt.EncodedToken, parameters, configuration)
                : parameters.SignatureValidator!(cwt.EncodedToken, parameters);
            if (validated is not CwtSecurityToken returned || returned.EncodedToken != cwt.EncodedToken)
                throw new SecurityTokenInvalidSignatureException("The signature validator must return the CWT it verified.");
            CheckLimits(returned);
            cwt = returned;
            cwt.SecondarySigningKey = null;
        }
        else if (!signatureLast)
        {
            cwt.SigningKey = ValidateSignature(cwt, parameters, configuration, signatureInput);
            Validators.ValidateIssuerSecurityKey(cwt.SigningKey, cwt, parameters, configuration);
        }

        Validators.ValidateLifetime(cwt.NotBefore, cwt.Expires, cwt, parameters);
        Validators.ValidateAudience(cwt.Audiences, cwt, parameters);
        var issuer = await Validators.ValidateIssuerAsync(cwt.Issuer, cwt, parameters, configuration).ConfigureAwait(false);
        var type = Validators.ValidateTokenType(cwt.Typ, cwt, parameters);
        if (signatureLast)
            cwt.SigningKey = ValidateSignature(cwt, parameters, configuration, signatureInput);
        if (signatureLast || customSignature)
            Validators.ValidateIssuerSecurityKey(cwt.SigningKey, cwt, parameters, configuration);

        SecurityKey? secondaryKey = null;
        if (parameters.SecondarySignatureValidationParameters is { } secondaryParameters)
        {
            var secondary = ValidateSecondarySignature(cwt, secondaryParameters, parameters, configuration);
            if (secondary.Error is not null)
                throw secondary.Error.GetException();
            secondaryKey = secondary.Key;
        }

        // Record replay state only after every required proof succeeds.
        // Key replay on the signed content, not the envelope: tag 61 is optional and ECDSA signatures are malleable.
        // Compute the digest only when a replay validator or cache uses it.
        if (parameters.TokenReplayValidator is not null || (parameters.ValidateTokenReplay && parameters.TokenReplayCache is not null))
            Validators.ValidateTokenReplay(cwt.Expires, ReplayIdentifier(signatureInput), parameters);
        var result = new TokenValidationResult(cwt, this, parameters, issuer)
        {
            IsValid = true,
            TokenType = type,
            SecondarySigningKey = secondaryKey,
        };
        // Custom factories and retrievers must still run inside the validation exception boundary.
        if (callerParameters.GetType() != typeof(TokenValidationParameters)
            || callerParameters.NameClaimTypeRetriever is not null || callerParameters.RoleClaimTypeRetriever is not null)
            result.ClaimsIdentity = CreateClaimsIdentityInternal(cwt, callerParameters, issuer);
        return result;
    }

    private static string ReplayIdentifier(byte[] signatureInput)
    {
#if NET6_0_OR_GREATER
        return Base64UrlEncoder.Encode(SHA256.HashData(signatureInput));
#else
        using var sha = SHA256.Create();
        return Base64UrlEncoder.Encode(sha.ComputeHash(signatureInput));
#endif
    }

    internal override ClaimsIdentity CreateClaimsIdentityInternal(SecurityToken securityToken, TokenValidationParameters tokenValidationParameters, string issuer)
    {
        var identity = tokenValidationParameters.CreateClaimsIdentity(securityToken, issuer)
            ?? throw new SecurityTokenValidationException("CreateClaimsIdentity returned null.");
        identity.AddClaims(((CwtSecurityToken)securityToken).GetClaims(issuer, identity));
        return identity;
    }

    private const string SupportedProfiles =
        "ES256/ES384/ES512 (COSE -7/-35/-36 and ESP -9/-51/-52) with a P-256/P-384/P-521 key, " +
        "RS256/RS384/RS512 (COSE -257/-258/-259) and PS256/PS384/PS512 (COSE -37/-38/-39) with an RSA key of at least 2048 bits, " +
        "ML-DSA-44/65/87 (COSE -48/-49/-50) with a key of the same parameter set";

    private static TokenValidationResult InvalidResult(Exception exception) =>
        new() { IsValid = false, Exception = LogHelper.LogExceptionMessage(exception) };

    private static Task<TokenValidationResult> FailureAsync(Exception exception) => Task.FromResult(InvalidResult(exception));

    // Mirrors JsonWebTokenHandler.ValidateSignature(JsonWebToken, TokenValidationParameters, BaseConfiguration).
    private SecurityKey ValidateSignature(
        CwtSecurityToken cwt,
        TokenValidationParameters parameters,
        BaseConfiguration? configuration,
        byte[] signatureInput)
    {
        var keyId = cwt.KeyId;
        var kidMatched = false;
        IEnumerable<SecurityKey>? keys;
        if (parameters.IssuerSigningKeyResolverUsingConfiguration is not null)
        {
            keys = parameters.IssuerSigningKeyResolverUsingConfiguration(cwt.EncodedToken, cwt, keyId, parameters, configuration);
        }
        else if (parameters.IssuerSigningKeyResolver is not null)
        {
            keys = parameters.IssuerSigningKeyResolver(cwt.EncodedToken, cwt, keyId, parameters);
        }
        else if (keyId.Length == 0)
        {
            keys = null;
        }
        else
        {
            var key = ResolveSigningKeys(keyId, TokenUtilities.GetAllSigningKeys(configuration, parameters), out var matches);
            if (key is not null && matches is null)
            {
                byte[]? exactSignature = null;
                var error = VerifyWithKey(cwt, key, parameters, signatureInput, ref exactSignature, out var cause);
                if (error is null)
                    return key;
                throw new SecurityTokenInvalidSignatureException(
                    $"CWT signature validation failed for the key that matches kid '{keyId}'. Key '{key.KeyId}' ({key.GetType().Name}): {error}: {cause?.Message}.", cause);
            }
            keys = matches;
        }

        if (parameters.TryAllIssuerSigningKeys && (keys is null || !keys.Any()))
            keys = TokenUtilities.GetAllSigningKeys(configuration, parameters);

        StringBuilder? failures = null;
        List<Exception>? causes = null;
        byte[]? signature = null;
        if (keys is not null)
        {
            foreach (var key in keys)
            {
                if (key is null)
                    continue;

                var failureType = VerifyWithKey(cwt, key, parameters, signatureInput, ref signature, out var failure);
                if (failureType is null)
                    return key;

                var cause = new SecurityTokenInvalidSignatureException(failureType, failure!);
                cause.Data["KeyId"] = key.KeyId;
                cause.Data["FailureType"] = failureType;
                (causes ??= []).Add(cause);
                (failures ??= new StringBuilder())
                    .Append(" Key '").Append(key.KeyId).Append("' (").Append(key.GetType().Name).Append("): ")
                    .Append(failureType).Append(": ").Append(failure?.Message).Append('.');
                if (!kidMatched && KeyIdMatches(keyId, key))
                    kidMatched = true;
            }
        }

        if (causes is null)
        {
            RecordSignatureValidationTelemetry(TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, cwt, null);
            throw new SecurityTokenSignatureKeyNotFoundException(
                keyId.Length == 0 ? "No kid was supplied and no signing key was resolved."
                    : $"No signing key in the configuration or the TokenValidationParameters matches kid '{keyId}'.");
        }

        var inner = causes.Count == 1 ? causes[0].InnerException : new AggregateException(causes);
        if (kidMatched)
            throw new SecurityTokenInvalidSignatureException(
                $"CWT signature validation failed for the key that matches kid '{keyId}'.{failures}", inner);

        // As in JsonWebTokenHandler: report a payload failure in place of a key failure when the kid is not known.
        if (!parameters.ValidateSignatureLast)
            InternalValidators.ValidateAfterSignatureFailed(cwt, cwt.NotBefore, cwt.Expires, cwt.Audiences, parameters, configuration);
        throw new SecurityTokenSignatureKeyNotFoundException(
            $"No candidate key verified the signature (kid '{keyId}').{failures}", inner);
    }

    // Mirrors JsonWebTokenHandler.ValidateSignature(JsonWebToken, SecurityKey, TokenValidationParameters, ITelemetryClient).
    // Returns null on success, or the telemetry error type of the failure.
    private string? VerifyWithKey(
        CwtSecurityToken cwt,
        SecurityKey key,
        TokenValidationParameters parameters,
        byte[] signatureInput,
        ref byte[]? signature,
        out Exception? failure)
    {
        failure = null;
        var algorithm = cwt.Algorithm;
        var factory = parameters.CryptoProviderFactory ?? key.CryptoProviderFactory;
        try
        {
            // Stage 1: the provider and the COSE key constraints must support the algorithm and the key.
            if (!factory.IsSupportedAlgorithm(algorithm, key) || !IsCompatibleKey(algorithm, key, cwt.Signature.Length))
            {
                failure = new SecurityTokenInvalidAlgorithmException(
                    $"COSE algorithm {cwt.CoseAlgorithm} ({algorithm}) cannot be verified with {key.GetType().Name} ({key.KeySize} bits). " +
                    $"Supported profiles: {SupportedProfiles}.")
                { InvalidAlgorithm = algorithm };
                return Record(TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported);
            }

            // Stage 2: the caller's algorithm policy.
            Validators.ValidateAlgorithm(algorithm, key, cwt, parameters);
        }
#pragma warning disable CA1031 // As in JsonWebTokenHandler: a failure for one key does not stop the next key.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            failure = ex;
            return Record(TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported);
        }

        // Stage 3: the verification provider.
        SignatureProvider provider;
        try
        {
            provider = factory.CreateForVerifying(key, algorithm)
                ?? throw new InvalidOperationException($"CryptoProviderFactory returned no signature provider for key '{key.KeyId}' and algorithm '{algorithm}'.");
        }
#pragma warning disable CA1031
        catch (Exception ex)
#pragma warning restore CA1031
        {
            failure = ex;
            return Record(TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed);
        }

        // Stage 4: verify the original COSE Sig_structure, and release the provider on success or failure.
        bool isValid;
        try
        {
            // The required provider overload takes exact arrays. Copy only when a provider can verify.
            isValid = provider.Verify(signatureInput, signature ??= cwt.Signature.ToArray());
        }
#pragma warning disable CA1031
        catch (Exception ex)
#pragma warning restore CA1031
        {
            failure = ex;
            return Record(TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed);
        }
        finally
        {
            factory.ReleaseSignatureProvider(provider);
        }

        if (!isValid)
        {
            failure = new SecurityTokenInvalidSignatureException("The signature does not verify with this key.");
            return Record(TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed);
        }

        RecordSignatureValidationTelemetry(TelemetryConstants.SignatureValidationErrors.None, cwt, key);
        return null;

        string Record(string errorType)
        {
            RecordSignatureValidationTelemetry(errorType, cwt, key);
            return errorType;
        }
    }

    private void RecordSignatureValidationTelemetry(string errorType, CwtSecurityToken cwt, SecurityKey? key)
    {
        if (CryptoTelemetry.RecordSignatureValidationTelemetry)
            TelemetryClient.IncrementSignatureValidationCounter(errorType, cwt.Issuer, cwt.Algorithm, key!);
    }

    // The kid comparison of JwtTokenUtilities.ResolveTokenSigningKey: case-insensitive for certificate keys, ordinal for other keys.
    private static bool KeyIdMatches(string keyId, SecurityKey key) =>
        !string.IsNullOrEmpty(key.KeyId)
        && string.Equals(key.KeyId, keyId, key is X509SecurityKey ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal);

    // Keys with the same JWK thumbprint are one key in different representations, for example the
    // X509SecurityKey and RsaSecurityKey that JsonWebKeySet creates from one JWK with x5c.
    // The certificate representation is preferred because it keeps the data for certificate and key-issuer checks.
    private static SecurityKey? ResolveSigningKeys(string keyId, IEnumerable<SecurityKey> keys, out List<SecurityKey>? matches)
    {
        matches = null;
        SecurityKey? selected = null;
        foreach (var key in keys)
        {
            if (key is null || !KeyIdMatches(keyId, key))
                continue;

            if (selected is null)
            {
                selected = key;
                continue;
            }

            if (matches is null)
            {
                if (!SameKey(selected, key))
                    matches = [selected, key];
                else if (key is X509SecurityKey && selected is not X509SecurityKey)
                    selected = key;
                continue;
            }

            var index = matches.FindIndex(candidate => SameKey(candidate, key));
            if (index < 0)
                matches.Add(key);
            else if (key is X509SecurityKey && matches[index] is not X509SecurityKey)
                matches[index] = key;
        }

        return selected;
    }

    private static bool SameKey(SecurityKey first, SecurityKey second)
    {
        if (ReferenceEquals(first, second) || SameRsaKey(first, second) || SameRsaKey(second, first))
            return true;
        return TryComputeThumbprint(first) is { Length: > 0 } a
            && TryComputeThumbprint(second) is { Length: > 0 } b && a.AsSpan().SequenceEqual(b);
    }

    private static bool SameRsaKey(SecurityKey certificate, SecurityKey candidate)
    {
        if (certificate.GetType() != typeof(X509SecurityKey) || candidate.GetType() != typeof(RsaSecurityKey)
            || candidate is not RsaSecurityKey { Rsa: null, Parameters: var parameters })
            return false;

        try
        {
            if (((X509SecurityKey)certificate).PublicKey is not RSA rsa)
                return false;
            var publicKey = rsa.ExportParameters(false);
            return publicKey.Modulus.AsSpan().SequenceEqual(parameters.Modulus)
                && publicKey.Exponent.AsSpan().SequenceEqual(parameters.Exponent);
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException or InvalidOperationException)
        {
            // Fall back to the normal thumbprint checks for non-exportable keys.
            return false;
        }
    }

    private static byte[]? TryComputeThumbprint(SecurityKey key)
    {
        try
        {
            return key.CanComputeJwkThumbprint() ? key.ComputeJwkThumbprint() : null;
        }
        catch (Exception ex) when (ex is CryptographicException or NotSupportedException or PlatformNotSupportedException
            or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    // COSE binds each algorithm to one key type and parameter set (RFC 9053, RFC 9864, RFC 8230, RFC 8812, RFC 9964).
    private static bool IsCompatibleKey(string algorithm, SecurityKey key, int signatureLength)
    {
        // Only the configured provider knows the constraints of opaque custom key types.
        if (key is not (ECDsaSecurityKey or RsaSecurityKey or X509SecurityKey or JsonWebKey or MlDsaSecurityKey or SymmetricSecurityKey))
            return true;

        return algorithm switch
        {
            SecurityAlgorithms.EcdsaSha256 => HasCurve(key, JsonWebKeyECTypes.P256),
            SecurityAlgorithms.EcdsaSha384 => HasCurve(key, JsonWebKeyECTypes.P384),
            SecurityAlgorithms.EcdsaSha512 => HasCurve(key, JsonWebKeyECTypes.P521),
            SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.RsaSha512
                or SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.RsaSsaPssSha512
                => GetRsaKeySize(key) is int bits && bits >= CoseSign1Reader.MinimumRsaKeySizeInBits && (bits + 7) / 8 == signatureLength,
            SecurityAlgorithms.MlDsa44 => HasMlDsaAlgorithm(key, algorithm, MLDsaAlgorithm.MLDsa44),
            SecurityAlgorithms.MlDsa65 => HasMlDsaAlgorithm(key, algorithm, MLDsaAlgorithm.MLDsa65),
            SecurityAlgorithms.MlDsa87 => HasMlDsaAlgorithm(key, algorithm, MLDsaAlgorithm.MLDsa87),
            _ => false,
        };
    }

    private static bool HasCurve(SecurityKey key, string jwkCurve) => key switch
    {
        ECDsaSecurityKey ecdsa => GetCurve(ecdsa.ECDsa) == jwkCurve,
        X509SecurityKey { PublicKey: ECDsa ecdsa } => GetCurve(ecdsa) == jwkCurve,
        JsonWebKey jwk => jwk.Kty == JsonWebAlgorithmsKeyTypes.EllipticCurve && jwk.Crv == jwkCurve,
        _ => false,
    };

    private static int? GetRsaKeySize(SecurityKey key) => key switch
    {
        RsaSecurityKey rsa => rsa.KeySize,
        X509SecurityKey { PublicKey: RSA rsa } => rsa.KeySize,
        JsonWebKey jwk when jwk.Kty == JsonWebAlgorithmsKeyTypes.RSA => jwk.KeySize,
        _ => null,
    };

    private static bool HasMlDsaAlgorithm(SecurityKey key, string algorithm, MLDsaAlgorithm parameterSet) => key switch
    {
        MlDsaSecurityKey mlDsa => mlDsa.MLDsa.Algorithm == parameterSet,
        X509SecurityKey x509 => x509.MlDsaPublicKey?.Algorithm == parameterSet,
        JsonWebKey jwk => jwk.Kty == JsonWebAlgorithmsKeyTypes.Akp && jwk.Alg == algorithm,
        _ => false,
    };

    // ExportParameters costs about as much as an ECDSA verification, so remember the curve of each key.
    // The weak table releases entries with the key.
    // Key-lifetime contract (see class remarks): key material must not change in place after first use,
    // as the factory's signature-provider cache (keyed on SecurityKey.InternalId) also assumes.
    private static readonly ConditionalWeakTable<ECDsa, string> s_curves = new();

    private static string GetCurve(ECDsa ecdsa) => s_curves.GetValue(ecdsa, static key =>
    {
#if NET462
        if (key is ECDsaCng cng)
        {
            var algorithm = cng.Key.Algorithm;
            if (algorithm == CngAlgorithm.ECDsaP256) return JsonWebKeyECTypes.P256;
            if (algorithm == CngAlgorithm.ECDsaP384) return JsonWebKeyECTypes.P384;
            if (algorithm == CngAlgorithm.ECDsaP521) return JsonWebKeyECTypes.P521;
        }
        return string.Empty;
#else
        var curve = key.ExportParameters(false).Curve;
        try
        {
            return ECDsaAdapter.GetCrvParameterValue(curve);
        }
        catch (ArgumentException)
        {
            // The adapter throws for unrecognized curves. Report a key/algorithm mismatch.
            return string.Empty;
        }
#endif
    });

    internal ITelemetryClient TelemetryClient = new TelemetryClient();

    private static readonly Func<string, Exception?, ValidationError> s_secondaryProviderError =
        (reason, exception) => SecondarySignatureError(reason, exception, configurationIndependent: false);

    // Mirrors JsonWebTokenHandler and shares its key checks: SignatureValidator when set, otherwise configuration keys.
    private SecondarySignatureResult ValidateSecondarySignature(
        CwtSecurityToken token,
        SecondarySignatureValidationParameters secondaryParameters,
        TokenValidationParameters parameters,
        BaseConfiguration? configuration)
    {
        var proof = token.GetSecondarySignatureProof();
        if (!proof.IsPresent)
            return secondaryParameters.RequireSignature
                ? SecondarySignatureResult.Failure(SecondarySignatureError("Required claims are missing.", null))
                : default;

        SecondarySignatureResult result;
        if (proof.Error is not null)
        {
            result = SecondarySignatureResult.Failure(SecondarySignatureError(proof.Error, null));
        }
        else if (proof.Algorithm == SecurityAlgorithms.None
            || (secondaryParameters.ValidAlgorithms.Count > 0 && !secondaryParameters.ValidAlgorithms.Contains(proof.Algorithm)))
        {
            CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, proof.Algorithm, null);
            result = SecondarySignatureResult.Failure(
                SecondarySignatureError("Secondary claims are incomplete or the algorithm is not allowed.", null));
        }
        else
        {
            var request = new SecondarySignatureRequest(
                token, token.Issuer, proof.Algorithm, proof.KeyId, secondaryParameters, parameters.CryptoProviderFactory,
                parameters.TimeProvider, parameters.ClockSkew, configuration, callContext: null, TelemetryClient, s_secondaryProviderError);
            if (secondaryParameters.SignatureValidator is not null)
            {
                result = SecondarySignatureVerifier.ValidateOverrideKey(in request);
            }
            else
            {
                var signingInput = proof.SigningInput.ToArray();
                var signature = proof.Signature.ToArray();
                result = SecondarySignatureVerifier.VerifyWithConfigurationKeys(
                    in request, signingInput, signingInput.Length, signature, signature.Length);
            }
        }

        // As in JsonWebTokenHandler: LKG recovery looks for this key ID in earlier configurations,
        // unless the SignatureValidator resolves the key outside SigningKeys.
        if (result.Error is not null && !string.IsNullOrEmpty(proof.KeyId))
        {
            result.Error.ConfigurationRecoveryKeyId = proof.KeyId;
            result.Error.ConfigurationRecoveryUsesSignatureValidator = secondaryParameters.SignatureValidator is not null;
        }

        return result;
    }

    private static ValidationError SecondarySignatureError(string reason, Exception? exception, bool configurationIndependent = true) =>
        new SignatureValidationError(
            new MessageDetail("CWT secondary signature validation failed: {0}", reason),
            SignatureValidationFailure.ValidationFailed,
            ValidationError.GetCurrentStackFrame(),
            exception)
        {
            IsConfigurationIndependent = configurationIndependent,
        };

    private static void RequireSupportedParameters(TokenValidationParameters parameters)
    {
        // Reject each policy that this handler cannot apply, rather than skip it.
        if (parameters.ValidateActor)
            throw Unsupported(nameof(parameters.ValidateActor), "CWT actor tokens are not supported");

        // The built-in replay path caches entries until exp, but lifetime validation accepts tokens until exp + ClockSkew.
        if (parameters.TokenReplayValidator is null && parameters.ValidateTokenReplay && parameters.TokenReplayCache is not null
            && parameters.ClockSkew != TimeSpan.Zero)
            throw new SecurityTokenValidationException("The experimental CWT validator requires ClockSkew to be zero when it uses TokenReplayCache.");
    }

    private static SecurityTokenValidationException Unsupported(string setting, string reason) =>
        new($"TokenValidationParameters.{setting} is not supported by the experimental CWT handler: {reason}.");
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens;

/// <summary>Reads and validates the experimental ES256, PS256 and ML-DSA-65 COSE_Sign1 CWT profiles.</summary>
/// <remarks>
/// Requires canonical base64url transport, configured public keys and fixed
/// issuer/audience trust. Metadata refresh, JOSE hooks, encryption and token creation
/// are not supported. This is not a complete RFC 8392 implementation.
/// Signing keys must be immutable after first use: rotate by supplying a new key object, not by
/// replacing the key material of an existing <see cref="System.Security.Cryptography.ECDsa"/>,
/// RSA or ML-DSA object (for example with <c>ImportParameters</c> or <c>GenerateKey</c>).
/// The handler remembers which <see cref="System.Security.Cryptography.ECDsa"/> objects it has
/// confirmed as P-256 and does not check their curve again.
/// </remarks>
public sealed class CwtTokenHandler : TokenHandler
{
    /// <summary>Initializes a handler with the experimental encoded-token size limit.</summary>
    public CwtTokenHandler()
    {
        MaximumTokenSizeInBytes = CwtSecurityToken.MaximumEncodedLength;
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
            return CwtSecurityToken.Read(token);
        }
        catch (Exception ex) when (ex is FormatException or CborContentException or InvalidOperationException
            or ArgumentException or CryptographicException or OverflowException)
        {
            throw LogHelper.LogExceptionMessage(new SecurityTokenMalformedException("CWT does not match the experimental profile.", ex));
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
            return ValidateTokenAsync(ReadCwtToken(token), validationParameters);
        }
#pragma warning disable CA1031 // Match JsonWebTokenHandler: read failures become invalid results.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return FailureAsync(ex);
        }
    }

    /// <inheritdoc/>
    public override Task<TokenValidationResult> ValidateTokenAsync(SecurityToken token, TokenValidationParameters validationParameters)
    {
        if (token is null)
            return FailureAsync(LogHelper.LogArgumentNullException(nameof(token)));
        if (validationParameters is null)
            return FailureAsync(LogHelper.LogArgumentNullException(nameof(validationParameters)));
        if (token is not CwtSecurityToken cwt)
            return FailureAsync(new ArgumentException("Expected a CwtSecurityToken.", nameof(token)));

        // The token property reports the most recent validation, also when the caller reuses a parsed token.
        cwt.SecondarySigningKey = null;
        try
        {
            if (cwt.EncodedToken.Length > MaximumTokenSizeInBytes)
                throw new SecurityTokenMalformedException("CWT exceeds the handler size limit.");

            var parameters = validationParameters.Clone();
            RequireSupportedParameters(parameters);
            // RFC 8392 uses RFC 7519 StringOrURI comparison: case-sensitive and without transformation.
            parameters.IgnoreTrailingSlashWhenValidatingAudience = false;
            if (cwt.TryGetPayloadValue<object>("cnf", out _))
                throw new SecurityTokenValidationException("Confirmation claims require proof-of-possession validation, which this handler does not support.");
            var key = ResolveKey(cwt, parameters);
            Validators.ValidateAlgorithm(cwt.Algorithm, key, cwt, parameters);
            var signatureInput = VerifySignature(cwt, key, parameters);
            // Expose the verified key to later callbacks, as JsonWebTokenHandler does.
            cwt.SigningKey = key;

            Validators.ValidateIssuerSecurityKey(key, cwt, parameters);
            var issuer = Validators.ValidateIssuer(cwt.Issuer, cwt, parameters);
            Validators.ValidateAudience(cwt.Audiences, cwt, parameters);
            Validators.ValidateLifetime(cwt.NotBefore, cwt.Expires, cwt, parameters);
            SecurityKey? secondaryKey = null;
            if (parameters.SecondarySignatureValidationParameters is { } secondaryParameters)
            {
                // As in JsonWebTokenHandler: verify the secondary proof before a replay entry is recorded.
                var secondary = ValidateSecondarySignature(cwt, secondaryParameters, parameters, validationParameters.TimeProvider);
                if (secondary.Error is not null)
                    throw secondary.Error.GetException();
                secondaryKey = secondary.Key;
            }

            // Key replay on the signed content, not the envelope: tag 61 is optional and ECDSA signatures are malleable.
            Validators.ValidateTokenReplay(cwt.Expires, Base64UrlEncoder.Encode(SHA256.HashData(signatureInput)), parameters);
            // Use the caller's instance: Clone() returns the base type and would drop a CreateClaimsIdentity override.
            var identity = validationParameters.CreateClaimsIdentity(cwt, issuer)
                ?? throw new SecurityTokenValidationException("CreateClaimsIdentity returned null.");
            identity.AddClaims(cwt.GetClaims(issuer));
            return Task.FromResult(new TokenValidationResult
            {
                IsValid = true,
                SecurityToken = cwt,
                ClaimsIdentity = identity,
                Issuer = issuer,
                SecondarySigningKey = secondaryKey,
            });
        }
#pragma warning disable CA1031 // Match JsonWebTokenHandler: callback failures become invalid results.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return FailureAsync(ex);
        }
    }

    private const string SupportedProfiles =
        "ES256 with ECDsaSecurityKey (P-256), PS256 with RsaSecurityKey (2048 or 3072 bits), ML-DSA-65 with MlDsaSecurityKey";

    private static Task<TokenValidationResult> FailureAsync(Exception exception) =>
        Task.FromResult(new TokenValidationResult { IsValid = false, Exception = LogHelper.LogExceptionMessage(exception) });

    private static byte[] VerifySignature(CwtSecurityToken token, SecurityKey key, TokenValidationParameters parameters)
    {
        var compatible = token.Algorithm switch
        {
            SecurityAlgorithms.EcdsaSha256 => key is ECDsaSecurityKey ec && ec.KeySize == 256 && IsP256(ec.ECDsa),
            SecurityAlgorithms.RsaSsaPssSha256 => key is RsaSecurityKey rsa && rsa.KeySize is 2048 or 3072,
            SecurityAlgorithms.MlDsa65 => key is MlDsaSecurityKey mlDsa && mlDsa.MLDsa.Algorithm == MLDsaAlgorithm.MLDsa65,
            _ => false,
        };
        if (!compatible)
            throw new SecurityTokenInvalidSignatureException(
                $"CWT algorithm '{token.Algorithm}' cannot be verified with the configured {key.GetType().Name} ({key.KeySize} bits). " +
                $"Supported profiles: {SupportedProfiles}.");

        // Preserve the original protected headers and payload, not a reconstruction of claims.
        var signatureInput = CwtSecurityToken.CreateSignatureInput(token.Message.RawProtectedHeaders.Span, token.Message.Content!.Value.Span);
        var factory = parameters.CryptoProviderFactory ?? key.CryptoProviderFactory;
        // As in JsonWebTokenHandler: the factory's CacheSignatureProviders setting decides caching.
        var provider = factory.CreateForVerifying(key, token.Algorithm);
        try
        {
            if (!provider.Verify(signatureInput, token.Message.Signature.ToArray()))
                throw new SecurityTokenInvalidSignatureException("Invalid CWT signature.");
            return signatureInput;
        }
        finally
        {
            factory.ReleaseSignatureProvider(provider);
        }
    }

    // ExportParameters costs about as much as an ECDSA verification, so remember each confirmed P-256 key.
    // Only matches are cached; the weak table releases entries with the key.
    // Key-lifetime contract (see class remarks): key material must not change in place after first use,
    // as the factory's signature-provider cache (keyed on SecurityKey.InternalId) also assumes.
    private static readonly ConditionalWeakTable<ECDsa, object> s_p256Keys = new();
    private static readonly object s_p256Marker = new();

    private static bool IsP256(ECDsa ecdsa)
    {
        if (s_p256Keys.TryGetValue(ecdsa, out _))
            return true;
        if (ecdsa.ExportParameters(false).Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            return false;
        s_p256Keys.AddOrUpdate(ecdsa, s_p256Marker);
        return true;
    }

    internal ITelemetryClient TelemetryClient = new TelemetryClient();

    private static readonly Func<string, Exception?, ValidationError> s_secondaryError = SecondarySignatureError;

    // Mirrors JsonWebTokenHandler and shares its key checks. CWT accepts keys only from SignatureValidator:
    // no issuer publishes CWT secondary keys in metadata.
    private SecondarySignatureResult ValidateSecondarySignature(
        CwtSecurityToken token,
        SecondarySignatureValidationParameters secondaryParameters,
        TokenValidationParameters parameters,
        TimeProvider timeProvider)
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
        else if (secondaryParameters.SignatureValidator is null)
        {
            result = SecondarySignatureResult.Failure(
                SecondarySignatureError("CWT secondary signatures require SecondarySignatureValidationParameters.SignatureValidator.", null));
        }
        else
        {
            var request = new SecondarySignatureRequest(
                token, token.Issuer, proof.Algorithm, proof.KeyId, secondaryParameters, parameters.CryptoProviderFactory,
                timeProvider, parameters.ClockSkew, configuration: null, callContext: null, TelemetryClient, s_secondaryError);
            result = SecondarySignatureVerifier.ValidateOverrideKey(in request);
        }

        return result;
    }

    private static ValidationError SecondarySignatureError(string reason, Exception? exception) =>
        new SignatureValidationError(
            new MessageDetail("CWT secondary signature validation failed: {0}", reason),
            SignatureValidationFailure.ValidationFailed,
            ValidationError.GetCurrentStackFrame(),
            exception);

    private static SecurityKey ResolveKey(CwtSecurityToken token, TokenValidationParameters parameters)
    {
        SecurityKey? selected = null;
        var keyId = token.KeyId;
        if (parameters.IssuerSigningKey is { } key)
            ConsiderKey(key);
        if (parameters.IssuerSigningKeys is not null)
            foreach (var candidate in parameters.IssuerSigningKeys)
                ConsiderKey(candidate);

        return selected ?? throw new SecurityTokenSignatureKeyNotFoundException("No configured CWT key matches the protected kid.");

        void ConsiderKey(SecurityKey candidate)
        {
            if (!string.Equals(candidate.KeyId, keyId, StringComparison.Ordinal))
                return;
            if (selected is not null && !ReferenceEquals(selected, candidate))
                throw new SecurityTokenValidationException("Multiple configured CWT keys have the same kid.");
            selected = candidate;
        }
    }

    private static void RequireSupportedParameters(TokenValidationParameters parameters)
    {
        if (parameters.ConfigurationManager is not null || parameters.IssuerValidator is not null || parameters.IssuerValidatorAsync is not null
            || parameters.IssuerValidatorUsingConfiguration is not null || parameters.AudienceValidator is not null
            || parameters.SignatureValidator is not null || parameters.SignatureValidatorUsingConfiguration is not null
            || parameters.IssuerSigningKeyResolver is not null || parameters.IssuerSigningKeyResolverUsingConfiguration is not null
            || parameters.TokenReader is not null || parameters.TypeValidator is not null || parameters.ValidTypes is not null
            || parameters.TransformBeforeSignatureValidation is not null || parameters.IgnoreCaseWhenValidatingAudience
            || parameters.ValidateActor || parameters.ValidateSignatureLast)
            throw new SecurityTokenValidationException("The experimental CWT validator requires fixed issuer/key trust without metadata or JWT-specific hooks.");

        if (!parameters.ValidateIssuer || !parameters.ValidateAudience || !parameters.ValidateLifetime
            || !parameters.RequireAudience || !parameters.RequireExpirationTime || !parameters.RequireSignedTokens
            || !parameters.ValidateIssuerSigningKey)
            throw new SecurityTokenValidationException("The experimental CWT profile requires signature, issuer, audience, lifetime and signing-key validation.");

        // The built-in replay path caches entries until exp, but lifetime validation accepts tokens until exp + ClockSkew.
        if (parameters.TokenReplayValidator is null && parameters.ValidateTokenReplay && parameters.TokenReplayCache is not null
            && parameters.ClockSkew != TimeSpan.Zero)
            throw new SecurityTokenValidationException("The experimental CWT validator requires ClockSkew to be zero when it uses TokenReplayCache.");
    }
}

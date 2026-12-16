// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#nullable enable
using System;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Telemetry;

namespace Microsoft.IdentityModel.Tokens.Experimental
{
    /// <summary>
    /// The outcome of validating a secondary signature: an error, the validated key, or neither when no proof was present.
    /// </summary>
    internal readonly struct SecondarySignatureResult
    {
        private SecondarySignatureResult(ValidationError? error, SecurityKey? key)
        {
            Error = error;
            Key = key;
        }

        internal ValidationError? Error { get; }

        internal SecurityKey? Key { get; }

        internal static SecondarySignatureResult Failure(ValidationError error) => new(error, null);

        internal static SecondarySignatureResult Success(SecurityKey key) => new(null, key);
    }

    /// <summary>
    /// Format-independent inputs for resolving and verifying a secondary signing key.
    /// </summary>
    internal readonly struct SecondarySignatureRequest
    {
        internal SecondarySignatureRequest(
            SecurityToken token,
            string? issuer,
            string algorithm,
            string keyId,
            SecondarySignatureValidationParameters parameters,
            CryptoProviderFactory? cryptoProviderFactory,
            TimeProvider timeProvider,
            TimeSpan clockSkew,
            BaseConfiguration? configuration,
            CallContext? callContext,
            ITelemetryClient telemetryClient,
            Func<string, Exception?, ValidationError> createError)
        {
            Token = token;
            Issuer = issuer;
            Algorithm = algorithm;
            KeyId = keyId;
            Parameters = parameters;
            CryptoProviderFactory = cryptoProviderFactory;
            TimeProvider = timeProvider;
            ClockSkew = clockSkew;
            Configuration = configuration;
            CallContext = callContext;
            TelemetryClient = telemetryClient;
            CreateError = createError;
        }

        internal SecurityToken Token { get; }
        internal string? Issuer { get; }
        internal string Algorithm { get; }
        internal string KeyId { get; }
        internal SecondarySignatureValidationParameters Parameters { get; }
        internal CryptoProviderFactory? CryptoProviderFactory { get; }
        internal TimeProvider TimeProvider { get; }
        internal TimeSpan ClockSkew { get; }
        internal BaseConfiguration? Configuration { get; }
        internal CallContext? CallContext { get; }
        internal ITelemetryClient TelemetryClient { get; }

        /// <summary>
        /// Creates the token format's error for provider and key-resolution failures.
        /// </summary>
        internal Func<string, Exception?, ValidationError> CreateError { get; }
    }

    /// <summary>
    /// Key resolution, policy checks, and verification shared by the JWT and SAML secondary-signature profiles.
    /// Each profile parses its own proof and builds its own signing input.
    /// </summary>
    internal static class SecondarySignatureVerifier
    {
        /// <summary>
        /// Validates the key returned by <see cref="SecondarySignatureValidationParameters.SignatureValidator"/>.
        /// The delegate is responsible for verifying the signature.
        /// </summary>
        internal static SecondarySignatureResult ValidateOverrideKey(in SecondarySignatureRequest request)
        {
            SecurityKey? key;
            try
            {
                key = request.Parameters.SignatureValidator!(request.Token, request.Parameters, request.Configuration, request.CallContext);
            }
#pragma warning disable CA1031 // Convert exceptions from application callbacks to explicit validation failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                ValidationFailureType failureType = exception switch
                {
                    SecurityTokenSignatureKeyNotFoundException => SignatureValidationFailure.SigningKeyNotFound,
                    SecurityTokenInvalidSignatureException => SignatureValidationFailure.ValidationFailed,
                    _ => SignatureValidationFailure.ValidatorThrew
                };

                Record(in request,
                    failureType == SignatureValidationFailure.SigningKeyNotFound
                        ? TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound
                        : TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed,
                    null);
                // Classic validation classifies by exception type, so an unexpected failure must opt out of recovery explicitly.
                return SecondarySignatureResult.Failure(new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX10283), failureType, ValidationError.GetCurrentStackFrame(), exception)
                {
                    IsConfigurationIndependent = failureType == SignatureValidationFailure.ValidatorThrew
                });
            }

            if (key is null)
            {
                Record(in request, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, null);
                return SecondarySignatureResult.Failure(new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX10284), SignatureValidationFailure.ValidationFailed,
                    ValidationError.GetCurrentStackFrame(), null));
            }

            if (!string.Equals(key.KeyId, request.KeyId, StringComparison.Ordinal))
            {
                Record(in request, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, null);
                return SecondarySignatureResult.Failure(new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX10286), SignatureValidationFailure.SigningKeyNotFound,
                    ValidationError.GetCurrentStackFrame(), null));
            }

            CryptoProviderFactory factory = request.CryptoProviderFactory ?? key.CryptoProviderFactory;
            // Delegates may derive keys from the configuration, so refresh stays available for unsupported keys.
            ValidationError? error = ValidateKeyAlgorithm(in request, factory, key, out _);
            if (error is not null)
                return SecondarySignatureResult.Failure(error);

            return ValidateVerifiedKey(in request, key);
        }

        /// <summary>
        /// Verifies the signature with each configuration key whose key ID matches.
        /// </summary>
        internal static SecondarySignatureResult VerifyWithConfigurationKeys(
            in SecondarySignatureRequest request, byte[] signingInput, int signingInputLength, byte[] signature, int signatureLength)
        {
            BaseConfiguration? configuration = request.Configuration;
            if (configuration is null || configuration.SigningKeys.Count == 0)
            {
                CryptoTelemetry.RecordSecondarySignatureValidation(request.TelemetryClient,
                    TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, request.Issuer, null, null);
                return SecondarySignatureResult.Failure(
                    request.CreateError("The trusted configuration must contain secondary signing keys.", null));
            }

            ValidationError? policyError = null;
            Exception? cryptoException = null;
            bool matchingKeyFound = false;
            foreach (SecurityKey key in configuration.SigningKeys)
            {
                if (key is null || !string.Equals(key.KeyId, request.KeyId, StringComparison.Ordinal))
                    continue;

                matchingKeyFound = true;
                CryptoProviderFactory factory = request.CryptoProviderFactory ?? key.CryptoProviderFactory;
                ValidationError? algorithmError = ValidateKeyAlgorithm(in request, factory, key, out bool supportFailed);
                if (algorithmError is not null)
                {
                    if (algorithmError.InnerException is not null)
                        return SecondarySignatureResult.Failure(algorithmError);

                    if (!supportFailed)
                        policyError = algorithmError;

                    continue;
                }

                bool verified = Verify(in request, factory, key, signingInput, signingInputLength, signature, signatureLength,
                    out Exception? providerException, out bool abortValidation);
                if (providerException is not null)
                {
                    if (abortValidation)
                        return SecondarySignatureResult.Failure(
                            request.CreateError("The secondary signature provider failed.", providerException));

                    cryptoException = providerException;
                    continue;
                }

                if (!verified)
                    continue;

                SecondarySignatureResult result = ValidateVerifiedKey(in request, key);
                if (result.Error is null || result.Error.InnerException is not null)
                    return result;

                policyError = result.Error;
            }

            if (!matchingKeyFound)
                Record(in request, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, null);

            return SecondarySignatureResult.Failure(policyError
                ?? request.CreateError("No matching trusted key verified the secondary signature.", cryptoException));
        }

        private static ValidationError? ValidateKeyAlgorithm(
            in SecondarySignatureRequest request, CryptoProviderFactory factory, SecurityKey key, out bool supportFailed)
        {
            supportFailed = true;
            bool supported;
            try
            {
                supported = factory.IsSupportedAlgorithm(request.Algorithm, key);
            }
#pragma warning disable CA1031 // Convert exceptions from external crypto providers to explicit validation failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                Record(in request, TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, key);
                return request.CreateError("The secondary signature provider could not check algorithm support.", exception);
            }

            if (!supported)
            {
                Record(in request, TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, key);
                return new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX10285, LogHelper.MarkAsNonPII(request.Algorithm)),
                    SignatureValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(), null);
            }

            supportFailed = false;
            ValidationError? policyError = Validators.ValidateSecondaryAlgorithm(request.Algorithm, key, request.Token, request.Parameters);
            if (policyError is not null)
                Record(in request, TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, key);

            return policyError;
        }

        private static bool Verify(
            in SecondarySignatureRequest request, CryptoProviderFactory factory, SecurityKey key,
            byte[] signingInput, int signingInputLength, byte[] signature, int signatureLength,
            out Exception? providerException, out bool abortValidation)
        {
            providerException = null;
            abortValidation = false;
            SignatureProvider? provider = null;
            bool verified = false;
            string providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed;
            try
            {
                provider = factory.CreateForVerifying(key, request.Algorithm);
                if (provider is null)
                {
                    Record(in request, TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed, key);
                    return false;
                }

                providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed;

                // Custom providers need implement only Verify(byte[], byte[]); the offset overload is optional.
                // Pooled buffers are longer than their contents, so copy them unless the built-in provider is exact.
                if (signingInputLength == signingInput.Length && signatureLength == signature.Length)
                {
                    verified = provider.Verify(signingInput, signature);
                }
                else if (provider.GetType() == typeof(AsymmetricSignatureProvider) || provider.GetType() == typeof(SymmetricSignatureProvider))
                {
                    verified = provider.Verify(signingInput, 0, signingInputLength, signature, 0, signatureLength);
                }
                else
                {
                    verified = provider.Verify(
                        signingInput.AsSpan(0, signingInputLength).ToArray(), signature.AsSpan(0, signatureLength).ToArray());
                }
            }
#pragma warning disable CA1031 // Contain provider failures while retaining retries for expected candidate crypto failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                providerException = exception;
                abortValidation = exception is not (ArgumentException or CryptographicException
                    or NotSupportedException or InvalidOperationException);
            }
            finally
            {
                if (provider is not null)
                {
                    try
                    {
                        factory.ReleaseSignatureProvider(provider);
                    }
#pragma warning disable CA1031 // Preserve the original failure when provider cleanup also fails.
                    catch (Exception exception)
#pragma warning restore CA1031
                    {
                        if (providerException is null)
                        {
                            providerException = exception;
                            providerFailure = TelemetryConstants.SignatureValidationErrors.Other;
                        }
                        else
                        {
                            LogHelper.LogExceptionMessage(exception);
                        }

                        abortValidation = true;
                    }
                }
            }

            if (providerException is not null)
            {
                Record(in request, providerFailure, key);
                return false;
            }

            if (!verified)
                Record(in request, TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed, key);

            return verified;
        }

        private static SecondarySignatureResult ValidateVerifiedKey(in SecondarySignatureRequest request, SecurityKey key)
        {
            ValidationError? keyError = Validators.ValidateSecondarySigningKey(
                key, request.Token, request.Parameters, request.TimeProvider, request.ClockSkew);
            Record(in request,
                keyError is null ? TelemetryConstants.SignatureValidationErrors.None : TelemetryConstants.SignatureValidationErrors.Other,
                key);
            if (keyError is not null)
                return SecondarySignatureResult.Failure(keyError);

            request.Token.SecondarySigningKey = key;
            return SecondarySignatureResult.Success(key);
        }

        private static void Record(in SecondarySignatureRequest request, string error, SecurityKey? key) =>
            CryptoTelemetry.RecordSecondarySignatureValidation(request.TelemetryClient, error, request.Issuer, request.Algorithm, key);
    }
}

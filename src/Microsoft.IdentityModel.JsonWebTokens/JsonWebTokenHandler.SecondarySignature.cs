// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

#nullable enable
namespace Microsoft.IdentityModel.JsonWebTokens
{
    public partial class JsonWebTokenHandler
    {
        private static readonly byte[] s_secondarySignaturePrefix = Encoding.UTF8.GetBytes(
            string.Concat(",\"", SecondarySignatureClaimNames.Signature, "\":\""));

        private static void AddSecondarySignature(
            MemoryStream stream, int headerLength, Utf8JsonWriter writer, SecurityTokenDescriptor descriptor)
        {
            SigningCredentials credentials = descriptor.SecondarySigningCredentials;
            if (descriptor.SigningCredentials is null || string.IsNullOrEmpty(credentials.Key.KeyId)
                || credentials.Algorithm == SecurityAlgorithms.None)
                throw LogHelper.LogExceptionMessage(new ArgumentException(
                    LogMessages.IDX14350, nameof(descriptor)));

            var reader = new Utf8JsonReader(stream.GetBuffer().AsSpan(headerLength, (int)stream.Length - headerLength));
            reader.Read();
            bool emptyPayload = true;
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                emptyPayload = false;
                if (IsSecondaryClaim(ref reader))
                    throw LogHelper.LogExceptionMessage(new ArgumentException(
                        LogMessages.IDX14351, nameof(descriptor)));

                reader.Read();
                reader.Skip();
            }

            // Extend the completed payload in place; do not generate its claims or header again.
            stream.Position = stream.Length - 1;
            if (!emptyPayload)
                stream.WriteByte((byte)',');

            int metadataStart = (int)stream.Position;
            writer.Reset();
            writer.WriteStartObject();
            writer.WriteString(SecondarySignatureClaimNames.Algorithm, credentials.Algorithm);
            writer.WriteString(SecondarySignatureClaimNames.KeyId, credentials.Key.KeyId);
            writer.WriteEndObject();
            writer.Flush();

            // Remove only the metadata's opening brace, retaining the original payload opening
            // brace and the metadata closing brace. Span.CopyTo supports overlapping ranges.
            stream.GetBuffer().AsSpan(metadataStart + 1, (int)stream.Length - metadataStart - 1)
                .CopyTo(stream.GetBuffer().AsSpan(metadataStart));
            stream.SetLength(stream.Length - 1);

            char[] encodedHeader = ArrayPool<char>.Shared.Rent((headerLength + 2) / 3 * 4);
            byte[]? signingInput = null;
            byte[]? signature = null;
            char[]? encodedSignature = null;
            try
            {
                int headerSize = Base64UrlEncoder.Encode(stream.GetBuffer().AsSpan(0, headerLength), encodedHeader);
                signingInput = CreateSecondarySigningInput(
                    encodedHeader.AsSpan(0, headerSize),
                    stream.GetBuffer().AsSpan(headerLength, (int)stream.Length - headerLength),
                    out int inputLength);
#if NET6_0_OR_GREATER
                signature = ArrayPool<byte>.Shared.Rent(SupportedAlgorithms.GetMaxByteCount(credentials.Algorithm));
                if (!JwtTokenUtilities.CreateSignature(signingInput.AsSpan(0, inputLength), signature, credentials, out int signatureLength))
                    throw LogHelper.LogExceptionMessage(new CryptographicException(LogMessages.IDX14353));
#else
                signature = JwtTokenUtilities.CreateEncodedSignature(signingInput, 0, inputLength, credentials);
                int signatureLength = signature.Length;
#endif
                encodedSignature = ArrayPool<char>.Shared.Rent((signatureLength + 2) / 3 * 4);
                int encodedLength = Base64UrlEncoder.Encode(signature.AsSpan(0, signatureLength), encodedSignature);
                stream.Position = stream.Length - 1;
                stream.Write(s_secondarySignaturePrefix, 0, s_secondarySignaturePrefix.Length);
                int signatureStart = (int)stream.Position;
                stream.SetLength(stream.Position + encodedLength + 2);
                int written = Encoding.ASCII.GetBytes(encodedSignature, 0, encodedLength, stream.GetBuffer(), signatureStart);
                stream.Position = signatureStart + written;
                stream.WriteByte((byte)'"');
                stream.WriteByte((byte)'}');
            }
            finally
            {
                ArrayPool<char>.Shared.Return(encodedHeader, clearArray: true);
                if (signingInput is not null)
                    ArrayPool<byte>.Shared.Return(signingInput, clearArray: true);
#if NET6_0_OR_GREATER
                if (signature is not null)
                    ArrayPool<byte>.Shared.Return(signature, clearArray: true);
#else
                if (signature is not null)
                    Array.Clear(signature, 0, signature.Length);
#endif
                if (encodedSignature is not null)
                    ArrayPool<char>.Shared.Return(encodedSignature, clearArray: true);
            }
        }

        private static byte[] CreateSecondarySigningInput(ReadOnlySpan<char> encodedHeader, ReadOnlySpan<byte> payload, out int length)
        {
            char[] chars = ArrayPool<char>.Shared.Rent(encodedHeader.Length + 1 + (payload.Length + 2) / 3 * 4);
            try
            {
                encodedHeader.CopyTo(chars);
                chars[encodedHeader.Length] = '.';
                int payloadLength = Base64UrlEncoder.Encode(payload, chars.AsSpan(encodedHeader.Length + 1));
                length = encodedHeader.Length + 1 + payloadLength;
                byte[] bytes = ArrayPool<byte>.Shared.Rent(length);
                length = Encoding.ASCII.GetBytes(chars, 0, length, bytes, 0);
                return bytes;
            }
            finally
            {
                ArrayPool<char>.Shared.Return(chars, clearArray: true);
            }
        }

        private static bool IsSecondaryClaim(string name) =>
            name == SecondarySignatureClaimNames.Algorithm
            || name == SecondarySignatureClaimNames.KeyId
            || name == SecondarySignatureClaimNames.Signature;

        private static bool IsSecondaryClaim(ref Utf8JsonReader reader) =>
            reader.ValueTextEquals(SecondarySignatureClaimNames.Algorithm)
            || reader.ValueTextEquals(SecondarySignatureClaimNames.KeyId)
            || reader.ValueTextEquals(SecondarySignatureClaimNames.Signature);

        private static bool HasAnySecondaryClaim(JsonWebToken token) =>
            token.HasPayloadClaim(SecondarySignatureClaimNames.Algorithm)
            || token.HasPayloadClaim(SecondarySignatureClaimNames.KeyId)
            || token.HasPayloadClaim(SecondarySignatureClaimNames.Signature);

        private static SignatureValidationError SecondarySignatureError(
            string reason, Exception? exception = null, bool configurationIndependent = true) =>
            new SignatureValidationError(
                new MessageDetail(LogMessages.IDX14352, LogHelper.MarkAsNonPII(reason)),
                SignatureValidationFailure.ValidationFailed,
                ValidationError.GetCurrentStackFrame(),
                exception)
            {
                IsConfigurationIndependent = configurationIndependent
            };

        private ValidationError? ValidateSecondaryAlgorithmSupport(
            CryptoProviderFactory factory, string algorithm, SecurityKey key, JsonWebToken token)
        {
            bool supported;
            try
            {
                supported = factory.IsSupportedAlgorithm(algorithm, key);
            }
#pragma warning disable CA1031 // Convert exceptions from external crypto providers to explicit validation failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                    TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, algorithm, key);
                return SecondarySignatureError("The secondary signature provider could not check algorithm support.",
                    exception, configurationIndependent: false);
            }

            if (supported)
                return null;

            CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, algorithm, key);
            return new SignatureValidationError(
                new MessageDetail(Tokens.LogMessages.IDX10285, LogHelper.MarkAsNonPII(algorithm)),
                SignatureValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(), null);
        }

        private ValidationError? ValidateSecondarySignature(
            JsonWebToken token,
            SecondarySignatureValidationParameters parameters,
            CryptoProviderFactory? cryptoProviderFactory,
            TimeProvider timeProvider,
            TimeSpan clockSkew,
            BaseConfiguration? configuration,
            CallContext? callContext,
            out SecurityKey? validatedKey)
        {
            token.SecondarySigningKey = null;
            validatedKey = null;

            if (!HasAnySecondaryClaim(token))
                return parameters.RequireSignature ? SecondarySignatureError("Required claims are missing.") : null;

            ValidationError? error;
            if (!token.IsSigned)
            {
                error = SecondarySignatureError("A primary signature is required.");
            }
            else
            {
                try
                {
                    error = ValidateSecondarySignatureBytes(token, parameters, cryptoProviderFactory, timeProvider, clockSkew, configuration, callContext, ref validatedKey);
                }
                catch (JsonException exception)
                {
                    error = SecondarySignatureError("Invalid secondary signature JSON.", exception);
                }
                catch (FormatException exception)
                {
                    error = SecondarySignatureError("Invalid secondary signature encoding.", exception);
                }
                catch (ArgumentException exception)
                {
                    error = SecondarySignatureError("Invalid secondary signature or cryptographic parameters.", exception);
                }
                catch (CryptographicException exception)
                {
                    error = SecondarySignatureError("Secondary cryptographic validation failed.", exception);
                }
                catch (NotSupportedException exception)
                {
                    error = SecondarySignatureError("The secondary signature algorithm is not supported.", exception);
                }
                catch (InvalidOperationException exception)
                {
                    error = SecondarySignatureError("The secondary signature provider could not be used.", exception);
                }
            }

            if (error is not null && token.TryGetPayloadValue<object>(SecondarySignatureClaimNames.KeyId, out object keyId)
                && keyId is string recoveryKeyId && !string.IsNullOrEmpty(recoveryKeyId))
            {
                error.ConfigurationRecoveryKeyId = recoveryKeyId;
            }

            return error;
        }

        private static bool IsConfigurationKey(SecurityKey key, BaseConfiguration? configuration)
        {
            if (configuration is null)
                return false;

            foreach (SecurityKey configurationKey in configuration.SigningKeys)
            {
                if (ReferenceEquals(configurationKey, key))
                    return true;
            }

            return false;
        }

        private ValidationError? ValidateSecondarySignatureBytes(
            JsonWebToken token,
            SecondarySignatureValidationParameters parameters,
            CryptoProviderFactory? cryptoProviderFactory,
            TimeProvider timeProvider,
            TimeSpan clockSkew,
            BaseConfiguration? configuration,
            CallContext? callContext,
            ref SecurityKey? validatedKey)
        {
            ReadOnlySpan<char> encodedPayload = token.EncodedToken.AsSpan(token.Dot1 + 1, token.Dot2 - token.Dot1 - 1);
            if (encodedPayload.IndexOf('=') >= 0)
                return SecondarySignatureError("The payload must use unpadded base64url.");

#if NET6_0_OR_GREATER
            byte[] payload = ArrayPool<byte>.Shared.Rent(encodedPayload.Length);
            try
            {
                int payloadLength = Base64UrlEncoder.Decode(encodedPayload, payload);
                return ValidateSecondarySignaturePayload(token, parameters, cryptoProviderFactory, payload, payloadLength, timeProvider, clockSkew, configuration, callContext, ref validatedKey);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(payload, clearArray: true);
            }
#else
            byte[] payload = Base64UrlEncoder.Decode(encodedPayload);
            return ValidateSecondarySignaturePayload(token, parameters, cryptoProviderFactory, payload, payload.Length, timeProvider, clockSkew, configuration, callContext, ref validatedKey);
#endif
        }

        private ValidationError? ValidateSecondarySignaturePayload(
            JsonWebToken token,
            SecondarySignatureValidationParameters parameters,
            CryptoProviderFactory? cryptoProviderFactory,
            byte[] payload,
            int payloadLength,
            TimeProvider timeProvider,
            TimeSpan clockSkew,
            BaseConfiguration? configuration,
            CallContext? callContext,
            ref SecurityKey? validatedKey)
        {
            var reader = new Utf8JsonReader(payload.AsSpan(0, payloadLength));
            var names = new HashSet<string>(StringComparer.Ordinal);
            string? algorithm = null;
            string? keyId = null;
            string? signature = null;
            int signatureStart = -1;
            int signatureEnd = -1;

            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return SecondarySignatureError("The payload must be a JSON object.");

            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                    return SecondarySignatureError("Invalid payload property.");

                string name = reader.GetString()!;
                if (!names.Add(name))
                    return SecondarySignatureError("Duplicate payload property names are not allowed with a secondary signature.");

                if (signatureStart >= 0)
                    return SecondarySignatureError("The secondary signature must be the final payload property.");

                int start = checked((int)reader.TokenStartIndex);
                if (!reader.Read())
                    return SecondarySignatureError("Missing payload property value.");

                if (IsSecondaryClaim(name))
                {
                    // Reuse the token parser's strings, but check their types and bytes here.
                    if (reader.TokenType != JsonTokenType.String
                        || !token.TryGetPayloadValue<object>(name, out object claim)
                        || claim is not string value || string.IsNullOrEmpty(value)
                        || !reader.ValueTextEquals(value))
                        return SecondarySignatureError("Secondary claims must be non-empty strings.");

                    if (name == SecondarySignatureClaimNames.Algorithm)
                        algorithm = value;
                    else if (name == SecondarySignatureClaimNames.KeyId)
                        keyId = value;
                    else if (name == SecondarySignatureClaimNames.Signature)
                    {
                        signature = value;
                        signatureStart = start;
                        signatureEnd = checked((int)reader.BytesConsumed);
                    }
                }
                else
                {
                    reader.Skip();
                }
            }

            if (reader.TokenType != JsonTokenType.EndObject || reader.Read() || algorithm is null || keyId is null || signature is null)
                return SecondarySignatureError("Secondary claims are incomplete or the algorithm is not allowed.");

            if (algorithm == SecurityAlgorithms.None
                || (parameters.ValidAlgorithms.Count > 0 && !parameters.ValidAlgorithms.Contains(algorithm)))
            {
                CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                    TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, algorithm, null);
                return SecondarySignatureError("Secondary claims are incomplete or the algorithm is not allowed.");
            }

            // The excised suffix has an exact spelling and no inserted whitespace.
            int suffixLength = s_secondarySignaturePrefix.Length + signature.Length + 1;
            int removalStart = signatureStart - 1;
            if (removalStart < 0 || signatureEnd - removalStart != suffixLength
                || !payload.AsSpan(removalStart, s_secondarySignaturePrefix.Length).SequenceEqual(s_secondarySignaturePrefix)
                || payload[signatureEnd - 1] != (byte)'"')
                return SecondarySignatureError("The secondary signature property does not have the required byte representation.");

            for (int i = 0; i < signature.Length; i++)
            {
                char character = signature[i];
                if (!((character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z')
                    || (character >= '0' && character <= '9') || character == '-' || character == '_')
                    || payload[removalStart + s_secondarySignaturePrefix.Length + i] != (byte)character)
                    return SecondarySignatureError("The secondary signature must use unescaped unpadded base64url.");
            }

            payload.AsSpan(signatureEnd, payloadLength - signatureEnd).CopyTo(payload.AsSpan(removalStart));
            byte[] signingInput = CreateSecondarySigningInput(
                token.EncodedToken.AsSpan(0, token.Dot1), payload.AsSpan(0, payloadLength - suffixLength), out int inputLength);
            byte[]? signatureBytes = null;
            char[]? canonicalSignature = null;
            try
            {
                signatureBytes = ArrayPool<byte>.Shared.Rent(signature.Length);
#if NET6_0_OR_GREATER
                int signatureLength = Base64UrlEncoder.Decode(signature.AsSpan(), signatureBytes);
#else
                Base64UrlEncoder.Decode(signature.AsSpan(), signatureBytes);
                int signatureLength = signature.Length * 3 / 4;
#endif
                canonicalSignature = ArrayPool<char>.Shared.Rent((signatureLength + 2) / 3 * 4);
                int canonicalLength = Base64UrlEncoder.Encode(signatureBytes.AsSpan(0, signatureLength), canonicalSignature);
                if (!signature.AsSpan().SequenceEqual(canonicalSignature.AsSpan(0, canonicalLength)))
                    return SecondarySignatureError("The secondary signature must use canonical base64url.");

                if (parameters.SignatureValidator is not null)
                {
                    SecurityKey? key;
                    try
                    {
                        key = parameters.SignatureValidator(token, parameters, configuration, callContext);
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

                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            failureType == SignatureValidationFailure.SigningKeyNotFound
                                ? TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound
                                : TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed,
                            token.Issuer, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(Tokens.LogMessages.IDX10283), failureType,
                            ValidationError.GetCurrentStackFrame(), exception);
                    }

                    if (key is null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, token.Issuer, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(Tokens.LogMessages.IDX10284), SignatureValidationFailure.ValidationFailed,
                            ValidationError.GetCurrentStackFrame(), null);
                    }

                    if (!string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, token.Issuer, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(Tokens.LogMessages.IDX10286), SignatureValidationFailure.SigningKeyNotFound,
                            ValidationError.GetCurrentStackFrame(), null);
                    }

                    CryptoProviderFactory factory = cryptoProviderFactory ?? key.CryptoProviderFactory;
                    var supportError = ValidateSecondaryAlgorithmSupport(factory, algorithm, key, token);
                    if (supportError is not null)
                    {
                        // Metadata recovery can only change a key taken from this configuration snapshot.
                        if (!IsConfigurationKey(key, configuration))
                            supportError.IsConfigurationIndependent = true;

                        return supportError;
                    }

                    var algorithmError = Validators.ValidateSecondaryAlgorithm(algorithm, key, token, parameters);
                    if (algorithmError is not null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, algorithm, key);
                        return algorithmError;
                    }

                    var keyError = Validators.ValidateSecondarySigningKey(key, token, parameters, timeProvider, clockSkew);
                    CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                        keyError is null ? TelemetryConstants.SignatureValidationErrors.None : TelemetryConstants.SignatureValidationErrors.Other,
                        token.Issuer, algorithm, key);
                    if (keyError is null)
                    {
                        validatedKey = key;
                        token.SecondarySigningKey = key;
                    }

                    return keyError;
                }

                if (configuration is null || configuration.SigningKeys.Count == 0)
                {
                    CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                        TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, token.Issuer, null, null);
                    return SecondarySignatureError("The trusted configuration must contain secondary signing keys.",
                        configurationIndependent: false);
                }

                ValidationError? policyError = null;
                Exception? cryptoException = null;
                bool matchingKeyFound = false;
                foreach (SecurityKey key in configuration.SigningKeys)
                {
                    if (key is null || !string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
                        continue;

                    matchingKeyFound = true;
                    CryptoProviderFactory factory = cryptoProviderFactory ?? key.CryptoProviderFactory;
                    var supportError = ValidateSecondaryAlgorithmSupport(factory, algorithm, key, token);
                    if (supportError is not null)
                    {
                        if (supportError.InnerException is not null)
                            return supportError;

                        continue;
                    }

                    var algorithmError = Validators.ValidateSecondaryAlgorithm(algorithm, key, token, parameters);
                    if (algorithmError is not null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, token.Issuer, algorithm, key);
                        if (algorithmError.InnerException is not null)
                            return algorithmError;

                        policyError = algorithmError;
                        continue;
                    }

                    SignatureProvider? provider = null;
                    bool verified = false;
                    bool abortValidation = false;
                    Exception? providerException = null;
                    string providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed;
                    try
                    {
                        provider = factory.CreateForVerifying(key, algorithm);
                        if (provider is null)
                        {
                            CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                                TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed, token.Issuer, algorithm, key);
                            continue;
                        }

                        providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed;
                        verified = provider.Verify(signingInput, 0, inputLength, signatureBytes, 0, signatureLength);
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
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            providerFailure, token.Issuer, algorithm, key);
                        if (abortValidation)
                            return SecondarySignatureError("The secondary signature provider failed.",
                                providerException, configurationIndependent: false);

                        cryptoException = providerException;
                        continue;
                    }

                    if (!verified)
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed, token.Issuer, algorithm, key);

                    if (verified)
                    {
                        var keyError = Validators.ValidateSecondarySigningKey(key, token, parameters, timeProvider, clockSkew);
                        CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                            keyError is null ? TelemetryConstants.SignatureValidationErrors.None : TelemetryConstants.SignatureValidationErrors.Other,
                            token.Issuer, algorithm, key);
                        if (keyError is null)
                        {
                            validatedKey = key;
                            token.SecondarySigningKey = key;
                        }

                        if (keyError is null || keyError.InnerException is not null)
                            return keyError;

                        policyError = keyError;
                    }
                }

                if (!matchingKeyFound)
                    CryptoTelemetry.RecordSecondarySignatureValidation(TelemetryClient,
                        TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, token.Issuer, algorithm, null);

                return policyError ?? SecondarySignatureError("No matching trusted key verified the secondary signature.",
                    cryptoException, configurationIndependent: false);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(signingInput, clearArray: true);
                if (signatureBytes is not null)
                    ArrayPool<byte>.Shared.Return(signatureBytes, clearArray: true);

                if (canonicalSignature is not null)
                    ArrayPool<char>.Shared.Return(canonicalSignature, clearArray: true);
            }
        }
    }
}

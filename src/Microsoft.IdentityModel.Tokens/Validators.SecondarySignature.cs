// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#nullable enable
using System;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.Tokens
{
    public static partial class Validators
    {
        internal static bool IsSecondarySigningKeyTrusted(SecurityKey key, string keyId, BaseConfiguration configuration)
        {
            if (!string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
                return false;

            foreach (SecurityKey candidate in configuration.SigningKeys)
            {
                if (ReferenceEquals(candidate, key))
                    return true;
            }

            return false;
        }

        internal static ValidationError? ValidateSecondaryAlgorithm(
            string algorithm, SecurityKey key, SecurityToken token, SecondarySignatureValidationParameters validationParameters)
        {
            if (validationParameters.AlgorithmValidator is null)
                return null;

            try
            {
                if (validationParameters.AlgorithmValidator(algorithm, key, token))
                    return null;

                return new AlgorithmValidationError(
                    new MessageDetail(LogMessages.IDX10279, LogHelper.MarkAsNonPII(algorithm), LogHelper.MarkAsNonPII(key.KeyId)),
                    AlgorithmValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(), algorithm, null);
            }
#pragma warning disable CA1031 // Convert exceptions from application callbacks to explicit validation failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                return new AlgorithmValidationError(
                    new MessageDetail(LogMessages.IDX10280), AlgorithmValidationFailure.ValidatorThrew,
                    ValidationError.GetCurrentStackFrame(), algorithm, exception);
            }
        }

        internal static ValidationError? ValidateSecondarySigningKey(
            SecurityKey key, SecurityToken token, SecondarySignatureValidationParameters validationParameters,
            TimeProvider timeProvider, TimeSpan clockSkew)
        {
            if (validationParameters.SigningKeyValidator is not null)
            {
                try
                {
                    if (validationParameters.SigningKeyValidator(key, token))
                        return null;

                    return new SignatureKeyValidationError(
                        new MessageDetail(LogMessages.IDX10281, LogHelper.MarkAsNonPII(key.KeyId)),
                        SignatureKeyValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(), key);
                }
#pragma warning disable CA1031 // Convert exceptions from application callbacks to explicit validation failures.
                catch (Exception exception)
#pragma warning restore CA1031
                {
                    return new SignatureKeyValidationError(
                        new MessageDetail(LogMessages.IDX10282), SignatureKeyValidationFailure.ValidatorThrew,
                        ValidationError.GetCurrentStackFrame(), key, exception);
                }
            }

            if (!validationParameters.ValidateCertificateLifetime || key is not X509SecurityKey)
                return null;

            var result = ValidateSignatureKey(key, timeProvider.GetUtcNow().UtcDateTime, clockSkew);
            return result.Succeeded ? null : result.Error;
        }
    }
}

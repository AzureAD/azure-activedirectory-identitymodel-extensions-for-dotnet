// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// Configures validation of a secondary JWT or SAML2 signature.
    /// When these settings are configured, secondary signatures are always validated when their token-format-specific metadata is present.
    /// If the enclosing validation parameters leave these settings null, secondary signature metadata is ignored.
    /// </summary>
    public class SecondarySignatureValidationParameters
    {
        /// <summary>
        /// Initializes a new instance.
        /// </summary>
        public SecondarySignatureValidationParameters()
        {
        }

        /// <summary>
        /// Copies the configuration, including independent key and algorithm collections.
        /// </summary>
        /// <param name="other">The configuration to copy.</param>
        public SecondarySignatureValidationParameters(SecondarySignatureValidationParameters other)
        {
            if (other is null)
                throw new ArgumentNullException(nameof(other));

            RequireSignature = other.RequireSignature;
            ValidateCertificateLifetime = other.ValidateCertificateLifetime;
            AlgorithmValidator = other.AlgorithmValidator;
            SigningKeyValidator = other.SigningKeyValidator;
            foreach (SecurityKey key in other.SigningKeys)
                SigningKeys.Add(key);

            foreach (string algorithm in other.ValidAlgorithms)
                ValidAlgorithms.Add(algorithm);
        }

        /// <summary>
        /// Gets or sets whether tokens without secondary signature metadata must be rejected.
        /// Defaults to false.
        /// </summary>
        public bool RequireSignature { get; set; }

        /// <summary>
        /// Gets or sets whether the secondary signing certificate must be within its validity period.
        /// Defaults to true. Uses the enclosing validation parameters' clock and clock skew.
        /// This does not perform certificate-chain validation.
        /// Ignored when <see cref="SigningKeyValidator"/> is configured.
        /// </summary>
        public bool ValidateCertificateLifetime { get; set; } = true;

        /// <summary>
        /// Gets or sets an additional secondary algorithm validator receiving the algorithm, candidate key and token.
        /// Returning false rejects that candidate. A nonempty <see cref="ValidAlgorithms"/> allowlist
        /// and cryptographic-provider compatibility checks also apply.
        /// The token retains its primary signing key; the callback's key argument is the secondary candidate.
        /// </summary>
        public Func<string, SecurityKey, SecurityToken, bool> AlgorithmValidator { get; set; }

        /// <summary>
        /// Gets or sets a secondary signing-key validator receiving the verified candidate key and token.
        /// When configured, replaces the default certificate-lifetime check, even when
        /// <see cref="ValidateCertificateLifetime"/> is false. Returning false rejects that candidate.
        /// Does not replace trusted-key selection or cryptographic signature verification.
        /// The token retains its primary signing key; the callback's key argument is the verified secondary key.
        /// </summary>
        public Func<SecurityKey, SecurityToken, bool> SigningKeyValidator { get; set; }

        /// <summary>
        /// Gets the independently trusted secondary signing keys. Keys must have a matching key ID.
        /// </summary>
        public IList<SecurityKey> SigningKeys { get; } = new List<SecurityKey>();

        /// <summary>
        /// Gets the explicitly allowed secondary signature algorithms. An empty list does not restrict algorithms.
        /// </summary>
        public IList<string> ValidAlgorithms { get; } = new List<string>();

        internal ValidationError ValidateAlgorithm(string algorithm, SecurityKey key, SecurityToken token)
        {
            if (AlgorithmValidator is null)
                return null;

            try
            {
                if (AlgorithmValidator(algorithm, key, token))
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

        internal ValidationError ValidateSigningKey(SecurityKey key, SecurityToken token, TimeProvider timeProvider, TimeSpan clockSkew)
        {
            if (SigningKeyValidator is not null)
            {
                try
                {
                    if (SigningKeyValidator(key, token))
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

            if (!ValidateCertificateLifetime || key is not X509SecurityKey)
                return null;

            var result = Validators.ValidateSignatureKey(key, timeProvider.GetUtcNow().UtcDateTime, clockSkew);
            return result.Succeeded ? null : result.Error;
        }
    }
}

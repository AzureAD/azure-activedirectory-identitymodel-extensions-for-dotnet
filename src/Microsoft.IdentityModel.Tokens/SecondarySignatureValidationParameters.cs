// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;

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
            SignatureValidator = other.SignatureValidator;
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

#nullable enable
        /// <summary>
        /// Gets or sets an override for secondary key selection and cryptographic signature verification.
        /// Null uses the default verification with <see cref="SigningKeys"/>.
        /// </summary>
        /// <remarks>
        /// Invoked only for a present, structurally valid proof after primary-signature validation.
        /// Required-proof, metadata, algorithm and signing-key policy checks still apply;
        /// SAML2 assertion content-binding checks also run before invocation.
        /// A null returned key or a thrown exception rejects validation without falling back to default verification.
        /// The returned key need not be in <see cref="SigningKeys"/>; the delegate owns its trust decision.
        /// </remarks>
        public SecondarySignatureValidator? SignatureValidator { get; set; }
#nullable restore

        /// <summary>
        /// Gets the independently trusted secondary signing keys for default verification. Keys must have a matching key ID.
        /// Not used for key selection when <see cref="SignatureValidator"/> is configured.
        /// </summary>
        public IList<SecurityKey> SigningKeys { get; } = new List<SecurityKey>();

        /// <summary>
        /// Gets the explicitly allowed secondary signature algorithms. An empty list does not restrict algorithms.
        /// </summary>
        public IList<string> ValidAlgorithms { get; } = new List<string>();
    }
}

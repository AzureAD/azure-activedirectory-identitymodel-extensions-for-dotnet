// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Experimental
{
    /// <summary>
    /// Validates a secondary signature and returns the key used to validate it.
    /// </summary>
    /// <param name="token">The existing parsed token after primary-signature validation. For JWE, this is the signed inner token.</param>
    /// <param name="validationParameters">The secondary signature policy.</param>
    /// <param name="configuration">The configuration snapshot used for primary validation, if available.</param>
    /// <param name="callContext">The validation call context when available; otherwise, null for classic validation.</param>
    /// <returns>The non-null secondary signing key. Throw an exception if verification fails.</returns>
    /// <remarks>
    /// Replaces secondary key selection and cryptographic verification, including key discovery and trust.
    /// The returned key need not be present in the configuration, but its key ID must match the secondary proof. Wilson still applies secondary
    /// algorithm and signing-key policy to the returned key before setting <see cref="SecurityToken.SecondarySigningKey"/>.
    /// The delegate must not modify the token or its primary <see cref="SecurityToken.SigningKey"/>.
    /// For JWT, throwing <see cref="SecurityTokenSignatureKeyNotFoundException"/> or
    /// <see cref="SecurityTokenInvalidSignatureException"/> allows the existing configuration-recovery logic
    /// to retry validation when a configuration manager is configured.
    /// Any other exception fails validation without metadata refresh or last-known-good retries.
    /// Fixed proof, encoding and algorithm-allowlist failures do not request metadata recovery.
    /// Secondary-key recovery revalidates the entire token against the candidate configuration.
    /// Each retry supplies its candidate snapshot. The delegate may instead use its own key source or cache.
    /// </remarks>
    internal delegate SecurityKey SecondarySignatureValidator(
        SecurityToken token,
        SecondarySignatureValidationParameters validationParameters,
        BaseConfiguration? configuration,
        CallContext? callContext);
}

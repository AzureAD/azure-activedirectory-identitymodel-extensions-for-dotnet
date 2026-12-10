// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Microsoft.IdentityModel.Logging;

namespace Microsoft.IdentityModel.Tokens
{
    /// <summary>
    /// Base class for security token.
    /// </summary>
    public abstract class SecurityToken : ISafeLogSecurityArtifact
    {
        internal virtual IEnumerable<Claim> CreateClaims(string issuer)
        {
            return new List<Claim>();
        }

        /// <inheritdoc/>
        public virtual string UnsafeToString() => ToString();

        /// <summary>
        /// This must be overridden to get the Id of this <see cref="SecurityToken"/>.
        /// </summary>
        public abstract string Id { get; }

        /// <summary>
        /// This must be overridden to get the issuer of this <see cref="SecurityToken"/>.
        /// </summary>
        public abstract string Issuer { get; }

        /// <summary>
        /// This must be overridden to get the <see cref="SecurityKey"/>.
        /// </summary>
        public abstract SecurityKey SecurityKey { get; }

        /// <summary>
        /// This must be overridden to get or set the <see cref="SecurityKey"/> that signed this instance.
        /// </summary>
        /// <remarks><see cref="ISecurityTokenValidator"/>.ValidateToken(...) can this value when a <see cref="SecurityKey"/> is used to successfully validate a signature.</remarks>
        public abstract SecurityKey SigningKey { get; set; }

#nullable enable
        /// <summary>
        /// Gets the <see cref="SecurityKey"/> that successfully validated the secondary signature and its key policy.
        /// </summary>
        /// <remarks>
        /// This value is <see langword="null"/> when no secondary signature has been validated, including when
        /// secondary signature validation is not configured. It is reset when the token is revalidated.
        /// A non-null value does not indicate that the entire token passed validation; callers must check the validation result.
        /// For an encrypted token, this value belongs to the decrypted signed token, not the encryption envelope.
        /// This value reflects the most recent validation of this instance and is not synchronized when the same instance
        /// is validated concurrently. Prefer <see cref="TokenValidationResult.SecondarySigningKey"/> or
        /// <see cref="Experimental.ValidatedToken.ValidatedSecondarySignatureKey"/>, which belong to one validation result.
        /// </remarks>
        public SecurityKey? SecondarySigningKey { get; internal set; }
#nullable restore

        /// <summary>
        /// This must be overridden to get the time when this <see cref="SecurityToken"/> was Valid.
        /// </summary>
        public abstract DateTime ValidFrom { get; }

        /// <summary>
        /// This must be overridden to get the time when this <see cref="SecurityToken"/> is no longer Valid.
        /// </summary>
        public abstract DateTime ValidTo { get; }
    }
}

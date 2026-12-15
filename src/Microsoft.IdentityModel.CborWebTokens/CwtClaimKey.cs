// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

namespace Microsoft.IdentityModel.CborWebTokens.Experimental
{
    /// <summary>
    /// IANA CWT claim keys supported by the experimental RFC 8392 claims profile.
    /// </summary>
    internal enum CwtClaimKey
    {
        /// <summary>Reserved by IANA; not a valid claim key.</summary>
        Reserved = 0,
        /// <summary>Issuer (iss).</summary>
        Issuer = 1,
        /// <summary>Subject (sub).</summary>
        Subject = 2,
        /// <summary>Audience (aud).</summary>
        Audience = 3,
        /// <summary>Expiration time (exp).</summary>
        ExpirationTime = 4,
        /// <summary>Not-before time (nbf).</summary>
        NotBefore = 5,
        /// <summary>Issued-at time (iat).</summary>
        IssuedAt = 6,
        /// <summary>CWT identifier (cti), projected as jti; text is accepted for issuer compatibility.</summary>
        CwtId = 7,
        /// <summary>Confirmation (cnf), readable but requiring separate proof-of-possession validation.</summary>
        Confirmation = 8,
        /// <summary>Scope, projected as scp.</summary>
        Scope = 9,
    }
}

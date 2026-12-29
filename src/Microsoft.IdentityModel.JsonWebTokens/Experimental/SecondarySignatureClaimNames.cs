// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

namespace Microsoft.IdentityModel.JsonWebTokens.Experimental
{
    /// <summary>
    /// Claim names for the secondary JWT signature.
    /// </summary>
    internal static class SecondarySignatureClaimNames
    {
        /// <summary>
        /// The secondary signing algorithm.
        /// </summary>
        public const string Algorithm = "xms_alg2";

        /// <summary>
        /// The secondary signing key ID.
        /// </summary>
        public const string KeyId = "xms_kid2";

        /// <summary>
        /// The base64url-encoded secondary signature.
        /// </summary>
        public const string Signature = "xms_sig2";
    }
}

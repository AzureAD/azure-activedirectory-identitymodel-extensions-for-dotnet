// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.Collections.Generic;

namespace Microsoft.IdentityModel.Tokens.Experimental
{
    /// <summary>
    /// Gives format-independent read access to the payload claims of a token,
    /// so that issuer policies can apply to token formats other than JWT.
    /// </summary>
    internal interface ITokenPayloadReader
    {
        /// <summary>Gets the names of the payload claims.</summary>
        IEnumerable<string> PayloadClaimNames { get; }

        /// <summary>Reads a payload claim value of the requested type.</summary>
        bool TryGetPayloadValue<T>(string name, out T value);
    }
}

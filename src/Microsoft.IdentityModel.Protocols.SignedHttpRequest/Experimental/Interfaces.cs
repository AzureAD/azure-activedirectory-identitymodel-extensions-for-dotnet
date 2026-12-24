// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.Protocols.SignedHttpRequest.Experimental;

/// <summary>
/// Resolves keys used to decrypt a 'cnf' claim.
/// </summary>
public interface ICnfDecryptionKeysResolver
{
    /// <summary>
    /// Retrieves the keys used to decrypt a 'cnf' claim.
    /// </summary>
    /// <param name="jweCnf">A 'cnf' claim represented as a <see cref="SecurityToken"/>.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns>A collection of 'cnf' decryption keys.</returns>
    Task<IEnumerable<SecurityKey>> ResolveDecryptionKeysAsync(SecurityToken jweCnf, CancellationToken cancellationToken);
}

/// <summary>
/// Provides an <see cref="HttpClient"/> for retrieving a JWK Set while resolving a PoP key from a 'jku' claim.
/// </summary>
public interface IHttpClientProvider
{
    /// <summary>
    /// Gets the client used to retrieve a JWK Set.
    /// </summary>
    /// <returns>An <see cref="HttpClient"/> used to retrieve a JWK Set.</returns>
    HttpClient GetHttpClient();
}

/// <summary>
/// Resolves the PoP key used to validate a SignedHttpRequest.
/// </summary>
public interface IPopKeyResolver
{
    /// <summary>
    /// Resolves a PoP key using the validated access token and SignedHttpRequest.
    /// </summary>
    /// <param name="validatedAccessToken">An access token already validated during SignedHttpRequest validation.</param>
    /// <param name="signedHttpRequest">A SignedHttpRequest.</param>
    /// <param name="signedHttpRequestValidationContext">The parameters needed for SignedHttpRequest validation.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns>A resolved <see cref="SecurityKey"/>.</returns>
    Task<SecurityKey> ResolvePopKeyAsync(SecurityToken validatedAccessToken, SecurityToken signedHttpRequest, SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken);
}

/// <summary>
/// Resolves a PoP key from a 'cnf' claim containing only the 'kid' claim.
/// </summary>
/// <remarks>https://datatracker.ietf.org/doc/html/rfc7800#section-3.4</remarks>
public interface IPopKeyResolverFromKeyId
{
    /// <summary>
    /// Resolves a PoP key using its key identifier.
    /// </summary>
    /// <param name="kid">The key identifier.</param>
    /// <param name="validatedAccessToken">An access token already validated during SignedHttpRequest validation.</param>
    /// <param name="signedHttpRequest">A SignedHttpRequest.</param>
    /// <param name="signedHttpRequestValidationContext">The parameters needed for SignedHttpRequest validation.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns>A resolved <see cref="SecurityKey"/>.</returns>
    Task<SecurityKey> ResolvePopKeyFromKeyIdAsync(string kid, SecurityToken validatedAccessToken, SecurityToken signedHttpRequest, SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken);
}

/// <summary>
/// Validates that a SignedHttpRequest has not been replayed.
/// </summary>
public interface IReplayValidator
{
    /// <summary>
    /// Checks the SignedHttpRequest for replay.
    /// </summary>
    /// <param name="signedHttpRequest">A SignedHttpRequest containing the 'nonce' claim to validate.</param>
    /// <param name="signedHttpRequestValidationContext">The parameters needed for SignedHttpRequest validation.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns>A task that completes when validation succeeds.</returns>
    /// <remarks>Throws an appropriate exception if replay is detected.</remarks>
    Task ValidateReplayAsync(SecurityToken signedHttpRequest, SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken);
}

/// <summary>
/// Validates the nonce of a SignedHttpRequest.
/// </summary>
public interface INonceValidator
{
    /// <summary>
    /// Validates the server nonce using the specified key.
    /// </summary>
    /// <param name="key">The key used to validate the server nonce.</param>
    /// <param name="signedHttpRequest">A SignedHttpRequest.</param>
    /// <param name="signedHttpRequestValidationContext">The parameters needed for SignedHttpRequest validation.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns><see langword="true"/> if the nonce is valid; otherwise, <see langword="false"/>.</returns>
    bool ValidateNonce(SecurityKey key, SecurityToken signedHttpRequest, SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken);
}

/// <summary>
/// Validates the signature of a SignedHttpRequest.
/// </summary>
public interface ISignatureValidator
{
    /// <summary>
    /// Validates the signature using a resolved PoP key.
    /// </summary>
    /// <param name="popKey">A resolved PoP key.</param>
    /// <param name="signedHttpRequest">A SignedHttpRequest.</param>
    /// <param name="signedHttpRequestValidationContext">The parameters needed for SignedHttpRequest validation.</param>
    /// <param name="cancellationToken">Propagates notification that operations should be canceled.</param>
    /// <returns>The <see cref="SecurityKey"/> used to validate the signature.</returns>
    /// <remarks>Throws an appropriate exception if signature validation fails.</remarks>
    Task<SecurityKey> ValidateSignatureAsync(SecurityKey popKey, SecurityToken signedHttpRequest, SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken);
}

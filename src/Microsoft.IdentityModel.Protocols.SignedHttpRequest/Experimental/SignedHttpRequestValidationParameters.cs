// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.Protocols.SignedHttpRequest.Experimental;

/// <summary>
/// Defines a set of parameters that are used by a <see cref="SignedHttpRequestHandler"/> when validating a SignedHttpRequest.
/// </summary>
public class SignedHttpRequestValidationParameters
{
    internal const bool DefaultUseCaseSensitivePClaimComparison = true;
    private TimeSpan _signedHttpRequestLifetime = DefaultSignedHttpRequestLifetime;
    private TokenHandler _tokenHandler = new JsonWebTokenHandler();
    private ICollection<string> _allowedDomainsForJkuRetrieval;

    /// <summary>
    /// Gets or sets a value indicating whether the unsigned query parameters are accepted or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-5.1</remarks>
    public bool AcceptUnsignedQueryParameters { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the unsigned headers are accepted or not. 
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-5.1</remarks>
    public bool AcceptUnsignedHeaders { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether PoP key can be resolved from 'jku' claim.
    /// If you set this property to true, you must set values in <see cref="AllowedDomainsForJkuRetrieval"/>.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/rfc7800#section-3.5</remarks>
    public bool AllowResolvingPopKeyFromJku { get; set; }

    /// <summary>
    /// Gets or sets a list of allowed domains for 'jku' claim retrieval.
    /// The domains are not directly compared with the 'jku' claim. Allowed domain would be
    /// deemed valid if the host specified in the 'jku' claim ends with the domain value.
    /// </summary>
    /// <remarks>
    /// Domains should be provided in the following format:
    /// "contoso.com"
    /// "abc.fabrikam.com"
    /// </remarks>
    public ICollection<string> AllowedDomainsForJkuRetrieval => _allowedDomainsForJkuRetrieval ??
        Interlocked.CompareExchange(ref _allowedDomainsForJkuRetrieval, [], null) ?? _allowedDomainsForJkuRetrieval;

    /// <summary>
    /// Gets or sets the claims to validate if present.
    /// </summary>
    /// <remarks>
    /// Validation will only occur if <see cref="ValidatePresentClaims"/> is set to <c>true</c>.
    /// </remarks>
    public IEnumerable<string> ClaimsToValidateWhenPresent { get; set; } =
    [
        SignedHttpRequestClaimTypes.M,
        SignedHttpRequestClaimTypes.P
    ];

    /// <summary>
    /// Gets or sets a collection of <see cref="SecurityKey"/> used for the 'cnf' claim decryption.
    /// </summary>
    public IEnumerable<SecurityKey> CnfDecryptionKeys { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="ICnfDecryptionKeysResolver"/> used to resolve 'cnf' decryption keys.
    /// </summary>
    public ICnfDecryptionKeysResolver CnfDecryptionKeysResolver { get; set; }

    /// <summary>
    /// Default value for the <see cref="SignedHttpRequestLifetime"/>.
    /// </summary>
    public static readonly TimeSpan DefaultSignedHttpRequestLifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Gets or sets the <see cref="IHttpClientProvider"/> used to retrieve a JWK Set.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/rfc7800#section-3.5</remarks>
    public IHttpClientProvider HttpClientProvider { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="INonceValidator"/> used to validate the nonce.
    /// </summary>
    public INonceValidator NonceValidator { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="IPopKeyResolver"/> used to resolve the PoP key.
    /// </summary>
    public IPopKeyResolver PopKeyResolver { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="IPopKeyResolverFromKeyId"/> used to resolve the PoP key by key identifier.
    /// </summary>
    public IPopKeyResolverFromKeyId PopKeyResolverFromKeyId { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether TLS is required when obtaining a JWK set using the 'jku' claim.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/rfc7800#section-3.5</remarks>
    public bool RequireHttpsForJkuResourceRetrieval { get; set; } = true;

    /// <summary>
    /// Gets or sets the signed http request lifetime.
    /// </summary>
    public TimeSpan SignedHttpRequestLifetime
    {
        get
        {
            return _signedHttpRequestLifetime;
        }

        set
        {
            if (value < TimeSpan.Zero)
                throw LogHelper.LogExceptionMessage(new ArgumentOutOfRangeException(nameof(value)));

            _signedHttpRequestLifetime = value;
        }
    }

    /// <summary>
    /// Gets or sets the <see cref="IReplayValidator"/> used to validate replay.
    /// </summary>
    public IReplayValidator ReplayValidator { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="ISignatureValidator"/> used to validate the signature.
    /// </summary>
    public ISignatureValidator SignatureValidator { get; set; }

    /// <summary>
    /// Gets or sets the <see cref="TokenHandler"/> to AccessToken inside the SignedHttpRequest.
    /// </summary>
    public TokenHandler TokenHandler
    {
        get
        {
            return _tokenHandler;
        }

        set
        {
            _tokenHandler = value ?? throw LogHelper.LogArgumentNullException(nameof(value));
        }
    }

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.Ts"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateTs { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.M"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateM { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.U"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateU { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.P"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateP { get; set; } = true;

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.P"/> claim is compared
    /// case-sensitively with the request path.
    /// </summary>
    /// <remarks>
    /// The default is <see langword="true"/>. Set this property to <see langword="false"/> to compare paths
    /// case-insensitively.
    /// </remarks>
    public bool UseCaseSensitivePClaimComparison { get; set; } = DefaultUseCaseSensitivePClaimComparison;

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.Q"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateQ { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.H"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateH { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the <see cref="SignedHttpRequestClaimTypes.B"/> claim should be validated or not.
    /// </summary>
    /// <remarks>https://datatracker.ietf.org/doc/html/draft-ietf-oauth-signed-http-request-03#section-3</remarks>  
    public bool ValidateB { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether claims in <see cref="ClaimsToValidateWhenPresent"/> should be validated if present.
    /// </summary>
    /// <remarks>
    /// Allows for validation of a claim if present, even if the validation option for the claim is set to <c>false</c>.
    /// </remarks>
    public bool ValidatePresentClaims { get; set; }
}

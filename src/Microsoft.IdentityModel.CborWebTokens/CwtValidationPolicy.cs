// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental;

/// <summary>
/// Binds one issuer to its signing keys and audiences for <see cref="CwtTokenHandler"/>.
/// </summary>
/// <remarks>
/// A token is valid only if its <c>iss</c> claim is equal to <see cref="Issuer"/> (ordinal comparison) and its signature
/// verifies with a key that belongs to that issuer: a key from <see cref="SigningKeys"/>, or a key from a configuration
/// whose <see cref="BaseConfiguration.Issuer"/> is equal to <see cref="Issuer"/>. A current, refreshed or last-known-good
/// configuration that names a different issuer is not used.
/// Lifetime validation has no clock skew.
/// For a multi-tenant issuer, use <see cref="TokenValidationParameters"/> with an issuer validator.
/// </remarks>
internal sealed class CwtValidationPolicy
{
    /// <summary>Initializes a policy that accepts tokens signed with static keys.</summary>
    /// <param name="issuer">The only issuer that the policy accepts.</param>
    /// <param name="audiences">The audiences that the policy accepts. A token must contain at least one of them.</param>
    /// <param name="signingKeys">The keys of <paramref name="issuer"/>.</param>
    /// <exception cref="ArgumentNullException">If an argument is null.</exception>
    /// <exception cref="ArgumentException">If an argument is empty, or contains a null or empty element.</exception>
    public CwtValidationPolicy(string issuer, IEnumerable<string> audiences, IEnumerable<SecurityKey> signingKeys)
        : this(issuer, audiences)
    {
        if (signingKeys is null)
            throw new ArgumentNullException(nameof(signingKeys));

        var keys = signingKeys.ToArray();
        if (keys.Length == 0 || Array.Exists(keys, key => key is null))
            throw new ArgumentException("At least one signing key is required, and no key can be null.", nameof(signingKeys));

        SigningKeys = keys;
    }

    /// <summary>Initializes a policy that accepts tokens signed with keys from issuer metadata.</summary>
    /// <param name="issuer">The only issuer that the policy accepts. The configuration must have the same issuer.</param>
    /// <param name="audiences">The audiences that the policy accepts. A token must contain at least one of them.</param>
    /// <param name="configurationManager">The source of the configuration of <paramref name="issuer"/>.</param>
    /// <exception cref="ArgumentNullException">If an argument is null.</exception>
    /// <exception cref="ArgumentException">If an argument is empty, or contains a null or empty element.</exception>
    public CwtValidationPolicy(string issuer, IEnumerable<string> audiences, BaseConfigurationManager configurationManager)
        : this(issuer, audiences)
    {
        ConfigurationManager = configurationManager ?? throw new ArgumentNullException(nameof(configurationManager));
        SigningKeys = Array.Empty<SecurityKey>();
    }

    private CwtValidationPolicy(string issuer, IEnumerable<string> audiences)
    {
        if (issuer is null)
            throw new ArgumentNullException(nameof(issuer));
        if (issuer.Length == 0)
            throw new ArgumentException("The issuer cannot be empty.", nameof(issuer));
        if (audiences is null)
            throw new ArgumentNullException(nameof(audiences));

        var values = audiences.ToArray();
        if (values.Length == 0 || Array.Exists(values, string.IsNullOrEmpty))
            throw new ArgumentException("At least one audience is required, and no audience can be null or empty.", nameof(audiences));

        Issuer = issuer;
        Audiences = values;
        SigningKeys = Array.Empty<SecurityKey>();
    }

    /// <summary>Gets the only issuer that the policy accepts.</summary>
    public string Issuer { get; }

    /// <summary>Gets the audiences that the policy accepts.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>Gets the static signing keys. The list is empty when the policy uses a configuration manager.</summary>
    public IReadOnlyList<SecurityKey> SigningKeys { get; }

    /// <summary>Gets the configuration manager, or null when the policy uses static signing keys.</summary>
    public BaseConfigurationManager? ConfigurationManager { get; }

    /// <summary>Gets or sets the JOSE names of the algorithms that the policy accepts. Null accepts each supported algorithm.</summary>
    public IEnumerable<string>? ValidAlgorithms { get; set; }

    /// <summary>Gets or sets the replay cache. Null disables replay detection.</summary>
    public ITokenReplayCache? TokenReplayCache { get; set; }

    /// <summary>Gets or sets the secondary signature policy. Null ignores secondary signature claims.</summary>
    internal SecondarySignatureValidationParameters? SecondarySignatureValidationParameters { get; set; }

    /// <summary>Gets or sets the factory for verification providers. Null uses <see cref="CryptoProviderFactory.Default"/>.</summary>
    public CryptoProviderFactory? CryptoProviderFactory { get; set; }

    /// <summary>Gets or sets the clock used for lifetime validation.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Gets or sets the claim type of <see cref="System.Security.Claims.ClaimsIdentity.Name"/>. The default is <c>name</c>.</summary>
    public string NameClaimType { get; set; } = "name";

    /// <summary>Gets or sets the claim type for roles. The default is <c>roles</c>.</summary>
    public string RoleClaimType { get; set; } = "roles";

    internal TokenValidationParameters CreateValidationParameters()
    {
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidAudiences = Audiences,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ConfigurationManager = ConfigurationManager,
            ValidAlgorithms = ValidAlgorithms,
            TokenReplayCache = TokenReplayCache,
            ValidateTokenReplay = TokenReplayCache is not null,
            SecondarySignatureValidationParameters = SecondarySignatureValidationParameters,
            ClockSkew = TimeSpan.Zero,
            TimeProvider = TimeProvider ?? throw new InvalidOperationException("CwtValidationPolicy.TimeProvider cannot be null."),
            NameClaimType = NameClaimType,
            RoleClaimType = RoleClaimType,
            ValidateIssuerSigningKey = true,
        };

        if (ConfigurationManager is null)
            parameters.IssuerSigningKeys = SigningKeys;

        if (CryptoProviderFactory is not null)
            parameters.CryptoProviderFactory = CryptoProviderFactory;

        return parameters;
    }
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;
using Xunit;
using static Microsoft.IdentityModel.CborWebTokens.Tests.CwtJwtParityTests;
using Microsoft.IdentityModel.CborWebTokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

public class CwtValidationPolicyTests
{
    private const string Issuer = "https://issuer.example.test";
    private const string OtherIssuer = "https://other.example.test";
    private const string Audience = "api://resource";

    [Fact]
    public async Task StaticKeys_ValidateTokenOfPolicyIssuer()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey });

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(Issuer, result.Issuer);
        Assert.Same(issuer.PublicKey, result.SecurityToken.SigningKey);
        Assert.Equal("Alice", result.ClaimsIdentity.Name);
        Assert.True(result.ClaimsIdentity.HasClaim("roles", "Writer"));
    }

    [Fact]
    public async Task TokenOfAnotherIssuer_FailsWithoutMetadataRetrieval()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var manager = new TestConfigurationManager(Metadata(OtherIssuer, issuer.Jwk));
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, manager);
        var token = issuer.CreateCwt(TokenClaims.Default with { Issuer = OtherIssuer });

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(token, policy);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenInvalidIssuerException>(result.Exception);
        Assert.Equal(0, manager.GetCount);
    }

    [Fact]
    public async Task KeyFromConfigurationOfAnotherIssuer_IsRejected()
    {
        // Arrange: the metadata of another issuer has the signing key. The TokenValidationParameters path accepts
        // the token because ValidIssuer and the configuration keys are independent; the policy binds them.
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var otherMetadata = Metadata(OtherIssuer, issuer.Jwk);
        var token = issuer.CreateCwt(TokenClaims.Default);
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidAudience = Audience,
            ConfigurationManager = new TestConfigurationManager(otherMetadata),
            ValidateIssuerSigningKey = true,
        };
        var manager = new TestConfigurationManager(otherMetadata);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, manager);

        // Act
        var unbound = await new CwtTokenHandler().ValidateTokenAsync(token, parameters);
        var bound = await new CwtTokenHandler().ValidateTokenAsync(token, policy);

        // Assert
        Assert.True(unbound.IsValid, unbound.Exception?.ToString());
        Assert.False(bound.IsValid);
        Assert.IsType<SecurityTokenInvalidIssuerException>(bound.Exception);
        Assert.Null(bound.SecurityToken);
        Assert.Equal(1, manager.RefreshCount);
    }

    [Theory]
    [InlineData(Issuer, true)]
    [InlineData(OtherIssuer, false)]
    public async Task RefreshedConfiguration_IsUsedOnlyForPolicyIssuer(string refreshedIssuer, bool expectValid)
    {
        // Arrange: the current configuration has no key for the token.
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var previous = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId2);
        var manager = new TestConfigurationManager(Metadata(Issuer, previous.Jwk))
        {
            Refreshed = Metadata(refreshedIssuer, issuer.Jwk),
        };
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, manager);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.Equal(expectValid, result.IsValid);
        Assert.Equal(1, manager.RefreshCount);
        if (!expectValid)
            Assert.IsType<SecurityTokenInvalidIssuerException>(result.Exception);
    }

    [Theory]
    [InlineData(Issuer, true)]
    [InlineData("https://third.example.test", false)]
    public async Task LastKnownGoodConfiguration_IsUsedOnlyForPolicyIssuer(string lastKnownGoodIssuer, bool expectValid)
    {
        // Arrange: the current configuration names another issuer and has the token's key.
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var manager = new TestConfigurationManager(Metadata(OtherIssuer, issuer.Jwk))
        {
            LastKnownGoodConfiguration = Metadata(lastKnownGoodIssuer, issuer.Jwk),
        };
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, manager);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.Equal(expectValid, result.IsValid);
        if (!expectValid)
            Assert.IsType<SecurityTokenInvalidIssuerException>(result.Exception);
    }

    [Fact]
    public async Task Policy_AndEquivalentParameters_GiveTheSameResult()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.RsaSsaPssSha256, KeyId1);
        var token = issuer.CreateCwt(TokenClaims.Default);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey });
        var parameters = new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidAudience = Audience,
            IssuerSigningKey = issuer.PublicKey,
            ValidateIssuerSigningKey = true,
            NameClaimType = "name",
            RoleClaimType = "roles",
        };

        // Act
        var fromPolicy = await new CwtTokenHandler().ValidateTokenAsync(token, policy);
        var fromParameters = await new CwtTokenHandler().ValidateTokenAsync(token, parameters);

        // Assert
        Assert.True(fromPolicy.IsValid, fromPolicy.Exception?.ToString());
        Assert.True(fromParameters.IsValid, fromParameters.Exception?.ToString());
        Assert.Equal(fromParameters.Issuer, fromPolicy.Issuer);
        Assert.Equal(fromParameters.ClaimsIdentity.Name, fromPolicy.ClaimsIdentity.Name);
        Assert.Equal(
            fromParameters.ClaimsIdentity.Claims.Select(claim => (claim.Type, claim.Value, claim.Issuer)),
            fromPolicy.ClaimsIdentity.Claims.Select(claim => (claim.Type, claim.Value, claim.Issuer)));
    }

    [Fact]
    public async Task AudienceNotInPolicy_IsRejected()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { "api://other" }, new[] { issuer.PublicKey });

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.IsType<SecurityTokenInvalidAudienceException>(result.Exception);
    }

    [Fact]
    public async Task AlgorithmNotInPolicy_IsRejected()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey })
        {
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(result.Exception.InnerException);
    }

    [Fact]
    public async Task ReplayCache_RejectsSecondUseOfToken()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey })
        {
            TokenReplayCache = new ReplayCache(),
        };
        var token = issuer.CreateCwt(TokenClaims.Default);

        // Act
        var first = await new CwtTokenHandler().ValidateTokenAsync(token, policy);
        var second = await new CwtTokenHandler().ValidateTokenAsync(token, policy);

        // Assert
        Assert.True(first.IsValid, first.Exception?.ToString());
        Assert.IsType<SecurityTokenReplayDetectedException>(second.Exception);
    }

    [Fact]
    public async Task Lifetime_HasNoClockSkew()
    {
        // Arrange: two minutes after exp, inside the default TokenValidationParameters skew.
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var token = issuer.CreateCwt(TokenClaims.Default);
        var afterExpiry = DateTimeOffset.UtcNow.AddHours(1).AddMinutes(2);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey })
        {
            TimeProvider = new FixedTimeProvider(afterExpiry),
        };
        var parameters = policy.CreateValidationParameters();
        parameters.ClockSkew = TokenValidationParameters.DefaultClockSkew;

        // Act
        var withPolicy = await new CwtTokenHandler().ValidateTokenAsync(token, policy);
        var withDefaultSkew = await new CwtTokenHandler().ValidateTokenAsync(token, parameters);

        // Assert
        Assert.IsType<SecurityTokenExpiredException>(withPolicy.Exception);
        Assert.True(withDefaultSkew.IsValid, withDefaultSkew.Exception?.ToString());
    }

    [Fact]
    public async Task RequiredSecondarySignature_IsEnforced()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey })
        {
            SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters { RequireSignature = true },
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.False(result.IsValid);
        Assert.Null(result.SecondarySigningKey);
    }

    [Fact]
    public async Task TimeProvider_IsUsedForLifetime()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new[] { issuer.PublicKey })
        {
            TimeProvider = new FixedTimeProvider(DateTimeOffset.UtcNow.AddDays(1)),
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);

        // Assert
        Assert.IsType<SecurityTokenExpiredException>(result.Exception);
    }

    [Fact]
    public void Constructor_RejectsMissingIssuerAudienceOrKeys()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var audiences = new[] { Audience };
        var keys = new[] { issuer.PublicKey };

        // Act and assert
        Assert.Throws<ArgumentNullException>("issuer", () => new CwtValidationPolicy(null!, audiences, keys));
        Assert.Throws<ArgumentException>("issuer", () => new CwtValidationPolicy(string.Empty, audiences, keys));
        Assert.Throws<ArgumentException>("audiences", () => new CwtValidationPolicy(Issuer, Array.Empty<string>(), keys));
        Assert.Throws<ArgumentException>("audiences", () => new CwtValidationPolicy(Issuer, new[] { string.Empty }, keys));
        Assert.Throws<ArgumentException>("signingKeys", () => new CwtValidationPolicy(Issuer, audiences, Array.Empty<SecurityKey>()));
        Assert.Throws<ArgumentException>("signingKeys", () => new CwtValidationPolicy(Issuer, audiences, new SecurityKey[] { null! }));
        Assert.Throws<ArgumentNullException>("configurationManager", () => new CwtValidationPolicy(Issuer, audiences, (BaseConfigurationManager)null!));
    }

    private sealed class ReplayCache : ITokenReplayCache
    {
        private readonly HashSet<string> _tokens = new(StringComparer.Ordinal);

        public bool TryAdd(string securityToken, DateTime expiresOn) => _tokens.Add(securityToken);

        public bool TryFind(string securityToken) => _tokens.Contains(securityToken);
    }

    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}

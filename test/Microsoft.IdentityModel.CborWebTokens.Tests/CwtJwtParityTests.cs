// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Validators;
using Xunit;
using Microsoft.IdentityModel.CborWebTokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

// Each case creates a JWT and a CWT with the same claims, key, algorithm and policy, and compares the results
// from JsonWebTokenHandler and CwtTokenHandler.
public class CwtJwtParityTests
{
    private const string Issuer = "https://issuer.example.test";
    private const string Audience = "api://resource";

    // Entra-style kids: the JWKS has the base64url of a 20-byte thumbprint, and the COSE kid has the raw bytes.
    // The bytes of KeyId1 are not valid UTF-8.
    internal const string KeyId1 = "-jyRB9JeiBvEYC_pE3q1Rg2eWKE";
    internal const string KeyId2 = "wBFajyfjlG0L-EJ82TUepoBLb-I";
    private const string TenantA = "11111111-1111-1111-1111-111111111111";
    private const string TenantB = "22222222-2222-2222-2222-222222222222";
    private const string EntraIssuerTemplate = "https://login.microsoftonline.com/{tenantid}/v2.0";
    private const string EntraAuthority = "https://login.microsoftonline.com/common/v2.0";

    public static TheoryData<string> Algorithms => new()
    {
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512,
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
    };

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task Algorithm_AllowedByPolicy_ValidatesInBothFormats(string algorithm)
    {
        // Arrange
        using var issuer = TestIssuer.Create(algorithm, KeyId1);

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () => StaticParameters(issuer.PublicKey));

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.Equal(algorithm, ((CwtSecurityToken)results.Cwt.SecurityToken).Algorithm);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task Algorithm_RejectedByPolicy_FailsInBothFormats(string algorithm)
    {
        // Arrange
        using var issuer = TestIssuer.Create(algorithm, KeyId1);
        var allowed = algorithm == SecurityAlgorithms.RsaSha256 ? SecurityAlgorithms.EcdsaSha256 : SecurityAlgorithms.RsaSha256;

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var parameters = StaticParameters(issuer.PublicKey);
            parameters.ValidAlgorithms = new[] { allowed };
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: false);
        Assert.IsType<SecurityTokenInvalidSignatureException>(results.Cwt.Exception);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(results.Cwt.Exception.InnerException);
    }

    [Theory]
    [InlineData(SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.RsaSsaPssSha256)]
    [InlineData(SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.EcdsaSha256)]
    [InlineData(SecurityAlgorithms.RsaSha256, SecurityAlgorithms.EcdsaSha384)]
    public async Task Algorithm_WithWrongKeyType_FailsInBothFormats(string tokenAlgorithm, string keyAlgorithm)
    {
        // Arrange
        using var issuer = TestIssuer.Create(tokenAlgorithm, KeyId1);
        using var other = TestIssuer.Create(keyAlgorithm, KeyId1);

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () => StaticParameters(other.PublicKey));

        // Assert
        AssertSameOutcome(results, expectValid: false);
    }

    [MlDsaTheory]
    [InlineData(SecurityAlgorithms.MlDsa44)]
    [InlineData(SecurityAlgorithms.MlDsa65)]
    [InlineData(SecurityAlgorithms.MlDsa87)]
    public async Task Algorithm_MlDsa_ValidatesInBothFormats(string algorithm)
    {
        // Arrange
        using var issuer = TestIssuer.Create(algorithm, KeyId1);

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () => StaticParameters(issuer.PublicKey));

        // Assert
        AssertSameOutcome(results, expectValid: true);
    }

    [Fact]
    public async Task Discovery_UsesMetadataIssuerAndJwksKeysInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var metadata = Metadata(Issuer, issuer.Jwk);
        var managers = new List<TestConfigurationManager>();

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
            ConfigurationParameters(Track(managers, new TestConfigurationManager(metadata))));

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.Equal(results.Jwt.SecurityToken.SigningKey.GetType(), results.Cwt.SecurityToken.SigningKey.GetType());
        Assert.Equal(managers[0].GetCount, managers[1].GetCount);
        Assert.Equal(0, managers[1].RefreshCount);
    }

    [Fact]
    public async Task Discovery_RsaJwkWithCertificate_ResolvesTheSameKeyInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.CreateRsaWithCertificate(KeyId1);
        var metadata = Metadata(Issuer, issuer.Jwk);
        Assert.Equal(2, metadata.SigningKeys.Count(key => key.KeyId == KeyId1));

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
            ConfigurationParameters(new TestConfigurationManager(metadata)));

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.IsType<X509SecurityKey>(results.Cwt.SecurityToken.SigningKey);
    }

    [Theory]
    [InlineData("new-kid")]
    [InlineData("same-kid")]
    public async Task Rollover_RefreshesAndRetriesWithRefreshedConfigurationInBothFormats(string rollover)
    {
        // Arrange
        using var oldIssuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var newIssuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, rollover == "new-kid" ? KeyId2 : KeyId1);
        var current = Metadata(Issuer, oldIssuer.Jwk);
        var refreshed = Metadata(Issuer, newIssuer.Jwk);
        var managers = new List<TestConfigurationManager>();
        var recorders = new List<CallbackRecorder>();

        // Act
        var results = await ValidateBoth(newIssuer, TokenClaims.Default, () =>
        {
            var parameters = ConfigurationParameters(Track(managers, new TestConfigurationManager(current) { Refreshed = refreshed }));
            Track(recorders, new CallbackRecorder()).Attach(parameters);
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.All(managers, manager => Assert.Equal(1, manager.RefreshCount));
        // After key-not-found, both handlers validate the issuer before they report the failure.
        var firstAttempt = rollover == "new-kid"
            ? new (string, BaseConfiguration?)[] { ("resolver", current), ("issuer", current) }
            : new (string, BaseConfiguration?)[] { ("resolver", current) };
        var expected = firstAttempt.Concat(new (string, BaseConfiguration?)[]
        {
            ("resolver", refreshed), ("signing-key", refreshed), ("issuer", refreshed),
        });
        Assert.Equal(recorders[0].Calls, recorders[1].Calls);
        Assert.Equal(expected, recorders[1].Calls);
    }

    [Fact]
    public async Task Refresh_ThatReturnsTheSameConfiguration_DoesNotRetryInBothFormats()
    {
        // Arrange
        using var trusted = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var untrusted = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var metadata = Metadata(Issuer, trusted.Jwk);
        var recorders = new List<CallbackRecorder>();

        // Act
        var results = await ValidateBoth(untrusted, TokenClaims.Default, () =>
        {
            var parameters = ConfigurationParameters(new TestConfigurationManager(metadata));
            Track(recorders, new CallbackRecorder()).Attach(parameters);
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: false);
        Assert.IsType<SecurityTokenInvalidSignatureException>(results.Cwt.Exception);
        Assert.Equal(recorders[0].Calls, recorders[1].Calls);
        Assert.Single(recorders[1].Calls);
    }

    [Fact]
    public async Task LastKnownGood_RecoversFromWrongCurrentIssuerInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var current = Metadata("https://other.example.test", issuer.Jwk);
        var lastKnownGood = Metadata(Issuer, issuer.Jwk);
        var recorders = new List<CallbackRecorder>();

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var parameters = ConfigurationParameters(new TestConfigurationManager(current) { LastKnownGoodConfiguration = lastKnownGood });
            Track(recorders, new CallbackRecorder()).Attach(parameters);
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: true);
        var expected = new (string, BaseConfiguration?)[]
        {
            ("resolver", current), ("signing-key", current), ("issuer", current),
            ("resolver", lastKnownGood), ("signing-key", lastKnownGood), ("issuer", lastKnownGood),
        };
        Assert.Equal(recorders[0].Calls, recorders[1].Calls);
        Assert.Equal(expected, recorders[1].Calls);
    }

    [Fact]
    public async Task LastKnownGood_IsNotUsedForConfigurationIndependentFailureInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var current = Metadata(Issuer, issuer.Jwk);
        var lastKnownGood = Metadata("https://other.example.test", issuer.Jwk);
        var claims = TokenClaims.Default with { Audience = "api://other" };

        // Act
        var results = await ValidateBoth(issuer, claims, () =>
            ConfigurationParameters(new TestConfigurationManager(current) { LastKnownGoodConfiguration = lastKnownGood }));

        // Assert
        AssertSameOutcome(results, expectValid: false);
        Assert.IsType<SecurityTokenInvalidAudienceException>(results.Cwt.Exception);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MetadataRetrievalFailure_UsesStaticParametersInBothFormats(bool staticKey)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var parameters = ConfigurationParameters(new TestConfigurationManager(Metadata(Issuer, issuer.Jwk))
            {
                Failure = new InvalidOperationException("metadata unavailable"),
            });
            parameters.ValidIssuer = Issuer;
            if (staticKey)
                parameters.IssuerSigningKey = issuer.PublicKey;
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: staticKey);
    }

    [Theory]
    [InlineData("api://resource/", false, true, true)]
    [InlineData("api://resource/", false, false, false)]
    [InlineData("API://RESOURCE", true, false, true)]
    [InlineData("API://RESOURCE", false, false, false)]
    public async Task AudienceOptions_AreAppliedInBothFormats(string audience, bool ignoreCase, bool ignoreSlash, bool valid)
    {
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var parameters = StaticParameters(issuer.PublicKey);
            parameters.ValidAudience = audience;
            parameters.IgnoreCaseWhenValidatingAudience = ignoreCase;
            parameters.IgnoreTrailingSlashWhenValidatingAudience = ignoreSlash;
            return parameters;
        });

        AssertSameOutcome(results, valid);
        var policy = new CwtValidationPolicy(Issuer, [audience], [issuer.PublicKey]);
        var strict = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(TokenClaims.Default), policy);
        Assert.False(strict.IsValid);
        Assert.IsType<SecurityTokenInvalidAudienceException>(strict.Exception);
    }

    [Fact]
    public async Task WrongIssuer_FailsInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var claims = TokenClaims.Default with { Issuer = "https://untrusted.example.test" };

        // Act
        var results = await ValidateBoth(issuer, claims, () => ConfigurationParameters(new TestConfigurationManager(Metadata(Issuer, issuer.Jwk))));

        // Assert
        AssertSameOutcome(results, expectValid: false);
        Assert.IsType<SecurityTokenInvalidIssuerException>(results.Cwt.Exception);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task IncludeTokenOnFailedValidation_ReturnsTheTokenInBothFormats(bool include)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var claims = TokenClaims.Default with { Issuer = "https://untrusted.example.test" };

        // Act
        var results = await ValidateBoth(issuer, claims, () =>
        {
            var parameters = StaticParameters(issuer.PublicKey);
            parameters.IncludeTokenOnFailedValidation = include;
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid: false);
        Assert.Equal(include, results.Jwt.TokenOnFailedValidation is not null);
        Assert.Equal(include, results.Cwt.TokenOnFailedValidation is CwtSecurityToken);
    }

    [Theory]
    [InlineData(TenantA, true)]
    [InlineData(TenantB, false)]
    // Without tid, both formats take the tenant from the issuer.
    [InlineData(null, true)]
    public async Task EntraTenantIssuer_UsesTheTidClaimInBothFormats(string? tenantId, bool expectValid)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var claims = TokenClaims.Default with { Issuer = EntraIssuer(TenantA), TenantId = tenantId };
        var metadata = Metadata(EntraIssuerTemplate, issuer.Jwk);

        // Act
        var results = await ValidateBoth(issuer, claims, () =>
        {
            var parameters = StaticParameters(issuer.PublicKey);
            parameters.ValidIssuer = null;
            parameters.IssuerValidatorAsync = AadIssuerValidator
                .GetAadIssuerValidator(EntraAuthority, null, _ => new TestConfigurationManager(metadata)).ValidateAsync;
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid);
        if (!expectValid)
            Assert.IsType<SecurityTokenInvalidIssuerException>(results.Cwt.Exception);
    }

    [Theory]
    [InlineData(EntraIssuerTemplate, true)]
    [InlineData("https://login.microsoftonline.com/" + TenantA + "/v2.0", true)]
    [InlineData("https://login.microsoftonline.com/" + TenantB + "/v2.0", false)]
    public async Task EntraSigningKeyIssuer_IsCheckedAgainstTheTokenTenantInBothFormats(string keyIssuer, bool expectValid)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        issuer.Jwk.AdditionalData[OpenIdProviderMetadataNames.Issuer] = keyIssuer;
        var claims = TokenClaims.Default with { Issuer = EntraIssuer(TenantA), TenantId = TenantA };
        var metadata = Metadata(EntraIssuerTemplate, issuer.Jwk);

        // Act
        var results = await ValidateBoth(issuer, claims, () =>
        {
            var parameters = ConfigurationParameters(new TestConfigurationManager(metadata));
            parameters.IssuerValidatorAsync = AadIssuerValidator
                .GetAadIssuerValidator(EntraAuthority, null, _ => new TestConfigurationManager(metadata)).ValidateAsync;
            parameters.EnableAadSigningKeyIssuerValidation();
            return parameters;
        });

        // Assert
        AssertSameOutcome(results, expectValid);
        if (!expectValid)
            Assert.IsType<SecurityTokenInvalidIssuerException>(results.Cwt.Exception);
    }

    [Theory]
    [InlineData(new[] { "Reader", "Writer" }, "read write")]
    [InlineData(new[] { "Reader" }, "read")]
    [InlineData(new[] { "Writer" }, "write")]
    public async Task EquivalentClaims_ProduceTheSameAuthorizationDecision(string[] roles, string scope)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var claims = TokenClaims.Default with { Roles = roles, Scope = scope };

        // Act
        var results = await ValidateBoth(issuer, claims, () => StaticParameters(issuer.PublicKey));

        // Assert
        AssertSameOutcome(results, expectValid: true);
        var jwt = new ClaimsPrincipal(results.Jwt.ClaimsIdentity);
        var cwt = new ClaimsPrincipal(results.Cwt.ClaimsIdentity);
        Assert.Equal(jwt.Identity!.Name, cwt.Identity!.Name);
        Assert.Equal(Authorize(jwt), Authorize(cwt));
        foreach (var role in new[] { "Reader", "Writer", "Administrator" })
            Assert.Equal(jwt.IsInRole(role), cwt.IsInRole(role));
        foreach (var type in new[] { "name", "roles", "scp", "sub", "tid" })
            Assert.Equal(ClaimValues(jwt, type), ClaimValues(cwt, type));

        static bool Authorize(ClaimsPrincipal principal) =>
            principal.IsInRole("Writer") && principal.FindFirst("scp")!.Value.Split(' ').Contains("write");

        static string[] ClaimValues(ClaimsPrincipal principal, string type) =>
            principal.FindAll(type).Select(claim => claim.Value).OrderBy(value => value, StringComparer.Ordinal).ToArray();
    }

    [Theory]
    [InlineData(1)]
    [InlineData(200)]
    public async Task EquivalentGroups_ProduceTheSameAuthorizationDecision(int groupCount)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var groups = Enumerable.Range(1, groupCount).Select(Group).ToArray();
        var claims = TokenClaims.Default with { Groups = groups };

        // Act
        var results = await ValidateBoth(issuer, claims, () => StaticParameters(issuer.PublicKey));

        // Assert
        AssertSameOutcome(results, expectValid: true);
        var jwt = new ClaimsPrincipal(results.Jwt.ClaimsIdentity);
        var cwt = new ClaimsPrincipal(results.Cwt.ClaimsIdentity);
        Assert.Equal(groupCount, cwt.FindAll("groups").Count());
        var token = Assert.IsType<CwtSecurityToken>(results.Cwt.SecurityToken);
        Assert.False(token.TryGetPayloadValue<Guid[]>("groups", out _));
        Assert.True(token.TryGetPayloadValue<object>("groups", out var raw));
        var exported = Assert.IsType<string[]>(raw);
        exported[0] = "changed";
        Assert.True(token.TryGetPayloadValue<string[]>("groups", out var original));
        Assert.Equal(groups, original);
        Assert.All(cwt.FindAll("groups"), claim => Assert.Same(results.Cwt.ClaimsIdentity, claim.Subject));
        Assert.Equal(GroupValues(jwt), GroupValues(cwt));
        foreach (var group in new[] { Group(1), Group(groupCount), Group(groupCount + 1) })
            Assert.Equal(jwt.HasClaim("groups", group), cwt.HasClaim("groups", group));

        static string Group(int index) => new Guid(index, 0, 0, new byte[8]).ToString();

        static string[] GroupValues(ClaimsPrincipal principal) =>
            principal.FindAll("groups").Select(claim => claim.Value).OrderBy(value => value, StringComparer.Ordinal).ToArray();
    }

    [Fact]
    public async Task SecondarySignature_KeyOnlyInLastKnownGood_RecoversInBothFormats()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var secondary = SecondaryIssuer.Create();
        var current = Metadata(Issuer, issuer.Jwk);
        var lastKnownGood = Metadata(Issuer, issuer.Jwk);
        lastKnownGood.SigningKeys.Add(secondary.Credentials.Key);
        var managers = new List<TestConfigurationManager>();

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var parameters = ConfigurationParameters(Track(managers,
                new TestConfigurationManager(current) { LastKnownGoodConfiguration = lastKnownGood }));
            parameters.SecondarySignatureValidationParameters = SecondaryParameters();
            return parameters;
        }, secondary.Credentials);

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.Same(secondary.Credentials.Key, results.Jwt.SecondarySigningKey);
        Assert.Same(secondary.Credentials.Key, results.Cwt.SecondarySigningKey);
        Assert.Equal(managers[0].RefreshCount, managers[1].RefreshCount);
    }

    [Fact]
    public async Task SecondarySignatureValidator_IsRetriedWithLastKnownGoodInBothFormats()
    {
        // Arrange: no configuration has the secondary key; the callback resolves it only for the last-known-good snapshot.
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var secondary = SecondaryIssuer.Create();
        var current = Metadata(Issuer, issuer.Jwk);
        var lastKnownGood = Metadata(Issuer, issuer.Jwk);
        var calls = new List<List<BaseConfiguration?>>();

        // Act
        var results = await ValidateBoth(issuer, TokenClaims.Default, () =>
        {
            var seen = Track(calls, new List<BaseConfiguration?>());
            var parameters = ConfigurationParameters(new TestConfigurationManager(current) { LastKnownGoodConfiguration = lastKnownGood });
            parameters.SecondarySignatureValidationParameters = SecondaryParameters();
            parameters.SecondarySignatureValidationParameters.SignatureValidator = (_, _, configuration, _) =>
            {
                seen.Add(configuration);
                return ReferenceEquals(configuration, lastKnownGood)
                    ? secondary.Credentials.Key
                    : throw new SecurityTokenSignatureKeyNotFoundException("The secondary key is not available.");
            };
            return parameters;
        }, secondary.Credentials);

        // Assert
        AssertSameOutcome(results, expectValid: true);
        Assert.Equal(calls[0], calls[1]);
        Assert.Same(current, calls[1][0]);
        Assert.Same(lastKnownGood, calls[1][^1]);
    }

    private static SecondarySignatureValidationParameters SecondaryParameters() => new()
    {
        RequireSignature = true,
        ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
    };

    private static string EntraIssuer(string tenantId) => $"https://login.microsoftonline.com/{tenantId}/v2.0";

    private static T Track<T>(List<T> items, T item)
    {
        items.Add(item);
        return item;
    }

    private static async Task<(TokenValidationResult Jwt, TokenValidationResult Cwt)> ValidateBoth(
        TestIssuer issuer, TokenClaims claims, Func<TokenValidationParameters> createParameters, SigningCredentials? secondary = null)
    {
        var jwt = await new JsonWebTokenHandler().ValidateTokenAsync(issuer.CreateJwt(claims, secondary), createParameters());
        var cwt = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateCwt(claims, secondary: secondary), createParameters());
        return (jwt, cwt);
    }

    private static void AssertSameOutcome((TokenValidationResult Jwt, TokenValidationResult Cwt) results, bool expectValid)
    {
        Assert.True(results.Jwt.IsValid == expectValid, $"JWT: {results.Jwt.Exception} CWT: {results.Cwt.Exception}");
        Assert.True(results.Cwt.IsValid == expectValid, $"CWT: {results.Cwt.Exception}");
        Assert.Equal(results.Jwt.Exception?.GetType(), results.Cwt.Exception?.GetType());
        Assert.Equal(expectValid, results.Cwt.ClaimsIdentity is not null);
    }

    private static TokenValidationParameters StaticParameters(SecurityKey key) => new()
    {
        ValidIssuer = Issuer,
        ValidAudience = Audience,
        IssuerSigningKey = key,
        ValidateIssuerSigningKey = true,
        ClockSkew = TimeSpan.Zero,
        NameClaimType = "name",
        RoleClaimType = "roles",
    };

    private static TokenValidationParameters ConfigurationParameters(TestConfigurationManager manager) => new()
    {
        ConfigurationManager = manager,
        ValidAudience = Audience,
        ValidateIssuerSigningKey = true,
        ClockSkew = TimeSpan.Zero,
        NameClaimType = "name",
        RoleClaimType = "roles",
    };

    // Builds metadata as OpenIdConnectConfigurationRetriever does: the signing keys come from the JWKS.
    internal static OpenIdConnectConfiguration Metadata(string issuer, params JsonWebKey[] keys)
    {
        var configuration = new OpenIdConnectConfiguration { Issuer = issuer, JsonWebKeySet = new JsonWebKeySet() };
        foreach (var key in keys)
            configuration.JsonWebKeySet.Keys.Add(key);
        foreach (var key in configuration.JsonWebKeySet.GetSigningKeys())
            configuration.SigningKeys.Add(key);
        return configuration;
    }

    internal sealed record TokenClaims(string Issuer, string Audience, string Subject, string Name, string[] Roles, string Scope, string? TenantId,
        string[]? Groups = null)
    {
        public static TokenClaims Default { get; } = new(CwtJwtParityTests.Issuer, CwtJwtParityTests.Audience, "alice",
            "Alice", new[] { "Reader", "Writer" }, "read write", TenantA);
    }

    internal sealed class SecondaryIssuer : IDisposable
    {
        private readonly ECDsa _key;

        private SecondaryIssuer(ECDsa key)
        {
            _key = key;
            Credentials = new SigningCredentials(new ECDsaSecurityKey(key) { KeyId = "secondary-1" }, SecurityAlgorithms.EcdsaSha256);
        }

        public SigningCredentials Credentials { get; }

        public static SecondaryIssuer Create() => new(ECDsa.Create(ECCurve.NamedCurves.nistP256));

        public void Dispose() => _key.Dispose();
    }

    internal sealed class TestIssuer : IDisposable
    {
        private static readonly Dictionary<string, int> CoseAlgorithms = new()
        {
            [SecurityAlgorithms.EcdsaSha256] = -7,
            [SecurityAlgorithms.EcdsaSha384] = -35,
            [SecurityAlgorithms.EcdsaSha512] = -36,
            [SecurityAlgorithms.RsaSsaPssSha256] = -37,
            [SecurityAlgorithms.RsaSsaPssSha384] = -38,
            [SecurityAlgorithms.RsaSsaPssSha512] = -39,
            [SecurityAlgorithms.RsaSha256] = -257,
            [SecurityAlgorithms.RsaSha384] = -258,
            [SecurityAlgorithms.RsaSha512] = -259,
            [SecurityAlgorithms.MlDsa44] = -48,
            [SecurityAlgorithms.MlDsa65] = -49,
            [SecurityAlgorithms.MlDsa87] = -50,
        };

        private readonly IDisposable[] _resources;

        private TestIssuer(string algorithm, SecurityKey privateKey, SecurityKey publicKey, JsonWebKey jwk, params IDisposable[] resources)
        {
            Credentials = new SigningCredentials(privateKey, algorithm);
            PublicKey = publicKey;
            Jwk = jwk;
            _resources = resources;
        }

        public SigningCredentials Credentials { get; }

        public SecurityKey PublicKey { get; }

        public JsonWebKey Jwk { get; }

        public static TestIssuer Create(string algorithm, string keyId)
        {
            if (algorithm.StartsWith("ES", StringComparison.Ordinal))
            {
                var curve = algorithm switch
                {
                    SecurityAlgorithms.EcdsaSha256 => ECCurve.NamedCurves.nistP256,
                    SecurityAlgorithms.EcdsaSha384 => ECCurve.NamedCurves.nistP384,
                    _ => ECCurve.NamedCurves.nistP521,
                };
                var privateKey = ECDsa.Create(curve);
                var publicKey = ECDsa.Create(privateKey.ExportParameters(false));
                var publicSecurityKey = new ECDsaSecurityKey(publicKey) { KeyId = keyId };
                return new TestIssuer(algorithm, new ECDsaSecurityKey(privateKey) { KeyId = keyId }, publicSecurityKey,
                    JsonWebKeyConverter.ConvertFromECDsaSecurityKey(publicSecurityKey), privateKey, publicKey);
            }

            if (algorithm.StartsWith("ML-DSA", StringComparison.Ordinal))
            {
                var parameterSet = algorithm switch
                {
                    SecurityAlgorithms.MlDsa44 => MLDsaAlgorithm.MLDsa44,
                    SecurityAlgorithms.MlDsa65 => MLDsaAlgorithm.MLDsa65,
                    _ => MLDsaAlgorithm.MLDsa87,
                };
                var privateKey = MLDsa.GenerateKey(parameterSet);
                var publicKey = MLDsa.ImportMLDsaPublicKey(parameterSet, privateKey.ExportMLDsaPublicKey());
                return new TestIssuer(algorithm, new MlDsaSecurityKey(privateKey) { KeyId = keyId },
                    new MlDsaSecurityKey(publicKey) { KeyId = keyId }, new JsonWebKey { Kid = keyId }, privateKey, publicKey);
            }

            var rsa = RSA.Create(2048);
            var rsaPublic = new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = keyId };
            return new TestIssuer(algorithm, new RsaSecurityKey(rsa) { KeyId = keyId }, rsaPublic,
                JsonWebKeyConverter.ConvertFromRSASecurityKey(rsaPublic), rsa);
        }

        // A JWK with x5c produces both an X509SecurityKey and an RsaSecurityKey for the same key ID.
        public static TestIssuer CreateRsaWithCertificate(string keyId)
        {
            var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=cwt-parity", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
            var rsaPublic = new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = keyId };
            var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(rsaPublic);
            jwk.X5c.Add(Convert.ToBase64String(certificate.RawData));
            return new TestIssuer(SecurityAlgorithms.RsaSha256, new RsaSecurityKey(rsa) { KeyId = keyId }, rsaPublic, jwk, rsa, certificate);
        }

        public string CreateJwt(TokenClaims claims, SigningCredentials? secondary = null)
        {
            var now = DateTime.UtcNow;
            var payload = new Dictionary<string, object>
            {
                ["sub"] = claims.Subject,
                ["name"] = claims.Name,
                ["roles"] = claims.Roles,
                ["scp"] = claims.Scope,
            };
            if (claims.TenantId is not null)
                payload["tid"] = claims.TenantId;
            if (claims.Groups is not null)
                payload["groups"] = claims.Groups;
            return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = claims.Issuer,
                Audience = claims.Audience,
                IssuedAt = now.AddMinutes(-1),
                NotBefore = now.AddMinutes(-1),
                Expires = now.AddHours(1),
                Claims = payload,
                SigningCredentials = Credentials,
                SecondarySigningCredentials = secondary,
            });
        }

        // With secondary credentials, xms_sig2 is the final entry and signs the Sig_structure of the payload without it.
        public string CreateCwt(TokenClaims claims, int? coseAlgorithm = null, byte[]? keyId = null, int tag = 18,
            Func<byte[], byte[]>? signer = null, SigningCredentials? secondary = null)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var protectedHeaders = ProtectedHeaders(coseAlgorithm ?? CoseAlgorithms[Credentials.Algorithm],
                keyId ?? Base64UrlEncoder.DecodeBytes(Credentials.Key.KeyId));
            var secondarySignature = secondary is null ? null : Sign(secondary, SignatureStructure(protectedHeaders, WritePayload(null)));
            return CreateCoseSign1(WritePayload(secondarySignature), protectedHeaders, tag, signer);

            byte[] WritePayload(byte[]? secondarySignature)
            {
                var payload = new CborWriter();
                payload.WriteStartMap(9 + (claims.TenantId is null ? 0 : 1) + (claims.Groups is null ? 0 : 1)
                    + (secondary is null ? 0 : 2) + (secondarySignature is null ? 0 : 1));
                payload.WriteInt32(1); payload.WriteTextString(claims.Issuer);
                payload.WriteInt32(2); payload.WriteTextString(claims.Subject);
                payload.WriteInt32(3); payload.WriteTextString(claims.Audience);
                payload.WriteInt32(4); payload.WriteInt64(now + 3600);
                payload.WriteInt32(5); payload.WriteInt64(now - 60);
                payload.WriteInt32(6); payload.WriteInt64(now - 60);
                payload.WriteInt32(9); payload.WriteTextString(claims.Scope);
                payload.WriteInt32(-65543); payload.WriteTextString(claims.Name);
                payload.WriteInt32(-68001); payload.WriteStartArray(claims.Roles.Length);
                foreach (var role in claims.Roles)
                    payload.WriteTextString(role);
                payload.WriteEndArray();
                if (claims.TenantId is not null)
                {
                    payload.WriteInt32(-65541); payload.WriteTextString(claims.TenantId);
                }
                if (claims.Groups is not null)
                {
                    // Groups use the binary form: 16-byte UUIDs in network order.
                    payload.WriteInt32(-68002); payload.WriteStartArray(claims.Groups.Length);
                    foreach (var group in claims.Groups)
                        payload.WriteByteString(Convert.FromHexString(Guid.Parse(group).ToString("N")));
                    payload.WriteEndArray();
                }
                if (secondary is not null)
                {
                    payload.WriteTextString("xms_alg2"); payload.WriteTextString(secondary.Algorithm);
                    payload.WriteTextString("xms_kid2"); payload.WriteTextString(secondary.Key.KeyId);
                }
                if (secondarySignature is not null)
                {
                    payload.WriteTextString("xms_sig2"); payload.WriteByteString(secondarySignature);
                }
                payload.WriteEndMap();
                return payload.Encode();
            }
        }

        private static byte[] ProtectedHeaders(int coseAlgorithm, byte[] keyId)
        {
            var headers = new CborWriter();
            headers.WriteStartMap(2);
            headers.WriteInt32(1); headers.WriteInt32(coseAlgorithm);
            headers.WriteInt32(4); headers.WriteByteString(keyId);
            headers.WriteEndMap();
            return headers.Encode();
        }

        private static byte[] SignatureStructure(byte[] protectedHeaders, byte[] payload)
        {
            var sigStructure = new CborWriter();
            sigStructure.WriteStartArray(4);
            sigStructure.WriteTextString("Signature1");
            sigStructure.WriteByteString(protectedHeaders);
            sigStructure.WriteByteString(Array.Empty<byte>());
            sigStructure.WriteByteString(payload);
            sigStructure.WriteEndArray();
            return sigStructure.Encode();
        }

        private static byte[] Sign(SigningCredentials credentials, byte[] input)
        {
            var factory = credentials.Key.CryptoProviderFactory;
            var provider = factory.CreateForSigning(credentials.Key, credentials.Algorithm);
            try
            {
                return provider.Sign(input);
            }
            finally
            {
                factory.ReleaseSignatureProvider(provider);
            }
        }

        // Builds COSE_Sign1 by hand because System.Security.Cryptography.Cose cannot sign with the ESP labels.
        private string CreateCoseSign1(byte[] payload, byte[] protectedHeaders, int tag, Func<byte[], byte[]>? signer)
        {
            var sigStructure = SignatureStructure(protectedHeaders, payload);
            var signature = signer is not null ? signer(sigStructure) : Sign(Credentials, sigStructure);

            var token = new CborWriter();
            token.WriteTag((CborTag)tag);
            token.WriteStartArray(4);
            token.WriteByteString(protectedHeaders);
            token.WriteStartMap(0); token.WriteEndMap();
            token.WriteByteString(payload);
            token.WriteByteString(signature);
            token.WriteEndArray();
            return Base64UrlEncoder.Encode(token.Encode());
        }

        public void Dispose()
        {
            foreach (var resource in _resources)
                resource.Dispose();
        }
    }

    // Records the configuration that each configuration-aware callback receives, in call order.
    private sealed class CallbackRecorder
    {
        public List<(string Callback, BaseConfiguration? Configuration)> Calls { get; } = new();

        public void Attach(TokenValidationParameters parameters)
        {
            parameters.IssuerSigningKeyResolverUsingConfiguration = (_, _, kid, _, configuration) =>
            {
                Calls.Add(("resolver", configuration));
                return configuration?.SigningKeys.Where(key => key.KeyId == kid).ToArray() ?? Array.Empty<SecurityKey>();
            };
            parameters.IssuerSigningKeyValidatorUsingConfiguration = (_, _, _, configuration) =>
            {
                Calls.Add(("signing-key", configuration));
                return true;
            };
            parameters.IssuerValidatorUsingConfiguration = (issuer, _, _, configuration) =>
            {
                Calls.Add(("issuer", configuration));
                return issuer == configuration?.Issuer ? issuer : throw new SecurityTokenInvalidIssuerException("Issuer does not match the configuration.");
            };
        }
    }
}

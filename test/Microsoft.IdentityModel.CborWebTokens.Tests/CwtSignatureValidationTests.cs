// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.Tokens;
using Xunit;
using TestIssuer = Microsoft.IdentityModel.CborWebTokens.Tests.CwtJwtParityTests.TestIssuer;
using TokenClaims = Microsoft.IdentityModel.CborWebTokens.Tests.CwtJwtParityTests.TokenClaims;
using Microsoft.IdentityModel.CborWebTokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

// CWT rules that have no JWT equivalent: COSE algorithm labels, COSE key constraints and the COSE kid.
public class CwtSignatureValidationTests
{
    private const string KeyId1 = CwtJwtParityTests.KeyId1;
    private static readonly AsyncLocal<List<string>?> s_telemetryErrors = new();
    private static readonly MeterListener s_listener = StartListener();

    [Fact]
    public async Task RegisteredAlgorithm_RequiresMatchingRegistrationProviderAndPolicy()
    {
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var encoded = issuer.CreateCwt(TokenClaims.Default, -70001);
        var handler = new CwtTokenHandler();
        var parameters = Parameters(issuer.PublicKey);
        parameters.ValidAlgorithms = ["test-signature"];
        Assert.IsType<SecurityTokenMalformedException>((await handler.ValidateTokenAsync(encoded, parameters)).Exception);

        handler.RegisterSigningAlgorithm(-70001, "test-signature", length => length == 64,
            (key, _) => key is ECDsaSecurityKey && key.KeySize == 256);
        var parsed = handler.ReadCwtToken(encoded);
        Assert.False((await handler.ValidateTokenAsync(parsed, parameters)).IsValid);
        parameters.CryptoProviderFactory = new TestSignatureFactory();
        var result = await handler.ValidateTokenAsync(parsed, parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(issuer.PublicKey, parsed.SigningKey);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(
            (await new CwtTokenHandler().ValidateTokenAsync(parsed, parameters)).Exception);

        parameters.ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256];
        Assert.False((await handler.ValidateTokenAsync(encoded, parameters)).IsValid);
    }

    [Fact]
    public async Task Registration_CannotOverrideDefaultsOrSkipSignatureConstraints()
    {
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var handler = new CwtTokenHandler();
        var parameters = Parameters(issuer.PublicKey);
        var encoded = issuer.CreateCwt(TokenClaims.Default, -70001);
        Assert.Throws<ArgumentException>(() => handler.RegisterSigningAlgorithm(-7, "other", _ => true, (_, _) => true));
        Assert.Throws<ArgumentException>(() => handler.RegisterSigningAlgorithm(5, "other", _ => true, (_, _) => true));
        handler.RegisterSigningAlgorithm(-70001, SecurityAlgorithms.EcdsaSha256, length => length == 96, (_, _) => true);
        Assert.IsType<SecurityTokenMalformedException>((await handler.ValidateTokenAsync(encoded, parameters)).Exception);

        var other = new CwtTokenHandler();
        other.RegisterSigningAlgorithm(-70001, SecurityAlgorithms.EcdsaSha256, length => length == 64, (_, _) => false);
        var rejected = await other.ValidateTokenAsync(encoded, parameters);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(rejected.Exception.InnerException);
    }

    private sealed class TestSignatureFactory : CryptoProviderFactory
    {
        public override bool IsSupportedAlgorithm(string algorithm, SecurityKey key) => algorithm == "test-signature";

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm)
            => Default.CreateForVerifying(key, SecurityAlgorithms.EcdsaSha256);

        public override void ReleaseSignatureProvider(SignatureProvider signatureProvider)
            => Default.ReleaseSignatureProvider(signatureProvider);
    }

    [Theory]
    [InlineData(SecurityAlgorithms.EcdsaSha256, -9)]
    [InlineData(SecurityAlgorithms.EcdsaSha384, -51)]
    [InlineData(SecurityAlgorithms.EcdsaSha512, -52)]
    public async Task FullySpecifiedEcdsaLabel_ValidatesAsTheMatchingAlgorithm(string algorithm, int coseAlgorithm)
    {
        // Arrange
        using var issuer = TestIssuer.Create(algorithm, KeyId1);

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default, coseAlgorithm), Parameters(issuer.PublicKey));

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(algorithm, ((CwtSecurityToken)result.SecurityToken).Algorithm);
    }

    [Theory]
    [InlineData(17, -7, "COSE_Mac0")]
    [InlineData(18, 5, "COSE_Mac0")]
    [InlineData(18, -8, "Unsupported COSE algorithm")]
    [InlineData(18, -51, "Signature length")]
    public async Task UnsupportedStructureOrAlgorithm_IsRejectedAsMalformed(int tag, int coseAlgorithm, string reason)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default, coseAlgorithm, tag: tag), Parameters(issuer.PublicKey));

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        Assert.Contains(reason, result.Exception.Message);
    }

    [Fact]
    public async Task ThumbprintKeyId_MatchesTheBase64UrlJwksKeyId()
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var kid = Convert.FromHexString("fa3c9107d25e881bc4602fe9137ab5460d9e58a1");

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default, keyId: kid), Parameters(issuer.PublicKey));

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(KeyId1, ((CwtSecurityToken)result.SecurityToken).KeyId);
    }

    [Theory]
    [InlineData(SecurityAlgorithms.EcdsaSha256, "p384")]
    [InlineData(SecurityAlgorithms.EcdsaSha256, "p384-jwk")]
    [InlineData(SecurityAlgorithms.RsaSha256, "p384")]
    [InlineData(SecurityAlgorithms.RsaSha256, "rsa1024")]
    public async Task KeyThatDoesNotMatchCoseKeyConstraints_IsRejected(string algorithm, string configuredKey)
    {
        // Arrange
        using var issuer = TestIssuer.Create(algorithm, KeyId1);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(1024);
        SecurityKey key = configuredKey switch
        {
            "p384" => new ECDsaSecurityKey(p384) { KeyId = KeyId1 },
            "p384-jwk" => JsonWebKeyConverter.ConvertFromECDsaSecurityKey(new ECDsaSecurityKey(p384) { KeyId = KeyId1 }),
            _ => new RsaSecurityKey(rsa) { KeyId = KeyId1 },
        };

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default), Parameters(key));

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(result.Exception.InnerException);
    }

    [Fact]
    public async Task RsaSignatureShorterThan2048Bits_IsRejectedAsMalformed()
    {
        // Arrange
        using var rsa = RSA.Create(1024);
        using var issuer = TestIssuer.Create(SecurityAlgorithms.RsaSha256, KeyId1);
        var encoded = issuer.CreateCwt(TokenClaims.Default,
            signer: input => rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));

        // Act
        var result = await Validate(encoded, Parameters(new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = KeyId1 }));

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Fact]
    public async Task TwoRepresentationsOfTheSameKey_ResolveToTheCertificateKey()
    {
        // Arrange
        using var issuer = TestIssuer.CreateRsaWithCertificate(KeyId1);
#if NET9_0_OR_GREATER
        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(issuer.Jwk.X5c[0]));
#else
        using var certificate = new X509Certificate2(Convert.FromBase64String(issuer.Jwk.X5c[0]));
#endif
        var certificateKey = new X509SecurityKey(certificate, KeyId1);
        var parameters = Parameters(issuer.PublicKey);
        parameters.IssuerSigningKeys = new[] { certificateKey };

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default), parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(certificateKey, result.SecurityToken.SigningKey);
    }

    [Fact]
    public async Task ResolverFailures_PreserveEachKeyAndCause()
    {
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var wrongKey = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var incompatible = TestIssuer.Create(SecurityAlgorithms.RsaSha256, CwtJwtParityTests.KeyId2);
        var parameters = Parameters(issuer.PublicKey);
        parameters.IssuerSigningKeyResolver = (_, _, _, _) => [wrongKey.PublicKey, incompatible.PublicKey];

        var result = await Validate(issuer.CreateCwt(TokenClaims.Default), parameters);

        Assert.False(result.IsValid);
        var outer = Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
        var failures = Assert.IsType<AggregateException>(outer.InnerException).InnerExceptions;
        Assert.Equal(2, failures.Count);
        Assert.Equal(KeyId1, failures[0].Data["KeyId"]);
        Assert.Equal("SignatureVerificationFailed", failures[0].Data["FailureType"]);
        Assert.IsType<SecurityTokenInvalidSignatureException>(failures[0].InnerException);
        Assert.Equal(CwtJwtParityTests.KeyId2, failures[1].Data["KeyId"]);
        Assert.Equal("AlgorithmNotSupported", failures[1].Data["FailureType"]);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(failures[1].InnerException);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TwoDistinctKeysWithTheSameKeyId_SelectTheVerifyingKey(bool correctFirst)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var other = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var parameters = Parameters(correctFirst ? issuer.PublicKey : other.PublicKey);
        parameters.IssuerSigningKeys = new[] { correctFirst ? other.PublicKey : issuer.PublicKey };
        parameters.TryAllIssuerSigningKeys = false;

        // Act
        var result = await Validate(issuer.CreateCwt(TokenClaims.Default), parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(issuer.PublicKey, result.SecurityToken.SigningKey);

        using var third = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var failed = await Validate(third.CreateCwt(TokenClaims.Default), parameters);
        Assert.False(failed.IsValid);
        var error = Assert.IsType<SecurityTokenInvalidSignatureException>(failed.Exception);
        Assert.Equal(2, Assert.IsType<AggregateException>(error.InnerException).InnerExceptions.Count);
    }

    [Theory]
    [InlineData("valid", "None", null, null)]
    [InlineData("signature", "SignatureVerificationFailed", typeof(SecurityTokenInvalidSignatureException), typeof(SecurityTokenInvalidSignatureException))]
    [InlineData("policy", "AlgorithmNotSupported", typeof(SecurityTokenInvalidSignatureException), typeof(SecurityTokenInvalidAlgorithmException))]
    [InlineData("key-type", "AlgorithmNotSupported", typeof(SecurityTokenInvalidSignatureException), typeof(SecurityTokenInvalidAlgorithmException))]
    [InlineData("provider", "SignatureProviderCreationFailed", typeof(SecurityTokenInvalidSignatureException), typeof(InvalidOperationException))]
    [InlineData("unknown-kid", "SigningKeyNotFound", typeof(SecurityTokenSignatureKeyNotFoundException), null)]
    public async Task SignatureFailureCategories_AreDistinctInErrorsAndTelemetry(
        string scenario, string telemetryError, Type? exceptionType, Type? innerExceptionType)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var parameters = Parameters(scenario == "key-type" ? new ECDsaSecurityKey(p384) { KeyId = KeyId1 } : issuer.PublicKey);
        var encoded = issuer.CreateCwt(TokenClaims.Default);
        switch (scenario)
        {
            case "signature":
                var bytes = Base64UrlEncoder.DecodeBytes(encoded);
                bytes[^1] ^= 1;
                encoded = Base64UrlEncoder.Encode(bytes);
                break;
            case "policy": parameters.ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 }; break;
            case "provider": parameters.CryptoProviderFactory = new NoVerifierCryptoProviderFactory(); break;
            case "unknown-kid":
                encoded = issuer.CreateCwt(TokenClaims.Default, keyId: "other"u8.ToArray());
                parameters.TryAllIssuerSigningKeys = false;
                break;
        }

        // Act
        var errors = new List<string>();
        s_telemetryErrors.Value = errors;
        var result = await Validate(encoded, parameters);
        s_telemetryErrors.Value = null;

        // Assert
        Assert.Equal(new[] { telemetryError }, errors);
        Assert.Equal(exceptionType, result.Exception?.GetType());
        Assert.Equal(innerExceptionType, result.Exception?.InnerException?.GetType());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SignatureProvider_IsReleasedOnSuccessAndFailure(bool tamper)
    {
        // Arrange
        using var issuer = TestIssuer.Create(SecurityAlgorithms.EcdsaSha256, KeyId1);
        var factory = new CountingCryptoProviderFactory();
        var parameters = Parameters(issuer.PublicKey);
        parameters.CryptoProviderFactory = factory;
        var bytes = Base64UrlEncoder.DecodeBytes(issuer.CreateCwt(TokenClaims.Default));
        if (tamper)
            bytes[^1] ^= 1;

        // Act
        var result = await Validate(Base64UrlEncoder.Encode(bytes), parameters);

        // Assert
        Assert.Equal(!tamper, result.IsValid);
        Assert.Equal(1, factory.Created);
        Assert.Equal(1, factory.Released);
    }

    private static Task<TokenValidationResult> Validate(string token, TokenValidationParameters parameters)
    {
        _ = s_listener;
        return new CwtTokenHandler().ValidateTokenAsync(token, parameters);
    }

    private static TokenValidationParameters Parameters(SecurityKey key) => new()
    {
        ValidIssuer = TokenClaims.Default.Issuer,
        ValidAudience = TokenClaims.Default.Audience,
        IssuerSigningKey = key,
        ValidateIssuerSigningKey = true,
        ClockSkew = TimeSpan.Zero,
    };

    private static MeterListener StartListener()
    {
        CryptoTelemetry.EnableSignatureValidationTelemetry(true, null);
        var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meterListener) =>
            {
                if (instrument.Meter.Name == "MicrosoftIdentityModel_Meter" && instrument.Name == "IdentityModelSignatureValidation")
                    meterListener.EnableMeasurementEvents(instrument);
            },
        };
        // The AsyncLocal list limits each test to the measurements of its own validation.
        listener.SetMeasurementEventCallback<long>((_, _, tags, _) =>
        {
            var errors = s_telemetryErrors.Value;
            if (errors is null)
                return;
            foreach (var tag in tags)
                if (tag.Key == "Error")
                    errors.Add((string)tag.Value!);
        });
        listener.Start();
        return listener;
    }

    private sealed class CountingCryptoProviderFactory : CryptoProviderFactory
    {
        public int Created { get; private set; }

        public int Released { get; private set; }

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm)
        {
            Created++;
            return base.CreateForVerifying(key, algorithm);
        }

        public override void ReleaseSignatureProvider(SignatureProvider signatureProvider)
        {
            Released++;
            base.ReleaseSignatureProvider(signatureProvider);
        }
    }

    private sealed class NoVerifierCryptoProviderFactory : CryptoProviderFactory
    {
        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm) => null!;
    }
}

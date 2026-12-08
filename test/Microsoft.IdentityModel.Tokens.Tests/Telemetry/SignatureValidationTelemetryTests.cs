// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Security.Claims;
#if !NET462 && !NET472 && !NETSTANDARD2_0
using System.Security.Cryptography;
#endif
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.TestUtils.Telemetry;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Tokens.Saml2;
using Xunit;

namespace Microsoft.IdentityModel.Tokens.Telemetry.Tests;

/// <summary>
/// Tests for JWT signature validation and decryption telemetry.
/// These tests must run sequentially to avoid telemetry cross-contamination from parallel test execution.
/// </summary>
[Collection("Telemetry Tests")]
public class SignatureValidationTelemetryTests
{
    const string ExpectedIssuer = "Default.Issuer.com";
    public SignatureValidationTelemetryTests()
    {
        CryptoTelemetry.EnableSignatureValidationTelemetry(true, new[] { ExpectedIssuer });
    }

#if NET
    [Theory]
    [MemberData(nameof(SecondarySignatureTelemetryCases))]
    public async Task ValidateToken_SecondarySignature_UsesExistingCounterWithSignatureType(
        bool saml, bool resultBased, string scenario)
    {
        // Arrange
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var wrongEcdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var secondaryKey = new ECDsaSecurityKey(ecdsa)
        {
            KeyId = "secondary",
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        };
        var primaryKey = KeyingMaterial.JsonWebKeyRsa256SigningCredentials.Key;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Default.Issuer,
            Audience = Default.Audience,
            Subject = new CaseSensitiveClaimsIdentity(new[]
            {
                new Claim(ClaimTypes.NameIdentifier, "subject"),
                new Claim("test", "value")
            }),
            Expires = DateTime.UtcNow.AddMinutes(5),
            SigningCredentials = new SigningCredentials(primaryKey,
                saml ? SecurityAlgorithms.RsaSha256Signature : SecurityAlgorithms.RsaSha256),
            SecondarySigningCredentials = scenario == "absent" || scenario == "delegate-absent" ? null : new SigningCredentials(secondaryKey,
                saml ? SecurityAlgorithms.EcdsaSha384Signature : SecurityAlgorithms.EcdsaSha384)
        };
        var jwtHandler = new JsonWebTokenHandler();
        var samlHandler = new Saml2SecurityTokenHandler();
        string token = saml
            ? samlHandler.WriteToken(samlHandler.CreateToken(descriptor))
            : jwtHandler.CreateToken(descriptor);
        var secondaryParameters = new SecondarySignatureValidationParameters();
        var configuration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
        var configurationManager = new MockConfigurationManager<BaseConfiguration>(configuration) { UseLastKnownGoodConfiguration = false };
        if (scenario != "missing-keys")
        {
            configuration.SigningKeys.Add(primaryKey);
            var validationKey = scenario == "invalid-signature"
                ? new ECDsaSecurityKey(wrongEcdsa)
                {
                    KeyId = secondaryKey.KeyId,
                    CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
                }
                : secondaryKey;
            if (scenario == "wrong-kid")
                validationKey.KeyId = "different-secondary";

            configuration.SigningKeys.Add(validationKey);
        }

        if (scenario == "algorithm-rejected")
            secondaryParameters.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);

        int delegateCalls = 0;
        if (scenario.StartsWith("delegate-", StringComparison.Ordinal))
        {
            var unsupportedKey = new RsaSecurityKey(KeyingMaterial.RsaParameters_2048) { KeyId = secondaryKey.KeyId };
            if (scenario == "delegate-unsupported")
                configuration.SigningKeys.Add(unsupportedKey);
            secondaryParameters.SignatureValidator = (_, _, _, _) =>
            {
                delegateCalls++;
                if (scenario == "delegate-throw")
                    throw new InvalidOperationException("secondary signature callback");
                if (scenario == "delegate-key-not-found")
                    throw new SecurityTokenSignatureKeyNotFoundException("secondary key not found");
                if (scenario == "delegate-invalid-signature")
                    throw new SecurityTokenInvalidSignatureException("secondary signature invalid");

                return scenario == "delegate-null" ? null : scenario == "delegate-unsupported" ? unsupportedKey : secondaryKey;
            };
        }
        if (scenario == "delegate-algorithm-rejected")
            secondaryParameters.AlgorithmValidator = (_, _, _) => false;
        if (scenario == "key-rejected" || scenario == "delegate-key-rejected")
            secondaryParameters.SigningKeyValidator = (_, _) => false;
        if (scenario == "delegate-key-throw")
            secondaryParameters.SigningKeyValidator = (_, _) => throw new InvalidOperationException("secondary key callback");
        if (scenario.StartsWith("provider-", StringComparison.Ordinal))
            secondaryKey.CryptoProviderFactory = new FaultingSignatureProviderFactory(scenario.Substring("provider-".Length));

        bool ignored = scenario == "validation-disabled" || scenario == "delegate-ignored";
        bool absent = scenario == "absent" || scenario == "delegate-absent";
        bool enabled = scenario != "telemetry-disabled" && scenario != "delegate-disabled";
        CryptoTelemetry.EnableSignatureValidationTelemetry(enabled, new[] { ExpectedIssuer });
        using var listener = new TestMeterListener();
        bool succeeded;

        // Act
        try
        {
            if (resultBased)
            {
                var parameters = new ValidationParameters
                {
                    ConfigurationManager = configurationManager,
                    SecondarySignatureValidationParameters = ignored ? null : secondaryParameters,
                    AudienceValidator = SkipValidationValidators.SkipAudienceValidation,
                    SignatureKeyValidator = SkipValidationValidators.SkipIssuerSigningKeyValidation,
                    IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation,
                    LifetimeValidator = SkipValidationValidators.SkipLifetimeValidation,
                    TokenReplayValidator = SkipValidationValidators.SkipTokenReplayValidation,
                    TokenTypeValidator = SkipValidationValidators.SkipTokenTypeValidation
                };
                parameters.SigningKeys.Add(primaryKey);
                IResultBasedValidation handler = saml ? samlHandler : jwtHandler;
                var result = await handler.ValidateTokenAsync(token, parameters, new CallContext());
                succeeded = result.Succeeded;
            }
            else
            {
                var parameters = new TokenValidationParameters
                {
                    ConfigurationManager = configurationManager,
                    IssuerSigningKey = primaryKey,
                    SecondarySignatureValidationParameters = ignored ? null : secondaryParameters,
                    ValidateIssuer = false,
                    ValidateAudience = false,
                    ValidateLifetime = false
                };
                var result = await (saml
                    ? samlHandler.ValidateTokenAsync(token, parameters)
                    : jwtHandler.ValidateTokenAsync(token, parameters));
                succeeded = result.IsValid;
            }
        }
        finally
        {
            CryptoTelemetry.EnableSignatureValidationTelemetry(true, new[] { ExpectedIssuer });
        }

        // Assert
        Assert.Equal(scenario == "success" || scenario == "delegate-success" || absent || ignored || !enabled, succeeded);
        Assert.Equal(scenario.StartsWith("delegate-", StringComparison.Ordinal) && !absent && !ignored ? 1 : 0, delegateCalls);
        var measurements = listener.GetMeasurements(TelemetryDataRecorder.SignatureValidationCounterName);
        if (!enabled)
        {
            Assert.Empty(measurements);
            return;
        }

        var primary = Assert.Single(measurements, m => m.Tags.Any(t =>
            t.Key == TelemetryConstants.SignatureTypeTag && Equals(t.Value, TelemetryConstants.PrimarySignature)));
        Assert.Contains(primary.Tags, t => t.Key == TelemetryConstants.AlgorithmTag && Equals(t.Value, TelemetryConstants.AlgorithmFamilies.RSA));
        Assert.Contains(primary.Tags, t => t.Key == TelemetryConstants.KeyAlgorithmTag && Equals(t.Value, "RSA-2048"));
        Assert.Contains(primary.Tags, t => t.Key == TelemetryConstants.ErrorTag && Equals(t.Value, TelemetryConstants.SignatureValidationErrors.None));

        if (absent || ignored)
        {
            Assert.Single(measurements);
            return;
        }

        Assert.Equal(2, measurements.Count);
        var secondary = Assert.Single(measurements, m => m.Tags.Any(t =>
            t.Key == TelemetryConstants.SignatureTypeTag && Equals(t.Value, TelemetryConstants.SecondarySignature)));
        var tags = secondary.Tags.ToDictionary(t => t.Key, t => t.Value);
        Assert.Equal(6, tags.Count);
        Assert.Equal(1, secondary.Value);
        Assert.Equal(IdentityModelTelemetryUtil.ClientVer, tags[TelemetryConstants.IdentityModelVersionTag]);
        Assert.Equal(ExpectedIssuer, tags[TelemetryConstants.IssuerTag]);
        Assert.Equal(scenario == "missing-keys" ? TelemetryConstants.AlgorithmFamilies.None : TelemetryConstants.AlgorithmFamilies.ECDSA,
            tags[TelemetryConstants.AlgorithmTag]);
        Assert.Equal(scenario == "missing-keys" || scenario == "wrong-kid" || scenario == "algorithm-rejected"
            || scenario == "delegate-null" || scenario == "delegate-throw"
            || scenario == "delegate-key-not-found" || scenario == "delegate-invalid-signature" ? "NO-KEY"
            : scenario == "delegate-unsupported" ? "RSA-2048" : "ECDSA-P384",
            tags[TelemetryConstants.KeyAlgorithmTag]);
        string expectedError = scenario switch
        {
            "success" or "delegate-success" => TelemetryConstants.SignatureValidationErrors.None,
            "invalid-signature" or "delegate-throw" or "delegate-invalid-signature" or "provider-verify" or "provider-verify-and-release" => TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed,
            "algorithm-rejected" or "delegate-algorithm-rejected" or "delegate-unsupported" or "provider-support" => TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported,
            "key-rejected" or "delegate-key-rejected" or "delegate-key-throw" or "provider-release" => TelemetryConstants.SignatureValidationErrors.Other,
            "provider-create" => TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed,
            _ => TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound
        };
        Assert.Equal(expectedError, tags[TelemetryConstants.ErrorTag]);
    }

    public static TheoryData<bool, bool, string> SecondarySignatureTelemetryCases()
    {
        var cases = new TheoryData<bool, bool, string>();
        foreach (bool saml in new[] { false, true })
            foreach (bool resultBased in new[] { false, true })
                foreach (string scenario in new[]
                {
                    "success", "invalid-signature", "algorithm-rejected", "missing-keys",
                    "wrong-kid", "absent", "validation-disabled", "telemetry-disabled",
                    "key-rejected", "delegate-success", "delegate-null", "delegate-throw",
                    "delegate-unsupported", "delegate-algorithm-rejected", "delegate-key-rejected",
                    "delegate-key-throw", "delegate-absent", "delegate-ignored", "delegate-disabled",
                    "provider-support", "provider-create", "provider-verify", "provider-release", "provider-verify-and-release"
                })
                    cases.Add(saml, resultBased, scenario);

        foreach (bool resultBased in new[] { false, true })
        {
            cases.Add(false, resultBased, "delegate-key-not-found");
            cases.Add(false, resultBased, "delegate-invalid-signature");
        }

        return cases;
    }
#endif

    [Fact]
    public async Task ValidateToken_SignatureValidationSuccess_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = KeyingMaterial.JsonWebKeyRsa256SigningCredentials.Key,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.True(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "RSA-2048" }
            });
    }

    [Fact]
    public async Task ValidateToken_ExperimentalAPI_SignatureValidationSuccess_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new ValidationParameters();
        validationParameters.SigningKeys.Add(KeyingMaterial.JsonWebKeyRsa256SigningCredentials.Key);

        // Skip validations that require additional setup
        validationParameters.AudienceValidator = SkipValidationValidators.SkipAudienceValidation;
        validationParameters.SignatureKeyValidator = SkipValidationValidators.SkipIssuerSigningKeyValidation;
        validationParameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
        validationParameters.LifetimeValidator = SkipValidationValidators.SkipLifetimeValidation;
        validationParameters.TokenReplayValidator = SkipValidationValidators.SkipTokenReplayValidation;
        validationParameters.TokenTypeValidator = SkipValidationValidators.SkipTokenTypeValidation;

        // Act
        var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, validationParameters, new CallContext());

        // Assert
        Assert.True(result.Succeeded);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "RSA-2048" }
            });
    }

    [Fact]
    public void ValidateToken_LegacyJwtSecurityTokenHandler_SignatureValidationSuccess_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
#pragma warning disable CS0618 // Type or member is obsolete
        var handler = new JwtSecurityTokenHandler();
#pragma warning restore CS0618 // Type or member is obsolete
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var jsonHandler = new JsonWebTokenHandler();
        var token = jsonHandler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = KeyingMaterial.JsonWebKeyRsa256SigningCredentials.Key,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        handler.ValidateToken(token, validationParameters, out _);

        // Assert
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "RSA-2048" }
            });
    }

    [Fact]
    public void ValidateToken_LegacyJwtSecurityTokenHandler_SignatureProviderCreationFails_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
#pragma warning disable CS0618 // Type or member is obsolete
        var handler = new JwtSecurityTokenHandler();
#pragma warning restore CS0618 // Type or member is obsolete
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var jsonHandler = new JsonWebTokenHandler();
        var token = jsonHandler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = Default.SymmetricSigningKey256,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        try
        {
            handler.ValidateToken(token, validationParameters, out _);
        }
        catch
        {
            // Expected to throw
        }

        // Assert
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "SYM-256" }
            });
    }

    [Fact]
    public async Task ValidateToken_SymmetricSignature_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = Default.SymmetricSigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = Default.SymmetricSigningCredentials.Key,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.True(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.HMAC },
                { TelemetryConstants.KeyAlgorithmTag, "SYM-256" }
            });
    }

#if !NET462 && !NET472 && !NETSTANDARD2_0
    [Fact]
    public async Task ValidateToken_ES256Signature_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaKey = new ECDsaSecurityKey(ecdsa) { KeyId = "ES256Key" };
        var signingCredentials = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha256);

        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = signingCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = ecdsaKey,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.True(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.ECDSA },
                { TelemetryConstants.KeyAlgorithmTag, "ECDSA-P256" }
            });
    }

    [Fact]
    public async Task ValidateToken_ES384Signature_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var ecdsaKey = new ECDsaSecurityKey(ecdsa) { KeyId = "ES384Key" };
        var signingCredentials = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha384);

        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = signingCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = ecdsaKey,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.True(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.ECDSA },
                { TelemetryConstants.KeyAlgorithmTag, "ECDSA-P384" }
            });
    }

    [Fact]
    public async Task ValidateToken_ES512Signature_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        var ecdsaKey = new ECDsaSecurityKey(ecdsa) { KeyId = "ES512Key" };
        var signingCredentials = new SigningCredentials(ecdsaKey, SecurityAlgorithms.EcdsaSha512);

        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = signingCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = ecdsaKey,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.True(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.None },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.ECDSA },
                { TelemetryConstants.KeyAlgorithmTag, "ECDSA-P521" }
            });
    }
#endif

    [Fact]
    public async Task ValidateToken_AlgorithmNotSupported_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);

        // Use a symmetric key for an asymmetric algorithm (algorithm not supported)
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = Default.SymmetricSigningKey256,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.False(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "SYM-256" }
            });
    }

    [Fact]
    public async Task ValidateToken_LegacyHandler_SignatureProviderCreationFails_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
#pragma warning disable CS0618 // Type or member is obsolete
        var handler = new JwtSecurityTokenHandler();
#pragma warning restore CS0618 // Type or member is obsolete
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var jsonHandler = new JsonWebTokenHandler();
        var token = jsonHandler.CreateToken(tokenDescriptor);

        // Use a symmetric key for an asymmetric algorithm (algorithm not supported)
        var validationParameters = new TokenValidationParameters
        {
            IssuerSigningKey = Default.SymmetricSigningKey256,
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
        };

        // Act
        try
        {
            handler.ValidateToken(token, validationParameters, out _);
        }
        catch
        {
            // Expected to throw
        }

        // Assert
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "SYM-256" }
            });
    }

    [Fact]
    public async Task ValidateToken_SigningKeyNotFound_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);

        // Don't provide any signing keys
        var validationParameters = new TokenValidationParameters
        {
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
            ValidateIssuerSigningKey = false,
        };

        // Act
        var result = await handler.ValidateTokenAsync(token, validationParameters);

        // Assert
        Assert.False(result.IsValid);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "NO-KEY" }
            });
    }

    [Fact]
    public async Task ValidateToken_ExperimentalAPI_SigningKeyNotFound_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
        var handler = new JsonWebTokenHandler();
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var token = handler.CreateToken(tokenDescriptor);
        var validationParameters = new ValidationParameters { TryAllSigningKeys = false };
        // Don't provide any signing keys

        // Skip validations that require additional setup
        validationParameters.AudienceValidator = SkipValidationValidators.SkipAudienceValidation;
        validationParameters.SignatureKeyValidator = SkipValidationValidators.SkipIssuerSigningKeyValidation;
        validationParameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
        validationParameters.LifetimeValidator = SkipValidationValidators.SkipLifetimeValidation;
        validationParameters.TokenReplayValidator = SkipValidationValidators.SkipTokenReplayValidation;
        validationParameters.TokenTypeValidator = SkipValidationValidators.SkipTokenTypeValidation;

        // Act
        var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, validationParameters, new CallContext());

        // Assert
        Assert.False(result.Succeeded);
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "NO-KEY" }
            });
    }

    [Fact]
    public void ValidateToken_LegacyHandler_SigningKeyNotFound_RecordsTelemetry()
    {
        // Arrange
        using var listener = new TestMeterListener();
#pragma warning disable CS0618 // Type or member is obsolete
        var handler = new JwtSecurityTokenHandler();
#pragma warning restore CS0618 // Type or member is obsolete
        var tokenDescriptor = new SecurityTokenDescriptor
        {
            Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
            SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            Issuer = Default.Issuer,
        };

        var jsonHandler = new JsonWebTokenHandler();
        var token = jsonHandler.CreateToken(tokenDescriptor);

        // Don't provide any signing keys
        var validationParameters = new TokenValidationParameters
        {
            ValidAudience = Default.Audience,
            ValidIssuer = Default.Issuer,
            ValidateLifetime = false,
            ValidateIssuerSigningKey = false,
        };

        // Act
        try
        {
            handler.ValidateToken(token, validationParameters, out _);
        }
        catch
        {
            // Expected to throw
        }

        // Assert
        TelemetryAssertionHelpers.AssertTelemetryRecorded(listener, TelemetryDataRecorder.SignatureValidationCounterName,
            new Dictionary<string, object>
            {
                { TelemetryConstants.IdentityModelVersionTag, IdentityModelTelemetryUtil.ClientVer },
                { TelemetryConstants.ErrorTag, TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound },
                { TelemetryConstants.IssuerTag, ExpectedIssuer },
                { TelemetryConstants.AlgorithmTag, TelemetryConstants.AlgorithmFamilies.RSA },
                { TelemetryConstants.KeyAlgorithmTag, "NO-KEY" }
            });
    }
}

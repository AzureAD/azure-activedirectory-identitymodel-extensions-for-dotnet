// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;
using Moq;
using Xunit;

namespace Microsoft.IdentityModel.JsonWebTokens.Tests;

public class JsonWebTokenHandlerConfigurationTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateTokenAsync_CurrentConfigurationIsNotRetrievedAgain(bool configurationAvailable)
    {
        // Arrange
        BaseConfiguration selectedConfiguration = configurationAvailable ? CreateConfiguration(Default.Issuer) : null;
        BaseConfiguration subsequentConfiguration = CreateConfiguration("https://subsequent-issuer.example");
        Mock<BaseConfigurationManager> configurationManager = new Mock<BaseConfigurationManager>();
        configurationManager.Object.UseLastKnownGoodConfiguration = false;
        int configurationReads = 0;
        configurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => ++configurationReads == 1 ? selectedConfiguration : subsequentConfiguration);
        ValidationParameters validationParameters = CreateValidationParameters(configurationManager.Object);
        if (!configurationAvailable)
        {
            validationParameters.ValidIssuers.Add(Default.Issuer);
            validationParameters.SigningKeys.Add(KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2.Key);
        }

        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            CreateToken(false), validationParameters, new CallContext(), CancellationToken.None);

        // Assert
        Assert.True(result.Succeeded, result.Error?.Message);
        Assert.Equal(Default.Issuer, result.Result.ValidatedIssuer.Value.Issuer);
        Assert.Equal(
            configurationAvailable ? IssuerValidationSource.IssuerMatchedConfiguration : IssuerValidationSource.IssuerMatchedValidationParameters,
            result.Result.ValidatedIssuer.Value.ValidationSource);
        Assert.Equal(1, configurationReads);
        configurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateTokenAsync_RefreshUsesSelectedConfiguration(bool encryptToken)
    {
        // Arrange
        BaseConfiguration currentConfiguration = new OpenIdConnectConfiguration { Issuer = "https://old-issuer.example" };
        BaseConfiguration refreshedConfiguration = CreateConfiguration(Default.Issuer);
        BaseConfiguration subsequentConfiguration = CreateConfiguration("https://subsequent-issuer.example");
        Mock<BaseConfigurationManager> configurationManager = new Mock<BaseConfigurationManager>();
        configurationManager.Object.UseLastKnownGoodConfiguration = false;
        int configurationReads = 0;
        configurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => ++configurationReads == 1 ? currentConfiguration :
                configurationReads == 2 ? refreshedConfiguration : subsequentConfiguration);
        ValidationParameters validationParameters = CreateValidationParameters(configurationManager.Object);

        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            CreateToken(encryptToken), validationParameters, new CallContext(), CancellationToken.None);

        // Assert
        AssertValidatedConfiguration(result, refreshedConfiguration);
        Assert.Same(refreshedConfiguration, configurationManager.Object.LastKnownGoodConfiguration);
        Assert.Equal(2, configurationReads);
        configurationManager.Verify(manager => manager.RequestRefresh(), Times.Once);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateTokenAsync_LastKnownGoodUsesSelectedConfiguration(bool encryptToken)
    {
        // Arrange
        BaseConfiguration currentConfiguration = new OpenIdConnectConfiguration { Issuer = "https://current-issuer.example" };
        BaseConfiguration lastKnownGoodConfiguration = CreateConfiguration(Default.Issuer);
        Mock<BaseConfigurationManager> configurationManager = new Mock<BaseConfigurationManager>();
        configurationManager.Object.LastKnownGoodConfiguration = lastKnownGoodConfiguration;
        configurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(currentConfiguration);
        ValidationParameters validationParameters = CreateValidationParameters(configurationManager.Object);

        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            CreateToken(encryptToken), validationParameters, new CallContext(), CancellationToken.None);

        // Assert
        AssertValidatedConfiguration(result, lastKnownGoodConfiguration);
        Assert.True(validationParameters.ValidateWithLKG);
        Assert.Same(lastKnownGoodConfiguration, configurationManager.Object.LastKnownGoodConfiguration);
        configurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateTokenAsync_DoesNotMixConfigurationIssuersAndSigningKeys(bool encryptToken)
    {
        // Arrange
        BaseConfiguration currentConfiguration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
        BaseConfiguration lastKnownGoodConfiguration = CreateConfiguration("https://other-issuer.example");
        Mock<BaseConfigurationManager> configurationManager = new Mock<BaseConfigurationManager>();
        configurationManager.Object.LastKnownGoodConfiguration = lastKnownGoodConfiguration;
        configurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(currentConfiguration);
        ValidationParameters validationParameters = CreateValidationParameters(configurationManager.Object);

        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            CreateToken(encryptToken), validationParameters, new CallContext(), CancellationToken.None);

        // Assert
        Assert.False(result.Succeeded);
        IssuerValidationError error = Assert.IsType<IssuerValidationError>(result.Error);
        Assert.Same(IssuerValidationFailure.ValidationFailed, error.FailureType);
        Assert.True(validationParameters.ValidateWithLKG);
        configurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateTokenAsync_ActorUsesIndependentConfiguration()
    {
        // Arrange
        const string actorIssuer = "https://actor-issuer.example";
        BaseConfiguration parentConfiguration = CreateConfiguration(Default.Issuer);
        BaseConfiguration actorConfiguration = CreateConfiguration(actorIssuer, KeyingMaterial.RsaSigningCreds_2048_Public.Key);
        Mock<BaseConfigurationManager> parentConfigurationManager = CreateConfigurationManagerMock(parentConfiguration);
        Mock<BaseConfigurationManager> actorConfigurationManager = CreateConfigurationManagerMock(actorConfiguration);
        ValidationParameters actorValidationParameters = CreateValidationParameters(actorConfigurationManager.Object);
        ValidationParameters validationParameters = CreateValidationParameters(parentConfigurationManager.Object);
        validationParameters.ValidateActor = true;
        validationParameters.ActorValidationParameters = actorValidationParameters;
        string actorToken = CreateToken(actorIssuer, KeyingMaterial.RsaSigningCreds_2048);
        string parentToken = CreateTokenWithActor(actorToken);
        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            parentToken, validationParameters, new CallContext(), CancellationToken.None);
        // Assert
        AssertValidatedConfiguration(result, parentConfiguration);
        Assert.NotNull(result.Result.ActorValidationResult);
        Assert.Equal(actorIssuer, result.Result.ActorValidationResult.ValidatedIssuer.Value.Issuer);
        Assert.Equal(IssuerValidationSource.IssuerMatchedConfiguration, result.Result.ActorValidationResult.ValidatedIssuer.Value.ValidationSource);
        Assert.Same(KeyingMaterial.RsaSigningCreds_2048_Public.Key, result.Result.ActorValidationResult.ValidatedSignatureKey);
        parentConfigurationManager.Verify(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Once);
        actorConfigurationManager.Verify(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Once);
        parentConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
        actorConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateTokenAsync_ActorWithParentIssuerIsRejectedWhenActorPolicyDiffers(bool actorUsesConfigurationManager)
    {
        // Arrange
        const string actorIssuer = "https://actor-issuer.example";
        BaseConfiguration parentConfiguration = CreateConfiguration(Default.Issuer);
        Mock<BaseConfigurationManager> parentConfigurationManager = CreateConfigurationManagerMock(parentConfiguration);
        ValidationParameters actorValidationParameters;
        if (actorUsesConfigurationManager)
        {
            BaseConfiguration actorConfiguration = CreateConfiguration(actorIssuer, KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2.Key);
            Mock<BaseConfigurationManager> actorConfigurationManager = CreateConfigurationManagerMock(actorConfiguration);
            actorValidationParameters = CreateValidationParameters(actorConfigurationManager.Object);
        }
        else
        {
            actorValidationParameters = CreateValidationParameters(configurationManager: null);
            actorValidationParameters.ValidIssuers.Add(actorIssuer);
            actorValidationParameters.SigningKeys.Add(KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2.Key);
        }
        ValidationParameters validationParameters = CreateValidationParameters(parentConfigurationManager.Object);
        validationParameters.ValidateActor = true;
        validationParameters.ActorValidationParameters = actorValidationParameters;
        string actorToken = CreateToken(Default.Issuer, KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2);
        string parentToken = CreateTokenWithActor(actorToken);
        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            parentToken, validationParameters, new CallContext(), CancellationToken.None);
        // Assert
        Assert.False(result.Succeeded);
        IssuerValidationError error = Assert.IsType<IssuerValidationError>(result.Error);
        Assert.Same(IssuerValidationFailure.ValidationFailed, error.FailureType);
        parentConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
        parentConfigurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task ValidateTokenAsync_ActorFailureDoesNotTriggerParentRecovery(bool issuerFailure, bool encryptParent)
    {
        // Arrange
        const string actorIssuer = "https://actor-issuer.example";
        BaseConfiguration parentConfiguration = CreateConfiguration(Default.Issuer);
        Mock<BaseConfigurationManager> parentConfigurationManager = CreateConfigurationManagerMock(parentConfiguration);
        parentConfigurationManager.Object.UseLastKnownGoodConfiguration = true;
        parentConfigurationManager.Object.LastKnownGoodConfiguration = parentConfiguration;
        parentConfigurationManager
            .SetupSequence(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(parentConfiguration)
            .ThrowsAsync(new InvalidOperationException("Parent metadata must not be retrieved again."));
        parentConfigurationManager
            .Setup(manager => manager.RequestRefresh())
            .Throws(new InvalidOperationException("Parent metadata must not be refreshed."));
        BaseConfiguration actorConfiguration = CreateConfiguration(
            issuerFailure ? "https://other-actor-issuer.example" : actorIssuer);
        Mock<BaseConfigurationManager> actorConfigurationManager = CreateConfigurationManagerMock(actorConfiguration);
        ValidationParameters validationParameters = CreateValidationParameters(parentConfigurationManager.Object);
        validationParameters.ValidateActor = true;
        validationParameters.ActorValidationParameters = CreateValidationParameters(actorConfigurationManager.Object);
        string actorToken = CreateToken(actorIssuer, KeyingMaterial.RsaSigningCreds_2048);
        string parentToken = CreateTokenWithActor(actorToken, encryptParent);

        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            parentToken, validationParameters, new CallContext(), CancellationToken.None);

        // Assert
        Assert.False(result.Succeeded);
        if (issuerFailure)
        {
            IssuerValidationError error = Assert.IsType<IssuerValidationError>(result.Error);
            Assert.Same(IssuerValidationFailure.ValidationFailed, error.FailureType);
        }
        else
        {
            SignatureValidationError error = Assert.IsType<SignatureValidationError>(result.Error);
            Assert.Same(SignatureValidationFailure.SigningKeyNotFound, error.FailureType);
        }

        Assert.False(validationParameters.RefreshBeforeValidation);
        Assert.False(validationParameters.ValidateWithLKG);
        parentConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
        parentConfigurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Once);
        actorConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Once);
        actorConfigurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateTokenAsync_ActorRefreshUsesActorConfigurationManager()
    {
        // Arrange
        const string actorIssuer = "https://actor-issuer.example";
        BaseConfiguration parentConfiguration = CreateConfiguration(Default.Issuer);
        BaseConfiguration staleActorConfiguration = CreateConfiguration("https://old-actor-issuer.example", KeyingMaterial.RsaSigningCreds_2048_Public.Key);
        BaseConfiguration refreshedActorConfiguration = CreateConfiguration(actorIssuer, KeyingMaterial.RsaSigningCreds_2048_Public.Key);
        Mock<BaseConfigurationManager> parentConfigurationManager = CreateConfigurationManagerMock(parentConfiguration);
        Mock<BaseConfigurationManager> actorConfigurationManager = new Mock<BaseConfigurationManager>();
        actorConfigurationManager.Object.UseLastKnownGoodConfiguration = false;
        int actorReads = 0;
        actorConfigurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(() => ++actorReads == 1 ? staleActorConfiguration : refreshedActorConfiguration);
        ValidationParameters actorValidationParameters = CreateValidationParameters(actorConfigurationManager.Object);
        ValidationParameters validationParameters = CreateValidationParameters(parentConfigurationManager.Object);
        validationParameters.ValidateActor = true;
        validationParameters.ActorValidationParameters = actorValidationParameters;
        string actorToken = CreateToken(actorIssuer, KeyingMaterial.RsaSigningCreds_2048);
        string parentToken = CreateTokenWithActor(actorToken);
        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            parentToken, validationParameters, new CallContext(), CancellationToken.None);
        // Assert
        AssertValidatedConfiguration(result, parentConfiguration);
        Assert.NotNull(result.Result.ActorValidationResult);
        Assert.Equal(actorIssuer, result.Result.ActorValidationResult.ValidatedIssuer.Value.Issuer);
        Assert.Same(refreshedActorConfiguration, actorConfigurationManager.Object.LastKnownGoodConfiguration);
        Assert.Equal(2, actorReads);
        actorConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Once);
        parentConfigurationManager.Verify(manager => manager.RequestRefresh(), Times.Never);
    }
    [Fact]
    public async Task ValidateTokenAsync_ActorLastKnownGoodUsesActorConfigurationManager()
    {
        // Arrange
        const string actorIssuer = "https://actor-issuer.example";
        BaseConfiguration parentConfiguration = CreateConfiguration(Default.Issuer);
        BaseConfiguration currentActorConfiguration = CreateConfiguration("https://current-actor-issuer.example", KeyingMaterial.RsaSigningCreds_2048_Public.Key);
        BaseConfiguration lastKnownGoodActorConfiguration = CreateConfiguration(actorIssuer, KeyingMaterial.RsaSigningCreds_2048_Public.Key);
        Mock<BaseConfigurationManager> parentConfigurationManager = CreateConfigurationManagerMock(parentConfiguration);
        Mock<BaseConfigurationManager> actorConfigurationManager = new Mock<BaseConfigurationManager>();
        actorConfigurationManager.Object.LastKnownGoodConfiguration = lastKnownGoodActorConfiguration;
        actorConfigurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(currentActorConfiguration);
        ValidationParameters actorValidationParameters = CreateValidationParameters(actorConfigurationManager.Object);
        ValidationParameters validationParameters = CreateValidationParameters(parentConfigurationManager.Object);
        validationParameters.ValidateActor = true;
        validationParameters.ActorValidationParameters = actorValidationParameters;
        string actorToken = CreateToken(actorIssuer, KeyingMaterial.RsaSigningCreds_2048);
        string parentToken = CreateTokenWithActor(actorToken);
        // Act
        ValidationResult<ValidatedToken, ValidationError> result = await new JsonWebTokenHandler().ValidateTokenAsync(
            parentToken, validationParameters, new CallContext(), CancellationToken.None);
        // Assert
        AssertValidatedConfiguration(result, parentConfiguration);
        Assert.NotNull(result.Result.ActorValidationResult);
        Assert.Equal(actorIssuer, result.Result.ActorValidationResult.ValidatedIssuer.Value.Issuer);
        Assert.True(actorValidationParameters.ValidateWithLKG);
        Assert.False(validationParameters.ValidateWithLKG);
        Assert.Same(lastKnownGoodActorConfiguration, actorConfigurationManager.Object.LastKnownGoodConfiguration);
        actorConfigurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Exactly(2));
        parentConfigurationManager.Verify(
            manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()), Times.Once);
    }

    private static BaseConfiguration CreateConfiguration(string issuer)
    {
        return CreateConfiguration(issuer, KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2.Key);
    }

    private static BaseConfiguration CreateConfiguration(string issuer, SecurityKey signingKey)
    {
        BaseConfiguration configuration = new OpenIdConnectConfiguration { Issuer = issuer };
        configuration.SigningKeys.Add(signingKey);
        return configuration;
    }

    private static ValidationParameters CreateValidationParameters(BaseConfigurationManager configurationManager)
    {
        ValidationParameters validationParameters = new ValidationParameters { ConfigurationManager = configurationManager };
        validationParameters.ValidAudiences.Add(Default.Audience);
        validationParameters.DecryptionKeys.Add(KeyingMaterial.DefaultSymmetricEncryptingCreds_Aes128_Sha2.Key);
        return validationParameters;
    }

    private static string CreateToken(bool encryptToken)
    {
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Default.Issuer,
            Audience = Default.Audience,
            SigningCredentials = KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2,
            EncryptingCredentials = encryptToken ? KeyingMaterial.DefaultSymmetricEncryptingCreds_Aes128_Sha2 : null
        });
    }

    private static void AssertValidatedConfiguration(
        ValidationResult<ValidatedToken, ValidationError> result, BaseConfiguration configuration)
    {
        Assert.True(result.Succeeded, result.Error?.Message);
        Assert.Equal(Default.Issuer, result.Result.ValidatedIssuer.Value.Issuer);
        Assert.Equal(IssuerValidationSource.IssuerMatchedConfiguration, result.Result.ValidatedIssuer.Value.ValidationSource);
        Assert.Same(Assert.Single(configuration.SigningKeys), result.Result.ValidatedSignatureKey);
    }

    private static Mock<BaseConfigurationManager> CreateConfigurationManagerMock(BaseConfiguration configuration)
    {
        Mock<BaseConfigurationManager> configurationManager = new Mock<BaseConfigurationManager>();
        configurationManager.Object.UseLastKnownGoodConfiguration = false;
        configurationManager
            .Setup(manager => manager.GetBaseConfigurationAsync(It.IsAny<CancellationToken>()))
            .ReturnsAsync(configuration);
        return configurationManager;
    }

    private static string CreateToken(string issuer, SigningCredentials signingCredentials)
    {
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = Default.Audience,
            SigningCredentials = signingCredentials
        });
    }

    private static string CreateTokenWithActor(string actorToken, bool encryptToken = false)
    {
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Default.Issuer,
            Audience = Default.Audience,
            SigningCredentials = KeyingMaterial.DefaultSymmetricSigningCreds_256_Sha2,
            EncryptingCredentials = encryptToken ? KeyingMaterial.DefaultSymmetricEncryptingCreds_Aes128_Sha2 : null,
            Claims = new Dictionary<string, object>
            {
                { JwtRegisteredClaimNames.Actort, actorToken }
            }
        });
    }
}

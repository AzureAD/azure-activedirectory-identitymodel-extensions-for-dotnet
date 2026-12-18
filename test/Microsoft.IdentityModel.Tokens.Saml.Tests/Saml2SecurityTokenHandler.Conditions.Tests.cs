// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens.Experimental;
using Moq;
using Xunit;

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Saml2.Tests
{
    public partial class Saml2SecurityTokenHandlerTests
    {
        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public async Task ValidateTokenAsync_OneTimeUse_DefaultHook_FailsClosedParity(
            bool cacheConfigured,
            bool customReplayValidatorConfigured)
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            RecordingTokenReplayCache replayCache = new();
            TokenValidationParameters tvp = CreateTokenValidationParameters(cacheConfigured ? replayCache : null);
            ValidationParameters vp = CreateValidationParameters(cacheConfigured ? replayCache : null);
            int legacyReplayCalls = 0;
            Mock<ITokenReplayValidator> customValidator = new(MockBehavior.Strict);
            customValidator.Setup(validator => validator.ValidateTokenReplay(
                    It.IsAny<DateTime?>(), It.IsAny<string>(), vp, It.IsAny<CallContext>()))
                .Returns((DateTime? expires, string _, ValidationParameters _, CallContext _) =>
                    new ValidationResult<DateTime?, ValidationError>(expires));
            if (customReplayValidatorConfigured)
            {
                tvp.TokenReplayValidator = (_, _, _) =>
                {
                    legacyReplayCalls++;
                    return true;
                };
                vp.TokenReplayValidator = customValidator.Object;
            }

            // Act
            TokenValidationResult matureResult = await handler.ValidateTokenAsync(token, tvp);
            var stringResult = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);
            var parsedResult = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                handler.ReadToken(token), vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(matureResult.IsValid);
            Assert.IsType<SecurityTokenValidationException>(matureResult.Exception);
            Assert.Contains("IDX13510:", matureResult.Exception!.Message, StringComparison.Ordinal);
            foreach (var result in new[] { stringResult, parsedResult })
            {
                Assert.False(result.Succeeded);
                Assert.Same(Saml2ValidationFailure.OneTimeUseConditionNotSupported, result.Error!.FailureType);
                Assert.IsType<SecurityTokenValidationException>(result.Error!.GetException());
                Assert.Contains("IDX13510:", result.Error.Message, StringComparison.Ordinal);
            }

            Assert.Equal(0, legacyReplayCalls);
            Assert.Equal(0, replayCache.TryFindCount);
            Assert.Equal(0, replayCache.TryAddCount);
            Assert.Empty(replayCache.Entries);
            customValidator.Verify(validator => validator.ValidateTokenReplay(
                It.IsAny<DateTime?>(), It.IsAny<string>(), vp, It.IsAny<CallContext>()), Times.Never);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ValidateTokenAsync_OneTimeUse_NoOpReplayValidator_FailsClosed(bool cacheConfigured)
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(cacheConfigured ? replayCache : null);
            vp.TokenReplayValidator = new NoOpTokenReplayValidator();

            // Act
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(result.Succeeded);
            Assert.Same(Saml2ValidationFailure.OneTimeUseConditionNotSupported, result.Error!.FailureType);
            Assert.IsType<SecurityTokenValidationException>(result.Error!.GetException());
            Assert.Contains("IDX13510:", result.Error.Message, StringComparison.Ordinal);
            Assert.Equal(0, replayCache.TryFindCount);
            Assert.Equal(0, replayCache.TryAddCount);
            Assert.Empty(replayCache.Entries);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ValidateTokenAsync_OneTimeUse_Override_AllowsCustomPolicyParity(bool cacheConfigured)
        {
            // Arrange
            OneTimeUsePolicySaml2Handler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            RecordingTokenReplayCache matureCache = new();
            RecordingTokenReplayCache experimentalCache = new();
            TokenValidationParameters tvp = CreateTokenValidationParameters(cacheConfigured ? matureCache : null);
            ValidationParameters vp = CreateValidationParameters(cacheConfigured ? experimentalCache : null);

            // Act
            TokenValidationResult matureFirst = await handler.ValidateTokenAsync(token, tvp);
            var experimentalFirst = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);
            TokenValidationResult matureSecond = await handler.ValidateTokenAsync(token, tvp);
            var experimentalSecond = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(matureFirst.IsValid);
            Assert.True(experimentalFirst.Succeeded);
            Assert.Equal(!cacheConfigured, matureSecond.IsValid);
            Assert.Equal(!cacheConfigured, experimentalSecond.Succeeded);
            Assert.Equal(cacheConfigured ? 1 : 0, matureCache.TryAddCount);
            Assert.Equal(cacheConfigured ? 1 : 0, experimentalCache.TryAddCount);
            if (cacheConfigured)
            {
                Assert.IsType<SecurityTokenReplayDetectedException>(matureSecond.Exception);
                Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, experimentalSecond.Error!.FailureType);
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ValidateTokenAsync_OneTimeUse_ProxyRestriction_FailsClosedParityAndDoesNotConsumeCache(
            bool includeOneTimeUse)
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: includeOneTimeUse, includeProxyRestriction: true);
            RecordingTokenReplayCache replayCache = new();
            TokenValidationParameters tvp = CreateTokenValidationParameters(replayCache);
            ValidationParameters vp = CreateValidationParameters(replayCache);
            string expectedMessage = includeOneTimeUse ? "IDX13510:" : "IDX13511:";
            Saml2ValidationFailure expectedFailure = includeOneTimeUse
                ? Saml2ValidationFailure.OneTimeUseConditionNotSupported
                : Saml2ValidationFailure.ProxyRestrictionConditionNotSupported;

            // Act
            TokenValidationResult matureResult = await handler.ValidateTokenAsync(token, tvp);
            var experimentalResult = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(matureResult.IsValid);
            Assert.IsType<SecurityTokenValidationException>(matureResult.Exception);
            Assert.Contains(expectedMessage, matureResult.Exception!.Message, StringComparison.Ordinal);
            Assert.False(experimentalResult.Succeeded);
            Assert.Same(expectedFailure, experimentalResult.Error!.FailureType);
            Assert.IsType<SecurityTokenValidationException>(experimentalResult.Error!.GetException());
            Assert.Contains(expectedMessage, experimentalResult.Error.Message, StringComparison.Ordinal);
            Assert.Equal(0, replayCache.TryFindCount);
            Assert.Equal(0, replayCache.TryAddCount);
            Assert.Empty(replayCache.Entries);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ValidateTokenAsync_OneTimeUse_NestedValidation_DoesNotRepeatReplayHandling(
            bool nestInOneTimeUseHook)
        {
            // Arrange
            Saml2SecurityTokenHandler tokenCreator = new();
            string nestedToken = CreateSignedSaml2Token(tokenCreator, oneTimeUse: false);
            NestedValidationSaml2Handler handler = new(nestedToken, CreateValidationParameters(), nestInOneTimeUseHook);
            string token = CreateSignedSaml2Token(tokenCreator, oneTimeUse: true);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache);
            Mock<ITokenReplayValidator> customValidator = new(MockBehavior.Strict);
            vp.TokenReplayValidator = customValidator.Object;

            // Act
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(result.Succeeded);
            Assert.Equal(1, handler.NestedValidationCalls);
            Assert.True(handler.NestedValidationSucceeded);
            Assert.Equal(1, replayCache.TryAddCount);
            Assert.Single(replayCache.Entries);
            customValidator.Verify(validator => validator.ValidateTokenReplay(
                It.IsAny<DateTime?>(), It.IsAny<string>(), vp, It.IsAny<CallContext>()), Times.Never);
        }

        [Fact]
        public async Task ValidateTokenAsync_ProtectedConditionHooks_AllowCustomConditionPolicy()
        {
            // Arrange
            CustomConditionsSaml2Handler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true, includeProxyRestriction: true);
            ValidationParameters vp = CreateValidationParameters();

            // Act
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(result.Succeeded);
            Assert.Equal(1, handler.ConditionsCalls);
            Assert.Equal(1, handler.ProxyRestrictionCalls);
            Assert.Equal(1, handler.OneTimeUseCalls);
        }

        [Fact]
        public async Task ValidateTokenAsync_OrdinaryAssertion_WithReplayCache_PreservesReplayValidation()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: false);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache);

            // Act
            var firstResult = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);
            var secondResult = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(firstResult.Succeeded);
            Assert.False(secondResult.Succeeded);
            Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, secondResult.Error!.FailureType);
            Assert.Equal(1, replayCache.TryAddCount);
            Assert.Single(replayCache.Entries);
        }

        [Fact]
        public async Task ValidateTokenAsync_Controls_OrdinaryAssertionAndInvalidSignature()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string ordinaryToken = CreateSignedSaml2Token(handler, oneTimeUse: false);
            string oneTimeUseToken = CreateSignedSaml2Token(handler, oneTimeUse: true);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vpNoCache = CreateValidationParameters();
            ValidationParameters vpWrongKeyWithCache = CreateValidationParameters(replayCache);
            vpWrongKeyWithCache.SigningKeys.Clear();
            vpWrongKeyWithCache.SigningKeys.Add(KeyingMaterial.RsaSecurityKey2);
            ValidationParameters vpValidKeyWithCache = CreateValidationParameters(replayCache);

            // Act
            var ordinary1 = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                ordinaryToken, vpNoCache, new CallContext(), CancellationToken.None);
            var ordinary2 = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                ordinaryToken, vpNoCache, new CallContext(), CancellationToken.None);
            var invalidSignature = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                oneTimeUseToken, vpWrongKeyWithCache, new CallContext(), CancellationToken.None);
            var validSignature = await ((IResultBasedValidation)handler).ValidateTokenAsync(
                oneTimeUseToken, vpValidKeyWithCache, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(ordinary1.Succeeded);
            Assert.True(ordinary2.Succeeded);
            Assert.False(invalidSignature.Succeeded);
            Assert.IsAssignableFrom<SignatureValidationError>(invalidSignature.Error!);
            Assert.False(validSignature.Succeeded);
            Assert.Contains("IDX13510:", validSignature.Error!.Message, StringComparison.Ordinal);
            Assert.Equal(0, replayCache.TryFindCount);
            Assert.Equal(0, replayCache.TryAddCount);
            Assert.Empty(replayCache.Entries);
        }

        private static string CreateSignedSaml2Token(
            Saml2SecurityTokenHandler handler,
            bool oneTimeUse,
            bool includeProxyRestriction = false)
        {
            DateTime now = DateTime.UtcNow;
            var descriptor = new SecurityTokenDescriptor
            {
                Audience = Default.Audience,
                Issuer = Default.Issuer,
                NotBefore = now.AddMinutes(-5),
                Expires = now.AddMinutes(15),
                SigningCredentials = new SigningCredentials(
                    KeyingMaterial.X509SecurityKeySelfSigned2048_SHA256,
                    SecurityAlgorithms.RsaSha256Signature,
                    SecurityAlgorithms.Sha256Digest),
                Subject = new CaseSensitiveClaimsIdentity(Default.SamlClaims)
            };

            var token = (Saml2SecurityToken)handler.CreateToken(descriptor);
            token.Assertion.Conditions.OneTimeUse = oneTimeUse;
            if (includeProxyRestriction)
            {
                token.Assertion.Conditions.ProxyRestriction = new Saml2ProxyRestriction();
                token.Assertion.Conditions.ProxyRestriction.Audiences.Add(new Uri(Default.Uri));
            }

            return handler.WriteToken(token);
        }

        private static TokenValidationParameters CreateTokenValidationParameters(ITokenReplayCache? replayCache = null)
        {
            return new TokenValidationParameters
            {
                IssuerSigningKey = KeyingMaterial.X509SecurityKeySelfSigned2048_SHA256,
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                TokenReplayCache = replayCache,
                ValidateTokenReplay = replayCache is not null
            };
        }

        private static ValidationParameters CreateValidationParameters(ITokenReplayCache? replayCache = null)
        {
            var vp = new ValidationParameters
            {
                TokenReplayCache = replayCache
            };
            vp.SigningKeys.Add(KeyingMaterial.X509SecurityKeySelfSigned2048_SHA256);
            vp.ValidAudiences.Add(Default.Audience);
            vp.ValidIssuers.Add(Default.Issuer);
            return vp;
        }

        private sealed class RecordingTokenReplayCache : ITokenReplayCache
        {
            public Dictionary<string, DateTime> Entries { get; } = new(StringComparer.Ordinal);

            public int TryFindCount { get; private set; }

            public int TryAddCount { get; private set; }

            public bool TryAdd(string securityToken, DateTime expiresOn)
            {
                TryAddCount++;
                Entries[securityToken] = expiresOn;
                return true;
            }

            public bool TryFind(string securityToken)
            {
                TryFindCount++;
                return Entries.ContainsKey(securityToken);
            }
        }

        private sealed class OneTimeUsePolicySaml2Handler : Saml2SecurityTokenHandler
        {
            protected override void ValidateOneTimeUseCondition(
                Saml2SecurityToken securityToken,
                TokenValidationParameters validationParameters)
            {
            }

            protected override ValidationResult<bool, ValidationError> ValidateOneTimeUseCondition(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                return false;
            }
        }

        private sealed class NestedValidationSaml2Handler(
            string nestedToken,
            ValidationParameters nestedParameters,
            bool nestInOneTimeUseHook) : Saml2SecurityTokenHandler
        {
            public int NestedValidationCalls { get; private set; }

            public bool NestedValidationSucceeded { get; private set; }

            protected override ValidationResult<bool, ValidationError> ValidateConditions(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                var result = base.ValidateConditions(samlToken, validationParameters, callContext);
                if (!nestInOneTimeUseHook && samlToken.Assertion.Conditions?.OneTimeUse == true && result.Succeeded)
                    ValidateNestedToken();

                return result;
            }

            protected override ValidationResult<bool, ValidationError> ValidateOneTimeUseCondition(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                Assert.True(validationParameters.TokenReplayCache!.TryAdd(
                    samlToken.Assertion.Id.Value, samlToken.Assertion.Conditions.NotOnOrAfter!.Value));
                if (nestInOneTimeUseHook)
                    ValidateNestedToken();

                return true;
            }

            private void ValidateNestedToken()
            {
                NestedValidationCalls++;
                var nestedTask = ((IResultBasedValidation)this).ValidateTokenAsync(
                    nestedToken, nestedParameters, new CallContext(), CancellationToken.None);
                Assert.True(nestedTask.IsCompleted);
#pragma warning disable VSTHRD002 // Exercise synchronous reentrancy from a protected validation hook.
                NestedValidationSucceeded = nestedTask.GetAwaiter().GetResult().Succeeded;
#pragma warning restore VSTHRD002
            }
        }

        private sealed class CustomConditionsSaml2Handler : Saml2SecurityTokenHandler
        {
            public int ConditionsCalls { get; private set; }

            public int ProxyRestrictionCalls { get; private set; }

            public int OneTimeUseCalls { get; private set; }

            protected override ValidationResult<bool, ValidationError> ValidateConditions(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                ConditionsCalls++;
                return base.ValidateConditions(samlToken, validationParameters, callContext);
            }

            protected override ValidationError? ValidateProxyRestriction(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                ProxyRestrictionCalls++;
                return null;
            }

            protected override ValidationResult<bool, ValidationError> ValidateOneTimeUseCondition(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                OneTimeUseCalls++;
                return false;
            }
        }
    }
}
#nullable restore

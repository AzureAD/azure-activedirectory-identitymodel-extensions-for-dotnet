// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens.Experimental;
using Xunit;

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Saml2.Tests
{
    public partial class Saml2SecurityTokenHandlerTests
    {
        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_NoEnforcement_FailsClosedParity()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            TokenValidationParameters tvp = CreateTokenValidationParameters();
            ValidationParameters vp = CreateValidationParameters();

            // Act
            TokenValidationResult matureResult = await handler.ValidateTokenAsync(token, tvp);
            ValidationResult<ValidatedToken, ValidationError> experimentalResult1 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> experimentalResult2 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(matureResult.IsValid);
            Assert.IsType<SecurityTokenValidationException>(matureResult.Exception);
            Assert.Contains("IDX13510:", matureResult.Exception!.Message, StringComparison.Ordinal);

            Assert.False(experimentalResult1.Succeeded);
            ValidationError error1 = experimentalResult1.Error!;
            Exception ex1 = error1.GetException();
            Assert.IsType<SecurityTokenValidationException>(ex1);
            Assert.Contains("IDX13510:", ex1.Message, StringComparison.Ordinal);

            Assert.False(experimentalResult2.Succeeded);
            ValidationError error2 = experimentalResult2.Error!;
            Assert.Contains("IDX13510:", error2.Message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_NoOpReplayValidatorWithoutCache_FailsClosed()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            ValidationParameters vp = CreateValidationParameters();
            vp.TokenReplayValidator = new NoOpTokenReplayValidator();

            // Act
            ValidationResult<ValidatedToken, ValidationError> result =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(result.Succeeded);
            ValidationError error = result.Error!;
            Assert.IsType<SecurityTokenValidationException>(error.GetException());
            Assert.Contains("IDX13510:", error.Message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_WithReplayCache_AcceptsOnceAndRejectsRepeat()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            DateTime notOnOrAfter = DateTime.UtcNow.AddMinutes(10);
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true, notOnOrAfter: notOnOrAfter);
            Saml2SecurityToken parsedToken = (Saml2SecurityToken)handler.ReadToken(token);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache);

            // Act
            ValidationResult<ValidatedToken, ValidationError> firstResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> secondResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(firstResult.Succeeded);
            Assert.Equal(1, replayCache.TryAddCount);
            Assert.Single(replayCache.Entries);
            KeyValuePair<string, DateTime> entry = replayCache.Entries.Single();
            Assert.Contains(parsedToken.Assertion.Id.Value, entry.Key, StringComparison.Ordinal);
            Assert.Equal(parsedToken.Assertion.Conditions.NotOnOrAfter!.Value, entry.Value);

            Assert.False(secondResult.Succeeded);
            TokenReplayValidationError replayError = Assert.IsType<TokenReplayValidationError>(secondResult.Error!);
            Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, replayError.FailureType);
            Assert.IsType<SecurityTokenReplayDetectedException>(replayError.GetException());
            Assert.Contains("IDX10228:", replayError.Message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_WithReplayCache_ConcurrentRequestsAcceptExactlyOne()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            NonThreadSafeOverwritingReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache);
            const int concurrentAttempts = 16;

            // Act
            using ManualResetEventSlim startGate = new(false);
            Task<ValidationResult<ValidatedToken, ValidationError>>[] tasks = new Task<ValidationResult<ValidatedToken, ValidationError>>[concurrentAttempts];
            for (int i = 0; i < concurrentAttempts; i++)
            {
                tasks[i] = Task.Run(async () =>
                {
                    startGate.Wait();
                    return await ((IResultBasedValidation)handler)
                        .ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None)
                        .ConfigureAwait(false);
                });
            }

            startGate.Set();
            ValidationResult<ValidatedToken, ValidationError>[] results = await Task.WhenAll(tasks);

            // Assert
            Assert.Equal(1, results.Count(r => r.Succeeded));
            Assert.Equal(concurrentAttempts - 1, results.Count(r => !r.Succeeded));
            Assert.All(results.Where(r => !r.Succeeded), r =>
            {
                TokenReplayValidationError replayError = Assert.IsType<TokenReplayValidationError>(r.Error!);
                Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, replayError.FailureType);
            });
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_ReplayCacheInsertionFailure_RejectsToken()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            TokenReplayCache failingCache = new()
            {
                OnFindReturnValue = false,
                OnAddReturnValue = false
            };
            ValidationParameters vp = CreateValidationParameters(failingCache);

            // Act
            ValidationResult<ValidatedToken, ValidationError> result =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(result.Succeeded);
            TokenReplayValidationError replayError = Assert.IsType<TokenReplayValidationError>(result.Error!);
            Assert.Equal(TokenReplayValidationFailure.AddToCacheFailed, replayError.FailureType);
            Assert.IsType<SecurityTokenReplayDetectedException>(replayError.GetException());
            Assert.Contains("IDX10229:", replayError.Message, StringComparison.Ordinal);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_WithReplayCache_MissingNotOnOrAfter_RejectsToken()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string tokenString = CreateSignedSaml2Token(handler, oneTimeUse: true, omitNotOnOrAfter: true);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache);
            vp.LifetimeValidator = SkipValidationValidators.SkipLifetimeValidation;

            // Act
            ValidationResult<ValidatedToken, ValidationError> result =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(tokenString, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(result.Succeeded);
            TokenReplayValidationError replayError = Assert.IsType<TokenReplayValidationError>(result.Error!);
            Assert.Equal(TokenReplayValidationFailure.NoExpiration, replayError.FailureType);
            Assert.Contains("IDX10227:", replayError.Message, StringComparison.Ordinal);
            Assert.Empty(replayCache.Entries);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_SameIdAcrossDifferentIssuers_ScopedByIssuer()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string sharedId = $"_{Guid.NewGuid():N}";
            string tokenIssuerA = CreateSignedSaml2Token(handler, oneTimeUse: true, issuer: "https://issuer-a.example", assertionId: sharedId);
            string tokenIssuerB = CreateSignedSaml2Token(handler, oneTimeUse: true, issuer: "https://issuer-b.example", assertionId: sharedId);
            RecordingTokenReplayCache replayCache = new();
            ValidationParameters vp = CreateValidationParameters(replayCache, ["https://issuer-a.example", "https://issuer-b.example"]);

            // Act
            ValidationResult<ValidatedToken, ValidationError> issuerAResult1 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(tokenIssuerA, vp, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> issuerBResult1 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(tokenIssuerB, vp, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> issuerAResult2 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(tokenIssuerA, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(issuerAResult1.Succeeded);
            Assert.True(issuerBResult1.Succeeded);
            Assert.False(issuerAResult2.Succeeded);
            Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, issuerAResult2.Error!.FailureType);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_WithCustomReplayValidatorAndNoCache_UsesValidator()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true);
            TrackingReplayValidator customValidator = new();
            ValidationParameters vp = CreateValidationParameters();
            vp.TokenReplayValidator = customValidator;

            // Act
            ValidationResult<ValidatedToken, ValidationError> firstResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> secondResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(firstResult.Succeeded);
            Assert.False(secondResult.Succeeded);
            Assert.Equal(2, customValidator.CallCount);
            Assert.Equal(TokenReplayValidationFailure.TokenFoundInCache, secondResult.Error!.FailureType);
        }

        [Fact]
        public async Task ValidateTokenAsync_OneTimeUse_AndProxyRestriction_FailClosedParityAndDoNotConsumeCache()
        {
            // Arrange
            Saml2SecurityTokenHandler handler = new();
            string proxyOnlyToken = CreateSignedSaml2Token(handler, oneTimeUse: false, includeProxyRestriction: true);
            string bothConditionsToken = CreateSignedSaml2Token(handler, oneTimeUse: true, includeProxyRestriction: true);
            RecordingTokenReplayCache replayCache = new();
            TokenValidationParameters tvp = CreateTokenValidationParameters();
            ValidationParameters vpNoCache = CreateValidationParameters();
            ValidationParameters vpWithCache = CreateValidationParameters(replayCache);

            // Act
            TokenValidationResult matureProxyResult = await handler.ValidateTokenAsync(proxyOnlyToken, tvp);
            ValidationResult<ValidatedToken, ValidationError> expProxyResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(proxyOnlyToken, vpNoCache, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> expBothResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(bothConditionsToken, vpWithCache, new CallContext(), CancellationToken.None);

            // Assert
            Assert.False(matureProxyResult.IsValid);
            Assert.IsType<SecurityTokenValidationException>(matureProxyResult.Exception);
            Assert.Contains("IDX13511:", matureProxyResult.Exception!.Message, StringComparison.Ordinal);

            Assert.False(expProxyResult.Succeeded);
            Assert.IsType<SecurityTokenValidationException>(expProxyResult.Error!.GetException());
            Assert.Contains("IDX13511:", expProxyResult.Error!.Message, StringComparison.Ordinal);

            Assert.False(expBothResult.Succeeded);
            Assert.Contains("IDX13511:", expBothResult.Error!.Message, StringComparison.Ordinal);
            Assert.Empty(replayCache.Entries);
            Assert.Equal(0, replayCache.TryAddCount);
        }

        [Fact]
        public async Task ValidateTokenAsync_ProtectedConditionHooks_AllowCustomConditionPolicy()
        {
            // Arrange
            CustomConditionsSaml2Handler handler = new();
            string token = CreateSignedSaml2Token(handler, oneTimeUse: true, includeProxyRestriction: true);
            ValidationParameters vp = CreateValidationParameters();

            // Act
            ValidationResult<ValidatedToken, ValidationError> result =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(token, vp, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(result.Succeeded);
            Assert.Equal(1, handler.ConditionsCalls);
            Assert.Equal(1, handler.ProxyRestrictionCalls);
            Assert.Equal(1, handler.OneTimeUseCalls);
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
            ValidationResult<ValidatedToken, ValidationError> ordinary1 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(ordinaryToken, vpNoCache, new CallContext(), CancellationToken.None);
            ValidationResult<ValidatedToken, ValidationError> ordinary2 =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(ordinaryToken, vpNoCache, new CallContext(), CancellationToken.None);

            ValidationResult<ValidatedToken, ValidationError> invalidSigResult =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(oneTimeUseToken, vpWrongKeyWithCache, new CallContext(), CancellationToken.None);

            // Assert
            Assert.True(ordinary1.Succeeded);
            Assert.True(ordinary2.Succeeded);

            Assert.False(invalidSigResult.Succeeded);
            Assert.IsAssignableFrom<SignatureValidationError>(invalidSigResult.Error!);
            Assert.Empty(replayCache.Entries);
            Assert.Equal(0, replayCache.TryAddCount);

            // A subsequent valid-key validation must still succeed once because the failed signature did not consume the cache entry.
            ValidationResult<ValidatedToken, ValidationError> validAfterInvalidSig =
                await ((IResultBasedValidation)handler).ValidateTokenAsync(oneTimeUseToken, vpValidKeyWithCache, new CallContext(), CancellationToken.None);
            Assert.True(validAfterInvalidSig.Succeeded);
        }

        private static string CreateSignedSaml2Token(
            Saml2SecurityTokenHandler handler,
            bool oneTimeUse,
            bool includeProxyRestriction = false,
            DateTime? notOnOrAfter = null,
            bool omitNotOnOrAfter = false,
            string? issuer = null,
            string? assertionId = null)
        {
            DateTime now = DateTime.UtcNow;
            var descriptor = new SecurityTokenDescriptor
            {
                Audience = Default.Audience,
                Issuer = issuer ?? Default.Issuer,
                NotBefore = now.AddMinutes(-5),
                Expires = notOnOrAfter ?? now.AddMinutes(15),
                SigningCredentials = new SigningCredentials(
                    KeyingMaterial.X509SecurityKeySelfSigned2048_SHA256,
                    SecurityAlgorithms.RsaSha256Signature,
                    SecurityAlgorithms.Sha256Digest),
                Subject = new CaseSensitiveClaimsIdentity(Default.SamlClaims)
            };

            var token = (Saml2SecurityToken)handler.CreateToken(descriptor);
            if (!string.IsNullOrEmpty(assertionId))
                token.Assertion.Id = new Saml2Id(assertionId);

            if (omitNotOnOrAfter)
                token.Assertion.Conditions.NotOnOrAfter = null;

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

        private static ValidationParameters CreateValidationParameters(
            ITokenReplayCache? replayCache = null,
            IEnumerable<string>? validIssuers = null)
        {
            var vp = new ValidationParameters
            {
                TokenReplayCache = replayCache
            };
            vp.SigningKeys.Add(KeyingMaterial.X509SecurityKeySelfSigned2048_SHA256);
            vp.ValidAudiences.Add(Default.Audience);
            if (validIssuers is null)
            {
                vp.ValidIssuers.Add(Default.Issuer);
            }
            else
            {
                foreach (string issuer in validIssuers)
                    vp.ValidIssuers.Add(issuer);
            }

            return vp;
        }

        private sealed class RecordingTokenReplayCache : ITokenReplayCache
        {
            private int _tryAddCount;

            public ConcurrentDictionary<string, DateTime> Entries { get; } = new(StringComparer.Ordinal);

            public int TryAddCount => Volatile.Read(ref _tryAddCount);

            public bool TryAdd(string securityToken, DateTime expiresOn)
            {
                Interlocked.Increment(ref _tryAddCount);
                return Entries.TryAdd(securityToken, expiresOn);
            }

            public bool TryFind(string securityToken)
            {
                return Entries.ContainsKey(securityToken);
            }
        }

        // Deliberately non-thread-safe overwriting cache (like MemoryCache.Set) to verify the handler serializes TryFind + TryAdd.
        private sealed class NonThreadSafeOverwritingReplayCache : ITokenReplayCache
        {
            private readonly Dictionary<string, DateTime> _entries = new(StringComparer.Ordinal);

            public bool TryAdd(string securityToken, DateTime expiresOn)
            {
                _entries[securityToken] = expiresOn;
                return true;
            }

            public bool TryFind(string securityToken)
            {
                if (_entries.ContainsKey(securityToken))
                    return true;

                // Yield briefly to widen the race window if TryFind + TryAdd are not synchronized.
                Thread.SpinWait(500);
                return false;
            }
        }

        private sealed class TrackingReplayValidator : ITokenReplayValidator
        {
            private readonly ConcurrentDictionary<string, DateTime?> _seen = new(StringComparer.Ordinal);
            private int _callCount;

            public int CallCount => Volatile.Read(ref _callCount);

            public ValidationResult<DateTime?, ValidationError> ValidateTokenReplay(
                DateTime? expirationTime,
                string securityToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                Interlocked.Increment(ref _callCount);
                if (!_seen.TryAdd(securityToken, expirationTime))
                {
                    return new TokenReplayValidationError(
                        new MessageDetail(Tokens.LogMessages.IDX10228, securityToken),
                        TokenReplayValidationFailure.TokenFoundInCache,
                        ValidationError.GetCurrentStackFrame(),
                        expirationTime);
                }

                return expirationTime;
            }
        }

        private sealed class CustomConditionsSaml2Handler : Saml2SecurityTokenHandler
        {
            public int ConditionsCalls { get; private set; }
            public int ProxyRestrictionCalls { get; private set; }
            public int OneTimeUseCalls { get; private set; }

            protected override ValidationError? ValidateConditions(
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

            protected override ValidationError? ValidateOneTimeUseCondition(
                Saml2SecurityToken samlToken,
                ValidationParameters validationParameters,
                CallContext callContext)
            {
                OneTimeUseCalls++;
                return null;
            }
        }
    }
}
#nullable restore

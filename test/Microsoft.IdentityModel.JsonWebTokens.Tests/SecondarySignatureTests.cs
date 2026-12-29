// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens.Experimental;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;
using Xunit;

namespace Microsoft.IdentityModel.JsonWebTokens.Tests
{
    public class SecondarySignatureTests
    {
        private static readonly SigningCredentials SecondaryCredentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes("secondary-signature-test-key-0001")) { KeyId = "secondary-key" },
            SecurityAlgorithms.HmacSha256);

        private static SecurityTokenDescriptor Descriptor(bool secondary = true) => new SecurityTokenDescriptor
        {
            Issuer = Default.Issuer,
            Audience = Default.Audience,
            SigningCredentials = Default.AsymmetricSigningCredentials,
            SecondarySigningCredentials = secondary ? SecondaryCredentials : null,
            Claims = new Dictionary<string, object>
            {
                { "sub", "subject" },
                { "description", "escaped \"text\", braces {}, and \u00e9" },
                { "nested", new Dictionary<string, object> { { SecondarySignatureClaimNames.Signature, "not-a-top-level-signature" } } }
            }
        };

        private static SecondarySignatureValidationParameters SecondaryParameters(bool required = false)
        {
            var parameters = new SecondarySignatureValidationParameters { RequireSignature = required };
            parameters.ValidAlgorithms.Add(SecondaryCredentials.Algorithm);
            return parameters;
        }

        private static OpenIdConnectConfiguration Configuration(params SecurityKey[] secondaryKeys)
        {
            var configuration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
            configuration.SigningKeys.Add(Default.AsymmetricSigningCredentials.Key);
            foreach (SecurityKey key in secondaryKeys)
                configuration.SigningKeys.Add(key);

            return configuration;
        }

        [Theory]
        [InlineData("support")]
        [InlineData("create")]
        [InlineData("verify")]
        [InlineData("release")]
        [InlineData("verify-and-release")]
        [InlineData("delegate-support")]
        public async Task SecondaryProviderFailure_BothPipelines_ReturnsErrorAndReleasesProvider(string failure)
        {
            // Arrange
            var factory = new FaultingSignatureProviderFactory(failure == "delegate-support" ? "support" : failure);
            var key = new SymmetricSecurityKey(((SymmetricSecurityKey)SecondaryCredentials.Key).Key)
            {
                KeyId = SecondaryCredentials.Key.KeyId,
                CryptoProviderFactory = factory
            };
            var policy = SecondaryParameters();
            if (failure == "delegate-support")
                policy.SignatureValidator = (_, _, _, _) => key;
            var handler = new JsonWebTokenHandler();
            string encoded = handler.CreateToken(Descriptor());
            var classic = ValidationUtils.CreateTokenValidationParameters();
            classic.ConfigurationManager = ConfigurationManager(key);
            classic.SecondarySignatureValidationParameters = policy;
            var experimental = ValidationUtils.CreateValidationParameters();
            experimental.ConfigurationManager = classic.ConfigurationManager;
            experimental.SecondarySignatureValidationParameters = policy;

            // Act
            var classicResult = await handler.ValidateTokenAsync(encoded, classic);
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(encoded, experimental, new CallContext());

            // Assert
            Assert.False(classicResult.IsValid);
            Assert.False(result.Succeeded);
            Assert.Same(factory.FailureException, Assert.IsType<SecurityTokenInvalidSignatureException>(classicResult.Exception).InnerException);
            Assert.Same(factory.FailureException, Assert.IsType<SecurityTokenInvalidSignatureException>(result.Error.GetException()).InnerException);
            Assert.Contains(result.Error.StackFrames, frame => frame.GetMethod()?.DeclaringType?.FullName.Contains("ValidateJWSAsync") == true);
            Assert.Equal(failure.EndsWith("support", StringComparison.Ordinal) ? 0 : 2, factory.CreationCount);
            Assert.Equal(failure == "create" || failure.EndsWith("support", StringComparison.Ordinal) ? 0 : 2, factory.ReleaseCount);
        }

        [Fact]
        public async Task NullSecondaryProvider_TriesRemainingMetadataKeys()
        {
            // Arrange
            var factory = new FaultingSignatureProviderFactory("null");
            var key = new SymmetricSecurityKey(((SymmetricSecurityKey)SecondaryCredentials.Key).Key)
            {
                KeyId = SecondaryCredentials.Key.KeyId,
                CryptoProviderFactory = factory
            };

            // Act / Assert
            await AssertValidation(new JsonWebTokenHandler().CreateToken(Descriptor()), true, SecondaryParameters(),
                secondaryKeys: [key, SecondaryCredentials.Key]);
            Assert.Equal(2, factory.CreationCount);
            Assert.Equal(0, factory.ReleaseCount);
        }

        [Fact]
        public async Task CustomSecondaryProvider_WithoutOffsetOverload_VerifiesPooledBuffers()
        {
            // Arrange
            var factory = new ExactArraySignatureProviderFactory();
            var key = new SymmetricSecurityKey(((SymmetricSecurityKey)SecondaryCredentials.Key).Key)
            {
                KeyId = SecondaryCredentials.Key.KeyId,
                CryptoProviderFactory = factory
            };

            // Act / Assert
            await AssertValidation(new JsonWebTokenHandler().CreateToken(Descriptor()), true, SecondaryParameters(),
                secondaryKeys: [key]);
            Assert.Equal(2, factory.VerifyCount);
        }

        private sealed class ExactArraySignatureProviderFactory : CryptoProviderFactory
        {
            public int VerifyCount { get; private set; }

            public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm) =>
                new ExactArraySignatureProvider(key, algorithm, this);

            public override void ReleaseSignatureProvider(SignatureProvider signatureProvider) => signatureProvider.Dispose();

            // Implements only the required overload, so the base offset overload throws NotImplementedException.
            private sealed class ExactArraySignatureProvider : SignatureProvider
            {
                private readonly SymmetricSignatureProvider _inner;
                private readonly ExactArraySignatureProviderFactory _factory;

                internal ExactArraySignatureProvider(SecurityKey key, string algorithm, ExactArraySignatureProviderFactory factory)
                    : base(key, algorithm)
                {
                    _inner = new SymmetricSignatureProvider(key, algorithm, false);
                    _factory = factory;
                }

                public override bool Verify(byte[] input, byte[] signature)
                {
                    _factory.VerifyCount++;
                    return _inner.Verify(input, signature);
                }

                public override byte[] Sign(byte[] input) => throw new NotSupportedException();

                protected override void Dispose(bool disposing)
                {
                    if (disposing)
                        _inner.Dispose();
                }
            }
        }

        [Theory]
        [InlineData(false, false, false)]
        [InlineData(true, false, false)]
        [InlineData(false, true, false)]
        [InlineData(true, true, false)]
        [InlineData(false, false, true)]
        [InlineData(true, false, true)]
        public async Task SecondaryImmutableFailure_DoesNotRefreshConfiguration(bool resultBased, bool encrypted, bool malformed)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var descriptor = Descriptor();
            if (encrypted)
                descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
            var configuration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = Configuration(SecondaryCredentials.Key),
                LastKnownGoodConfiguration = Configuration(SecondaryCredentials.Key)
            };
            var policy = SecondaryParameters();
            if (!malformed)
            {
                policy.ValidAlgorithms.Clear();
                policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha512);
            }
            string token = handler.CreateToken(descriptor);
            if (malformed)
            {
                string payload = Base64UrlEncoder.Decode(new JsonWebToken(token).EncodedPayload)
                    .Replace(",\"xms_sig2\":\"", ",\"xms_sig2\":\"!");
                token = handler.CreateToken(payload, Default.AsymmetricSigningCredentials);
            }

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                if (encrypted)
                    parameters.DecryptionKeys.Add(descriptor.EncryptingCredentials.Key);
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.False(result.Succeeded);
                Assert.True(result.Error.IsConfigurationIndependent);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                if (encrypted)
                    parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
                var result = await handler.ValidateTokenAsync(token, parameters);
                Assert.False(result.IsValid);
                Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
            }

            Assert.Equal(1, manager.GetBaseConfigurationCallCount);
        }

        [Theory]
        [InlineData(false, "missing-key")]
        [InlineData(true, "missing-key")]
        [InlineData(false, "wrong-key")]
        [InlineData(true, "wrong-key")]
        [InlineData(false, "unsupported-key")]
        [InlineData(true, "unsupported-key")]
        [InlineData(false, "empty-snapshot")]
        [InlineData(true, "empty-snapshot")]
        public async Task SecondaryMetadataKeys_RefreshCanRepairDefaultVerification(bool resultBased, string scenario)
        {
            // Arrange
            var configuration = Configuration();
            if (scenario == "empty-snapshot")
                configuration.SigningKeys.Clear();
            else if (scenario == "wrong-key")
                configuration.SigningKeys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = SecondaryCredentials.Key.KeyId });
            else if (scenario == "unsupported-key")
                configuration.SigningKeys.Add(new RsaSecurityKey(KeyingMaterial.RsaParameters_2048) { KeyId = SecondaryCredentials.Key.KeyId });
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = Configuration(SecondaryCredentials.Key),
                UseLastKnownGoodConfiguration = false
            };
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor());

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = SecondaryParameters();
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
                Assert.Same(SecondaryCredentials.Key, result.Result.SecurityToken.SecondarySigningKey);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = SecondaryParameters();
                var result = await handler.ValidateTokenAsync(token, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
                Assert.Same(SecondaryCredentials.Key, result.SecurityToken.SecondarySigningKey);
            }

            Assert.Equal(2, manager.GetBaseConfigurationCallCount);
        }

        [Theory]
        [MemberData(nameof(SecondaryLkgCases))]
        public async Task SecondaryMetadataKeys_LkgRevalidatesTheWholeToken(bool resultBased, bool encrypted, string scenario)
        {
            // Arrange
            var wrongKey = new SymmetricSecurityKey(new byte[32]) { KeyId = SecondaryCredentials.Key.KeyId };
            var configuration = Configuration(wrongKey);
            if (scenario == "missing-key")
                configuration.SigningKeys.Remove(wrongKey);
            var lkg = Configuration(scenario == "wrong-secondary" ? wrongKey : SecondaryCredentials.Key);
            if (scenario == "invalid-primary")
            {
                lkg.SigningKeys.Clear();
                lkg.SigningKeys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = Default.AsymmetricSigningCredentials.Key.KeyId });
                lkg.SigningKeys.Add(SecondaryCredentials.Key);
            }
            if (scenario == "multiple-candidates")
            {
                lkg.SigningKeys.Remove(SecondaryCredentials.Key);
                lkg.SigningKeys.Add(wrongKey);
                lkg.SigningKeys.Add(SecondaryCredentials.Key);
            }
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration) { LastKnownGoodConfiguration = lkg };
            int lkgAttempts = 0;
            var policy = SecondaryParameters();
            if (scenario == "continue")
            {
                var secondLkg = Configuration(SecondaryCredentials.Key);
                secondLkg.SigningKeys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = "unrelated" });
                manager.LastKnownGoodConfiguration = secondLkg;
                Assert.Equal(2, manager.GetValidLkgConfigurations().Length);
                policy.AlgorithmValidator = (_, key, _) =>
                    !ReferenceEquals(key, SecondaryCredentials.Key) || ++lkgAttempts > 1;
            }
            var descriptor = Descriptor();
            if (encrypted)
                descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(descriptor);
            bool expected = scenario != "invalid-primary" && scenario != "wrong-secondary";

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.SigningKeys.Clear();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                if (encrypted)
                    parameters.DecryptionKeys.Add(descriptor.EncryptingCredentials.Key);
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded == expected, result.Succeeded ? null : result.Error.Message);
                if (expected)
                {
                    var validated = Assert.IsType<JsonWebToken>(result.Result.SecurityToken);
                    Assert.Same(SecondaryCredentials.Key, validated.SecondarySigningKey);
                }
                Assert.True(parameters.ValidateWithLKG);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.IssuerSigningKey = null;
                parameters.IssuerSigningKeys = null;
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                if (encrypted)
                    parameters.TokenDecryptionKey = descriptor.EncryptingCredentials.Key;
                var result = await handler.ValidateTokenAsync(token, parameters);
                Assert.True(result.IsValid == expected, result.Exception?.ToString());
                if (expected)
                {
                    var validated = Assert.IsType<JsonWebToken>(result.SecurityToken);
                    Assert.Same(SecondaryCredentials.Key, (encrypted ? validated.InnerToken : validated).SecondarySigningKey);
                }
                Assert.True(parameters.ValidateWithLKG);
            }

            Assert.Equal(2, manager.GetBaseConfigurationCallCount);
            if (scenario == "continue")
                Assert.Equal(2, lkgAttempts);
        }

        public static TheoryData<bool, bool, string> SecondaryLkgCases()
        {
            var cases = new TheoryData<bool, bool, string>();
            foreach (bool resultBased in new[] { false, true })
                foreach (bool encrypted in new[] { false, true })
                    foreach (string scenario in new[] { "correct", "missing-key", "wrong-secondary", "invalid-primary", "multiple-candidates", "continue" })
                        cases.Add(resultBased, encrypted, scenario);

            return cases;
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public async Task SecondaryImmutableFailure_StopsRecoveryAfterConfigurationDependentFailure(bool resultBased, bool refreshChangesConfiguration)
        {
            // Arrange
            var configuration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = refreshChangesConfiguration ? Configuration(SecondaryCredentials.Key) : configuration
            };
            foreach (byte value in new byte[] { 1, 2 })
                manager.LastKnownGoodConfiguration = Configuration(
                    new SymmetricSecurityKey(Enumerable.Repeat(value, 32).ToArray()) { KeyId = SecondaryCredentials.Key.KeyId });
            Assert.Equal(2, manager.GetValidLkgConfigurations().Length);
            var policy = SecondaryParameters();
            int calls = 0;
            policy.SignatureValidator = (_, _, _, _) =>
            {
                calls++;
                policy.ValidAlgorithms.Clear();
                policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha512);
                throw new SecurityTokenSignatureKeyNotFoundException("refresh secondary metadata");
            };
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor());
            int primaryCalls = 0;

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var validator = new CountingSignatureValidator();
                parameters.SignatureValidator = validator;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                primaryCalls = validator.Calls;
                Assert.False(result.Succeeded);
                Assert.True(result.Error.IsConfigurationIndependent);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                parameters.SignatureValidator = (encoded, _) =>
                {
                    primaryCalls++;
                    return new JsonWebToken(encoded) { SigningKey = Default.AsymmetricSigningCredentials.Key };
                };
                var result = await handler.ValidateTokenAsync(token, parameters);
                Assert.False(result.IsValid);
                Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
            }

            Assert.Equal(1, calls);
            Assert.Equal(2, primaryCalls);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task ResultBased_ReplayOrdering_DependsOnSecondaryConfiguration(bool configured)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor(false));
            var cache = new ReplayCache();
            var parameters = ValidationUtils.CreateValidationParameters();
            parameters.TokenReplayCache = cache;
            parameters.ValidTypes.Add("unexpected-type");
            parameters.SecondarySignatureValidationParameters = configured ? SecondaryParameters() : null;

            // Act
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());

            // Assert
            Assert.False(result.Succeeded);
            Assert.IsType<SecurityTokenInvalidTypeException>(result.Error.GetException());
            Assert.Equal(!configured, cache.TryFind(token));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondaryRecovery_DoesNotTryLkgAfterNonrecoverableRefreshFailure(bool resultBased)
        {
            // Arrange
            var configuration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = Configuration(SecondaryCredentials.Key),
                LastKnownGoodConfiguration = Configuration(SecondaryCredentials.Key)
            };
            int calls = 0;
            var exception = new InvalidOperationException("secondary algorithm callback");
            var policy = SecondaryParameters();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                calls++;
                if (ReferenceEquals(actualConfiguration, configuration))
                    throw new SecurityTokenSignatureKeyNotFoundException("refresh secondary metadata");

                return SecondaryCredentials.Key;
            };
            policy.AlgorithmValidator = (_, _, _) => throw exception;
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor());

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.False(result.Succeeded);
                Assert.Same(exception, result.Error.InnerException);
                Assert.False(parameters.ValidateWithLKG);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync(token, parameters);
                Assert.False(result.IsValid);
                Assert.Same(exception, result.Exception.InnerException);
                Assert.False(parameters.ValidateWithLKG);
            }

            Assert.Equal(2, calls);
        }

        private sealed class CountingSignatureValidator : ISignatureValidator
        {
            public int Calls { get; private set; }

            public ValidationResult<SecurityKey, ValidationError> ValidateSignature(
                SecurityToken token, ValidationParameters parameters, BaseConfiguration configuration, CallContext callContext)
            {
                Calls++;
                token.SigningKey = Default.AsymmetricSigningCredentials.Key;
                return token.SigningKey;
            }
        }

        private static MockConfigurationManager<BaseConfiguration> ConfigurationManager(params SecurityKey[] secondaryKeys) =>
            new MockConfigurationManager<BaseConfiguration>(Configuration(secondaryKeys)) { UseLastKnownGoodConfiguration = false };

        private static async Task AssertValidation(
            string token, bool expected, SecondarySignatureValidationParameters secondary, bool signatureLast = false,
            Type exceptionType = null, TimeProvider timeProvider = null, SecurityKey primaryKey = null, string innerMessage = null,
            TimeSpan? clockSkew = null, Action<SecurityToken> assertValidatedToken = null,
            IEnumerable<SecurityKey> secondaryKeys = null)
        {
            var handler = new JsonWebTokenHandler();
            var classic = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKey = primaryKey ?? Default.AsymmetricSigningCredentials.Key,
                TimeProvider = timeProvider ?? TimeProvider.System,
                ClockSkew = clockSkew ?? TokenValidationParameters.DefaultClockSkew,
                SecondarySignatureValidationParameters = secondary,
                ConfigurationManager = ConfigurationManager((secondaryKeys ?? new[] { SecondaryCredentials.Key }).ToArray()),
                ValidateSignatureLast = signatureLast
            };
            var resultBased = ValidationUtils.CreateValidationParameters(
                audiences: [Default.Audience],
                issuers: [Default.Issuer],
                signingKeys: [primaryKey ?? Default.AsymmetricSigningCredentials.Key]);
            resultBased.SecondarySignatureValidationParameters = secondary;
            resultBased.ConfigurationManager = classic.ConfigurationManager;
            resultBased.TimeProvider = timeProvider ?? TimeProvider.System;
            resultBased.ClockSkew = clockSkew ?? TokenValidationParameters.DefaultClockSkew;

            TokenValidationResult classicResult = await handler.ValidateTokenAsync(token, classic);
            ValidationResult<ValidatedToken, ValidationError> result = await ((IResultBasedValidation)handler)
                .ValidateTokenAsync(token, resultBased, new CallContext(), CancellationToken.None);

            Assert.True(classicResult.IsValid == expected, classicResult.Exception?.ToString());
            Assert.True(result.Succeeded == expected, result.Succeeded ? null : result.Error.Message);
            if (expected)
            {
                assertValidatedToken?.Invoke(classicResult.SecurityToken);
                assertValidatedToken?.Invoke(result.Result.SecurityToken);
            }

            if (!expected)
            {
                exceptionType ??= typeof(SecurityTokenInvalidSignatureException);
                Assert.IsType(exceptionType, classicResult.Exception);
                Assert.IsType(exceptionType, result.Error.GetException());
                if (exceptionType == typeof(SecurityTokenInvalidSignatureException)
                    || exceptionType == typeof(SecurityTokenSignatureKeyNotFoundException))
                {
                    Assert.IsType<SignatureValidationError>(result.Error);
                    if (innerMessage is not null)
                    {
                        Assert.Equal(innerMessage, classicResult.Exception.InnerException?.Message);
                        Assert.Equal(innerMessage, result.Error.InnerException?.Message);
                    }
                }
                else
                {
                    if (exceptionType == typeof(SecurityTokenInvalidAlgorithmException))
                        Assert.IsType<AlgorithmValidationError>(result.Error);
                    else
                        Assert.IsType<SignatureKeyValidationError>(result.Error);
                    Assert.Equal(innerMessage, classicResult.Exception.InnerException?.Message);
                    Assert.Equal(innerMessage, result.Error.InnerException?.Message);
                }
            }
        }

        private static Task AssertConfigurationValidation(
            string token, bool expected, bool resultBased, bool signatureLast,
            BaseConfigurationManager configurationManager, params SecurityKey[] explicitKeys) =>
            ConfigurationValidator(resultBased, signatureLast, configurationManager, explicitKeys)(token, expected);

        private static Func<string, bool, Task> ConfigurationValidator(
            bool resultBased, bool signatureLast, BaseConfigurationManager configurationManager, params SecurityKey[] explicitKeys)
        {
            var handler = new JsonWebTokenHandler();
            var policy = SecondaryParameters(true);
            var experimental = ValidationUtils.CreateValidationParameters(
                audiences: [Default.Audience], issuers: [Default.Issuer], signingKeys: explicitKeys.ToList());
            experimental.ConfigurationManager = configurationManager;
            experimental.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
            experimental.SecondarySignatureValidationParameters = policy;
            var classic = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKeys = explicitKeys,
                ConfigurationManager = configurationManager,
                SecondarySignatureValidationParameters = policy,
                ValidateSignatureLast = signatureLast
            };
            return async (token, expected) =>
            {
                if (resultBased)
                {
                    var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, experimental, new CallContext());
                    Assert.True(result.Succeeded == expected, result.Succeeded ? null : result.Error.Message);
                    if (!expected)
                        Assert.IsType<SignatureValidationError>(result.Error);

                    Assert.Equal(explicitKeys, experimental.SigningKeys);
                }
                else
                {
                    var result = await handler.ValidateTokenAsync(token, classic);
                    Assert.True(result.IsValid == expected, result.Exception?.ToString());
                    if (!expected)
                        Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);

                    Assert.Same(explicitKeys, classic.IssuerSigningKeys);
                }

                Assert.Equal(SecondaryCredentials.Algorithm, Assert.Single(policy.ValidAlgorithms));
            };
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        public async Task ConfigurationKeys_AreAuthoritativeAndNotSupplemented(bool resultBased, bool signatureLast)
        {
            // Arrange
            string token = new JsonWebTokenHandler().CreateToken(Descriptor());
            var manager = ConfigurationManager(SecondaryCredentials.Key);
            var explicitKeys = new[] { Default.AsymmetricSigningCredentials.Key, SecondaryCredentials.Key };

            // Act / Assert
            await AssertConfigurationValidation(token, true, resultBased, signatureLast, manager);
            Assert.Equal(1, manager.GetBaseConfigurationCallCount);
            await AssertConfigurationValidation(token, false, resultBased, signatureLast, null, explicitKeys);
            var emptyManager = new MockConfigurationManager<BaseConfiguration>(
                new OpenIdConnectConfiguration { Issuer = Default.Issuer })
            { UseLastKnownGoodConfiguration = false };
            await AssertConfigurationValidation(token, false, resultBased, signatureLast, emptyManager, explicitKeys);
            await AssertConfigurationValidation(token, false, resultBased, signatureLast, ConfigurationManager(), explicitKeys);
            var wrongKey = new SymmetricSecurityKey(new byte[32]) { KeyId = SecondaryCredentials.Key.KeyId };
            await AssertConfigurationValidation(token, false, resultBased, signatureLast, ConfigurationManager(wrongKey), explicitKeys);
            await AssertConfigurationValidation(token, true, resultBased, signatureLast, manager, wrongKey);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        public async Task SecondaryKeys_ReuseThePrimaryConfigurationSnapshot(bool resultBased, bool signatureLast)
        {
            // Arrange
            string token = new JsonWebTokenHandler().CreateToken(Descriptor());
            var manager = ConfigurationManager(SecondaryCredentials.Key);
            manager.SubsequentConfiguration = Configuration();

            // Act / Assert
            await AssertConfigurationValidation(token, true, resultBased, signatureLast, manager);
            Assert.Equal(1, manager.GetBaseConfigurationCallCount);
            Assert.Single(manager.SubsequentConfiguration.SigningKeys);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        public async Task SecondaryKeys_FollowConfigurationReplacementAndRemoval(bool resultBased, bool signatureLast)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string originalToken = handler.CreateToken(Descriptor());
            var replacementKey = new SymmetricSecurityKey(new byte[32]) { KeyId = "replacement-secondary" };
            var descriptor = Descriptor();
            descriptor.SecondarySigningCredentials = new SigningCredentials(replacementKey, SecondaryCredentials.Algorithm);
            string replacementToken = handler.CreateToken(descriptor);
            var original = Configuration(SecondaryCredentials.Key);
            var replacement = Configuration(replacementKey);
            var manager = new MockConfigurationManager<BaseConfiguration>(original)
            {
                RefreshedConfiguration = replacement,
                UseLastKnownGoodConfiguration = false
            };
            var validate = ConfigurationValidator(resultBased, signatureLast, manager, SecondaryCredentials.Key);

            // Act / Assert
            await validate(originalToken, true);
            manager.RequestRefresh();
            await validate(replacementToken, true);
            await validate(originalToken, false);
            Assert.Contains(SecondaryCredentials.Key, original.SigningKeys);
            Assert.DoesNotContain(SecondaryCredentials.Key, replacement.SigningKeys);
            Assert.Equal(2, original.SigningKeys.Count);
            Assert.Equal(2, replacement.SigningKeys.Count);
        }

        [Fact]
        public async Task SecondaryRsaKeyLargerThan4096Bits_IsSigned()
        {
            // Arrange
            var secondaryKey = new RsaSecurityKey(KeyingMaterial.RsaParameters_8192) { KeyId = SecondaryCredentials.Key.KeyId };
            var descriptor = Descriptor();
            descriptor.SecondarySigningCredentials = new SigningCredentials(secondaryKey, SecurityAlgorithms.RsaSha256);
            var policy = new SecondarySignatureValidationParameters { RequireSignature = true };
            policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);

            // Act
            string token = new JsonWebTokenHandler().CreateToken(descriptor);

            // Assert
            await AssertValidation(token, true, policy, secondaryKeys: [secondaryKey]);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task CandidateCryptoFailure_TriesRemainingMetadataKeys(bool providerFailure)
        {
            // Arrange
            using var undersizedRsa = RSA.Create();
            undersizedRsa.KeySize = 512;
            SecurityKey secondaryKey = providerFailure
                ? new RsaSecurityKey(KeyingMaterial.RsaParameters_2048) { KeyId = SecondaryCredentials.Key.KeyId }
                : SecondaryCredentials.Key;
            SecurityKey failingKey = providerFailure
                ? new RsaSecurityKey(undersizedRsa) { KeyId = secondaryKey.KeyId }
                : new SymmetricSecurityKey(new byte[16]) { KeyId = secondaryKey.KeyId };
            failingKey.CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false };
            string algorithm = providerFailure ? SecurityAlgorithms.RsaSha256 : SecondaryCredentials.Algorithm;
            var descriptor = Descriptor();
            descriptor.SecondarySigningCredentials = new SigningCredentials(secondaryKey, algorithm);
            string token = new JsonWebTokenHandler().CreateToken(descriptor);
            var policy = new SecondarySignatureValidationParameters { RequireSignature = true };
            policy.ValidAlgorithms.Add(algorithm);

            // Act / Assert
            await AssertValidation(token, true, policy, secondaryKeys: [failingKey, secondaryKey],
                assertValidatedToken: validated => Assert.Same(secondaryKey, validated.SecondarySigningKey));
            await AssertValidation(token, false, policy, secondaryKeys: [failingKey]);
        }

        [Theory]
        [InlineData("accept")]
        [InlineData("algorithm-reject")]
        [InlineData("algorithm-throw")]
        [InlineData("key-reject")]
        [InlineData("key-throw")]
        [InlineData("disabled-default-key-reject")]
        [InlineData("empty-algorithms")]
        [InlineData("empty-algorithms-no-key")]
        [InlineData("empty-algorithms-bad-content")]
        [InlineData("not-allowed")]
        [InlineData("unsupported-key")]
        [InlineData("bad-proof")]
        [InlineData("bad-content")]
        [InlineData("primary-only")]
        [InlineData("rollover")]
        public async Task SecondaryPolicy_BothPipelines_UsesOnlySecondaryInputs(string scenario)
        {
            // Arrange
            var policy = SecondaryParameters();
            var keys = new List<SecurityKey> { SecondaryCredentials.Key };
            int algorithmCalls = 0;
            int keyCalls = 0;
            policy.ValidateCertificateLifetime = scenario != "disabled-default-key-reject";
            policy.AlgorithmValidator = (algorithm, key, token) =>
            {
                algorithmCalls++;
                Assert.Equal(SecondaryCredentials.Algorithm, algorithm);
                Assert.Equal(SecondaryCredentials.Key.KeyId, key.KeyId);
                Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                if (scenario == "algorithm-throw")
                    throw new InvalidOperationException("secondary algorithm callback");

                return scenario != "algorithm-reject";
            };
            policy.SigningKeyValidator = (key, token) =>
            {
                keyCalls++;
                Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                if (scenario == "key-throw")
                    throw new InvalidOperationException("secondary key callback");

                return scenario != "key-reject" && scenario != "disabled-default-key-reject"
                    && ReferenceEquals(key, SecondaryCredentials.Key);
            };
            if (scenario == "rollover")
                keys.Insert(0, new SymmetricSecurityKey(((SymmetricSecurityKey)SecondaryCredentials.Key).Key)
                { KeyId = SecondaryCredentials.Key.KeyId });
            if (scenario.EndsWith("-throw", StringComparison.Ordinal))
                keys.Add(SecondaryCredentials.Key);
            if (scenario == "unsupported-key")
            {
                keys.Clear();
                keys.Add(new RsaSecurityKey(KeyingMaterial.RsaParameters_2048)
                { KeyId = SecondaryCredentials.Key.KeyId });
            }
            if (scenario.StartsWith("empty-algorithms", StringComparison.Ordinal) || scenario == "not-allowed")
                policy.ValidAlgorithms.Clear();
            if (scenario == "empty-algorithms-no-key")
                keys.Clear();
            if (scenario == "not-allowed")
                policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);

            var handler = new JsonWebTokenHandler();
            string encoded = handler.CreateToken(Descriptor(scenario != "primary-only"));
            if (scenario == "bad-proof")
            {
                string payload = Base64UrlEncoder.Decode(new JsonWebToken(encoded).EncodedPayload)
                    .Replace(",\"xms_sig2\":\"", ",\"xms_sig2\":\"A");
                encoded = handler.CreateToken(payload, Default.AsymmetricSigningCredentials);
            }
            if (scenario == "bad-content" || scenario == "empty-algorithms-bad-content")
                encoded = handler.CreateToken(Base64UrlEncoder.Decode(new JsonWebToken(encoded).EncodedPayload)
                    .Replace("\"subject\"", "\"tampered\""), Default.AsymmetricSigningCredentials);
            bool expected = scenario == "accept" || scenario == "primary-only" || scenario == "rollover" || scenario == "empty-algorithms";
            Type exceptionType = scenario.StartsWith("algorithm-", StringComparison.Ordinal)
                ? typeof(SecurityTokenInvalidAlgorithmException)
                : scenario.Contains("key-") ? typeof(SecurityTokenInvalidSigningKeyException)
                : typeof(SecurityTokenInvalidSignatureException);

            // Act / Assert
            await AssertValidation(encoded, expected, policy, exceptionType: exceptionType,
                innerMessage: scenario == "algorithm-throw" ? "secondary algorithm callback"
                    : scenario == "key-throw" ? "secondary key callback" : null,
                secondaryKeys: keys,
                assertValidatedToken: token =>
                {
                    Assert.Same(scenario == "primary-only" ? null : SecondaryCredentials.Key, token.SecondarySigningKey);
                    Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                });
            Assert.Equal(scenario == "primary-only" || scenario == "empty-algorithms-no-key" || scenario == "not-allowed" || scenario == "unsupported-key"
                ? 0 : scenario == "rollover" ? 4 : 2, algorithmCalls);
            Assert.Equal(scenario == "primary-only" || scenario.StartsWith("algorithm-", StringComparison.Ordinal)
                || scenario == "empty-algorithms-no-key" || scenario == "not-allowed" || scenario == "unsupported-key" || scenario == "bad-proof"
                || scenario == "bad-content" || scenario == "empty-algorithms-bad-content"
                ? 0 : scenario == "rollover" ? 4 : 2, keyCalls);
        }

        [Theory]
        [InlineData("accept")]
        [InlineData("crypto-bypass")]
        [InlineData("empty-algorithms")]
        [InlineData("null")]
        [InlineData("throw")]
        [InlineData("algorithm-reject")]
        [InlineData("key-reject")]
        [InlineData("unsupported-key")]
        [InlineData("external-key")]
        [InlineData("wrong-kid")]
        [InlineData("not-allowed")]
        [InlineData("malformed")]
        [InlineData("absent")]
        [InlineData("required")]
        [InlineData("ignored")]
        public async Task SecondarySignatureOverride_BothPipelines_RetainsPolicy(string scenario)
        {
            // Arrange
            var policy = SecondaryParameters(scenario == "required");
            SecurityKey overrideKey = scenario == "unsupported-key"
                ? new RsaSecurityKey(KeyingMaterial.RsaParameters_2048) { KeyId = SecondaryCredentials.Key.KeyId }
                : scenario == "external-key" || scenario == "wrong-kid"
                    ? new SymmetricSecurityKey(((SymmetricSecurityKey)SecondaryCredentials.Key).Key)
                    { KeyId = scenario == "wrong-kid" ? "other-secondary" : SecondaryCredentials.Key.KeyId }
                    : SecondaryCredentials.Key;
            var seen = new List<SecurityToken>();
            policy.SignatureValidator = (token, parameters, configuration, callContext) =>
            {
                Assert.Same(policy, parameters);
                Assert.NotNull(configuration);
                Assert.Equal(seen.Count == 0, callContext is null);
                Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                Assert.Null(token.SecondarySigningKey);
                seen.Add(token);
                if (scenario == "throw")
                    throw new InvalidOperationException("secondary signature callback");

                return scenario == "null" ? null : overrideKey;
            };
            int algorithmCalls = 0;
            int keyCalls = 0;
            policy.AlgorithmValidator = (algorithm, key, token) =>
            {
                algorithmCalls++;
                Assert.Equal(SecondaryCredentials.Algorithm, algorithm);
                Assert.Same(overrideKey, key);
                Assert.Contains(token, seen);
                return scenario != "algorithm-reject";
            };
            policy.SigningKeyValidator = (key, token) =>
            {
                keyCalls++;
                Assert.Same(overrideKey, key);
                Assert.Null(token.SecondarySigningKey);
                return scenario != "key-reject";
            };
            if (scenario == "empty-algorithms" || scenario == "not-allowed")
                policy.ValidAlgorithms.Clear();
            if (scenario == "not-allowed")
                policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);

            var handler = new JsonWebTokenHandler();
            string encoded = handler.CreateToken(Descriptor(scenario != "absent" && scenario != "required"));
            if (scenario == "crypto-bypass" || scenario == "malformed")
            {
                string payload = Base64UrlEncoder.Decode(new JsonWebToken(encoded).EncodedPayload)
                    .Replace(",\"xms_sig2\":\"", scenario == "malformed" ? ",\"xms_sig2\":\"!" : ",\"xms_sig2\":\"A");
                encoded = handler.CreateToken(payload, Default.AsymmetricSigningCredentials);
            }
            bool skipped = scenario == "absent" || scenario == "required" || scenario == "ignored"
                || scenario == "not-allowed" || scenario == "malformed";
            bool compatible = !skipped && scenario != "null" && scenario != "throw" && scenario != "unsupported-key"
                && scenario != "wrong-kid";
            bool expected = scenario == "accept" || scenario == "crypto-bypass" || scenario == "empty-algorithms"
                || scenario == "absent" || scenario == "ignored" || scenario == "external-key";
            Type exceptionType = scenario == "algorithm-reject" ? typeof(SecurityTokenInvalidAlgorithmException)
                : scenario == "key-reject" ? typeof(SecurityTokenInvalidSigningKeyException)
                : scenario == "wrong-kid" ? typeof(SecurityTokenSignatureKeyNotFoundException)
                : typeof(SecurityTokenInvalidSignatureException);

            // Act / Assert
            await AssertValidation(encoded, expected, scenario == "ignored" ? null : policy, exceptionType: exceptionType,
                innerMessage: scenario == "throw" ? "secondary signature callback" : null,
                secondaryKeys: new[] { scenario == "external-key" ? SecondaryCredentials.Key : overrideKey },
                assertValidatedToken: token =>
                {
                    Assert.Same(skipped ? null : overrideKey, token.SecondarySigningKey);
                    Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                    if (!skipped)
                        Assert.Contains(token, seen);
                });
            Assert.Equal(skipped ? 0 : 2, seen.Count);
            Assert.Equal(compatible ? 2 : 0, algorithmCalls);
            Assert.Equal(compatible && scenario != "algorithm-reject" ? 2 : 0, keyCalls);
            if (!expected)
                Assert.All(seen, token => Assert.Null(token.SecondarySigningKey));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_UsesExistingTokenAndConfiguration(bool resultBased)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));
            var configuration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
            configuration.SigningKeys.Add(Default.AsymmetricSigningCredentials.Key);
            configuration.SigningKeys.Add(SecondaryCredentials.Key);
            var manager = new StaticConfigurationManager<OpenIdConnectConfiguration>(configuration);
            var context = new CallContext();
            var policy = SecondaryParameters();
            int calls = 0;
            int reads = 0;
            policy.SignatureValidator = (actualToken, parameters, actualConfiguration, actualContext) =>
            {
                calls++;
                Assert.Same(token, actualToken);
                Assert.Same(policy, parameters);
                Assert.Same(configuration, actualConfiguration);
                Assert.Same(resultBased ? context : null, actualContext);
                return SecondaryCredentials.Key;
            };

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters(audiences: [Default.Audience], issuers: [Default.Issuer]);
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, context);
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
                Assert.Same(token, result.Result.SecurityToken);
            }
            else
            {
                var parameters = new TokenValidationParameters
                {
                    ValidAudience = Default.Audience,
                    ValidIssuer = Default.Issuer,
                    ConfigurationManager = manager,
                    SecondarySignatureValidationParameters = policy,
                    TokenReader = (_, _) => { reads++; return token; }
                };
                var result = await handler.ValidateTokenAsync(token.EncodedToken, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
                Assert.Same(token, result.SecurityToken);
            }
            Assert.Equal(1, calls);
            Assert.Equal(resultBased ? 0 : 1, reads);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_DoesNotRequireConfigurationKeys(bool emptyConfiguration)
        {
            // Arrange
            BaseConfiguration configuration = emptyConfiguration
                ? new OpenIdConnectConfiguration { Issuer = Default.Issuer } : null;
            var manager = configuration is null ? null
                : new MockConfigurationManager<BaseConfiguration>(configuration) { UseLastKnownGoodConfiguration = false };
            int calls = 0;
            var policy = SecondaryParameters();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                calls++;
                Assert.Same(configuration, actualConfiguration);
                return SecondaryCredentials.Key;
            };
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor());
            var classic = ValidationUtils.CreateTokenValidationParameters();
            classic.ConfigurationManager = manager;
            classic.ValidateIssuer = false;
            classic.SecondarySignatureValidationParameters = policy;
            var experimental = ValidationUtils.CreateValidationParameters();
            experimental.ConfigurationManager = manager;
            experimental.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
            experimental.SecondarySignatureValidationParameters = policy;

            // Act
            var classicResult = await handler.ValidateTokenAsync(token, classic);
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, experimental, new CallContext());

            // Assert
            Assert.True(classicResult.IsValid, classicResult.Exception?.ToString());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            Assert.Same(SecondaryCredentials.Key, classicResult.SecurityToken.SecondarySigningKey);
            Assert.Same(SecondaryCredentials.Key, result.Result.SecurityToken.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, classicResult.SecurityToken.SigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, result.Result.SecurityToken.SigningKey);
            Assert.Equal(2, calls);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public async Task SecondarySignatureOverride_UnsupportedMetadataKey_CanRefresh(bool resultBased, bool deriveKey)
        {
            // Arrange
            using var rsa = RSA.Create();
            var incompatibleKey = new RsaSecurityKey(rsa)
            {
                KeyId = SecondaryCredentials.Key.KeyId
            };
            var configuration = Configuration(incompatibleKey);
            var refreshedConfiguration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = refreshedConfiguration,
                UseLastKnownGoodConfiguration = false
            };
            var policy = SecondaryParameters();
            var seen = new List<BaseConfiguration>();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                seen.Add(actualConfiguration);
                SecurityKey key = actualConfiguration.SigningKeys.Single(key => key.KeyId == SecondaryCredentials.Key.KeyId);
                if (!deriveKey)
                    return key;

                // Equivalent key objects derived from the configuration must still allow refresh.
                return key switch
                {
                    SymmetricSecurityKey symmetric => new SymmetricSecurityKey(symmetric.Key) { KeyId = symmetric.KeyId },
                    RsaSecurityKey rsaKey => new RsaSecurityKey(rsaKey.Rsa) { KeyId = rsaKey.KeyId },
                    _ => throw new InvalidOperationException()
                };
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
            }

            Assert.Equal(new BaseConfiguration[] { configuration, refreshedConfiguration }, seen);
            if (deriveKey)
                Assert.Equal(SecondaryCredentials.Key.KeyId, token.SecondarySigningKey.KeyId);
            else
                Assert.Same(SecondaryCredentials.Key, token.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_UnsupportedDelegateKey_AllowsRefresh(bool resultBased)
        {
            // Arrange
            using var rsa = RSA.Create();
            var externalKey = new RsaSecurityKey(rsa) { KeyId = SecondaryCredentials.Key.KeyId };
            var manager = new MockConfigurationManager<BaseConfiguration>(Configuration(SecondaryCredentials.Key))
            {
                RefreshedConfiguration = Configuration(SecondaryCredentials.Key),
                UseLastKnownGoodConfiguration = false
            };
            var policy = SecondaryParameters();
            int calls = 0;
            policy.SignatureValidator = (_, _, _, _) =>
            {
                calls++;
                return externalKey;
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.False(result.Succeeded);
                Assert.False(result.Error.IsConfigurationIndependent);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.False(result.IsValid);
                Assert.Null(result.SecondarySigningKey);
            }

            // Object identity cannot prove a delegate key is unrelated to the configuration.
            Assert.Equal(2, calls);
            Assert.Null(token.SecondarySigningKey);
        }

        [Theory]
        [InlineData(false, false, false)]
        [InlineData(true, false, false)]
        [InlineData(false, false, true)]
        [InlineData(true, false, true)]
        [InlineData(false, true, false)]
        [InlineData(true, true, false)]
        [InlineData(false, true, true)]
        [InlineData(true, true, true)]
        public async Task SecondarySignatureOverride_RetryAcceptsCallerSelectedKeys(
            bool resultBased, bool useLkg, bool returnPreviousKey)
        {
            // Arrange
            var previousKey = SecondaryCredentials.Key;
            var replacementKey = new SymmetricSecurityKey(((SymmetricSecurityKey)previousKey).Key.ToArray())
            {
                KeyId = previousKey.KeyId
            };
            var configuration = Configuration(previousKey);
            var replacement = Configuration(replacementKey);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = useLkg ? configuration : replacement,
                UseLastKnownGoodConfiguration = useLkg
            };
            if (useLkg)
                manager.LastKnownGoodConfiguration = replacement;
            var seen = new List<BaseConfiguration>();
            var policy = SecondaryParameters();
            policy.SignatureValidator = (actualToken, _, actualConfiguration, _) =>
            {
                Assert.Null(actualToken.SecondarySigningKey);
                seen.Add(actualConfiguration);
                if (ReferenceEquals(actualConfiguration, configuration))
                    throw new SecurityTokenSignatureKeyNotFoundException("retry secondary metadata");

                return returnPreviousKey ? previousKey
                    : actualConfiguration.SigningKeys.Single(key => key.KeyId == previousKey.KeyId);
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
            }

            Assert.Collection(seen,
                actual => Assert.Same(configuration, actual),
                actual => Assert.Same(replacement, actual));
            Assert.Equal(2, manager.GetBaseConfigurationCallCount);
            Assert.Same(returnPreviousKey ? previousKey : replacementKey, token.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_LkgRetriesCallbackWithoutConfigurationKey(bool resultBased)
        {
            // Arrange
            var configuration = Configuration(SecondaryCredentials.Key);
            // The LKG snapshot has no key with the secondary key ID; the callback resolves an external key.
            var lkg = Configuration();
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = configuration,
                UseLastKnownGoodConfiguration = true
            };
            manager.LastKnownGoodConfiguration = lkg;
            var seen = new List<BaseConfiguration>();
            var policy = SecondaryParameters();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                seen.Add(actualConfiguration);
                if (ReferenceEquals(actualConfiguration, configuration))
                    throw new SecurityTokenSignatureKeyNotFoundException("external secondary key not available");

                return SecondaryCredentials.Key;
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
            }

            Assert.Collection(seen,
                actual => Assert.Same(configuration, actual),
                actual => Assert.Same(lkg, actual));
            Assert.Same(SecondaryCredentials.Key, token.SecondarySigningKey);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_UnexpectedException_DoesNotRetryLkgSnapshots(bool resultBased)
        {
            // Arrange
            var configuration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = configuration,
                UseLastKnownGoodConfiguration = true
            };
            manager.LastKnownGoodConfiguration = Configuration(SecondaryCredentials.Key);
            manager.LastKnownGoodConfiguration = Configuration(new SymmetricSecurityKey(new byte[32]) { KeyId = "unrelated1" });
            manager.LastKnownGoodConfiguration = Configuration(new SymmetricSecurityKey(new byte[48]) { KeyId = "unrelated2" });
            Assert.Equal(3, manager.GetValidLkgConfigurations().Length);

            int calls = 0;
            var policy = SecondaryParameters();
            policy.SignatureValidator = (_, _, _, _) =>
            {
                calls++;
                throw new InvalidOperationException("secondary key source unavailable");
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act
            Exception exception;
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.False(result.Succeeded);
                exception = result.Error.GetException();
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.False(result.IsValid);
                exception = result.Exception;
            }

            // Assert
            Assert.Equal(1, calls);
            Assert.IsType<SecurityTokenInvalidSignatureException>(exception);
            Assert.IsType<InvalidOperationException>(exception.InnerException);
            Assert.Null(token.SecondarySigningKey);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_LkgRetriesCallbackAfterPrimaryFailureInEarlierSnapshot(bool resultBased)
        {
            // Arrange
            var configuration = Configuration(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<BaseConfiguration>(configuration)
            {
                RefreshedConfiguration = configuration,
                UseLastKnownGoodConfiguration = true
            };
            manager.LastKnownGoodConfiguration = Configuration();
            manager.LastKnownGoodConfiguration = Configuration(new SymmetricSecurityKey(new byte[32]) { KeyId = "unrelated" });
            BaseConfiguration[] snapshots = manager.GetValidLkgConfigurations();
            Assert.Equal(2, snapshots.Length);

            // The first snapshot fails primary validation; the next has no secondary key ID and needs the callback.
            // The primary resolver fails the first snapshot so no cached configuration is mutated.
            BaseConfiguration primaryFailure = snapshots[0];
            BaseConfiguration callbackRecovery = snapshots[1];
            var wrongPrimaryKey = KeyingMaterial.RsaSecurityKey_2048;
            wrongPrimaryKey.KeyId = Default.AsymmetricSigningCredentials.Key.KeyId;
            var primaryResolved = new List<BaseConfiguration>();
            SecurityKey ResolvePrimary(BaseConfiguration actualConfiguration)
            {
                primaryResolved.Add(actualConfiguration);
                return ReferenceEquals(actualConfiguration, primaryFailure) ? wrongPrimaryKey : Default.AsymmetricSigningCredentials.Key;
            }

            var seen = new List<BaseConfiguration>();
            var policy = SecondaryParameters();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                seen.Add(actualConfiguration);
                if (ReferenceEquals(actualConfiguration, configuration))
                    throw new SecurityTokenSignatureKeyNotFoundException("external secondary key not available");

                return SecondaryCredentials.Key;
            };
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                parameters.SecondarySignatureValidationParameters = policy;
                parameters.SignatureKeyResolver = new ConfigurationKeyResolver(ResolvePrimary);
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, new CallContext());
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            }
            else
            {
                var parameters = ValidationUtils.CreateTokenValidationParameters();
                parameters.ConfigurationManager = manager;
                parameters.ValidateIssuer = false;
                parameters.SecondarySignatureValidationParameters = policy;
                parameters.IssuerSigningKeyResolverUsingConfiguration = (_, _, _, _, actualConfiguration) => new[] { ResolvePrimary(actualConfiguration) };
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
            }

            Assert.Collection(primaryResolved,
                actual => Assert.Same(configuration, actual),
                actual => Assert.Same(primaryFailure, actual),
                actual => Assert.Same(callbackRecovery, actual));
            Assert.Collection(seen,
                actual => Assert.Same(configuration, actual),
                actual => Assert.Same(callbackRecovery, actual));
            Assert.Same(SecondaryCredentials.Key, token.SecondarySigningKey);
        }

        [Theory]
        [InlineData(false, "key-not-found", true)]
        [InlineData(false, "invalid-signature", true)]
        [InlineData(true, "key-not-found", true)]
        [InlineData(true, "invalid-signature", true)]
        [InlineData(false, "key-not-found", false)]
        [InlineData(false, "invalid-signature", false)]
        [InlineData(true, "key-not-found", false)]
        [InlineData(true, "invalid-signature", false)]
        [InlineData(false, "unexpected", false)]
        [InlineData(true, "unexpected", false)]
        public async Task SecondarySignatureOverride_ConfigurationRefresh_RetainsFailureSemantics(
            bool resultBased, string failure, bool acceptsRefreshedConfiguration)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));
            var configuration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
            configuration.SigningKeys.Add(Default.AsymmetricSigningCredentials.Key);
            var refreshedConfiguration = new OpenIdConnectConfiguration { Issuer = Default.Issuer };
            refreshedConfiguration.SigningKeys.Add(Default.AsymmetricSigningCredentials.Key);
            refreshedConfiguration.SigningKeys.Add(SecondaryCredentials.Key);
            var manager = new MockConfigurationManager<OpenIdConnectConfiguration>(configuration)
            {
                RefreshedConfiguration = refreshedConfiguration,
                UseLastKnownGoodConfiguration = false
            };
            Exception exception = failure switch
            {
                "key-not-found" => new SecurityTokenSignatureKeyNotFoundException("secondary key not found"),
                "invalid-signature" => new SecurityTokenInvalidSignatureException("secondary signature invalid"),
                _ => new InvalidOperationException("unexpected secondary callback failure")
            };
            var context = new CallContext();
            var seenConfigurations = new List<BaseConfiguration>();
            var policy = SecondaryParameters();
            policy.SignatureValidator = (actualToken, parameters, actualConfiguration, actualContext) =>
            {
                seenConfigurations.Add(actualConfiguration);
                Assert.Same(token, actualToken);
                Assert.Same(policy, parameters);
                Assert.Same(resultBased ? context : null, actualContext);
                Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
                Assert.Null(token.SecondarySigningKey);
                if (acceptsRefreshedConfiguration && actualConfiguration.SigningKeys.Contains(SecondaryCredentials.Key))
                    return SecondaryCredentials.Key;

                throw exception;
            };
            bool recoverable = failure != "unexpected";
            bool expected = recoverable && acceptsRefreshedConfiguration;
            Exception actualException = null;

            // Act / Assert
            if (resultBased)
            {
                var parameters = ValidationUtils.CreateValidationParameters(audiences: [Default.Audience], issuers: [Default.Issuer]);
                parameters.ConfigurationManager = manager;
                parameters.SecondarySignatureValidationParameters = policy;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, context);
                Assert.True(result.Succeeded == expected, result.Succeeded ? null : result.Error.Message);
                if (result.Succeeded)
                {
                    Assert.Same(token, result.Result.SecurityToken);
                }
                else
                {
                    ValidationFailureType expectedFailure = failure switch
                    {
                        "key-not-found" => SignatureValidationFailure.SigningKeyNotFound,
                        "invalid-signature" => SignatureValidationFailure.ValidationFailed,
                        _ => SignatureValidationFailure.ValidatorThrew
                    };
                    Assert.Equal(expectedFailure, result.Error.FailureType);
                    actualException = result.Error.GetException();
                }
            }
            else
            {
                var parameters = new TokenValidationParameters
                {
                    ValidAudience = Default.Audience,
                    ValidIssuer = Default.Issuer,
                    ConfigurationManager = manager,
                    SecondarySignatureValidationParameters = policy
                };
                var result = await handler.ValidateTokenAsync((SecurityToken)token, parameters);
                Assert.True(result.IsValid == expected, result.Exception?.ToString());
                if (result.IsValid)
                    Assert.Same(token, result.SecurityToken);
                actualException = result.Exception;
            }

            Assert.Equal(recoverable ? 2 : 1, seenConfigurations.Count);
            Assert.Same(configuration, seenConfigurations[0]);
            if (recoverable)
                Assert.Same(refreshedConfiguration, seenConfigurations[1]);
            Assert.Same(recoverable ? refreshedConfiguration : configuration,
                await manager.GetBaseConfigurationAsync(CancellationToken.None));
            Assert.Same(expected ? SecondaryCredentials.Key : null, token.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
            if (!expected)
            {
                Assert.IsType(failure == "key-not-found"
                    ? typeof(SecurityTokenSignatureKeyNotFoundException)
                    : typeof(SecurityTokenInvalidSignatureException), actualException);
                Assert.Same(exception, actualException.InnerException);
            }
        }

        [Fact]
        public async Task SecondarySigningKey_UnconfiguredSignatureDelegate_DoesNotRetainPreviousKey()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string encoded = handler.CreateToken(Descriptor());
            var parameters = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKey = Default.AsymmetricSigningCredentials.Key,
                ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key),
                SecondarySignatureValidationParameters = SecondaryParameters()
            };
            var result = await handler.ValidateTokenAsync(encoded, parameters);
            Assert.True(result.IsValid, result.Exception?.ToString());
            var token = result.SecurityToken;
            Assert.Same(SecondaryCredentials.Key, token.SecondarySigningKey);
            parameters.SignatureValidator = (_, _) => token;
            parameters.SecondarySignatureValidationParameters = null;

            // Act
            result = await handler.ValidateTokenAsync(encoded, parameters);

            // Assert
            Assert.True(result.IsValid, result.Exception?.ToString());
            Assert.Same(token, result.SecurityToken);
            Assert.Null(token.SecondarySigningKey);
        }

        [Theory]
        [InlineData(false, "ignored")]
        [InlineData(true, "ignored")]
        [InlineData(false, "key-reject")]
        [InlineData(true, "key-reject")]
        [InlineData(false, "early-failure")]
        [InlineData(true, "early-failure")]
        [InlineData(false, "configuration-removed")]
        [InlineData(true, "configuration-removed")]
        [InlineData(false, "configuration-replaced")]
        [InlineData(true, "configuration-replaced")]
        public async Task SecondarySigningKey_Revalidation_DoesNotRetainPreviousKey(bool resultBased, string scenario)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));
            var policy = SecondaryParameters();
            policy.SigningKeyValidator = (key, validatedToken) =>
            {
                Assert.Null(validatedToken.SecondarySigningKey);
                return true;
            };
            var classic = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKey = Default.AsymmetricSigningCredentials.Key,
                ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key),
                SecondarySignatureValidationParameters = policy
            };
            var experimental = ValidationUtils.CreateValidationParameters(
                audiences: [Default.Audience], issuers: [Default.Issuer],
                signingKeys: [Default.AsymmetricSigningCredentials.Key]);
            experimental.SecondarySignatureValidationParameters = policy;
            experimental.ConfigurationManager = classic.ConfigurationManager;
            // Return a reader so each result's key is checked after later validations of the same token.
            async Task<(bool Valid, Func<SecurityKey> Key)> Validate()
            {
                if (resultBased)
                {
                    var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, experimental, new CallContext());
                    ValidatedToken validated = result.Succeeded ? result.Result : null;
                    return (result.Succeeded, () => validated?.ValidatedSecondarySignatureKey);
                }

                var classicResult = await handler.ValidateTokenAsync(token, classic);
                return (classicResult.IsValid, () => classicResult.SecondarySigningKey);
            }

            // Act / Assert
            var first = await Validate();
            Assert.True(first.Valid);
            Assert.Same(SecondaryCredentials.Key, first.Key());
            Assert.Same(SecondaryCredentials.Key, token.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, token.SigningKey);
            if (scenario == "ignored")
            {
                classic.SecondarySignatureValidationParameters = null;
                experimental.SecondarySignatureValidationParameters = null;
            }
            else if (scenario == "key-reject")
                policy.SigningKeyValidator = (_, validatedToken) =>
                {
                    Assert.Null(validatedToken.SecondarySigningKey);
                    return false;
                };
            else if (scenario.StartsWith("configuration-", StringComparison.Ordinal))
            {
                classic.ConfigurationManager = scenario == "configuration-removed" ? null : ConfigurationManager();
                experimental.ConfigurationManager = classic.ConfigurationManager;
            }
            else
            {
                classic.ValidAudience = "different-audience";
                experimental.ValidAudiences.Clear();
                experimental.ValidAudiences.Add("different-audience");
            }

            var second = await Validate();
            Assert.Equal(scenario == "ignored", second.Valid);
            Assert.Null(second.Key());
            Assert.Null(token.SecondarySigningKey);
            Assert.Same(SecondaryCredentials.Key, first.Key());
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public async Task SecondarySigningKey_EncryptedToken_BelongsToSignedInnerToken(bool resultBased, bool signatureOverride)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var descriptor = Descriptor();
            descriptor.EncryptingCredentials = Default.SymmetricEncryptingCredentials;
            var token = new JsonWebToken(handler.CreateToken(descriptor));
            var classic = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKey = Default.AsymmetricSigningCredentials.Key,
                TokenDecryptionKey = descriptor.EncryptingCredentials.Key,
                ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key),
                SecondarySignatureValidationParameters = SecondaryParameters()
            };
            var experimental = ValidationUtils.CreateValidationParameters(
                audiences: [Default.Audience], issuers: [Default.Issuer],
                signingKeys: [Default.AsymmetricSigningCredentials.Key],
                decryptionKeys: [descriptor.EncryptingCredentials.Key]);
            experimental.SecondarySignatureValidationParameters = SecondaryParameters();
            experimental.ConfigurationManager = classic.ConfigurationManager;
            int calls = 0;
            if (signatureOverride)
            {
                SecondarySignatureValidator validator = (signedToken, _, _, _) =>
                {
                    calls++;
                    Assert.False(Assert.IsType<JsonWebToken>(signedToken).IsEncrypted);
                    return SecondaryCredentials.Key;
                };
                classic.SecondarySignatureValidationParameters.SignatureValidator = validator;
                experimental.SecondarySignatureValidationParameters.SignatureValidator = validator;
            }
            async Task<(bool Valid, SecurityKey Key)> Validate()
            {
                if (resultBased)
                {
                    var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, experimental, new CallContext());
                    return (result.Succeeded, result.Succeeded ? result.Result.ValidatedSecondarySignatureKey : null);
                }

                var classicResult = await handler.ValidateTokenAsync(token, classic);
                return (classicResult.IsValid, classicResult.SecondarySigningKey);
            }

            // Act / Assert
            var first = await Validate();
            Assert.True(first.Valid);
            Assert.Same(SecondaryCredentials.Key, first.Key);
            Assert.Null(token.SecondarySigningKey);
            var innerToken = Assert.IsType<JsonWebToken>(token.InnerToken);
            Assert.Same(SecondaryCredentials.Key, innerToken.SecondarySigningKey);
            Assert.Same(Default.AsymmetricSigningCredentials.Key, innerToken.SigningKey);

            classic.TokenDecryptionKey = null;
            experimental.DecryptionKeys.Clear();
            Assert.False((await Validate()).Valid);
            Assert.Null(innerToken.SecondarySigningKey);
            Assert.Equal(signatureOverride ? 1 : 0, calls);
        }

        [Theory]
        [InlineData("valid", false, false)]
        [InlineData("expired", false, false)]
        [InlineData("future", false, false)]
        [InlineData("skew", false, false)]
        [InlineData("strict-skew", false, false)]
        [InlineData("expired", true, false)]
        [InlineData("future", true, false)]
        [InlineData("expired", false, true)]
        [InlineData("future", false, true)]
        [InlineData("expired", false, false, true)]
        [InlineData("future", false, false, true)]
        [InlineData("skew", false, false, true)]
        [InlineData("strict-skew", false, false, true)]
        [InlineData("expired", true, false, true)]
        [InlineData("expired", false, true, true)]
        public async Task SecondaryCertificate_BothPipelines_UsesOuterClockAndIndependentPolicy(
            string state, bool optOut, bool custom, bool signatureOverride = false)
        {
            // Arrange
            var certificate = KeyingMaterial.DefaultCert_2048;
            DateTime now = state == "future" ? certificate.NotBefore.ToUniversalTime().AddMinutes(-10)
                : state == "expired" ? certificate.NotAfter.ToUniversalTime().AddMinutes(10)
                : state == "skew" || state == "strict-skew" ? certificate.NotAfter.ToUniversalTime().AddMinutes(4)
                : certificate.NotBefore.ToUniversalTime().AddHours(1);
            var descriptor = Descriptor();
            descriptor.SigningCredentials = KeyingMaterial.RsaSigningCreds_2048;
            descriptor.SecondarySigningCredentials = new SigningCredentials(
                new X509SecurityKey(certificate) { KeyId = "secondary-certificate" }, SecurityAlgorithms.RsaSha256);
            descriptor.NotBefore = now.AddMinutes(-1);
            descriptor.Expires = now.AddHours(1);
            var policy = new SecondarySignatureValidationParameters();
            if (optOut)
                policy.ValidateCertificateLifetime = false;
            using var publicCertificate = TestUtils.CertificateHelper.LoadX509Certificate(Convert.ToBase64String(certificate.RawData));
            var secondaryKey = new X509SecurityKey(publicCertificate) { KeyId = "secondary-certificate" };
            if (signatureOverride)
                policy.SignatureValidator = (_, _, _, _) => secondaryKey;
            policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);
            int calls = 0;
            if (custom)
                policy.SigningKeyValidator = (_, _) => { calls++; return true; };
            string token = new JsonWebTokenHandler().CreateToken(descriptor);

            // Act / Assert
            await AssertValidation(token, optOut || custom || state == "valid" || state == "skew", policy,
                exceptionType: typeof(SecurityTokenInvalidSigningKeyException),
                timeProvider: new MockTimeProvider(now), primaryKey: descriptor.SigningCredentials.Key,
                clockSkew: state == "strict-skew" ? TimeSpan.Zero : TokenValidationParameters.DefaultClockSkew,
                secondaryKeys: new[] { secondaryKey });
            Assert.Equal(custom ? 2 : 0, calls);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task RoundTrip_BothPipelines_IncludeAllFinalClaims(bool signatureLast)
        {
            // Arrange
            var descriptor = Descriptor();
            descriptor.Subject = new CaseSensitiveClaimsIdentity(new[] { new Claim("subject-claim", "included") });
            var handler = new JsonWebTokenHandler();

            // Act
            string encodedToken = handler.CreateToken(descriptor);
            var token = new JsonWebToken(encodedToken);
            string payload = Base64UrlEncoder.Decode(token.EncodedPayload);
            using var document = JsonDocument.Parse(payload);

            // Assert
            Assert.True(document.RootElement.TryGetProperty("iat", out _));
            Assert.True(document.RootElement.TryGetProperty("nbf", out _));
            Assert.True(document.RootElement.TryGetProperty("exp", out _));
            Assert.True(document.RootElement.TryGetProperty("subject-claim", out _));
            Assert.True(document.RootElement.TryGetProperty("xms_alg2", out _));
            Assert.True(document.RootElement.TryGetProperty("xms_kid2", out _));
            Assert.True(document.RootElement.TryGetProperty("xms_sig2", out _));
            Assert.Equal(SecondarySignatureClaimNames.Signature, document.RootElement.EnumerateObject().Last().Name);
            Assert.False(descriptor.Claims.ContainsKey(SecondarySignatureClaimNames.Algorithm));
            await AssertValidation(encodedToken, true, SecondaryParameters(), signatureLast,
                assertValidatedToken: validatedToken => Assert.Same(SecondaryCredentials.Key, validatedToken.SecondarySigningKey));
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public async Task PrimaryOnly_RequiresSecondaryOnlyWhenConfigured(bool required, bool configured)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor(false));
            var secondary = configured ? SecondaryParameters(required) : null;

            // Act / Assert
            Assert.False(new JsonWebToken(token).TryGetPayloadValue<string>(SecondarySignatureClaimNames.Signature, out _));
            await AssertValidation(token, !configured || !required, secondary,
                assertValidatedToken: validatedToken => Assert.Null(validatedToken.SecondarySigningKey));
        }

        [Theory]
        [InlineData("valid", false)]
        [InlineData("valid", true)]
        [InlineData("invalid-secondary", false)]
        [InlineData("invalid-secondary", true)]
        [InlineData("malformed-secondary", false)]
        [InlineData("malformed-secondary", true)]
        [InlineData("invalid-primary", false)]
        [InlineData("invalid-primary", true)]
        public async Task UnconfiguredSecondary_BothPipelines_ValidatesOnlyPrimary(string scenario, bool signatureLast)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var token = new JsonWebToken(handler.CreateToken(Descriptor()));
            string payload = Base64UrlEncoder.Decode(token.EncodedPayload);
            if (scenario == "invalid-secondary")
            {
                using var document = JsonDocument.Parse(payload);
                payload = payload.Replace(document.RootElement.GetProperty(SecondarySignatureClaimNames.Signature).GetRawText(),
                    "\"invalid-signature\"");
            }
            else if (scenario == "malformed-secondary")
                payload = payload.Replace("\"xms_kid2\"", "\"missing-kid\"");
            else if (scenario == "invalid-primary")
                payload = payload.Replace("\"subject\"", "\"changed-subject\"");

            // Act
            string encoded = scenario == "invalid-primary"
                ? token.EncodedHeader + "." + Base64UrlEncoder.Encode(payload) + "." + token.EncodedSignature
                : handler.CreateToken(payload, Default.AsymmetricSigningCredentials);

            // Assert
            await AssertValidation(encoded, scenario != "invalid-primary", null, signatureLast,
                assertValidatedToken: validatedToken => Assert.Null(validatedToken.SecondarySigningKey));
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        public async Task SecondaryFailure_BothPipelines_DoesNotConsumeReplayCache(bool signatureLast, bool useSignatureDelegate)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor());
            var classicCache = new ReplayCache();
            var resultCache = new ReplayCache();
            var classic = ValidationUtils.CreateTokenValidationParameters();
            classic.ValidateSignatureLast = signatureLast;
            classic.ValidateTokenReplay = true;
            classic.TokenReplayCache = classicCache;
            classic.SecondarySignatureValidationParameters = SecondaryParameters(true);
            classic.ConfigurationManager = ConfigurationManager();
            if (useSignatureDelegate)
                classic.SignatureValidator = (value, _) => handler.ReadJsonWebToken(value);

            var resultBased = ValidationUtils.CreateValidationParameters();
            resultBased.TokenReplayCache = resultCache;
            resultBased.SecondarySignatureValidationParameters = SecondaryParameters(true);
            resultBased.ConfigurationManager = ConfigurationManager();

            // Act / Assert
            TokenValidationResult classicResult = await handler.ValidateTokenAsync(token, classic);
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.False(classicResult.IsValid);
            Assert.IsType<SecurityTokenInvalidSignatureException>(classicResult.Exception);
            Assert.False(result.Succeeded);
            Assert.IsType<SignatureValidationError>(result.Error);
            Assert.False(classicCache.TryFind(token));
            Assert.False(resultCache.TryFind(token));

            classic.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            resultBased.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            classicResult = await handler.ValidateTokenAsync(token, classic);
            result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.True(classicResult.IsValid, classicResult.Exception?.ToString());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            Assert.True(classicCache.TryFind(token));
            Assert.True(resultCache.TryFind(token));

            classicResult = await handler.ValidateTokenAsync(token, classic);
            result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.False(classicResult.IsValid);
            Assert.IsType<SecurityTokenReplayDetectedException>(classicResult.Exception);
            Assert.False(result.Succeeded);
            Assert.IsType<SecurityTokenReplayDetectedException>(result.Error.GetException());
        }

        [Theory]
        [InlineData(false, false, false)]
        [InlineData(true, false, false)]
        [InlineData(false, true, false)]
        [InlineData(false, false, true)]
        [InlineData(true, false, true)]
        [InlineData(false, true, true)]
        public async Task SecondaryFailure_WithActor_DoesNotConsumeActorReplayCache(
            bool signatureLast, bool useSignatureDelegate, bool actorSecondary)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var actorDescriptor = Descriptor(actorSecondary);
            var actorSecondaryKey = new SymmetricSecurityKey(new byte[32]) { KeyId = "actor-secondary" };
            if (actorSecondary)
                actorDescriptor.SecondarySigningCredentials = new SigningCredentials(actorSecondaryKey, SecondaryCredentials.Algorithm);
            string actor = handler.CreateToken(actorDescriptor);
            var descriptor = Descriptor();
            descriptor.Claims.Add("actort", actor);
            string token = handler.CreateToken(descriptor);
            var classicCache = new ReplayCache();
            var classicActorCache = new ReplayCache();
            var resultCache = new ReplayCache();
            var resultActorCache = new ReplayCache();
            var calls = new List<string>();
            var classicActor = ValidationUtils.CreateTokenValidationParameters();
            classicActor.ValidateTokenReplay = true;
            classicActor.TokenReplayCache = classicActorCache;
            classicActor.SecondarySignatureValidationParameters = actorSecondary ? SecondaryParameters(true) : null;
            classicActor.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            classicActor.IssuerValidator = (issuer, _, _) =>
            {
                calls.Add("actor");
                return issuer;
            };
            var classic = ValidationUtils.CreateTokenValidationParameters();
            classic.ValidateSignatureLast = signatureLast;
            classic.ValidateActor = true;
            classic.ActorValidationParameters = classicActor;
            classic.ValidateTokenReplay = true;
            classic.TokenReplayCache = classicCache;
            classic.SecondarySignatureValidationParameters = SecondaryParameters(true);
            classic.ConfigurationManager = ConfigurationManager();
            classic.SecondarySignatureValidationParameters.SigningKeyValidator = (_, _) =>
            {
                calls.Add("secondary");
                return true;
            };
            if (useSignatureDelegate)
                classic.SignatureValidator = (value, _) => handler.ReadJsonWebToken(value);

            var resultActor = ValidationUtils.CreateValidationParameters();
            resultActor.TokenReplayCache = resultActorCache;
            resultActor.SecondarySignatureValidationParameters = actorSecondary ? SecondaryParameters(true) : null;
            resultActor.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            var resultBased = ValidationUtils.CreateValidationParameters();
            resultBased.ValidateActor = true;
            resultBased.ActorValidationParameters = resultActor;
            resultBased.TokenReplayCache = resultCache;
            resultBased.SecondarySignatureValidationParameters = SecondaryParameters(true);
            resultBased.ConfigurationManager = ConfigurationManager();
            var resultHandler = (IResultBasedValidation)handler;

            // Act / Assert
            var classicResult = await handler.ValidateTokenAsync(token, classic);
            var result = await resultHandler.ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.False(classicResult.IsValid);
            Assert.IsType<SecurityTokenInvalidSignatureException>(classicResult.Exception);
            Assert.False(result.Succeeded);
            Assert.False(classicCache.TryFind(token));
            Assert.False(resultCache.TryFind(token));
            Assert.False(classicActorCache.TryFind(actor));
            Assert.False(resultActorCache.TryFind(actor));
            Assert.Empty(calls);

            classic.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            resultBased.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key);
            if (actorSecondary)
            {
                classicActor.ConfigurationManager = ConfigurationManager();
                resultActor.ConfigurationManager = ConfigurationManager();
                classicResult = await handler.ValidateTokenAsync(token, classic);
                result = await resultHandler.ValidateTokenAsync(token, resultBased, new CallContext());
                Assert.False(classicResult.IsValid);
                Assert.IsType<SecurityTokenInvalidSignatureException>(classicResult.Exception);
                Assert.False(result.Succeeded);
                Assert.False(classicCache.TryFind(token));
                Assert.False(resultCache.TryFind(token));
                Assert.False(classicActorCache.TryFind(actor));
                Assert.False(resultActorCache.TryFind(actor));
                classicActor.ConfigurationManager = ConfigurationManager(actorSecondaryKey);
                resultActor.ConfigurationManager = ConfigurationManager(actorSecondaryKey);
                // Result-based actor validation shares the outer configuration snapshot.
                classic.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key, actorSecondaryKey);
                resultBased.ConfigurationManager = ConfigurationManager(SecondaryCredentials.Key, actorSecondaryKey);
            }

            calls.Clear();
            classicResult = await handler.ValidateTokenAsync(token, classic);
            result = await resultHandler.ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.True(classicResult.IsValid, classicResult.Exception?.ToString());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            Assert.True(classicCache.TryFind(token));
            Assert.True(resultCache.TryFind(token));
            Assert.True(classicActorCache.TryFind(actor));
            Assert.True(resultActorCache.TryFind(actor));
            Assert.Equal(new[] { "secondary", "actor" }, calls);

            classicResult = await handler.ValidateTokenAsync(token, classic);
            result = await resultHandler.ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.False(classicResult.IsValid);
            Assert.IsType<SecurityTokenReplayDetectedException>(classicResult.Exception);
            Assert.False(result.Succeeded);
            Assert.IsType<SecurityTokenReplayDetectedException>(result.Error.GetException());
        }

        [Theory]
        [InlineData("type", false, false)]
        [InlineData("type", true, false)]
        [InlineData("type", false, true)]
        [InlineData("key", false, false)]
        [InlineData("key", true, false)]
        [InlineData("key", false, true)]
        public async Task SecondaryEnabled_OuterFailure_DoesNotValidateActor(
            string failure, bool signatureLast, bool useSignatureDelegate)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string actor = handler.CreateToken(Descriptor(false));
            var descriptor = Descriptor();
            descriptor.Claims.Add("actort", actor);
            string token = handler.CreateToken(descriptor);
            var cache = new ReplayCache();
            var actorParameters = ValidationUtils.CreateTokenValidationParameters();
            actorParameters.ValidateTokenReplay = true;
            actorParameters.TokenReplayCache = cache;
            int actorCalls = 0;
            actorParameters.IssuerValidator = (issuer, _, _) =>
            {
                actorCalls++;
                return issuer;
            };
            var parameters = ValidationUtils.CreateTokenValidationParameters();
            parameters.ValidateSignatureLast = signatureLast;
            parameters.ValidateActor = true;
            parameters.ActorValidationParameters = actorParameters;
            parameters.SecondarySignatureValidationParameters = SecondaryParameters(true);
            if (failure == "type")
                parameters.ValidTypes = new[] { "unexpected-type" };
            else
                parameters.IssuerSigningKeyValidator = (_, _, _) => false;
            if (useSignatureDelegate)
                parameters.SignatureValidator = (value, _) => handler.ReadJsonWebToken(value);

            // Act
            var result = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.False(result.IsValid);
            Assert.IsType(failure == "type" ? typeof(SecurityTokenInvalidTypeException) : typeof(SecurityTokenInvalidSigningKeyException),
                result.Exception);
            Assert.Equal(0, actorCalls);
            Assert.False(cache.TryFind(actor));
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        public async Task PrimaryOnly_ActorValidation_PreservesOrdering(bool signatureLast, bool useSignatureDelegate)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string actor = handler.CreateToken(Descriptor(false));
            var descriptor = Descriptor(false);
            descriptor.Claims.Add("actort", actor);
            string token = handler.CreateToken(descriptor);
            var cache = new ReplayCache();
            var actorParameters = ValidationUtils.CreateTokenValidationParameters();
            actorParameters.ValidateTokenReplay = true;
            actorParameters.TokenReplayCache = cache;
            var parameters = ValidationUtils.CreateTokenValidationParameters();
            parameters.ValidateSignatureLast = signatureLast;
            parameters.ValidateActor = true;
            parameters.ActorValidationParameters = actorParameters;
            parameters.ValidTypes = new[] { "unexpected-type" };
            if (useSignatureDelegate)
                parameters.SignatureValidator = (value, _) => handler.ReadJsonWebToken(value);

            // Act
            var result = await handler.ValidateTokenAsync(token, parameters);

            // Assert
            Assert.False(result.IsValid);
            Assert.IsType<SecurityTokenInvalidTypeException>(result.Exception);
            Assert.True(cache.TryFind(actor));
        }

        [Fact]
        public async Task OptionalSecondary_AbsentProof_StillEnforcesReplayDetection()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor(false));
            var classicCache = new ReplayCache();
            var resultCache = new ReplayCache();
            var classic = ValidationUtils.CreateTokenValidationParameters();
            classic.ValidateTokenReplay = true;
            classic.TokenReplayCache = classicCache;
            classic.SecondarySignatureValidationParameters = SecondaryParameters();
            var resultBased = ValidationUtils.CreateValidationParameters();
            resultBased.TokenReplayCache = resultCache;
            resultBased.SecondarySignatureValidationParameters = SecondaryParameters();

            // Act / Assert
            Assert.True((await handler.ValidateTokenAsync(token, classic)).IsValid);
            Assert.True((await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultBased, new CallContext())).Succeeded);
            Assert.True(classicCache.TryFind(token));
            Assert.True(resultCache.TryFind(token));
            Assert.IsType<SecurityTokenReplayDetectedException>((await handler.ValidateTokenAsync(token, classic)).Exception);
            var replay = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultBased, new CallContext());
            Assert.False(replay.Succeeded);
            Assert.IsType<SecurityTokenReplayDetectedException>(replay.Error.GetException());
        }

        [Theory]
        [InlineData("keys")]
        [InlineData("algorithm")]
        [InlineData("wrong-key")]
        [InlineData("wrong-kid")]
        [InlineData("claims")]
        [InlineData("whitespace")]
        [InlineData("header")]
        [InlineData("signature")]
        [InlineData("duplicate")]
        [InlineData("escaped-duplicate")]
        [InlineData("position")]
        [InlineData("null")]
        [InlineData("partial")]
        [InlineData("encoding")]
        [InlineData("property-whitespace")]
        public async Task SecondaryFailures_RejectEvenWithValidPrimarySignature(string scenario)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var secondary = SecondaryParameters();
            var keys = new List<SecurityKey> { SecondaryCredentials.Key };
            string token = handler.CreateToken(Descriptor());
            string payload = Base64UrlEncoder.Decode(new JsonWebToken(token).EncodedPayload);
            IDictionary<string, object> headers = new Dictionary<string, object>();
            switch (scenario)
            {
                case "keys":
                    keys.Clear();
                    break;
                case "algorithm":
                    secondary.ValidAlgorithms.Clear();
                    secondary.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);
                    break;
                case "wrong-key":
                    keys.Clear();
                    keys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = SecondaryCredentials.Key.KeyId });
                    break;
                case "wrong-kid":
                    payload = payload.Replace("\"secondary-key\"", "\"different-key\"");
                    break;
                case "claims":
                    payload = payload.Replace("\"subject\"", "\"changed-subject\"");
                    break;
                case "whitespace":
                    payload = payload.Insert(1, "\r\n ");
                    break;
                case "header":
                    headers.Add("typ", "different-type");
                    break;
                case "signature":
                    payload = payload.Replace(",\"xms_sig2\":\"", ",\"xms_sig2\":\"A");
                    break;
                case "duplicate":
                    payload = payload.Insert(1, "\"sub\":\"duplicate\",");
                    break;
                case "escaped-duplicate":
                    payload = payload.Insert(1, "\"xms_\\u0061lg2\":\"HS256\",");
                    break;
                case "position":
                    payload = payload.Insert(payload.Length - 1, ",\"after-signature\":true");
                    break;
                case "null":
                    using (var document = JsonDocument.Parse(payload))
                        payload = payload.Replace(document.RootElement.GetProperty("xms_sig2").GetRawText(), "null");
                    break;
                case "partial":
                    payload = payload.Replace("\"xms_kid2\"", "\"missing-kid\"");
                    break;
                case "encoding":
                    payload = payload.Remove(payload.Length - 2).Insert(payload.Length - 2, "=\"}");
                    break;
                case "property-whitespace":
                    payload = payload.Replace(",\"xms_sig2\":", ", \"xms_sig2\":");
                    break;
            }

            // Act
            token = handler.CreateToken(payload, Default.AsymmetricSigningCredentials, headers);

            // Assert
            await AssertValidation(token, false, secondary, secondaryKeys: keys);
        }

        [Theory]
        [InlineData("xms_sig2")]
        [InlineData("xms_alg2")]
        [InlineData("xms_kid2")]
        public void Creation_RejectsCallerSuppliedSecondaryClaims(string claimName)
        {
            // Arrange
            var descriptor = Descriptor();
            descriptor.Subject = new CaseSensitiveClaimsIdentity(new[] { new Claim(claimName, "caller-value") });

            // Act / Assert
            Assert.Throws<ArgumentException>(() => new JsonWebTokenHandler().CreateToken(descriptor));
        }

        [Fact]
        public void Creation_RequiresPrimarySignatureAndSecondaryKeyId()
        {
            // Arrange
            var descriptor = Descriptor();
            descriptor.SigningCredentials = null;
            var handler = new JsonWebTokenHandler();

            // Act / Assert
            Assert.Throws<ArgumentException>(() => handler.CreateToken(descriptor));
            descriptor.SigningCredentials = Default.AsymmetricSigningCredentials;
            descriptor.SecondarySigningCredentials = new SigningCredentials(new SymmetricSecurityKey(new byte[32]), SecurityAlgorithms.HmacSha256);
            Assert.Throws<ArgumentException>(() => handler.CreateToken(descriptor));
        }

        [Fact]
        public void Creation_HandlesPayloadWithoutClaimsOrDefaultTimes()
        {
            // Arrange
            var descriptor = new SecurityTokenDescriptor
            {
                SigningCredentials = Default.AsymmetricSigningCredentials,
                SecondarySigningCredentials = SecondaryCredentials
            };
            var handler = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false };

            // Act
            string token = handler.CreateToken(descriptor);

            // Assert
            using var document = JsonDocument.Parse(Base64UrlEncoder.Decode(new JsonWebToken(token).EncodedPayload));
            Assert.Equal(3, document.RootElement.EnumerateObject().Count());
        }

        [Theory]
        [InlineData(SecurityAlgorithms.RsaSha256)]
        [InlineData(SecurityAlgorithms.EcdsaSha256)]
        public async Task RoundTrip_AsymmetricSecondarySignatures(string algorithm)
        {
            // Arrange
            SecurityKey key = algorithm == SecurityAlgorithms.RsaSha256
                ? KeyingMaterial.RsaSigningCreds_2048.Key : KeyingMaterial.Ecdsa256Key;
            SecurityKey publicKey = algorithm == SecurityAlgorithms.RsaSha256
                ? new RsaSecurityKey(((RsaSecurityKey)KeyingMaterial.RsaSigningCreds_2048_Public.Key).Parameters)
                : new ECDsaSecurityKey(KeyingMaterial.Ecdsa256Key_Public.ECDsa);
            publicKey.KeyId = key.KeyId;
            var descriptor = Descriptor();
            descriptor.SecondarySigningCredentials = new SigningCredentials(key, algorithm);
            var parameters = new SecondarySignatureValidationParameters();
            parameters.ValidAlgorithms.Add(algorithm);

            // Act
            string token = new JsonWebTokenHandler().CreateToken(descriptor);

            // Assert
            await AssertValidation(token, true, parameters, secondaryKeys: new[] { publicKey });
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(15)]
        [InlineData(16)]
        [InlineData(31)]
        [InlineData(32)]
        [InlineData(255)]
        [InlineData(256)]
        [InlineData(4097)]
        public async Task RoundTrip_PooledBufferBoundaries(int extraLength)
        {
            // Arrange
            var descriptor = Descriptor();
            descriptor.Claims["variable-length"] = new string('x', extraLength);

            // Act
            string token = new JsonWebTokenHandler().CreateToken(descriptor);

            // Assert
            await AssertValidation(token, true, SecondaryParameters());
        }

        [Theory]
        [InlineData(SecurityAlgorithms.HmacSha256)]
        [InlineData(SecurityAlgorithms.HmacSha384)]
        [InlineData(SecurityAlgorithms.HmacSha512)]
        public async Task RoundTrip_SignatureLengthsDoNotIncludePoolCapacity(string algorithm)
        {
            // Arrange
            var descriptor = Descriptor();
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('k', 64))) { KeyId = "hmac-test-key" };
            descriptor.SecondarySigningCredentials = new SigningCredentials(key, algorithm);
            var parameters = new SecondarySignatureValidationParameters();
            parameters.ValidAlgorithms.Add(algorithm);

            // Act
            string token = new JsonWebTokenHandler().CreateToken(descriptor);

            // Assert
            await AssertValidation(token, true, parameters, secondaryKeys: new[] { key });
        }

        [Fact]
        public async Task CloningValidationParameters_PreservesSecondaryRequirementAndPolicy()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string token = handler.CreateToken(Descriptor(false));
            var classic = new TokenValidationParameters
            {
                ValidAudience = Default.Audience,
                ValidIssuer = Default.Issuer,
                IssuerSigningKey = Default.AsymmetricSigningCredentials.Key,
                SecondarySignatureValidationParameters = SecondaryParameters(true)
            };
            var resultBased = ValidationUtils.CreateValidationParameters(
                audiences: [Default.Audience], issuers: [Default.Issuer],
                signingKeys: [Default.AsymmetricSigningCredentials.Key]);
            resultBased.SecondarySignatureValidationParameters = SecondaryParameters(true);
            classic.SecondarySignatureValidationParameters.ValidateCertificateLifetime = false;
            resultBased.SecondarySignatureValidationParameters.ValidateCertificateLifetime = false;
            classic.SecondarySignatureValidationParameters.AlgorithmValidator = (_, _, _) => false;
            resultBased.SecondarySignatureValidationParameters.SigningKeyValidator = (_, _) => false;
            classic.SecondarySignatureValidationParameters.SignatureValidator = (_, _, _, _) => SecondaryCredentials.Key;
            resultBased.SecondarySignatureValidationParameters.SignatureValidator = (_, _, _, _) => SecondaryCredentials.Key;

            // Act
            TokenValidationParameters classicClone = classic.Clone();
            ValidationParameters resultClone = resultBased.Clone();
            classic.SecondarySignatureValidationParameters.ValidAlgorithms.Clear();
            resultBased.SecondarySignatureValidationParameters.ValidAlgorithms.Clear();
            TokenValidationResult classicResult = await handler.ValidateTokenAsync(token, classicClone);
            var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, resultClone, new CallContext());

            // Assert
            Assert.False(classicResult.IsValid);
            Assert.False(result.Succeeded);
            Assert.Single(classicClone.SecondarySignatureValidationParameters.ValidAlgorithms);
            Assert.Single(resultClone.SecondarySignatureValidationParameters.ValidAlgorithms);
            Assert.False(classicClone.SecondarySignatureValidationParameters.ValidateCertificateLifetime);
            Assert.False(resultClone.SecondarySignatureValidationParameters.ValidateCertificateLifetime);
            Assert.Same(classic.SecondarySignatureValidationParameters.AlgorithmValidator,
                classicClone.SecondarySignatureValidationParameters.AlgorithmValidator);
            Assert.Same(resultBased.SecondarySignatureValidationParameters.SigningKeyValidator,
                resultClone.SecondarySignatureValidationParameters.SigningKeyValidator);
            Assert.Same(classic.SecondarySignatureValidationParameters.SignatureValidator,
                classicClone.SecondarySignatureValidationParameters.SignatureValidator);
            Assert.Same(resultBased.SecondarySignatureValidationParameters.SignatureValidator,
                resultClone.SecondarySignatureValidationParameters.SignatureValidator);
        }

        [Fact]
        public async Task BytePreservation_IndependentInput_RoundTripsWhitespaceAndUnicode()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string payload = Base64UrlEncoder.Decode(new JsonWebToken(handler.CreateToken(Descriptor(false))).EncodedPayload);
            payload = payload.Insert(1, "\r\n\t");
            payload = payload.Insert(payload.Length - 1, ",\"xms_alg2\":\"HS256\",\"xms_kid2\":\"secondary-key\"");
            string originalHeader = new JsonWebToken(handler.CreateToken(payload, Default.AsymmetricSigningCredentials)).EncodedHeader;
            string signature = JwtTokenUtilities.CreateEncodedSignature(
                originalHeader + "." + Base64UrlEncoder.Encode(payload), SecondaryCredentials);
            string withSignature = payload.Insert(payload.Length - 1, ",\"xms_sig2\":\"" + signature + "\"");

            // Act
            string token = handler.CreateToken(withSignature, Default.AsymmetricSigningCredentials);

            // Assert
            Assert.Equal(withSignature, Base64UrlEncoder.Decode(new JsonWebToken(token).EncodedPayload));
            await AssertValidation(token, true, SecondaryParameters());
        }

        private sealed class ReplayCache : ITokenReplayCache
        {
            private readonly HashSet<string> _tokens = new HashSet<string>(StringComparer.Ordinal);

            public bool TryAdd(string securityToken, DateTime expiresOn) => _tokens.Add(securityToken);

            public bool TryFind(string securityToken) => _tokens.Contains(securityToken);
        }

        private sealed class ConfigurationKeyResolver(Func<BaseConfiguration, SecurityKey> resolve) : ISignatureKeyResolver
        {
            public SecurityKey ResolveSignatureKey(
                string token,
                SecurityToken securityToken,
                string kid,
                ValidationParameters validationParameters,
                BaseConfiguration configuration,
                CallContext callContext) => resolve(configuration);
        }
    }
}

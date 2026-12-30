// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.JsonWebTokens.Experimental;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.WsFederation;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Tokens.Saml2.Experimental;
using Microsoft.IdentityModel.Xml;
using Xunit;

namespace Microsoft.IdentityModel.Tokens.Saml2.Tests
{
    public class Saml2SecondarySignatureTests
    {
        private const string SecondaryNamespace = "urn:Microsoft:identity:saml:secondary-signature:v1";
        private const string Issuer = "https://secondary.example";
        private const string Audience = "secondary-audience";
        private const string Algorithm = SecurityAlgorithms.RsaSha256Signature;

        [Theory]
        [InlineData("support")]
        [InlineData("create")]
        [InlineData("verify")]
        [InlineData("release")]
        [InlineData("verify-and-release")]
        [InlineData("delegate-support")]
        public async Task SecondaryProviderFailure_AllPipelines_ReturnsErrorAndReleasesProvider(string failure)
        {
            // Arrange
            using var fixture = new Fixture();
            string encoded = fixture.Create();
            var factory = new FaultingSignatureProviderFactory(failure == "delegate-support" ? "support" : failure);
            fixture.SecondaryKey.CryptoProviderFactory = factory;
            var policy = fixture.Policy();
            if (failure == "delegate-support")
                policy.SignatureValidator = (_, _, _, _) => fixture.SecondaryKey;

            // Act
            var classic = await fixture.Handler.ValidateTokenAsync(encoded, fixture.Parameters(policy));
            var parameters = fixture.ResultParameters(policy);
            var experimental = (IResultBasedValidation)fixture.Handler;
            var result = await experimental.ValidateTokenAsync(encoded, parameters, new CallContext());
            var preread = await experimental.ValidateTokenAsync(fixture.Handler.ReadToken(encoded), parameters, new CallContext());

            // Assert
            Assert.False(classic.IsValid);
            Assert.False(result.Succeeded);
            Assert.False(preread.Succeeded);
            Assert.Same(factory.FailureException, Assert.IsType<SecurityTokenInvalidSignatureException>(classic.Exception).InnerException);
            Assert.Same(factory.FailureException, Assert.IsType<SecurityTokenInvalidSignatureException>(result.Error.GetException()).InnerException);
            Assert.Same(factory.FailureException, Assert.IsType<SecurityTokenInvalidSignatureException>(preread.Error.GetException()).InnerException);
            Assert.Contains(result.Error.StackFrames, frame => frame.GetMethod()?.DeclaringType?.FullName.Contains("ValidateTokenAsync") == true);
            Assert.Equal(failure.EndsWith("support", StringComparison.Ordinal) ? 0 : 3, factory.CreationCount);
            Assert.Equal(failure == "create" || failure.EndsWith("support", StringComparison.Ordinal) ? 0 : 3, factory.ReleaseCount);
        }

        [Fact]
        public async Task NullSecondaryProvider_TriesRemainingMetadataKeys()
        {
            // Arrange
            using var fixture = new Fixture();
            var factory = new FaultingSignatureProviderFactory("null");
            string token = fixture.Create();
            fixture.Configuration.SigningKeys.Remove(fixture.SecondaryKey);
            fixture.Configuration.SigningKeys.Add(new RsaSecurityKey(fixture.SecondaryKey.Rsa)
            {
                KeyId = fixture.SecondaryKey.KeyId,
                CryptoProviderFactory = factory
            });
            fixture.Configuration.SigningKeys.Add(fixture.SecondaryKey);

            // Act / Assert
            await fixture.AssertValidation(token, true, fixture.Policy(), validateReader: true);
            Assert.Equal(4, factory.CreationCount);
            Assert.Equal(0, factory.ReleaseCount);
        }

        [Theory]
        [InlineData("classic")]
        [InlineData("reader")]
        [InlineData("result")]
        [InlineData("preread")]
        public async Task ConfigurationKeys_AreAuthoritativeAndNotSupplemented(string entryPoint)
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create();
            var manager = new MockConfigurationManager<BaseConfiguration>(fixture.Configuration) { UseLastKnownGoodConfiguration = false };
            var explicitKeys = new SecurityKey[] { fixture.PrimaryKey, fixture.SecondaryKey };

            // Act / Assert
            await fixture.AssertConfigurationValidation(token, true, entryPoint, manager);
            Assert.Equal(1, manager.GetBaseConfigurationCallCount);
            await fixture.AssertConfigurationValidation(token, false, entryPoint, null, explicitKeys);
            var emptyManager = new MockConfigurationManager<BaseConfiguration>(
                new WsFederationConfiguration { Issuer = Issuer })
            { UseLastKnownGoodConfiguration = false };
            await fixture.AssertConfigurationValidation(token, false, entryPoint, emptyManager, explicitKeys);
            fixture.Configuration.SigningKeys.Remove(fixture.SecondaryKey);
            await fixture.AssertConfigurationValidation(token, false, entryPoint, manager, explicitKeys);
            fixture.Configuration.SigningKeys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = fixture.SecondaryKey.KeyId });
            await fixture.AssertConfigurationValidation(token, false, entryPoint, manager, explicitKeys);
        }

        [Theory]
        [InlineData("classic")]
        [InlineData("reader")]
        [InlineData("result")]
        [InlineData("preread")]
        public async Task SecondaryKeys_ReuseThePrimaryConfigurationSnapshot(string entryPoint)
        {
            // Arrange
            using var fixture = new Fixture();
            var replacement = new WsFederationConfiguration { Issuer = Issuer };
            replacement.SigningKeys.Add(fixture.PrimaryKey);
            var manager = new MockConfigurationManager<BaseConfiguration>(fixture.Configuration)
            {
                SubsequentConfiguration = replacement,
                UseLastKnownGoodConfiguration = false
            };

            // Act / Assert
            await fixture.AssertConfigurationValidation(fixture.Create(), true, entryPoint, manager);
            Assert.Equal(1, manager.GetBaseConfigurationCallCount);
            Assert.Single(replacement.SigningKeys);
        }

        [Theory]
        [InlineData("classic")]
        [InlineData("reader")]
        [InlineData("result")]
        [InlineData("preread")]
        public async Task SecondaryKeys_FollowConfigurationReplacementAndRemoval(string entryPoint)
        {
            // Arrange
            using var fixture = new Fixture();
            string originalToken = fixture.Create();
            using RSA replacementRsa = CreateRsa();
            var replacementKey = new RsaSecurityKey(replacementRsa)
            {
                KeyId = "replacement-secondary",
                CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
            };
            fixture.Descriptor.SecondarySigningCredentials = new SigningCredentials(replacementKey, Algorithm);
            string replacementToken = fixture.Create();
            var replacement = new WsFederationConfiguration { Issuer = Issuer };
            replacement.SigningKeys.Add(fixture.PrimaryKey);
            replacement.SigningKeys.Add(replacementKey);
            var manager = new MockConfigurationManager<BaseConfiguration>(fixture.Configuration)
            {
                RefreshedConfiguration = replacement,
                UseLastKnownGoodConfiguration = false
            };
            var validate = fixture.ConfigurationValidator(entryPoint, manager, fixture.SecondaryKey);

            // Act / Assert
            await validate(originalToken, true);
            manager.RequestRefresh();
            await validate(replacementToken, true);
            await validate(originalToken, false);
            Assert.Contains(fixture.SecondaryKey, fixture.Configuration.SigningKeys);
            Assert.DoesNotContain(fixture.SecondaryKey, replacement.SigningKeys);
            Assert.Equal(2, fixture.Configuration.SigningKeys.Count);
            Assert.Equal(2, replacement.SigningKeys.Count);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task OneTimeUse_ResultBased_DefaultHookRejectsAfterSecondarySignature(bool validateSecondary)
        {
            // Arrange
            using var fixture = new Fixture();
            var assertion = (Saml2SecurityToken)fixture.Handler.CreateToken(fixture.Descriptor);
            assertion.Assertion.Conditions.OneTimeUse = true;
            string token = fixture.Handler.WriteToken(assertion);
            var cache = new ReplayCache();
            var parameters = fixture.ResultParameters(validateSecondary ? fixture.Policy(true) : null);
            parameters.TokenReplayCache = cache;
            var handler = (IResultBasedValidation)fixture.Handler;

            // Act / Assert
            if (validateSecondary)
            {
                fixture.Configuration.SigningKeys.Clear();
                var invalid = await handler.ValidateTokenAsync(token, parameters, new CallContext());
                Assert.False(invalid.Succeeded);
                Assert.IsType<SignatureValidationError>(invalid.Error);
                Assert.Equal(0, cache.Count);
                fixture.Configuration.SigningKeys.Add(fixture.SecondaryKey);
            }

            var first = await handler.ValidateTokenAsync(token, parameters, new CallContext());
            Assert.False(first.Succeeded);
            Assert.Same(Saml2ValidationFailure.OneTimeUseConditionNotSupported, first.Error.FailureType);
            Assert.IsType<SecurityTokenValidationException>(first.Error.GetException());
            Assert.Contains("IDX13510:", first.Error.Message, StringComparison.Ordinal);
            Assert.Equal(0, cache.Count);

            var second = await handler.ValidateTokenAsync(token, parameters, new CallContext());
            Assert.False(second.Succeeded);
            Assert.Same(Saml2ValidationFailure.OneTimeUseConditionNotSupported, second.Error.FailureType);
            Assert.IsType<SecurityTokenValidationException>(second.Error.GetException());
            Assert.Contains("IDX13510:", second.Error.Message, StringComparison.Ordinal);
            Assert.Equal(0, cache.Count);
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public async Task SecondaryFailure_ResultBased_DoesNotConsumeReplayCache(bool proofPresent, bool preread)
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create(proofPresent);
            string replayKey = fixture.Handler.ReadSaml2Token(token).Assertion.CanonicalString;
            var cache = new ReplayCache();
            var policy = fixture.Policy(proofPresent);
            fixture.Configuration.SigningKeys.Clear();
            var parameters = fixture.ResultParameters(policy);
            parameters.TokenReplayCache = cache;
            var handler = (IResultBasedValidation)fixture.Handler;
            Task<ValidationResult<ValidatedToken, ValidationError>> Validate() => preread
                ? handler.ValidateTokenAsync(fixture.Handler.ReadToken(token), parameters, new CallContext())
                : handler.ValidateTokenAsync(token, parameters, new CallContext());

            // Act / Assert
            var result = await Validate();
            if (proofPresent)
            {
                Assert.False(result.Succeeded);
                Assert.IsType<SignatureValidationError>(result.Error);
                Assert.False(cache.TryFind(replayKey));

                fixture.Configuration.SigningKeys.Add(fixture.SecondaryKey);
                result = await Validate();
            }

            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            Assert.True(cache.TryFind(replayKey));

            result = await Validate();
            Assert.False(result.Succeeded);
            Assert.IsType<SecurityTokenReplayDetectedException>(result.Error.GetException());
        }

#if NET472 || NET
        [Theory]
        [InlineData(false, false)]
        [InlineData(true, false)]
        [InlineData(false, true)]
        [InlineData(true, true)]
        public async Task SecondaryEcdsaCertificate_AllPipelines_UsesFederationMetadataAndCertificatePolicy(
            bool certificateSigning, bool expired)
        {
            // Arrange
            using var fixture = new Fixture();
            var certificate = KeyingMaterial.DefaultCert_256ECDSA;
            using var ecdsa = certificate.GetECDsaPrivateKey();
            SecurityKey signingKey = certificateSigning
                ? new X509SecurityKey(certificate)
                : new ECDsaSecurityKey(ecdsa) { KeyId = certificate.Thumbprint };
            signingKey.CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false };
            fixture.Descriptor.SecondarySigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.EcdsaSha256Signature);
            DateTime now = expired ? certificate.NotAfter.ToUniversalTime().AddMinutes(10)
                : certificate.NotBefore.ToUniversalTime().AddHours(1);
            fixture.Descriptor.NotBefore = now.AddMinutes(-1);
            fixture.Descriptor.Expires = now.AddHours(1);
            var metadata = new WsFederationConfiguration { Issuer = Issuer, TokenEndpoint = Issuer + "/token" };
            metadata.KeyInfos.Add(new KeyInfo(certificate));
            var serializer = new WsFederationMetadataSerializer();
            var buffer = new StringBuilder();
            using (var writer = XmlWriter.Create(buffer))
            {
                serializer.WriteMetadata(writer, metadata);
                writer.Flush();
            }

            using var reader = XmlReader.Create(new StringReader(buffer.ToString()), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            var configuration = serializer.ReadMetadata(reader);
            var secondaryKey = Assert.IsType<X509SecurityKey>(Assert.Single(configuration.SigningKeys));
            using var publicCertificate = secondaryKey.Certificate;
            Assert.False(publicCertificate.HasPrivateKey);
            secondaryKey.CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false };
            var policy = new SecondarySignatureValidationParameters();
            fixture.Configuration = configuration;
            policy.ValidAlgorithms.Add(SecurityAlgorithms.EcdsaSha256Signature);

            // Act / Assert
            await fixture.AssertValidation(fixture.Create(), !expired, policy, timeProvider: new MockTimeProvider(now),
                exceptionType: typeof(SecurityTokenInvalidSigningKeyException),
                assertValidatedToken: validated => Assert.Same(secondaryKey, validated.SecondarySigningKey), validateReader: true);
        }
#endif

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task CandidateCryptoFailure_TriesRemainingMetadataKeys(bool providerFailure)
        {
            // Arrange
            using var fixture = new Fixture();
            using var undersizedRsa = CreateRsa();
            undersizedRsa.KeySize = 512;
            SecurityKey secondaryKey = providerFailure ? fixture.SecondaryKey : new SymmetricSecurityKey(new byte[32]) { KeyId = "secondary" };
            SecurityKey failingKey = providerFailure
                ? new RsaSecurityKey(undersizedRsa) { KeyId = secondaryKey.KeyId }
                : new SymmetricSecurityKey(new byte[16]) { KeyId = secondaryKey.KeyId };
            failingKey.CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false };
            string algorithm = providerFailure ? Algorithm : SecurityAlgorithms.HmacSha256Signature;
            fixture.Descriptor.SecondarySigningCredentials = new SigningCredentials(secondaryKey, algorithm);
            fixture.Configuration.SigningKeys.Remove(fixture.SecondaryKey);
            fixture.Configuration.SigningKeys.Add(failingKey);
            fixture.Configuration.SigningKeys.Add(secondaryKey);
            var policy = new SecondarySignatureValidationParameters { RequireSignature = true };
            policy.ValidAlgorithms.Add(algorithm);
            string token = fixture.Create();

            // Act / Assert
            await fixture.AssertValidation(token, true, policy,
                assertValidatedToken: validated => Assert.Same(secondaryKey, validated.SecondarySigningKey), validateReader: true);
            fixture.Configuration.SigningKeys.Remove(secondaryKey);
            await fixture.AssertValidation(token, false, policy, validateReader: true);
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
        public async Task SecondaryPolicy_AllPipelines_UsesOnlySecondaryInputs(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            var policy = fixture.Policy();
            int algorithmCalls = 0;
            int keyCalls = 0;
            policy.ValidateCertificateLifetime = scenario != "disabled-default-key-reject";
            policy.AlgorithmValidator = (algorithm, key, token) =>
            {
                algorithmCalls++;
                Assert.Equal(Algorithm, algorithm);
                Assert.Equal(fixture.SecondaryKey.KeyId, key.KeyId);
                Assert.Same(fixture.PrimaryKey, token.SigningKey);
                if (scenario == "algorithm-throw")
                    throw new InvalidOperationException("secondary algorithm callback");

                return scenario != "algorithm-reject";
            };
            policy.SigningKeyValidator = (key, token) =>
            {
                keyCalls++;
                Assert.Same(fixture.PrimaryKey, token.SigningKey);
                if (scenario == "key-throw")
                    throw new InvalidOperationException("secondary key callback");

                return scenario != "key-reject" && scenario != "disabled-default-key-reject"
                    && ReferenceEquals(key, fixture.SecondaryKey);
            };
            if (scenario == "rollover")
            {
                fixture.Configuration.SigningKeys.Remove(fixture.SecondaryKey);
                fixture.Configuration.SigningKeys.Add(new RsaSecurityKey(fixture.SecondaryRsa) { KeyId = fixture.SecondaryKey.KeyId });
                fixture.Configuration.SigningKeys.Add(fixture.SecondaryKey);
            }
            if (scenario.EndsWith("-throw", StringComparison.Ordinal))
                fixture.Configuration.SigningKeys.Add(fixture.SecondaryKey);
            if (scenario == "unsupported-key")
            {
                fixture.Configuration.SigningKeys.Clear();
                fixture.Configuration.SigningKeys.Add(new SymmetricSecurityKey(new byte[32]) { KeyId = fixture.SecondaryKey.KeyId });
            }
            if (scenario.StartsWith("empty-algorithms", StringComparison.Ordinal) || scenario == "not-allowed")
                policy.ValidAlgorithms.Clear();
            if (scenario == "empty-algorithms-no-key")
                fixture.Configuration.SigningKeys.Clear();
            if (scenario == "not-allowed")
                policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);
            string encoded = fixture.Create(scenario != "primary-only");
            if (scenario == "bad-proof")
            {
                var document = Parse(encoded);
                Element(document, "SecondarySignatureValue").InnerText = Convert.ToBase64String(new byte[256]);
                encoded = fixture.SignPrimary(document);
            }
            if (scenario == "bad-content" || scenario == "empty-algorithms-bad-content")
                encoded = fixture.SignPrimary(Parse(encoded.Replace(">subject<", ">tampered<")));
            bool expected = scenario == "accept" || scenario == "primary-only" || scenario == "rollover" || scenario == "empty-algorithms";
            Type exceptionType = scenario.StartsWith("algorithm-", StringComparison.Ordinal)
                ? typeof(SecurityTokenInvalidAlgorithmException)
                : scenario.Contains("key-") ? typeof(SecurityTokenInvalidSigningKeyException)
                : typeof(SecurityTokenInvalidSignatureException);

            // Act / Assert
            await fixture.AssertValidation(encoded, expected, policy, exceptionType: exceptionType,
                innerMessage: scenario == "algorithm-throw" ? "secondary algorithm callback"
                    : scenario == "key-throw" ? "secondary key callback" : null,
                assertValidatedToken: token =>
                {
                    Assert.Same(scenario == "primary-only" ? null : fixture.SecondaryKey, token.SecondarySigningKey);
                    Assert.Same(fixture.PrimaryKey, token.SigningKey);
                });
            Assert.Equal(scenario == "primary-only" || scenario == "empty-algorithms-no-key" || scenario == "not-allowed" || scenario == "unsupported-key"
                || scenario == "bad-content" || scenario == "empty-algorithms-bad-content"
                ? 0 : scenario == "rollover" ? 6 : 3, algorithmCalls);
            Assert.Equal(scenario == "primary-only" || scenario.StartsWith("algorithm-", StringComparison.Ordinal)
                || scenario == "empty-algorithms-no-key" || scenario == "not-allowed" || scenario == "unsupported-key" || scenario == "bad-proof"
                || scenario == "bad-content" || scenario == "empty-algorithms-bad-content"
                ? 0 : scenario == "rollover" ? 6 : 3, keyCalls);
        }

        [Theory]
        [InlineData("ignored")]
        [InlineData("key-reject")]
        [InlineData("early-failure")]
        [InlineData("configuration-removed")]
        [InlineData("configuration-replaced")]
        public async Task SecondarySigningKey_Revalidation_DoesNotRetainPreviousKey(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            var policy = fixture.Policy();
            policy.SigningKeyValidator = (_, token) =>
            {
                Assert.Null(token.SecondarySigningKey);
                return true;
            };
            var parameters = fixture.ResultParameters(policy);
            var token = fixture.Handler.ReadToken(fixture.Create());
            var handler = (IResultBasedValidation)fixture.Handler;

            // Act / Assert
            var result = await handler.ValidateTokenAsync(token, parameters, new CallContext());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            ValidatedToken first = result.Result;
            Assert.Same(fixture.SecondaryKey, first.ValidatedSecondarySignatureKey);
            Assert.Same(fixture.SecondaryKey, token.SecondarySigningKey);
            Assert.Same(fixture.PrimaryKey, token.SigningKey);
            if (scenario == "ignored")
                parameters.SecondarySignatureValidationParameters = null;
            else if (scenario == "key-reject")
                policy.SigningKeyValidator = (_, validatedToken) =>
                {
                    Assert.Null(validatedToken.SecondarySigningKey);
                    return false;
                };
            else if (scenario.StartsWith("configuration-", StringComparison.Ordinal))
                parameters.ConfigurationManager = scenario == "configuration-removed" ? null
                    : new MockConfigurationManager<BaseConfiguration>(new WsFederationConfiguration { Issuer = Issuer });
            else
            {
                parameters.ValidAudiences.Clear();
                parameters.ValidAudiences.Add("different-audience");
            }

            result = await handler.ValidateTokenAsync(token, parameters, new CallContext());
            Assert.Equal(scenario == "ignored", result.Succeeded);
            if (result.Succeeded)
                Assert.Null(result.Result.ValidatedSecondarySignatureKey);
            Assert.Null(token.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, first.ValidatedSecondarySignatureKey);
        }

        [Theory]
        [InlineData("accept")]
        [InlineData("crypto-bypass")]
        [InlineData("null")]
        [InlineData("throw")]
        [InlineData("algorithm-reject")]
        [InlineData("key-reject")]
        [InlineData("unsupported-key")]
        [InlineData("external-key")]
        [InlineData("wrong-kid")]
        [InlineData("not-allowed")]
        [InlineData("malformed")]
        [InlineData("digest")]
        [InlineData("absent")]
        [InlineData("required")]
        [InlineData("ignored")]
        public async Task SecondarySignatureOverride_AllPipelines_RetainsPolicyAndContentBinding(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            var policy = fixture.Policy(scenario == "required");
            SecurityKey overrideKey = scenario == "unsupported-key"
                ? new SymmetricSecurityKey(new byte[32]) { KeyId = fixture.SecondaryKey.KeyId }
                : scenario == "external-key" || scenario == "wrong-kid"
                    ? new RsaSecurityKey(fixture.SecondaryRsa)
                    { KeyId = scenario == "wrong-kid" ? "other-secondary" : fixture.SecondaryKey.KeyId }
                    : fixture.SecondaryKey;
            if (scenario == "unsupported-key" || scenario == "wrong-kid")
                fixture.Configuration.SigningKeys.Add(overrideKey);
            var seen = new List<SecurityToken>();
            policy.SignatureValidator = (token, parameters, configuration, callContext) =>
            {
                Assert.Same(policy.SignatureValidator, parameters.SignatureValidator);
                Assert.Same(fixture.Configuration, configuration);
                Assert.Equal(seen.Count == 0, callContext is null);
                Assert.Same(fixture.PrimaryKey, token.SigningKey);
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
                Assert.Equal(Algorithm, algorithm);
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
            if (scenario == "not-allowed")
            {
                policy.ValidAlgorithms.Clear();
                policy.ValidAlgorithms.Add(SecurityAlgorithms.HmacSha256);
            }
            string encoded = fixture.Create(scenario != "absent" && scenario != "required");
            if (scenario == "crypto-bypass" || scenario == "malformed" || scenario == "digest")
            {
                XmlDocument document = Parse(encoded);
                if (scenario == "digest")
                    document.GetElementsByTagName("NameID", Saml2Constants.Namespace)[0].InnerText += "-tampered";
                else
                    Element(document, "SecondarySignatureValue").InnerText =
                        scenario == "malformed" ? "invalid!" : Convert.ToBase64String(new byte[256]);
                encoded = fixture.SignPrimary(document);
            }
            bool skipped = scenario == "absent" || scenario == "required" || scenario == "ignored"
                || scenario == "not-allowed" || scenario == "malformed" || scenario == "digest";
            bool compatible = !skipped && scenario != "null" && scenario != "throw" && scenario != "unsupported-key"
                && scenario != "wrong-kid";
            bool expected = scenario == "accept" || scenario == "crypto-bypass" || scenario == "absent"
                || scenario == "ignored" || scenario == "external-key";
            Type exceptionType = scenario == "algorithm-reject" ? typeof(SecurityTokenInvalidAlgorithmException)
                : scenario == "key-reject" ? typeof(SecurityTokenInvalidSigningKeyException)
                : scenario == "wrong-kid" ? typeof(SecurityTokenSignatureKeyNotFoundException)
                : typeof(SecurityTokenInvalidSignatureException);

            // Act / Assert
            await fixture.AssertValidation(encoded, expected, scenario == "ignored" ? null : policy, exceptionType: exceptionType,
                innerMessage: scenario == "throw" ? "secondary signature callback" : null,
                assertValidatedToken: token =>
                {
                    Assert.Same(skipped ? null : overrideKey, token.SecondarySigningKey);
                    Assert.Same(fixture.PrimaryKey, token.SigningKey);
                    if (!skipped)
                        Assert.Contains(token, seen);
                });
            Assert.Equal(skipped ? 0 : 3, seen.Count);
            Assert.Equal(compatible ? 3 : 0, algorithmCalls);
            Assert.Equal(compatible && scenario != "algorithm-reject" ? 3 : 0, keyCalls);
            if (!expected)
                Assert.All(seen, token => Assert.Null(token.SecondarySigningKey));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_UsesExistingTokenAndAvailableContext(bool resultBased)
        {
            // Arrange
            using var fixture = new Fixture();
            var handler = new ReadCountingSaml2SecurityTokenHandler();
            string encoded = fixture.Create();
            Saml2SecurityToken token = fixture.Handler.ReadSaml2Token(encoded);
            var configuration = new WsFederationConfiguration { Issuer = Issuer };
            configuration.SigningKeys.Add(fixture.PrimaryKey);
            configuration.SigningKeys.Add(fixture.SecondaryKey);
            var manager = new StaticConfigurationManager<WsFederationConfiguration>(configuration);
            var context = new CallContext();
            var policy = fixture.Policy();
            var expectedPolicy = policy;
            int calls = 0;
            policy.SignatureValidator = (actualToken, parameters, actualConfiguration, actualContext) =>
            {
                calls++;
                Assert.Same(token, actualToken);
                Assert.Same(expectedPolicy, parameters);
                Assert.Same(configuration, actualConfiguration);
                Assert.Same(resultBased ? context : null, actualContext);
                return fixture.SecondaryKey;
            };

            // Act / Assert
            if (resultBased)
            {
                var parameters = fixture.ResultParameters(policy);
                parameters.ConfigurationManager = manager;
                var result = await ((IResultBasedValidation)handler).ValidateTokenAsync(token, parameters, context);
                Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
                Assert.Same(token, result.Result.SecurityToken);
            }
            else
            {
                var parameters = fixture.Parameters(policy);
                parameters.ConfigurationManager = manager;
                parameters.SignatureValidator = (_, currentParameters) =>
                {
                    expectedPolicy = currentParameters.SecondarySignatureValidationParameters;
                    token.SigningKey = fixture.PrimaryKey;
                    return token;
                };
                var result = await handler.ValidateTokenAsync(encoded, parameters);
                Assert.True(result.IsValid, result.Exception?.ToString());
                Assert.Same(token, result.SecurityToken);
            }
            Assert.Equal(1, calls);
            Assert.Equal(resultBased ? 0 : 1, handler.ReadCount);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task SecondarySignatureOverride_DoesNotRequireConfigurationKeys(bool emptyConfiguration)
        {
            // Arrange
            using var fixture = new Fixture();
            BaseConfiguration configuration = emptyConfiguration
                ? new WsFederationConfiguration { Issuer = Issuer } : null;
            var manager = configuration is null ? null
                : new MockConfigurationManager<BaseConfiguration>(configuration) { UseLastKnownGoodConfiguration = false };
            int calls = 0;
            var policy = fixture.Policy();
            policy.SignatureValidator = (_, _, actualConfiguration, _) =>
            {
                calls++;
                Assert.Same(configuration, actualConfiguration);
                return fixture.SecondaryKey;
            };
            string token = fixture.Create();
            var classic = fixture.Parameters(policy);
            classic.ConfigurationManager = manager;
            var experimental = fixture.ResultParameters(policy);
            experimental.ConfigurationManager = manager;

            // Act
            var classicResult = await fixture.Handler.ValidateTokenAsync(token, classic);
            var result = await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(token, experimental, new CallContext());
            var preread = await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                fixture.Handler.ReadToken(token), experimental, new CallContext());
            using var reader = XmlReader.Create(new StringReader(token));
            fixture.Handler.ValidateToken(reader, classic, out SecurityToken validated);

            // Assert
            Assert.True(classicResult.IsValid, classicResult.Exception?.ToString());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
            Assert.True(preread.Succeeded, preread.Succeeded ? null : preread.Error.Message);
            Assert.Same(fixture.SecondaryKey, classicResult.SecurityToken.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, result.Result.SecurityToken.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, preread.Result.SecurityToken.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, validated.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, classicResult.SecondarySigningKey);
            Assert.Same(fixture.SecondaryKey, result.Result.ValidatedSecondarySignatureKey);
            Assert.Same(fixture.SecondaryKey, preread.Result.ValidatedSecondarySignatureKey);
            Assert.Same(fixture.PrimaryKey, classicResult.SecurityToken.SigningKey);
            Assert.Same(fixture.PrimaryKey, result.Result.SecurityToken.SigningKey);
            Assert.Same(fixture.PrimaryKey, preread.Result.SecurityToken.SigningKey);
            Assert.Same(fixture.PrimaryKey, validated.SigningKey);
            Assert.Equal(4, calls);
        }

        [Fact]
        public void SecondarySignatureOverride_ReaderEntryPoint_AssignsReturnedKey()
        {
            // Arrange
            using var fixture = new Fixture();
            using var reader = XmlReader.Create(new StringReader(fixture.Create()));
            var policy = fixture.Policy();
            SecurityToken seen = null;
            policy.SignatureValidator = (token, _, configuration, context) =>
            {
                seen = token;
                Assert.Same(fixture.Configuration, configuration);
                Assert.Null(context);
                return fixture.SecondaryKey;
            };

            // Act
            fixture.Handler.ValidateToken(reader, fixture.Parameters(policy), out SecurityToken validated);

            // Assert
            Assert.Same(seen, validated);
            Assert.Same(fixture.SecondaryKey, validated.SecondarySigningKey);
            Assert.Same(fixture.PrimaryKey, validated.SigningKey);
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
        public async Task SecondaryCertificate_AllPipelines_UsesOuterClockAndCallbackPrecedence(
            string state, bool optOut, bool custom, bool signatureOverride = false)
        {
            // Arrange
            using var fixture = new Fixture();
            var certificate = KeyingMaterial.DefaultCert_2048;
            DateTime now = state == "future" ? certificate.NotBefore.ToUniversalTime().AddMinutes(-10)
                : state == "expired" ? certificate.NotAfter.ToUniversalTime().AddMinutes(10)
                : state == "skew" || state == "strict-skew" ? certificate.NotAfter.ToUniversalTime().AddMinutes(4)
                : certificate.NotBefore.ToUniversalTime().AddHours(1);
            fixture.Descriptor.SecondarySigningCredentials = new SigningCredentials(
                new X509SecurityKey(certificate) { KeyId = "secondary-certificate" }, Algorithm);
            fixture.Descriptor.NotBefore = now.AddMinutes(-1);
            fixture.Descriptor.Expires = now.AddHours(1);
            var policy = new SecondarySignatureValidationParameters();
            if (optOut)
                policy.ValidateCertificateLifetime = false;
            using var publicCertificate = CertificateHelper.LoadX509Certificate(Convert.ToBase64String(certificate.RawData));
            var secondaryKey = new X509SecurityKey(publicCertificate) { KeyId = "secondary-certificate" };
            fixture.Configuration.SigningKeys.Clear();
            fixture.Configuration.SigningKeys.Add(secondaryKey);
            if (signatureOverride)
                policy.SignatureValidator = (_, _, _, _) => secondaryKey;
            policy.ValidAlgorithms.Add(Algorithm);
            int calls = 0;
            if (custom)
                policy.SigningKeyValidator = (_, _) => { calls++; return true; };

            // Act / Assert
            await fixture.AssertValidation(fixture.Create(), optOut || custom || state == "valid" || state == "skew", policy,
                timeProvider: new MockTimeProvider(now), exceptionType: typeof(SecurityTokenInvalidSigningKeyException),
                clockSkew: state == "strict-skew" ? TimeSpan.Zero : TokenValidationParameters.DefaultClockSkew);
            Assert.Equal(custom ? 3 : 0, calls);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        [InlineData(5)]
        [InlineData(6)]
        [InlineData(7)]
        public void CanonicalByteDigest_MatchesRemoveAndCanonicalizeOracle(int variant)
        {
            foreach (int length in new[] { 0, 1, 4095, 4096, 4097, 16387 })
            {
                // Arrange: canonicalisation supplies expanded empty tags, canonical
                // escaping and namespace declarations, not arbitrary raw spelling.
                string prefix = new[] { "", "s", "断言", "π" }[variant % 4];
                string name = prefix.Length == 0 ? "" : prefix + ":";
                string declaration = prefix.Length == 0 ? "xmlns" : "xmlns:" + prefix;
                string secondaryPrefix = variant % 2 == 0 ? "alt" : "証";
                string primaryPrefix = variant % 2 == 0 ? "ds" : "σ";
                string padding = new string('x', length) + "\u007f\u0080\u07ff\u0800é漢𝄞\n  \t";
                string primary = $"<{primaryPrefix}:Signature xmlns:{primaryPrefix}=\"http://www.w3.org/2000/09/xmldsig#\"><{primaryPrefix}:Value>ignore\n{padding}</{primaryPrefix}:Value></{primaryPrefix}:Signature>";
                string secondary = $"<{secondaryPrefix}:SecondarySignature xmlns:{secondaryPrefix}=\"{SecondaryNamespace}\"><{secondaryPrefix}:Empty/><{secondaryPrefix}:Value>{padding}</{secondaryPrefix}:Value></{secondaryPrefix}:SecondarySignature>";
                string retained = variant < 4 ? "" :
                    $"<unrelated:SecondarySignature xmlns:unrelated=\"urn:other\" xmlns:{secondaryPrefix}=\"urn:rebound\">{padding}</unrelated:SecondarySignature>" +
                    $"<{name}Assertion ID=\"nested\"><{name}Advice>{secondary}</{name}Advice>{primary}</{name}Assertion>";
                string advice = $"<{name}Advice>\n {secondary}\n{retained} \n</{name}Advice>";
                XmlDocument source = Parse(
                    $"<wrapper xmlns:ctx=\"urn:ancestor\" xml:lang=\"ga\" xml:space=\"preserve\" xml:base=\"https://ancestor.example/\">" +
                    $"<{name}Assertion {declaration}=\"{Saml2Constants.Namespace}\" ID=\"root\" xml:lang=\"en\" xmlns:unused=\"urn:unused\">" +
                    $"<{name}Issuer>{padding}&#xD;&amp;&lt;literal&gt;</{name}Issuer><!-- omitted\ncomment -->" +
                    (variant % 2 == 0 ? primary + "\n " + advice : advice + "\n " + primary) +
                    $"<{name}AttributeStatement><{name}Attribute Name=\"é&#xA;𝄞\"><{name}AttributeValue><![CDATA[{padding}<text>]]></{name}AttributeValue></{name}Attribute></{name}AttributeStatement>" +
                    $"</{name}Assertion></wrapper>");
                byte[] canonicalBytes = Canonicalize((XmlElement)source.DocumentElement.FirstChild);
                string canonical = Encoding.UTF8.GetString(canonicalBytes);
                XmlDocument oracle = Parse(canonical);
                XmlElement root = oracle.DocumentElement;
                XmlElement signature = root.ChildNodes.OfType<XmlElement>().Single(e =>
                    e.LocalName == "Signature" && e.NamespaceURI == "http://www.w3.org/2000/09/xmldsig#");
                XmlElement envelope = root.ChildNodes.OfType<XmlElement>()
                    .Single(e => e.LocalName == "Advice" && e.NamespaceURI == Saml2Constants.Namespace)
                    .ChildNodes.OfType<XmlElement>().Single(e => e.LocalName == "SecondarySignature" && e.NamespaceURI == SecondaryNamespace);

                // Act
                root.RemoveChild(signature);
                envelope.ParentNode.RemoveChild(envelope);
                byte[] expectedBytes = Canonicalize(root);
                using var hash = SHA512.Create();
                byte[] expected = hash.ComputeHash(expectedBytes);
                XmlDocument captured = Saml2SecondarySignature.LoadCanonical(canonicalBytes, canonicalBytes.Length, out int[] boundaries);
                byte[] actual = Saml2SecondarySignature.ComputeDigest(canonicalBytes, boundaries);
                using var retainedBytes = new MemoryStream();
                retainedBytes.Write(canonicalBytes, 0, boundaries[0]);
                retainedBytes.Write(canonicalBytes, boundaries[1], boundaries[2] - boundaries[1]);
                retainedBytes.Write(canonicalBytes, boundaries[3], canonicalBytes.Length - boundaries[3]);

                // Assert: this is the production digest helper, against the former
                // production DOM removal + exclusive canonicalisation algorithm.
                Assert.Equal(expected, actual);
                Assert.Equal(expectedBytes, retainedBytes.ToArray());
                Assert.Equal(canonicalBytes, Canonicalize(captured.DocumentElement));
            }
        }

        [Fact]
        public void CanonicalByteCapture_PreservesSizeAndDepthBounds()
        {
            // Arrange
            byte[] oversized = Encoding.UTF8.GetBytes($"<Assertion xmlns=\"{Saml2Constants.Namespace}\">é漢𝄞</Assertion>");
            string nested = string.Concat(Enumerable.Repeat("<a>", 33)) + string.Concat(Enumerable.Repeat("</a>", 33));
            byte[] deep = Encoding.UTF8.GetBytes(nested);

            // Act / Assert
            Assert.Throws<SecurityTokenInvalidSignatureException>(() =>
                Saml2SecondarySignature.LoadCanonical(oversized, oversized.Length - 1, out _));
            Assert.Throws<System.Xml.XmlException>(() =>
                Saml2SecondarySignature.LoadCanonical(deep, deep.Length, out _));
        }

        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public async Task PrimaryOnly_OptionalOrRequired(bool required, bool configured)
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create(false);
            SecondarySignatureValidationParameters policy = configured ? fixture.Policy(required) : null;

            // Act / Assert
            await fixture.AssertValidation(token, !configured || !required, policy,
                assertValidatedToken: validatedToken => Assert.Null(validatedToken.SecondarySigningKey));
        }

        [Theory]
        [InlineData(SecurityAlgorithms.RsaSha256Signature)]
        [InlineData(SecurityAlgorithms.RsaSha512Signature)]
        public async Task DualRoundTrip_AllEntryPoints_PreservesPrimaryKey(string algorithm)
        {
            // Arrange
            using var fixture = new Fixture();
            fixture.Descriptor.SecondarySigningCredentials = new SigningCredentials(fixture.SecondaryKey, algorithm);
            var policy = fixture.Policy(true);
            policy.ValidAlgorithms.Clear();
            policy.ValidAlgorithms.Add(algorithm);
            string token = fixture.Create();

            // Act / Assert
            Assert.Contains(SecondaryNamespace, token, StringComparison.Ordinal);
            Assert.Contains("SecondarySignedDescriptor", token, StringComparison.Ordinal);
            await fixture.AssertValidation(token, true, policy);
            var primaryResult = await fixture.Handler.ValidateTokenAsync(token, fixture.Parameters(policy));
            Assert.Same(fixture.PrimaryKey, primaryResult.SecurityToken.SigningKey);
            Assert.Same(fixture.SecondaryKey, primaryResult.SecurityToken.SecondarySigningKey);
            fixture.Handler.ValidateToken(token, fixture.Parameters(policy), out SecurityToken validated);
            Assert.Same(fixture.PrimaryKey, validated.SigningKey);
            Assert.Same(fixture.SecondaryKey, validated.SecondarySigningKey);
            using var reader = XmlReader.Create(new StringReader(token), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            fixture.Handler.ValidateToken(reader, fixture.Parameters(policy), out validated);
            Assert.Same(fixture.PrimaryKey, validated.SigningKey);
            Assert.Same(fixture.SecondaryKey, validated.SecondarySigningKey);
        }

        [Fact]
        public async Task SameValidationParameters_ValidateBothJwtAndSaml2()
        {
            // Arrange
            using var fixture = new Fixture();
            var jwtHandler = new JsonWebTokenHandler();
            string saml = fixture.Create();
            string jwt = jwtHandler.CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = Audience,
                Subject = fixture.Descriptor.Subject,
                NotBefore = fixture.Descriptor.NotBefore,
                Expires = fixture.Descriptor.Expires,
                SigningCredentials = new SigningCredentials(fixture.PrimaryKey, SecurityAlgorithms.RsaSha256),
                SecondarySigningCredentials = new SigningCredentials(fixture.SecondaryKey, SecurityAlgorithms.RsaSha256)
            });
            var policy = fixture.Policy(true);
            policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);
            var classic = fixture.Parameters(policy);
            classic.ValidAlgorithms = new[] { Algorithm, SecurityAlgorithms.RsaSha256 };
            var experimental = fixture.ResultParameters(policy);
            experimental.ValidAlgorithms.Add(Algorithm);
            experimental.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);

            // Act / Assert
            Assert.True((await fixture.Handler.ValidateTokenAsync(saml, classic)).IsValid);
            Assert.True((await jwtHandler.ValidateTokenAsync(jwt, classic)).IsValid);
            Assert.True((await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                saml, experimental, new CallContext())).Succeeded);
            Assert.True((await ((IResultBasedValidation)jwtHandler).ValidateTokenAsync(
                jwt, experimental, new CallContext())).Succeeded);
        }

        [Theory]
        [InlineData("valid")]
        [InlineData("invalid-secondary")]
        [InlineData("malformed-secondary")]
        [InlineData("invalid-primary")]
        public async Task UnconfiguredSecondary_AllEntryPoints_ValidatesOnlyPrimary(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            XmlDocument document = Parse(fixture.Create());
            if (scenario == "invalid-secondary")
                Element(document, "SecondarySignatureValue").InnerText = Convert.ToBase64String(new byte[256]);
            else if (scenario == "malformed-secondary")
            {
                XmlElement descriptor = Element(document, "SecondarySignedDescriptor");
                descriptor.ParentNode.RemoveChild(descriptor);
            }
            else if (scenario == "invalid-primary")
                document = Parse(document.OuterXml.Replace(">subject<", ">tampered<"));

            // Act
            string token = scenario == "invalid-primary" ? document.OuterXml : fixture.SignPrimary(document);

            // Assert
            await fixture.AssertValidation(token, scenario != "invalid-primary", null);
            if (scenario != "invalid-primary")
            {
                fixture.Handler.ValidateToken(token, fixture.Parameters(null), out SecurityToken validated);
                Assert.Same(fixture.PrimaryKey, validated.SigningKey);
                using var reader = XmlReader.Create(new StringReader(token), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
                fixture.Handler.ValidateToken(reader, fixture.Parameters(null), out validated);
                Assert.Same(fixture.PrimaryKey, validated.SigningKey);
            }
        }

        [Theory]
        [InlineData("empty-keys")]
        [InlineData("wrong-key")]
        [InlineData("wrong-id")]
        [InlineData("jose-not-uri")]
        public async Task ConfiguredProof_AlwaysRequiresConfigurationTrust(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create();
            var policy = fixture.Policy();
            using RSA wrongRsa = CreateRsa();
            switch (scenario)
            {
                case "empty-keys": fixture.Configuration.SigningKeys.Clear(); break;
                case "wrong-key":
                    fixture.Configuration.SigningKeys.Clear();
                    fixture.Configuration.SigningKeys.Add(new RsaSecurityKey(wrongRsa) { KeyId = fixture.SecondaryKey.KeyId });
                    break;
                case "wrong-id":
                    fixture.Configuration.SigningKeys.Clear();
                    fixture.Configuration.SigningKeys.Add(new RsaSecurityKey(fixture.SecondaryRsa) { KeyId = "other" });
                    break;
                case "jose-not-uri":
                    policy.ValidAlgorithms.Clear();
                    policy.ValidAlgorithms.Add(SecurityAlgorithms.RsaSha256);
                    break;
            }

            // Act / Assert
            await fixture.AssertValidation(token, false, policy);
        }

        [Theory]
        [InlineData("partial")]
        [InlineData("missing-descriptor")]
        [InlineData("duplicate")]
        [InlineData("duplicate-descriptor")]
        [InlineData("duplicate-field")]
        [InlineData("unknown-field")]
        [InlineData("unknown-attribute")]
        [InlineData("extra-text")]
        [InlineData("wrong-child-namespace")]
        [InlineData("reserved-wrapper")]
        [InlineData("reserved-under-wrapper")]
        [InlineData("wrong-target")]
        [InlineData("wrong-target-namespace")]
        [InlineData("wrong-target-name")]
        [InlineData("wrong-profile")]
        [InlineData("wrong-digest-method")]
        [InlineData("wrong-c14n")]
        [InlineData("wrong-digest")]
        [InlineData("wrong-key-id")]
        [InlineData("wrong-algorithm")]
        [InlineData("bad-signature")]
        [InlineData("content")]
        [InlineData("whitespace")]
        [InlineData("encoding")]
        public async Task InvalidProof_FailsBeneathValidPrimary(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            XmlDocument document = Parse(fixture.Create());
            XmlElement envelope = Element(document, "SecondarySignature");
            XmlElement descriptor = Element(document, "SecondarySignedDescriptor");
            bool resignSecondary = true;
            switch (scenario)
            {
                case "partial": envelope.RemoveChild(Element(document, "SecondarySignatureValue")); break;
                case "missing-descriptor": envelope.RemoveChild(descriptor); break;
                case "duplicate": envelope.ParentNode.AppendChild(envelope.CloneNode(true)); break;
                case "duplicate-descriptor": envelope.AppendChild(descriptor.CloneNode(true)); break;
                case "duplicate-field": descriptor.AppendChild(Element(document, "SecondaryKeyId").CloneNode(true)); break;
                case "unknown-field": descriptor.AppendChild(document.CreateElement("alt", "Unknown", SecondaryNamespace)); break;
                case "unknown-attribute": envelope.SetAttribute("Unexpected", "value"); break;
                case "extra-text": envelope.AppendChild(document.CreateTextNode("unexpected")); break;
                case "wrong-child-namespace":
                    descriptor.ReplaceChild(document.CreateElement("other", "SecondaryKeyId", "urn:other"),
                        Element(document, "SecondaryKeyId"));
                    break;
                case "reserved-wrapper":
                    XmlElement reserved = document.CreateElement("alt", "Unknown", SecondaryNamespace);
                    envelope.ParentNode.ReplaceChild(reserved, envelope);
                    reserved.AppendChild(envelope);
                    break;
                case "reserved-under-wrapper":
                    XmlElement wrapper = document.CreateElement("other", "Wrapper", "urn:other");
                    envelope.ParentNode.ReplaceChild(wrapper, envelope);
                    wrapper.AppendChild(envelope);
                    break;
                case "wrong-target": descriptor.SetAttribute("Target", "#_not-root"); break;
                case "wrong-target-namespace": descriptor.SetAttribute("TargetNamespace", "urn:other"); break;
                case "wrong-target-name": descriptor.SetAttribute("TargetLocalName", "Response"); break;
                case "wrong-profile": descriptor.SetAttribute("Profile", "urn:peer-profile"); break;
                case "wrong-digest-method": Element(document, "SecondaryDigestMethod").SetAttribute("Algorithm", SecurityAlgorithms.Sha256Digest); break;
                case "wrong-c14n": Element(document, "SecondaryCanonicalizationMethod").SetAttribute("Algorithm", SecurityAlgorithms.ExclusiveC14nWithComments); break;
                case "wrong-digest": Element(document, "SecondaryDigestValue").InnerText = Convert.ToBase64String(new byte[64]); break;
                case "wrong-key-id": Element(document, "SecondaryKeyId").InnerText = "untrusted"; break;
                case "wrong-algorithm": Element(document, "SecondarySignatureMethod").SetAttribute("Algorithm", SecurityAlgorithms.RsaSha256); break;
                case "bad-signature":
                    Element(document, "SecondarySignatureValue").InnerText = Convert.ToBase64String(new byte[256]);
                    resignSecondary = false;
                    break;
                case "content":
                    document.GetElementsByTagName("NameID", Saml2Constants.Namespace)[0].InnerText += "-tampered";
                    break;
                case "whitespace": document.DocumentElement.AppendChild(document.CreateWhitespace("\n ")); break;
                case "encoding":
                    Element(document, "SecondarySignatureValue").InnerText += " ";
                    resignSecondary = false;
                    break;
            }

            if (resignSecondary && scenario != "partial" && scenario != "missing-descriptor"
                && scenario != "reserved-wrapper" && scenario != "reserved-under-wrapper")
                fixture.SignDescriptor(document);

            string token = fixture.SignPrimary(document);

            // Act / Assert
            fixture.Handler.ReadSaml2Token(token).Assertion.Signature.Verify(fixture.PrimaryKey);
            await fixture.AssertValidation(token, false, fixture.Policy());
        }

        [Fact]
        public async Task NestedProof_IsNotTheRootAssertionsProof()
        {
            // Arrange
            using var fixture = new Fixture();
            XmlDocument outer = Parse(fixture.Create(false));
            XmlDocument inner = Parse(fixture.Create());
            XmlNode primary = inner.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0];
            primary.ParentNode.RemoveChild(primary);
            inner.DocumentElement.SetAttribute("ID", "_inner");
            XmlElement advice = outer.CreateElement(outer.DocumentElement.Prefix, "Advice", Saml2Constants.Namespace);
            XmlNode conditions = outer.GetElementsByTagName("Conditions", Saml2Constants.Namespace)[0];
            outer.DocumentElement.InsertAfter(advice, conditions);
            advice.AppendChild(outer.ImportNode(inner.DocumentElement, true));
            string token = fixture.SignPrimary(outer);

            // Act / Assert
            await fixture.AssertValidation(token, true, null);
            await fixture.AssertValidation(token, false, fixture.Policy(true));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task PrimaryDelegates_CannotBypassSecondaryValidation(bool present)
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create(present);
            var policy = fixture.Policy(true);
            if (present)
                fixture.Configuration.SigningKeys.Clear();

            var classic = fixture.Parameters(policy);
            classic.SignatureValidator = (value, _) => fixture.Handler.ReadSaml2Token(value);
            var experimental = fixture.ResultParameters(policy);
            experimental.SignatureValidator = SkipValidationValidators.SkipSignatureValidation;

            // Act / Assert
            Assert.False((await fixture.Handler.ValidateTokenAsync(token, classic)).IsValid);
            var result = await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(token, experimental, new CallContext());
            Assert.False(result.Succeeded);
            Assert.IsType<SignatureValidationError>(result.Error);

            // Even a delegate returning an extension-free assertion cannot strip the original proof.
            if (present)
            {
                Saml2SecurityToken stripped = fixture.Handler.ReadSaml2Token(fixture.Create(false));
                classic.SignatureValidator = (_, _) => stripped;
                Assert.False((await fixture.Handler.ValidateTokenAsync(token, classic)).IsValid);
            }
        }

        [Fact]
        public async Task UnsignedPrimary_CannotBeAcceptedBySignatureDelegatesWhenProofIsPresent()
        {
            // Arrange
            using var fixture = new Fixture();
            XmlDocument document = Parse(fixture.Create());
            XmlNode primary = document.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0];
            primary.ParentNode.RemoveChild(primary);
            string token = document.OuterXml;
            var classic = fixture.Parameters(fixture.Policy());
            classic.RequireSignedTokens = false;
            classic.SignatureValidator = (value, _) => fixture.Handler.ReadSaml2Token(value);
            var experimental = fixture.ResultParameters(fixture.Policy());
            experimental.SignatureValidator = SkipValidationValidators.SkipSignatureValidation;

            // Act / Assert
            Assert.False((await fixture.Handler.ValidateTokenAsync(token, classic)).IsValid);
            Assert.False((await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                token, experimental, new CallContext())).Succeeded);
        }

        [Fact]
        public void ReaderEntryPoint_CannotIgnoreRequiredOrUntrustedProof()
        {
            // Arrange
            using var fixture = new Fixture();
            string absent = fixture.Create(false);
            string present = fixture.Create();

            // Act / Assert
            using var absentReader = XmlReader.Create(new StringReader(absent));
            Assert.Throws<SecurityTokenInvalidSignatureException>(() =>
                fixture.Handler.ValidateToken(absentReader, fixture.Parameters(fixture.Policy(true)), out _));
            using var presentReader = XmlReader.Create(new StringReader(present));
            fixture.Configuration.SigningKeys.Clear();
            Assert.Throws<SecurityTokenInvalidSignatureException>(() =>
                fixture.Handler.ValidateToken(presentReader, fixture.Parameters(new SecondarySignatureValidationParameters()), out _));
        }

        [Fact]
        public async Task WriterEntryPoint_PreservesAncestorNamespaceContext()
        {
            // Arrange
            using var fixture = new Fixture();
            SecurityToken created = fixture.Handler.CreateToken(fixture.Descriptor);
            using var output = new MemoryStream();
            using (var writer = XmlDictionaryWriter.CreateTextWriter(output, System.Text.Encoding.UTF8, false))
            {
                writer.WriteStartElement("wrapper");
                writer.WriteAttributeString("xmlns", "alt", null, "urn:other");
                writer.WriteAttributeString("xml", "lang", "http://www.w3.org/XML/1998/namespace", "fr");
                fixture.Handler.WriteToken(writer, created);
                writer.WriteEndElement();
            }

            string wrapped = System.Text.Encoding.UTF8.GetString(output.ToArray());
            using var reader = XmlReader.Create(new StringReader(wrapped));
            reader.ReadToFollowing("Assertion", Saml2Constants.Namespace);
            Saml2SecurityToken read = fixture.Handler.ReadSaml2Token(reader);

            // Act / Assert
            var result = await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                read, fixture.ResultParameters(fixture.Policy(true)), new CallContext());
            Assert.True(result.Succeeded, result.Succeeded ? null : result.Error.Message);
        }

        [Fact]
        public async Task DtdAndOversizedInputs_AreRejected()
        {
            // Arrange
            using var fixture = new Fixture();
            string token = fixture.Create();
            string withDtd = "<!DOCTYPE Assertion [<!ENTITY expansion 'value'>]>" + token;

            // Act / Assert
            Assert.False((await fixture.Handler.ValidateTokenAsync(withDtd, fixture.Parameters(fixture.Policy()))).IsValid);
            Assert.False((await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                withDtd, fixture.ResultParameters(fixture.Policy()), new CallContext())).Succeeded);
            fixture.Handler.MaximumTokenSizeInBytes = token.Length - 1;
            Assert.False((await fixture.Handler.ValidateTokenAsync(token, fixture.Parameters(fixture.Policy()))).IsValid);
            Assert.False((await ((IResultBasedValidation)fixture.Handler).ValidateTokenAsync(
                token, fixture.ResultParameters(fixture.Policy()), new CallContext())).Succeeded);
        }

        [Theory]
        [InlineData("primary")]
        [InlineData("secondary")]
        [InlineData("subject")]
        public async Task TamperingWithoutResigningPrimary_IsRejected(string scenario)
        {
            // Arrange
            using var fixture = new Fixture();
            XmlDocument document = Parse(fixture.Create());
            if (scenario == "primary")
                document.GetElementsByTagName("SignatureValue", "http://www.w3.org/2000/09/xmldsig#")[0].InnerText = Convert.ToBase64String(new byte[256]);
            else if (scenario == "secondary")
                Element(document, "SecondaryKeyId").InnerText += "-tampered";
            else
                document.GetElementsByTagName("NameID", Saml2Constants.Namespace)[0].InnerText += "-tampered";

            // Act / Assert
            await fixture.AssertValidation(document.OuterXml, false, fixture.Policy());
        }

        [Fact]
        public void Creation_RequiresPrimaryAndSecondaryKeyId()
        {
            // Arrange
            using var fixture = new Fixture();
            fixture.Descriptor.SigningCredentials = null;

            // Act / Assert
            Assert.Throws<SecurityTokenInvalidSignatureException>(() => fixture.Handler.CreateToken(fixture.Descriptor));
            fixture.Descriptor.SigningCredentials = new SigningCredentials(fixture.PrimaryKey, Algorithm);
            fixture.SecondaryKey.KeyId = null;
            Assert.Throws<SecurityTokenInvalidSignatureException>(() => fixture.Handler.CreateToken(fixture.Descriptor));
        }

        [Theory]
        [InlineData("")]
        [InlineData("assertion")]
        [InlineData("断言")]
        public async Task NamespaceAndWhitespaceContexts_RoundTrip(string prefix)
        {
            // Arrange
            using var fixture = new Fixture();
            fixture.Handler.Serializer.Prefix = prefix;
            XmlDocument document = Parse(fixture.Create());
            XmlAttribute language = document.CreateAttribute("xml", "lang", "http://www.w3.org/XML/1998/namespace");
            language.Value = "en-IE";
            document.DocumentElement.Attributes.Append(language);
            document.DocumentElement.SetAttribute("xmlns:alt", "urn:unrelated");
            XmlElement envelope = Element(document, "SecondarySignature");
            envelope.SetAttribute("xmlns:alt", SecondaryNamespace);
            XmlElement advice = (XmlElement)envelope.ParentNode;
            advice.PrependChild(document.CreateWhitespace("\n  "));
            XmlElement unrelated = document.CreateElement("other", "SecondarySignature", "urn:unrelated-advice");
            string retained = "retained é漢𝄞\n" + new string('x', 16387) + "\n ";
            unrelated.InnerText = retained;
            advice.PrependChild(unrelated);
            XmlElement nested = Parse(fixture.Create(false)).DocumentElement;
            nested.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0].ParentNode
                .RemoveChild(nested.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0]);
            nested.SetAttribute("ID", "_nested");
            advice.AppendChild(document.ImportNode(nested, true));
            fixture.RecomputeDigest(document);
            fixture.SignDescriptor(document);
            string token = fixture.SignPrimary(document);

            // Act / Assert
            await fixture.AssertValidation(token, true, fixture.Policy(true));
            string wrapped = "<wrapper xmlns:ctx=\"urn:ancestor\" xml:lang=\"fr\">" + token + "</wrapper>";
            using var reader = XmlReader.Create(new StringReader(wrapped), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            reader.ReadToFollowing("Assertion", Saml2Constants.Namespace);
            fixture.Handler.ValidateToken(reader, fixture.Parameters(fixture.Policy(true)), out _);

            // Both the unrelated Advice extension and the nested assertion remain in the digest.
            unrelated.InnerText += "-tampered";
            await fixture.AssertValidation(fixture.SignPrimary(document), false, fixture.Policy());
            unrelated.InnerText = retained;
            document.GetElementsByTagName("NameID", Saml2Constants.Namespace)[1].InnerText += "-tampered";
            await fixture.AssertValidation(fixture.SignPrimary(document), false, fixture.Policy());
        }

        private static XmlDocument Parse(string xml)
        {
            var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
            document.Load(reader);
            return document;
        }

        private static XmlElement Element(XmlDocument document, string name) =>
            (XmlElement)document.GetElementsByTagName(name, SecondaryNamespace)[0];

        private static byte[] Canonicalize(XmlElement element)
        {
            using var output = new MemoryStream();
            using var writer = XmlDictionaryWriter.CreateTextWriter(Stream.Null);
            using var reader = new XmlNodeReader(element);
            reader.MoveToContent();
            writer.StartCanonicalization(output, false, null);
            writer.WriteNode(reader, false);
            writer.EndCanonicalization();
            writer.Flush();
            return output.ToArray();
        }

        private static RSA CreateRsa()
        {
#if NETFRAMEWORK
            return new RSACryptoServiceProvider(2048);
#else
            return RSA.Create(2048);
#endif
        }

        private sealed class ReadCountingSaml2SecurityTokenHandler : Saml2SecurityTokenHandler
        {
            internal int ReadCount { get; private set; }

            public override Saml2SecurityToken ReadSaml2Token(string token)
            {
                ReadCount++;
                return base.ReadSaml2Token(token);
            }
        }

        private sealed class ReplayCache : ITokenReplayCache
        {
            private readonly HashSet<string> _tokens = new HashSet<string>(StringComparer.Ordinal);

            public int Count => _tokens.Count;

            public bool TryAdd(string securityToken, DateTime expiresOn) => _tokens.Add(securityToken);

            public bool TryFind(string securityToken) => _tokens.Contains(securityToken);
        }

        private sealed class Fixture : IDisposable
        {
            private readonly RSA _primaryRsa = CreateRsa();
            internal RSA SecondaryRsa { get; } = CreateRsa();
            internal RsaSecurityKey PrimaryKey { get; }
            internal RsaSecurityKey SecondaryKey { get; }
            internal Saml2SecurityTokenHandler Handler { get; } = new Saml2SecurityTokenHandler();
            internal SecurityTokenDescriptor Descriptor { get; }
            internal BaseConfiguration Configuration { get; set; }

            internal Fixture()
            {
                PrimaryKey = new RsaSecurityKey(_primaryRsa) { KeyId = "primary", CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } };
                SecondaryKey = new RsaSecurityKey(SecondaryRsa) { KeyId = "secondary", CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false } };
                Configuration = new WsFederationConfiguration { Issuer = Issuer };
                Configuration.SigningKeys.Add(PrimaryKey);
                Configuration.SigningKeys.Add(SecondaryKey);
                Descriptor = new SecurityTokenDescriptor
                {
                    Issuer = Issuer,
                    Audience = Audience,
                    Subject = new CaseSensitiveClaimsIdentity(new[]
                    {
                        new Claim(ClaimTypes.NameIdentifier, "subject"),
                        new Claim("description", "caf\u00e9 & <text>")
                    }),
                    SigningCredentials = new SigningCredentials(PrimaryKey, Algorithm),
                    SecondarySigningCredentials = new SigningCredentials(SecondaryKey, Algorithm),
                    NotBefore = DateTime.UtcNow.AddMinutes(-1),
                    Expires = DateTime.UtcNow.AddHours(1)
                };
            }

            internal string Create(bool secondary = true)
            {
                var credentials = Descriptor.SecondarySigningCredentials;
                if (!secondary)
                    Descriptor.SecondarySigningCredentials = null;

                try
                {
                    return Handler.WriteToken(Handler.CreateToken(Descriptor));
                }
                finally
                {
                    Descriptor.SecondarySigningCredentials = credentials;
                }
            }

            internal SecondarySignatureValidationParameters Policy(bool required = false)
            {
                var policy = new SecondarySignatureValidationParameters { RequireSignature = required };
                policy.ValidAlgorithms.Add(Algorithm);
                return policy;
            }

            internal TokenValidationParameters Parameters(SecondarySignatureValidationParameters policy) => new TokenValidationParameters
            {
                ValidAudience = Audience,
                ValidIssuer = Issuer,
                IssuerSigningKey = PrimaryKey,
                ConfigurationManager = new MockConfigurationManager<BaseConfiguration>(Configuration) { UseLastKnownGoodConfiguration = false },
                SecondarySignatureValidationParameters = policy
            };

            internal ValidationParameters ResultParameters(SecondarySignatureValidationParameters policy)
            {
                var parameters = ValidationUtils.CreateValidationParameters(
                    audiences: [Audience], issuers: [Issuer], signingKeys: [PrimaryKey]);
                parameters.SecondarySignatureValidationParameters = policy;
                parameters.ConfigurationManager = new MockConfigurationManager<BaseConfiguration>(Configuration) { UseLastKnownGoodConfiguration = false };
                return parameters;
            }

            internal async Task AssertValidation(string token, bool expected, SecondarySignatureValidationParameters policy,
                TimeProvider timeProvider = null, Type exceptionType = null, string innerMessage = null, TimeSpan? clockSkew = null,
                Action<SecurityToken> assertValidatedToken = null, bool validateReader = false)
            {
                var classicParameters = Parameters(policy);
                var resultParameters = ResultParameters(policy);
                classicParameters.TimeProvider = timeProvider ?? TimeProvider.System;
                resultParameters.TimeProvider = timeProvider ?? TimeProvider.System;
                classicParameters.ClockSkew = clockSkew ?? TokenValidationParameters.DefaultClockSkew;
                resultParameters.ClockSkew = clockSkew ?? TokenValidationParameters.DefaultClockSkew;
                TokenValidationResult classic = await Handler.ValidateTokenAsync(token, classicParameters);
                var experimental = await ((IResultBasedValidation)Handler).ValidateTokenAsync(token, resultParameters, new CallContext(), CancellationToken.None);
                Assert.True(classic.IsValid == expected, classic.Exception?.ToString());
                Assert.True(experimental.Succeeded == expected, experimental.Succeeded ? null : experimental.Error.Message);
                SecurityToken read = Handler.ReadToken(token);
                var preread = await ((IResultBasedValidation)Handler).ValidateTokenAsync(read, resultParameters, new CallContext());
                Assert.Equal(expected, preread.Succeeded);
                if (expected)
                {
                    assertValidatedToken?.Invoke(classic.SecurityToken);
                    assertValidatedToken?.Invoke(experimental.Result.SecurityToken);
                    assertValidatedToken?.Invoke(preread.Result.SecurityToken);
                }

                if (validateReader)
                {
                    using var reader = XmlReader.Create(new StringReader(token));
                    if (expected)
                    {
                        Handler.ValidateToken(reader, classicParameters, out SecurityToken validated);
                        assertValidatedToken?.Invoke(validated);
                    }
                    else
                        Assert.Throws(exceptionType ?? typeof(SecurityTokenInvalidSignatureException),
                            () => Handler.ValidateToken(reader, classicParameters, out _));
                }

                if (!expected && exceptionType != null)
                {
                    Assert.IsType(exceptionType, classic.Exception);
                    Assert.IsType(exceptionType, experimental.Error.GetException());
                    Assert.IsType(exceptionType, preread.Error.GetException());
                    if (exceptionType != typeof(SecurityTokenInvalidSignatureException) || innerMessage is not null)
                    {
                        Assert.Equal(innerMessage, classic.Exception.InnerException?.Message);
                        Assert.Equal(innerMessage, experimental.Error.InnerException?.Message);
                        Assert.Equal(innerMessage, preread.Error.InnerException?.Message);
                    }
                }
            }

            internal Task AssertConfigurationValidation(
                string token, bool expected, string entryPoint, BaseConfigurationManager manager, params SecurityKey[] explicitKeys) =>
                ConfigurationValidator(entryPoint, manager, explicitKeys)(token, expected);

            internal Func<string, bool, Task> ConfigurationValidator(
                string entryPoint, BaseConfigurationManager manager, params SecurityKey[] explicitKeys)
            {
                var experimental = ResultParameters(Policy(true));
                experimental.ConfigurationManager = manager;
                experimental.IssuerValidatorAsync = SkipValidationValidators.SkipIssuerValidation;
                experimental.SigningKeys.Clear();
                foreach (SecurityKey key in explicitKeys)
                    experimental.SigningKeys.Add(key);

                var classic = Parameters(Policy(true));
                classic.ConfigurationManager = manager;
                classic.IssuerSigningKey = null;
                classic.IssuerSigningKeys = explicitKeys;
                return async (token, expected) =>
                {
                    if (entryPoint == "result" || entryPoint == "preread")
                    {
                        var handler = (IResultBasedValidation)Handler;
                        var result = entryPoint == "preread"
                            ? await handler.ValidateTokenAsync(Handler.ReadToken(token), experimental, new CallContext())
                            : await handler.ValidateTokenAsync(token, experimental, new CallContext());
                        Assert.True(result.Succeeded == expected, result.Succeeded ? null : result.Error.Message);
                        if (!expected)
                            Assert.IsType<SignatureValidationError>(result.Error);

                        Assert.Equal(explicitKeys, experimental.SigningKeys);
                    }
                    else
                    {
                        if (entryPoint == "reader")
                        {
                            using var reader = XmlReader.Create(new StringReader(token));
                            if (expected)
                                Assert.NotNull(Handler.ValidateToken(reader, classic, out _));
                            else
                                Assert.Throws<SecurityTokenInvalidSignatureException>(() => Handler.ValidateToken(reader, classic, out _));
                        }
                        else
                        {
                            var result = await Handler.ValidateTokenAsync(token, classic);
                            Assert.True(result.IsValid == expected, result.Exception?.ToString());
                            if (!expected)
                                Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
                        }

                        Assert.Same(explicitKeys, classic.IssuerSigningKeys);
                    }
                };
            }

            internal void RecomputeDigest(XmlDocument document)
            {
                XmlElement envelope = Element(document, "SecondarySignature");
                XmlNode parent = envelope.ParentNode;
                XmlNode next = envelope.NextSibling;
                parent.RemoveChild(envelope);
                XmlNode primary = document.GetElementsByTagName("Signature", "http://www.w3.org/2000/09/xmldsig#")[0];
                primary?.ParentNode.RemoveChild(primary);
                using var hash = SHA512.Create();
                string digest = Convert.ToBase64String(hash.ComputeHash(Canonicalize(document.DocumentElement)));
                parent.InsertBefore(envelope, next);
                Element(document, "SecondaryDigestValue").InnerText = digest;
            }

            internal void SignDescriptor(XmlDocument document)
            {
                XmlElement descriptor = Element(document, "SecondarySignedDescriptor");
                SignatureProvider provider = SecondaryKey.CryptoProviderFactory.CreateForSigning(SecondaryKey, Algorithm);
                try
                {
                    Element(document, "SecondarySignatureValue").InnerText = Convert.ToBase64String(provider.Sign(Canonicalize(descriptor)));
                }
                finally
                {
                    SecondaryKey.CryptoProviderFactory.ReleaseSignatureProvider(provider);
                }
            }

            internal string SignPrimary(XmlDocument document)
            {
                XmlElement root = document.DocumentElement;
                XmlNode primary = root.ChildNodes.OfType<XmlElement>().FirstOrDefault(e =>
                    e.LocalName == "Signature" && e.NamespaceURI == "http://www.w3.org/2000/09/xmldsig#");
                if (primary != null)
                    root.RemoveChild(primary);

                using var output = new MemoryStream();
                using (var writer = XmlDictionaryWriter.CreateTextWriter(output, System.Text.Encoding.UTF8, false))
                {
                    var signed = new EnvelopedSignatureWriter(writer, new SigningCredentials(PrimaryKey, Algorithm), root.GetAttribute("ID"));
                    signed.WriteStartElement(root.Prefix, root.LocalName, root.NamespaceURI);
                    foreach (XmlAttribute attribute in root.Attributes)
                        attribute.WriteTo(signed);
                    foreach (XmlNode child in root.ChildNodes)
                    {
                        child.WriteTo(signed);
                        if (child.LocalName == "Issuer" && child.NamespaceURI == Saml2Constants.Namespace)
                            signed.WriteSignature();
                    }

                    signed.WriteEndElement();
                }

                return System.Text.Encoding.UTF8.GetString(output.ToArray());
            }

            public void Dispose()
            {
                _primaryRsa.Dispose();
                SecondaryRsa.Dispose();
            }
        }
    }
}

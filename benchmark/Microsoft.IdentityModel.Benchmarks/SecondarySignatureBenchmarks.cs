// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.Benchmarks
{
    [MemoryDiagnoser]
    public class SecondarySignatureBenchmarks
    {
        private RSA _primaryRsa;
        private RSA _secondaryRsa;
        private JsonWebTokenHandler _handler;
        private SecurityTokenDescriptor _descriptor;
        private TokenValidationParameters _classic;
        private ValidationParameters _resultBased;
        private string _token;
        private readonly CallContext _callContext = new CallContext();

        [Params(false, true)]
        public bool DualSignature { get; set; }

        [GlobalSetup]
        public async Task Setup()
        {
            _primaryRsa = RSA.Create(2048);
            _secondaryRsa = RSA.Create(2048);
            var primary = new SigningCredentials(new RsaSecurityKey(_primaryRsa) { KeyId = "primary" }, SecurityAlgorithms.RsaSha256);
            var secondary = new SigningCredentials(new RsaSecurityKey(_secondaryRsa) { KeyId = "secondary" }, SecurityAlgorithms.RsaSha256);
            var primaryVerification = new RsaSecurityKey(_primaryRsa.ExportParameters(false)) { KeyId = primary.Key.KeyId };
            var secondaryVerification = new RsaSecurityKey(_secondaryRsa.ExportParameters(false)) { KeyId = secondary.Key.KeyId };
            _handler = new JsonWebTokenHandler();
            _descriptor = new SecurityTokenDescriptor
            {
                Issuer = "https://issuer.example",
                Audience = "secondary-signature-benchmark",
                IssuedAt = DateTime.UtcNow,
                NotBefore = DateTime.UtcNow.AddMinutes(-1),
                Expires = DateTime.UtcNow.AddHours(12),
                SigningCredentials = primary,
                SecondarySigningCredentials = DualSignature ? secondary : null,
                Claims = new Dictionary<string, object>
                {
                    { "sub", "benchmark-subject" },
                    { "scope", "read write" },
                    { "roles", new[] { "reader", "writer" } }
                }
            };
            SecondarySignatureValidationParameters secondaryValidation = null;
            if (DualSignature)
            {
                secondaryValidation = new SecondarySignatureValidationParameters { RequireSignature = true };
                secondaryValidation.ValidAlgorithms.Add(secondary.Algorithm);
            }

            var configuration = new OpenIdConnectConfiguration { Issuer = _descriptor.Issuer };
            configuration.SigningKeys.Add(primaryVerification);
            configuration.SigningKeys.Add(secondaryVerification);
            var configurationManager = new StaticConfigurationManager<BaseConfiguration>(configuration);
            _classic = new TokenValidationParameters
            {
                ConfigurationManager = configurationManager,
                ValidIssuer = _descriptor.Issuer,
                ValidAudience = _descriptor.Audience,
                IssuerSigningKey = primaryVerification,
                ValidAlgorithms = new[] { primary.Algorithm },
                SecondarySignatureValidationParameters = secondaryValidation
            };
            _resultBased = new ValidationParameters
            {
                ConfigurationManager = configurationManager,
                SecondarySignatureValidationParameters = secondaryValidation
            };
            _resultBased.ValidIssuers.Add(_descriptor.Issuer);
            _resultBased.ValidAudiences.Add(_descriptor.Audience);
            _resultBased.ValidAlgorithms.Add(primary.Algorithm);
            _resultBased.SigningKeys.Add(primaryVerification);
            _token = _handler.CreateToken(_descriptor);
            if (!(await _handler.ValidateTokenAsync(_token, _classic).ConfigureAwait(false)).IsValid
                || !(await ((IResultBasedValidation)_handler).ValidateTokenAsync(_token, _resultBased, _callContext).ConfigureAwait(false)).Succeeded)
                throw new InvalidOperationException("Benchmark setup did not produce a valid token.");
        }

        [Benchmark]
        public string Create() => _handler.CreateToken(_descriptor);

        [Benchmark]
        public Task<TokenValidationResult> ValidateClassic() => _handler.ValidateTokenAsync(_token, _classic);

        [Benchmark]
        public async Task<bool> ValidateResultBased() =>
            (await ((IResultBasedValidation)_handler)
                .ValidateTokenAsync(_token, _resultBased, _callContext, CancellationToken.None).ConfigureAwait(false)).Succeeded;

        [GlobalCleanup]
        public void Cleanup()
        {
            _primaryRsa.Dispose();
            _secondaryRsa.Dispose();
        }
    }
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#if NET10_0_OR_GREATER
using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using BenchmarkDotNet.Attributes;
using Microsoft.IdentityModel.CborWebTokens.Experimental;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.Benchmarks
{
    // JWT and CWT with the same claims, key, algorithm and TokenValidationParameters.
    // Steady state uses warm metadata and reused keys, with TokenValidationParameters and with CwtValidationPolicy.
    // Rollover measures one refresh and a retry with new metadata per validation. LastKnownGood measures one refresh that
    // returns the same metadata, then a retry with the last-known-good configuration.
    // To run: dotnet run -c Release -f net10.0 --filter *CwtJwtValidationBenchmarks*
    [MemoryDiagnoser]
    public class CwtJwtValidationBenchmarks
    {
        private const string Issuer = "https://login.example.test/tenant/v2.0";
        private const string Audience = "api://resource";
        private const string KeyId = "-jyRB9JeiBvEYC_pE3q1Rg2eWKE";

        private static readonly Dictionary<string, int> s_coseAlgorithms = new()
        {
            [SecurityAlgorithms.EcdsaSha256] = -7,
            [SecurityAlgorithms.EcdsaSha384] = -51,
            [SecurityAlgorithms.RsaSsaPssSha256] = -37,
            [SecurityAlgorithms.RsaSha256] = -257,
            [SecurityAlgorithms.MlDsa44] = -48,
            [SecurityAlgorithms.MlDsa65] = -49,
            [SecurityAlgorithms.MlDsa87] = -50,
        };

        private readonly JsonWebTokenHandler _jwtHandler = new();
        private readonly CwtTokenHandler _cwtHandler = new();
        private IDisposable _privateKey;
        private string _jwt;
        private string _cwt;
        private TokenValidationParameters _steadyState;
        private TokenValidationParameters _rollover;
        private TokenValidationParameters _lastKnownGood;
        private CwtValidationPolicy _policy;

        // Algorithm, with the RSA modulus size where it applies. ML-DSA needs platform support (MLDsa.IsSupported).
        [Params("ES256", "ES384", "RS256-2048", "RS256-4096", "PS256-2048", "PS256-4096", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]
        public string Key { get; set; }

        private string Algorithm => Key.StartsWith("ML-DSA", StringComparison.Ordinal) ? Key : Key.Split('-')[0];

        // 200 is the Entra limit for the JWT groups claim before a group overage claim replaces it.
        [Params(0, 200)]
        public int GroupCount { get; set; }

        private Guid[] _groups;

        [GlobalSetup]
        public void Setup()
        {
            SecurityKey signingKey;
            SecurityKey verificationKey;
            if (Algorithm is SecurityAlgorithms.EcdsaSha256 or SecurityAlgorithms.EcdsaSha384)
            {
                var ecdsa = ECDsa.Create(Algorithm == SecurityAlgorithms.EcdsaSha256
                    ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384);
                _privateKey = ecdsa;
                signingKey = new ECDsaSecurityKey(ecdsa) { KeyId = KeyId };
                verificationKey = new ECDsaSecurityKey(ECDsa.Create(ecdsa.ExportParameters(false))) { KeyId = KeyId };
            }
            else if (Algorithm.StartsWith("ML-DSA", StringComparison.Ordinal))
            {
                if (!MLDsa.IsSupported)
                    throw new PlatformNotSupportedException("ML-DSA is not supported on this platform.");

                var parameterSet = Algorithm switch
                {
                    SecurityAlgorithms.MlDsa44 => MLDsaAlgorithm.MLDsa44,
                    SecurityAlgorithms.MlDsa65 => MLDsaAlgorithm.MLDsa65,
                    _ => MLDsaAlgorithm.MLDsa87,
                };
                var mlDsa = MLDsa.GenerateKey(parameterSet);
                _privateKey = mlDsa;
                signingKey = new MlDsaSecurityKey(mlDsa) { KeyId = KeyId };
                verificationKey = new MlDsaSecurityKey(MLDsa.ImportMLDsaPublicKey(parameterSet, mlDsa.ExportMLDsaPublicKey()))
                {
                    KeyId = KeyId
                };
            }
            else
            {
                var rsa = RSA.Create(int.Parse(Key.Split('-')[1], System.Globalization.CultureInfo.InvariantCulture));
                _privateKey = rsa;
                signingKey = new RsaSecurityKey(rsa) { KeyId = KeyId };
                verificationKey = new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = KeyId };
            }

            _groups = new Guid[GroupCount];
            var random = new Random(GroupCount);
            for (var i = 0; i < _groups.Length; i++)
            {
                var bytes = new byte[16];
                random.NextBytes(bytes);
                _groups[i] = new Guid(bytes);
            }

            var credentials = new SigningCredentials(signingKey, Algorithm);
            _jwt = CreateJwt(credentials);
            _cwt = CreateCwt(credentials);

            var current = Metadata(verificationKey);
            _steadyState = Parameters(new StaticConfigurationManager(current));
            _rollover = Parameters(new RolloverConfigurationManager(Metadata(), current));
            _lastKnownGood = Parameters(new StaticConfigurationManager(Metadata()) { LastKnownGoodConfiguration = current });
            _policy = new CwtValidationPolicy(Issuer, new[] { Audience }, new StaticConfigurationManager(current));

            Console.WriteLine(
                $"// Encoded size, {Key}, {GroupCount} groups: JWT {Encoding.ASCII.GetByteCount(_jwt)} bytes, " +
                $"CWT {Encoding.ASCII.GetByteCount(_cwt)} bytes base64url, {Base64UrlEncoder.DecodeBytes(_cwt).Length} bytes binary.");

            if (!Jwt_SteadyState().GetAwaiter().GetResult() || !Cwt_SteadyState().GetAwaiter().GetResult()
                || !Cwt_Policy_SteadyState().GetAwaiter().GetResult()
                || !Jwt_Rollover().GetAwaiter().GetResult() || !Cwt_Rollover().GetAwaiter().GetResult()
                || !Jwt_LastKnownGood().GetAwaiter().GetResult() || !Cwt_LastKnownGood().GetAwaiter().GetResult())
                throw new InvalidOperationException("A benchmark token does not validate.");
        }

        [GlobalCleanup]
        public void Cleanup() => _privateKey.Dispose();

        [BenchmarkCategory("ValidationOnly"), Benchmark]
        public async Task<bool> Jwt_ValidationOnly() => (await _jwtHandler.ValidateTokenAsync(_jwt, _steadyState).ConfigureAwait(false)).IsValid;

        [BenchmarkCategory("ValidationOnly"), Benchmark]
        public async Task<bool> Cwt_ValidationOnly() => (await _cwtHandler.ValidateTokenAsync(_cwt, _steadyState).ConfigureAwait(false)).IsValid;

        [BenchmarkCategory("SteadyState"), Benchmark(Baseline = true)]
        public async Task<bool> Jwt_SteadyState() => Check(await _jwtHandler.ValidateTokenAsync(_jwt, _steadyState).ConfigureAwait(false));

        [BenchmarkCategory("SteadyState"), Benchmark]
        public async Task<bool> Cwt_SteadyState() => Check(await _cwtHandler.ValidateTokenAsync(_cwt, _steadyState).ConfigureAwait(false));

        [BenchmarkCategory("SteadyState"), Benchmark]
        public async Task<bool> Cwt_Policy_SteadyState() => Check(await _cwtHandler.ValidateTokenAsync(_cwt, _policy).ConfigureAwait(false));

        [BenchmarkCategory("Rollover"), Benchmark]
        public async Task<bool> Jwt_Rollover() => Check(await _jwtHandler.ValidateTokenAsync(_jwt, _rollover).ConfigureAwait(false));

        [BenchmarkCategory("Rollover"), Benchmark]
        public async Task<bool> Cwt_Rollover() => Check(await _cwtHandler.ValidateTokenAsync(_cwt, _rollover).ConfigureAwait(false));

        [BenchmarkCategory("LastKnownGood"), Benchmark]
        public async Task<bool> Jwt_LastKnownGood() => Check(await _jwtHandler.ValidateTokenAsync(_jwt, _lastKnownGood).ConfigureAwait(false));

        [BenchmarkCategory("LastKnownGood"), Benchmark]
        public async Task<bool> Cwt_LastKnownGood() => Check(await _cwtHandler.ValidateTokenAsync(_cwt, _lastKnownGood).ConfigureAwait(false));

        // JsonWebTokenHandler creates the identity lazily, so read it to include claim mapping in both measurements.
        private static bool Check(TokenValidationResult result) =>
            result.IsValid && result.ClaimsIdentity.IsAuthenticated && result.ClaimsIdentity.Name == "alice";

        private static TokenValidationParameters Parameters(BaseConfigurationManager manager) => new()
        {
            ConfigurationManager = manager,
            ValidAudience = Audience,
            ValidateIssuerSigningKey = true,
            NameClaimType = "name",
            RoleClaimType = "roles",
        };

        private static OpenIdConnectConfiguration Metadata(params SecurityKey[] keys)
        {
            var configuration = new OpenIdConnectConfiguration { Issuer = Issuer };
            foreach (var key in keys)
                configuration.SigningKeys.Add(key);
            return configuration;
        }

        private string CreateJwt(SigningCredentials credentials)
        {
            var now = DateTime.UtcNow;
            var claims = new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["name"] = "alice",
                ["roles"] = new[] { "Reader", "Writer" },
                ["scp"] = "read write",
                ["tid"] = "11111111-2222-3333-4444-555555555555",
            };
            if (_groups.Length > 0)
                claims["groups"] = Array.ConvertAll(_groups, group => group.ToString());

            return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Issuer,
                Audience = Audience,
                IssuedAt = now.AddMinutes(-1),
                NotBefore = now.AddMinutes(-1),
                Expires = now.AddHours(12),
                Claims = claims,
                SigningCredentials = credentials,
            });
        }

        // The same claims as CreateJwt, with the CWT claim labels that CwtTokenHandler maps to the JWT names.
        // Group IDs use the 16-byte UUID form that the CWT profile accepts for groups.
        private string CreateCwt(SigningCredentials credentials)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var payload = new CborWriter();
            payload.WriteStartMap(_groups.Length > 0 ? 11 : 10);
            payload.WriteInt32(1); payload.WriteTextString(Issuer);
            payload.WriteInt32(2); payload.WriteTextString("alice");
            payload.WriteInt32(3); payload.WriteTextString(Audience);
            payload.WriteInt32(4); payload.WriteInt64(now + 12 * 3600);
            payload.WriteInt32(5); payload.WriteInt64(now - 60);
            payload.WriteInt32(6); payload.WriteInt64(now - 60);
            payload.WriteInt32(9); payload.WriteTextString("read write");
            payload.WriteInt32(-65543); payload.WriteTextString("alice");
            payload.WriteInt32(-68001); payload.WriteStartArray(2);
            payload.WriteTextString("Reader"); payload.WriteTextString("Writer"); payload.WriteEndArray();
            payload.WriteInt32(-65541); payload.WriteTextString("11111111-2222-3333-4444-555555555555");
            if (_groups.Length > 0)
            {
                payload.WriteInt32(-68002); payload.WriteStartArray(_groups.Length);
                foreach (var group in _groups)
                    payload.WriteByteString(group.ToByteArray(bigEndian: true));
                payload.WriteEndArray();
            }

            payload.WriteEndMap();
            var payloadBytes = payload.Encode();

            var headers = new CborWriter();
            headers.WriteStartMap(2);
            headers.WriteInt32(1); headers.WriteInt32(s_coseAlgorithms[credentials.Algorithm]);
            headers.WriteInt32(4); headers.WriteByteString(Base64UrlEncoder.DecodeBytes(KeyId));
            headers.WriteEndMap();
            var protectedHeaders = headers.Encode();

            var sigStructure = new CborWriter();
            sigStructure.WriteStartArray(4);
            sigStructure.WriteTextString("Signature1");
            sigStructure.WriteByteString(protectedHeaders);
            sigStructure.WriteByteString(Array.Empty<byte>());
            sigStructure.WriteByteString(payloadBytes);
            sigStructure.WriteEndArray();

            var factory = credentials.Key.CryptoProviderFactory;
            var provider = factory.CreateForSigning(credentials.Key, credentials.Algorithm);
            byte[] signature;
            try
            {
                signature = provider.Sign(sigStructure.Encode());
            }
            finally
            {
                factory.ReleaseSignatureProvider(provider);
            }

            var token = new CborWriter();
            token.WriteTag((CborTag)18);
            token.WriteStartArray(4);
            token.WriteByteString(protectedHeaders);
            token.WriteStartMap(0); token.WriteEndMap();
            token.WriteByteString(payloadBytes);
            token.WriteByteString(signature);
            token.WriteEndArray();
            return Base64UrlEncoder.Encode(token.Encode());
        }

        private sealed class StaticConfigurationManager : BaseConfigurationManager
        {
            private readonly Task<BaseConfiguration> _configuration;

            public StaticConfigurationManager(BaseConfiguration configuration) => _configuration = Task.FromResult(configuration);

            public override Task<BaseConfiguration> GetBaseConfigurationAsync(CancellationToken cancel) => _configuration;

            public override void RequestRefresh()
            {
            }
        }

        // Each validation reads stale metadata without the signing key, requests a refresh and then reads the new metadata.
        private sealed class RolloverConfigurationManager : BaseConfigurationManager
        {
            private readonly Task<BaseConfiguration> _stale;
            private readonly Task<BaseConfiguration> _refreshed;
            private bool _refreshRequested;

            public RolloverConfigurationManager(BaseConfiguration stale, BaseConfiguration refreshed)
            {
                _stale = Task.FromResult(stale);
                _refreshed = Task.FromResult(refreshed);
                UseLastKnownGoodConfiguration = false;
            }

            public override Task<BaseConfiguration> GetBaseConfigurationAsync(CancellationToken cancel)
            {
                if (!_refreshRequested)
                    return _stale;

                _refreshRequested = false;
                return _refreshed;
            }

            public override void RequestRefresh() => _refreshRequested = true;
        }
    }
}
#endif

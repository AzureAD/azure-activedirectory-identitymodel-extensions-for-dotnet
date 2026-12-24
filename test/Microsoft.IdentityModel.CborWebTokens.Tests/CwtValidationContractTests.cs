// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Threading.Tasks;
using Microsoft.IdentityModel.CborWebTokens.Experimental;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

// Run the handler contract on every Wilson test target, including .NET Framework.
public sealed class CwtValidationContractTests : IDisposable
{
    private const string Issuer = "https://issuer.example";
    private const string Audience = "api://resource";
#if NETFRAMEWORK
    private readonly RSA _rsa = new RSACng(2048);
#else
    private readonly RSA _rsa = RSA.Create(2048);
#endif
    private readonly CwtTokenHandler _handler = new();
    private readonly TokenValidationParameters _parameters;

    public CwtValidationContractTests()
    {
        _parameters = new TokenValidationParameters
        {
            IssuerSigningKey = new RsaSecurityKey(_rsa.ExportParameters(false)) { KeyId = "AQID" },
            ValidIssuer = Issuer,
            ValidAudience = Audience,
        };
    }

    public void Dispose() => _rsa.Dispose();

    private string Sign(bool optionalClaims = true, object? type = null, bool? protectedKid = true, bool privateInteger = false,
        bool additionalHeaders = false)
    {
        var payload = new CborWriter();
        payload.WriteStartMap((optionalClaims ? 4 : 2) + (privateInteger ? 1 : 0));
        payload.WriteInt32(1);
        payload.WriteTextString(Issuer);
        payload.WriteInt32(-65541);
        payload.WriteByteString(new byte[] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 });
        if (privateInteger)
        {
            payload.WriteInt32(-68001);
            payload.WriteInt32(42);
        }
        if (optionalClaims)
        {
            payload.WriteInt32(3);
            payload.WriteTextString(Audience);
            payload.WriteInt32(4);
            payload.WriteInt64(DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
        }
        payload.WriteEndMap();
        var headers = new CoseHeaderMap();
        var unprotected = new CoseHeaderMap();
        if (additionalHeaders)
        {
            headers.Add(CoseHeaderLabel.ContentType, "application/cwt");
            unprotected.Add(new CoseHeaderLabel("routing"), "east");
        }
        if (protectedKid is bool protect)
            (protect ? headers : unprotected).Add(CoseHeaderLabel.KeyIdentifier, new byte[] { 1, 2, 3 });
        if (type is int number)
            headers.Add(new CoseHeaderLabel(16), number);
        else if (type is string text)
            headers.Add(new CoseHeaderLabel(16), text);
        var signer = new CoseSigner(_rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256, headers, unprotected);
        return Base64UrlEncoder.Encode(CoseSign1Message.SignEmbedded(payload.Encode(), signer));
    }

    [Fact]
    public async Task Mapper_ReceivesOriginalPrivateValueAndLeavesUnmappedLabelsGeneric()
    {
        var encoded = Sign(privateInteger: true);
        _handler.ClaimMapper = (label, value) => label == -68001
            ? new Dictionary<string, object> { ["level"] = value.ReadInt32(), ["permissions"] = new[] { "read", "write" } }
            : null;
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        var identity = result.ClaimsIdentity;
        Assert.Equal("42", identity.FindFirst("level")!.Value);
        Assert.Equal(ClaimValueTypes.Integer64, identity.FindFirst("level")!.ValueType);
        Assert.True(identity.HasClaim("permissions", "read"));
        Assert.True(identity.HasClaim("permissions", "write"));
        Assert.Null(identity.FindFirst("roles"));
        Assert.Null(identity.FindFirst("tid"));
        Assert.NotNull(identity.FindFirst("cwt_claim_-65541"));
        var other = new CwtTokenHandler();
        var mismatched = await other.ValidateTokenAsync(result.SecurityToken, _parameters);
        Assert.IsType<SecurityTokenValidationException>(mismatched.Exception);
    }

    [Theory]
    [InlineData("iss")]
    [InlineData("cnf")]
    [InlineData("xms_sig2")]
    [InlineData("cwt_claim_-123")]
    [InlineData("duplicate")]
    public async Task Mapper_CannotShadowValidationOrDuplicateClaims(string name)
    {
        _handler.ClaimMapper = (_, value) =>
        {
            value.SkipValue();
            return new Dictionary<string, object> { [name] = "mapped" };
        };
        var result = await _handler.ValidateTokenAsync(Sign(privateInteger: true), _parameters);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MissingKid_RequiresResolverOrFallbackAndValidSignature(bool useResolver)
    {
        var encoded = Sign(protectedKid: null);
        _parameters.TryAllIssuerSigningKeys = false;
        Assert.IsType<SecurityTokenSignatureKeyNotFoundException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
        if (useResolver)
            _parameters.IssuerSigningKeyResolver = (_, _, kid, parameters) =>
                string.IsNullOrEmpty(kid) ? new[] { parameters.IssuerSigningKey } : throw new InvalidOperationException();
        else
            _parameters.TryAllIssuerSigningKeys = true;
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(_parameters.IssuerSigningKey, result.SecurityToken.SigningKey);
        var bytes = Base64UrlEncoder.DecodeBytes(encoded);
        bytes[bytes.Length - 1] ^= 1;
        Assert.False((await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(bytes), _parameters)).IsValid);
    }

    [Fact]
    public async Task MissingKid_FallbackCanRecoverWithLastKnownGoodKeys()
    {
        var previous = new OpenIdConnectConfiguration { Issuer = Issuer };
        previous.SigningKeys.Add(_parameters.IssuerSigningKey);
        _parameters.IssuerSigningKey = null;
        _parameters.ConfigurationManager = new TestConfigurationManager(new OpenIdConnectConfiguration { Issuer = Issuer })
        {
            LastKnownGoodConfiguration = previous,
        };
        var result = await _handler.ValidateTokenAsync(Sign(protectedKid: null), _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(Assert.Single(previous.SigningKeys), result.SecurityToken.SigningKey);
    }

    [Fact]
    public async Task AdditionalHeaders_PreserveBothMapsAndOnlyAuthenticateProtectedBytes()
    {
        var encoded = Sign(type: 61, additionalHeaders: true);
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.True(token.HasAdditionalHeaders);
        var bytes = Base64UrlEncoder.DecodeBytes(encoded);
        var reader = new CborReader(bytes);
        reader.ReadTag();
        reader.ReadStartArray();
        Assert.Equal(reader.ReadByteString(), token.ProtectedHeaders.ToArray());
        Assert.Equal(reader.ReadEncodedValue().ToArray(), token.UnprotectedHeaders.ToArray());

        var routing = bytes.AsSpan().IndexOf("east"u8);
        bytes[routing] = (byte)'w';
        Assert.True((await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(bytes), _parameters)).IsValid);
        var content = bytes.AsSpan().IndexOf("application/cwt"u8);
        bytes[content] = (byte)'A';
        Assert.IsType<SecurityTokenInvalidSignatureException>(
            (await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(bytes), _parameters)).Exception);
    }

    [Fact]
    public async Task KidInBothHeaderMaps_IsRejectedEvenWhenIdentical()
    {
        var reader = new CborReader(Base64UrlEncoder.DecodeBytes(Sign()));
        var writer = new CborWriter();
        writer.WriteTag(reader.ReadTag());
        writer.WriteStartArray(reader.ReadStartArray());
        writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        reader.SkipValue();
        writer.WriteStartMap(1);
        writer.WriteInt32(4);
        writer.WriteByteString(new byte[] { 1, 2, 3 });
        writer.WriteEndMap();
        writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        writer.WriteEndArray();
        var result = await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(writer.Encode()), _parameters);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Fact]
    public async Task UnprotectedKid_SelectsTrustedKeyWithoutChangingSignatureInput()
    {
        _parameters.TryAllIssuerSigningKeys = false;
        var encoded = Sign(protectedKid: false);
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.False(token.HasProtectedKeyId);
        Assert.Equal("AQID", token.KeyId);
        _parameters.IssuerSigningKey.KeyId = "different";
        Assert.IsType<SecurityTokenSignatureKeyNotFoundException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
    }

    [Theory]
    [InlineData(61)]
    [InlineData("application/cwt")]
    public async Task TypePolicy_NormalizesTheProtectedTypeAndRetainsItsRepresentation(object type)
    {
        _parameters.ValidTypes = ["application/cwt"];
        var encoded = Sign(type: type);
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal("application/cwt", result.TokenType);
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.Equal(type is int ? (object)(ushort)61 : type, token.RawType);
        Assert.Equal("00010203-0405-0607-0809-0a0b0c0d0e0f", result.ClaimsIdentity.FindFirst("tid")!.Value);
        _parameters.ValidTypes = ["other"];
        Assert.IsType<SecurityTokenInvalidTypeException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
        _parameters.TypeValidator = (value, _, _) => value == "application/cwt" ? "custom" : throw new InvalidOperationException();
        Assert.Equal("custom", (await _handler.ValidateTokenAsync(encoded, _parameters)).TokenType);
    }

    [Fact]
    public async Task OptionalClaims_DoNotDisableSignatureVerification()
    {
        var encoded = Sign(optionalClaims: false);
        _parameters.ValidTypes = ["application/cwt"];
        _parameters.RequireExpirationTime = false;
        _parameters.RequireAudience = false;
        _parameters.RequireSignedTokens = false;
        Assert.IsType<SecurityTokenInvalidTypeException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
        _parameters.ValidTypes = null;
        Assert.True((await _handler.ValidateTokenAsync(encoded, _parameters)).IsValid);
        var bytes = Base64UrlEncoder.DecodeBytes(encoded);
        bytes[bytes.Length - 1] ^= 1;
        var failed = await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(bytes), _parameters);
        Assert.IsType<SecurityTokenInvalidSignatureException>(failed.Exception);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisabledDefaults_StillRunCallbacksInConfiguredOrder(bool last)
    {
        var events = new List<string>();
        _parameters.ValidateSignatureLast = last;
        _parameters.ValidateIssuer = _parameters.ValidateLifetime = _parameters.ValidateAudience = false;
        _parameters.IssuerSigningKeyValidator = (_, _, _) => { events.Add("key"); return true; };
        _parameters.LifetimeValidator = (_, _, _, _) => { events.Add("lifetime"); return true; };
        _parameters.AudienceValidator = (_, _, _) => { events.Add("audience"); return true; };
        _parameters.IssuerValidator = (value, _, _) => { events.Add("issuer"); return value; };
        _parameters.TokenReplayValidator = (_, _, _) => { events.Add("replay"); return true; };

        var encoded = Sign();
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(last ? "lifetime audience issuer key replay" : "key lifetime audience issuer replay", string.Join(" ", events));
        events.Clear();
        var bytes = Base64UrlEncoder.DecodeBytes(encoded);
        bytes[bytes.Length - 1] ^= 1;
        Assert.False((await _handler.ValidateTokenAsync(Base64UrlEncoder.Encode(bytes), _parameters)).IsValid);
        Assert.DoesNotContain("replay", events);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReaderAndTransform_UseTheReturnedToken(bool parsed)
    {
        var original = _handler.ReadCwtToken(Sign());
        var replacement = _handler.ReadCwtToken(Sign(type: 61));
        var reads = 0;
        _parameters.TokenReader = (_, _) => { reads++; return original; };
        _parameters.TransformBeforeSignatureValidation = (token, _) =>
            ReferenceEquals(token, original) ? replacement : throw new InvalidOperationException();
        _parameters.ValidTypes = ["application/cwt"];
        var result = parsed ? await _handler.ValidateTokenAsync(original, _parameters)
            : await _handler.ValidateTokenAsync(original.EncodedToken, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(replacement, result.SecurityToken);
        Assert.Equal(parsed ? 0 : 1, reads);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SignatureDelegate_ReceivesEncodedTokenAndActiveMetadata(bool withConfiguration)
    {
        var encoded = Sign();
        var metadata = new OpenIdConnectConfiguration { Issuer = Issuer };
        _parameters.ConfigurationManager = new TestConfigurationManager(metadata);
        var key = _parameters.IssuerSigningKey;
        _parameters.IssuerSigningKey = null;
        _parameters.ValidateIssuerSigningKey = true;
        var returned = _handler.ReadCwtToken(encoded);
        returned.SigningKey = key;
        _parameters.SignatureValidator = (value, _) => !withConfiguration && value == encoded ? returned : throw new InvalidOperationException();
        if (withConfiguration)
            _parameters.SignatureValidatorUsingConfiguration = (value, _, config) =>
                value == encoded && ReferenceEquals(metadata, config) ? returned : throw new InvalidOperationException();
        var result = await _handler.ValidateTokenAsync(encoded, _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(returned, result.SecurityToken);
        _parameters.SignatureValidatorUsingConfiguration = (_, _, _) => null!;
        Assert.IsType<SecurityTokenInvalidSignatureException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
    }

    [Fact]
    public async Task Refresh_RetriesSignatureAndValidatesWithTheNewMetadata()
    {
        var current = new OpenIdConnectConfiguration { Issuer = Issuer };
        var refreshed = new OpenIdConnectConfiguration { Issuer = Issuer };
        refreshed.SigningKeys.Add(_parameters.IssuerSigningKey);
        _parameters.ConfigurationManager = new TestConfigurationManager(current) { Refreshed = refreshed };
        var attempts = new List<BaseConfiguration>();
        var transforms = 0;
        _parameters.TransformBeforeSignatureValidation = (token, _) => { transforms++; return token; };
        _parameters.SignatureValidatorUsingConfiguration = (encoded, parameters, configuration) =>
        {
            attempts.Add(configuration);
            if (configuration == current)
                throw new SecurityTokenSignatureKeyNotFoundException();

            var token = _handler.ReadCwtToken(encoded);
            token.SigningKey = parameters.IssuerSigningKey;
            return token;
        };
        _parameters.IssuerValidatorUsingConfiguration = (issuer, _, _, config) =>
            config == refreshed ? issuer : throw new InvalidOperationException();
        _parameters.IssuerSigningKeyValidatorUsingConfiguration = (_, _, _, config) => config == refreshed;

        var result = await _handler.ValidateTokenAsync(Sign(), _parameters);
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(new BaseConfiguration[] { current, refreshed }, attempts);
        Assert.Equal(2, transforms);
    }

    [Fact]
    public async Task InvalidReaderAndOversizedTransform_FailBeforeSignatureValidation()
    {
        var encoded = Sign(optionalClaims: false);
        var larger = _handler.ReadCwtToken(Sign());
        _handler.MaximumTokenSizeInBytes = encoded.Length;
        _parameters.TokenReader = (_, _) => null!;
        Assert.IsType<SecurityTokenMalformedException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
        _parameters.TokenReader = null;
        _parameters.TransformBeforeSignatureValidation = (_, _) => larger;
        _parameters.SignatureValidator = (_, _) => throw new InvalidOperationException();
        Assert.IsType<SecurityTokenMalformedException>((await _handler.ValidateTokenAsync(encoded, _parameters)).Exception);
    }

    [Fact]
    public async Task LargeRsaSignature_IsParsedButMustMatchTheKeySize()
    {
        var reader = new CborReader(Base64UrlEncoder.DecodeBytes(Sign()));
        var writer = new CborWriter();
        writer.WriteTag(reader.ReadTag());
        writer.WriteStartArray(reader.ReadStartArray());
        for (int i = 0; i < 3; i++)
            writer.WriteEncodedValue(reader.ReadEncodedValue().Span);
        writer.WriteByteString(new byte[1152]);
        writer.WriteEndArray();

        var token = _handler.ReadCwtToken(Base64UrlEncoder.Encode(writer.Encode()));
        var result = await _handler.ValidateTokenAsync(token, _parameters);
        Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
        Assert.IsType<SecurityTokenInvalidAlgorithmException>(result.Exception.InnerException);
    }

    [Fact]
    public async Task CustomKeyAndProvider_VerifyJwtAndCwtWithTheSamePolicy()
    {
        var key = new OpaqueKey { KeyId = "AQID" };
        var signingKey = new RsaSecurityKey(_rsa) { KeyId = key.KeyId };
        var jwt = new JsonWebTokenHandler();
        var encoded = jwt.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            SigningCredentials = new SigningCredentials(signingKey, SecurityAlgorithms.RsaSsaPssSha256),
        });
        _parameters.IssuerSigningKey = key;
        _parameters.CryptoProviderFactory = new OpaqueFactory(new RsaSecurityKey(_rsa.ExportParameters(false)));
        var jwtResult = await jwt.ValidateTokenAsync(encoded, _parameters);
        var cwtResult = await _handler.ValidateTokenAsync(Sign(), _parameters);
        Assert.True(jwtResult.IsValid, jwtResult.Exception?.ToString());
        Assert.True(cwtResult.IsValid, cwtResult.Exception?.ToString());
        Assert.Same(key, cwtResult.SecurityToken.SigningKey);
        _parameters.ValidAlgorithms = [SecurityAlgorithms.RsaSha256];
        Assert.False((await _handler.ValidateTokenAsync(Sign(), _parameters)).IsValid);
    }

    private sealed class OpaqueKey : SecurityKey
    {
        public override int KeySize => 2048;
    }

    private sealed class OpaqueFactory(SecurityKey publicKey) : CryptoProviderFactory
    {
        public override bool IsSupportedAlgorithm(string algorithm, SecurityKey key)
            => key is OpaqueKey && algorithm == SecurityAlgorithms.RsaSsaPssSha256;

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm)
            => CryptoProviderFactory.Default.CreateForVerifying(publicKey, algorithm);

        public override void ReleaseSignatureProvider(SignatureProvider provider)
            => CryptoProviderFactory.Default.ReleaseSignatureProvider(provider);
    }
}

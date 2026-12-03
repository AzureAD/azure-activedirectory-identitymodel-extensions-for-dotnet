// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Formats.Cbor;
using System.Linq;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

public class CwtTokenHandlerTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BooleanExtensionClaims_PreserveTypeThroughSignatureValidation(bool value)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("flag");
            writer.WriteBoolean(value);
        }, extensionCount: 1);
        var handler = new CwtTokenHandler();
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.True(parsed.TryGetPayloadValue<bool>("flag", out var actual));
        Assert.Equal(value, actual);
        Assert.False(parsed.TryGetPayloadValue<string>("flag", out _));
        var claim = result.ClaimsIdentity.FindFirst("flag")!;
        Assert.Equal(value ? "true" : "false", claim.Value);
        Assert.Equal(ClaimValueTypes.Boolean, claim.ValueType);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BinaryAio_PreservesTextAndDoesNotExposeMutableClaimStorage(bool base64Url)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var bytes = new byte[] { 251, 255, 0, 1 };
        var expected = base64Url ? Base64UrlEncoder.Encode(bytes) : Convert.ToBase64String(bytes);
        var handler = new CwtTokenHandler();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("aio");
            if (base64Url) writer.WriteTag((CborTag)21);
            writer.WriteByteString(bytes);
        }, extensionCount: 1);
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        Assert.True(parsed.TryGetPayloadValue<byte[]>("aio", out var exported));
        Assert.Equal(bytes, exported);
        exported![0] ^= 1;
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.True(parsed.TryGetPayloadValue<byte[]>("aio", out var unchanged));
        Assert.Equal(bytes, unchanged);
        Assert.True(parsed.TryGetPayloadValue<string>("aio", out var text));
        Assert.Equal(expected, text);
        Assert.Equal(expected, result.ClaimsIdentity.FindFirst("aio")!.Value);
        Assert.True(parsed.TryGetPayloadValue<object>("aio", out var projected));
        Assert.Equal(expected, Assert.IsType<string>(projected));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BinaryExtensionClaims_RejectUnrelatedBytesAndUnsupportedAioTags(bool aioTag)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString(aioTag ? "aio" : "other");
            if (aioTag) writer.WriteTag((CborTag)22);
            writer.WriteByteString(new byte[] { 1, 2, 3 });
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.Null(result.ClaimsIdentity);
    }

    [Fact]
    public async Task ExtensionClaims_PreserveTypedValuesThroughSignatureValidation()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("aio"); writer.WriteTextString("opaque-reference");
            writer.WriteTextString("xms_tcdt"); writer.WriteInt64(1234567890);
            writer.WriteTextString("groups"); writer.WriteStartArray(12);
            for (var index = 0; index < 12; index++) writer.WriteTextString(index.ToString());
            writer.WriteEndArray();
        }, extensionCount: 3);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.Contains("aio", token.ClaimNames);
        Assert.True(token.TryGetPayloadValue<long>("xms_tcdt", out var timestamp));
        Assert.Equal(1234567890, timestamp);
        Assert.Equal("opaque-reference", result.ClaimsIdentity.FindFirst("aio")!.Value);
        Assert.Equal(12, result.ClaimsIdentity.FindAll("groups").Count());
    }

    [Theory]
    [InlineData("nested")]
    [InlineData("null")]
    [InlineData("array")]
    [InlineData("map")]
    public async Task ExtensionClaims_RejectUnsupportedShapesAndBounds(string scenario)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            if (scenario == "map")
            {
                for (var index = 0; index < 58; index++)
                {
                    writer.WriteTextString("extension" + index);
                    writer.WriteTextString("value");
                }
                return;
            }
            writer.WriteTextString("extension");
            if (scenario == "nested") { writer.WriteStartMap(0); writer.WriteEndMap(); }
            else if (scenario == "null") writer.WriteNull();
            else
            {
                writer.WriteStartArray(65);
                for (var index = 0; index < 65; index++) writer.WriteTextString("value");
                writer.WriteEndArray();
            }
        }, extensionCount: scenario == "map" ? 58 : 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task NullValidationInputs_ReturnFailureRatherThanThrow(bool parsedInput, bool missingParameters)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var handler = new CwtTokenHandler();
        var encoded = issuer.CreateToken();
        var parameters = missingParameters ? null! : issuer.Parameters;

        // Act
        var result = parsedInput
            ? await handler.ValidateTokenAsync(missingParameters ? handler.ReadCwtToken(encoded) : null!, parameters)
            : await handler.ValidateTokenAsync(missingParameters ? encoded : null!, parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<ArgumentNullException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateTokenAsync_PreservesClaimsAndOriginalToken(bool outerTag)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var handler = new CwtTokenHandler();
        var encoded = issuer.CreateToken(outerTag: outerTag);

        // Act
        var result = await handler.ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.Equal(encoded, token.EncodedToken);
        Assert.Same(issuer.Parameters.IssuerSigningKey, token.SigningKey);
        Assert.Equal("alice", result.ClaimsIdentity.Name);
        Assert.Equal("user", result.ClaimsIdentity.FindFirst("idtyp")!.Value);
        Assert.Null(result.ClaimsIdentity.FindFirst("IDTYP"));
        Assert.Equal(ClaimValueTypes.Integer64, result.ClaimsIdentity.FindFirst("exp")!.ValueType);
        Assert.Equal(new[] { "Reader", "Writer" }, result.ClaimsIdentity.FindAll("roles").Select(c => c.Value));
        Assert.True(new ClaimsPrincipal(result.ClaimsIdentity).IsInRole("Reader"));
    }

    [Fact]
    public async Task ReadToken_DoesNotAuthenticateOrExposeMutableSignedClaims()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var handler = new CwtTokenHandler();

        // Act
        var token = Assert.IsType<CwtSecurityToken>(handler.ReadToken(issuer.CreateToken()));
        Assert.Null(token.SigningKey);
        Assert.True(token.TryGetPayloadValue<string[]>("roles", out var roles));
        roles![0] = "Administrator";
        var result = await handler.ValidateTokenAsync(token, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.False(new ClaimsPrincipal(result.ClaimsIdentity).IsInRole("Administrator"));
        Assert.Equal("Reader", result.ClaimsIdentity.FindFirst("roles")!.Value);
    }

    [Theory]
    [InlineData("signature", typeof(SecurityTokenInvalidSignatureException))]
    [InlineData("kid", typeof(SecurityTokenSignatureKeyNotFoundException))]
    [InlineData("issuer", typeof(SecurityTokenInvalidIssuerException))]
    [InlineData("audience", typeof(SecurityTokenInvalidAudienceException))]
    [InlineData("expired", typeof(SecurityTokenExpiredException))]
    [InlineData("algorithm", typeof(SecurityTokenInvalidAlgorithmException))]
    [InlineData("issuer-hook", typeof(SecurityTokenValidationException))]
    [InlineData("disabled-lifetime", typeof(SecurityTokenValidationException))]
    public async Task InvalidTrustOrPolicy_ReturnsFailureWithoutIdentity(string mutation, Type exceptionType)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(expired: mutation == "expired", kid: mutation == "kid" ? new byte[] { 9 } : null);
        switch (mutation)
        {
            case "signature":
                var bytes = Base64UrlEncoder.DecodeBytes(encoded);
                bytes[^1] ^= 1;
                encoded = Base64UrlEncoder.Encode(bytes);
                break;
            case "issuer": issuer.Parameters.ValidIssuer = "https://untrusted.example.test"; break;
            case "audience": issuer.Parameters.ValidAudience = "api://other"; break;
            case "algorithm": issuer.Parameters.ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 }; break;
            case "issuer-hook": issuer.Parameters.IssuerValidator = (_, _, _) => "https://issuer.example.test"; break;
            case "disabled-lifetime": issuer.Parameters.ValidateLifetime = false; break;
        }

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType(exceptionType, result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData("truncated")]
    [InlineData("trailing")]
    [InlineData("padded")]
    [InlineData("oversized")]
    public async Task MalformedTransport_IsRejectedByReadAndValidate(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken();
        encoded = mutation switch
        {
            "truncated" => Base64UrlEncoder.Encode(Base64UrlEncoder.DecodeBytes(encoded)[..^1]),
            "trailing" => Base64UrlEncoder.Encode(Base64UrlEncoder.DecodeBytes(encoded).Concat(new byte[] { 0 }).ToArray()),
            "padded" => encoded + "=",
            "oversized" => new string('A', CwtSecurityToken.MaximumEncodedLength + 1),
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };
        var handler = new CwtTokenHandler();

        // Act / Assert
        Assert.Throws<SecurityTokenMalformedException>(() => handler.ReadCwtToken(encoded));
        var result = await handler.ValidateTokenAsync(encoded, issuer.Parameters);
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Fact]
    public async Task ParsedToken_StillObservesTheValidatingHandlersSizeLimit()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var token = new CwtTokenHandler().ReadCwtToken(issuer.CreateToken());
        var validator = new CwtTokenHandler { MaximumTokenSizeInBytes = 1 };

        // Act
        var result = await validator.ValidateTokenAsync(token, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Theory]
    [InlineData(2048, false)]
    [InlineData(2048, true)]
    [InlineData(3072, false)]
    [InlineData(3072, true)]
    public async Task Ps256Cwt_SignedByNativeCose_ValidatesWithTheMatchingRsaKey(int bits, bool outerTag)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var signingKey = RSA.Create(bits);
        using var publicKey = RSA.Create(signingKey.ExportParameters(false));
        issuer.Parameters.IssuerSigningKey = new RsaSecurityKey(publicKey) { KeyId = "AQIDBA" };
        issuer.Parameters.ValidAlgorithms = new[] { SecurityAlgorithms.RsaSsaPssSha256 };
        var encoded = issuer.CreateToken(outerTag: outerTag, rsa: signingKey);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        var token = Assert.IsType<CwtSecurityToken>(result.SecurityToken);
        Assert.Equal(SecurityAlgorithms.RsaSsaPssSha256, token.Algorithm);
        Assert.Same(issuer.Parameters.IssuerSigningKey, token.SigningKey);
        Assert.Equal("alice", result.ClaimsIdentity.Name);
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("wrong-key")]
    [InlineData("key-type")]
    [InlineData("algorithm")]
    [InlineData("weak-key")]
    [InlineData("duplicate-kid")]
    public async Task Ps256Cwt_WithMismatchedKeyOrPolicy_NeverReturnsAnIdentity(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var signingKey = RSA.Create(2048);
        using var otherKey = RSA.Create(mutation == "weak-key" ? 1024 : 2048);
        using var publicKey = RSA.Create(signingKey.ExportParameters(false));
        var ecKey = issuer.Parameters.IssuerSigningKey;
        issuer.Parameters.IssuerSigningKey = mutation == "key-type" ? ecKey
            : new RsaSecurityKey(mutation is "wrong-key" or "weak-key" ? otherKey : publicKey) { KeyId = "AQIDBA" };
        issuer.Parameters.ValidAlgorithms = new[]
        {
            mutation == "algorithm" ? SecurityAlgorithms.RsaSha256 : SecurityAlgorithms.RsaSsaPssSha256,
        };
        if (mutation == "duplicate-kid")
            issuer.Parameters.IssuerSigningKeys = new[] { new RsaSecurityKey(otherKey) { KeyId = "AQIDBA" } };
        var encoded = issuer.CreateToken(rsa: signingKey);
        if (mutation == "signature")
        {
            var bytes = Base64UrlEncoder.DecodeBytes(encoded);
            bytes[^1] ^= 1;
            encoded = Base64UrlEncoder.Encode(bytes);
        }

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsAssignableFrom<SecurityTokenException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    private sealed class MockIssuer : IDisposable
    {
        private readonly ECDsa _privateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa _publicKey;
        public TokenValidationParameters Parameters { get; }

        public MockIssuer()
        {
            _publicKey = ECDsa.Create(_privateKey.ExportParameters(false));
            Parameters = new TokenValidationParameters
            {
                ValidIssuer = "https://issuer.example.test",
                ValidAudience = "api://resource",
                IssuerSigningKey = new ECDsaSecurityKey(_publicKey) { KeyId = "AQIDBA" },
                ValidateIssuerSigningKey = true,
                ValidAlgorithms = new[] { SecurityAlgorithms.EcdsaSha256 },
                ClockSkew = TimeSpan.Zero,
                NameClaimType = "sub",
                RoleClaimType = "roles",
            };
        }

        public string CreateToken(bool outerTag = false, bool expired = false, byte[]? kid = null, RSA? rsa = null,
            Action<CborWriter>? writeExtension = null, int extensionCount = 0)
        {
            var writer = new CborWriter();
            writer.WriteStartMap(7 + extensionCount);
            writer.WriteInt32(1); writer.WriteTextString("https://issuer.example.test");
            writer.WriteInt32(2); writer.WriteTextString("alice");
            writer.WriteInt32(3); writer.WriteTextString("api://resource");
            writer.WriteInt32(4); writer.WriteInt64(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + (expired ? -3600 : 3600));
            writer.WriteInt32(7); writer.WriteByteString(new byte[] { 5, 6 });
            writer.WriteTextString("idtyp"); writer.WriteTextString("user");
            writer.WriteTextString("roles"); writer.WriteStartArray(2);
            writer.WriteTextString("Reader"); writer.WriteTextString("Writer"); writer.WriteEndArray();
            writeExtension?.Invoke(writer);
            writer.WriteEndMap();
            var headers = new CoseHeaderMap { { CoseHeaderLabel.KeyIdentifier, kid ?? new byte[] { 1, 2, 3, 4 } } };
            var signer = rsa is null ? new CoseSigner(_privateKey, HashAlgorithmName.SHA256, headers)
                : new CoseSigner(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA256, headers);
            var bytes = CoseSign1Message.SignEmbedded(writer.Encode(), signer);
            if (outerTag)
            {
                var tagged = new CborWriter();
                tagged.WriteTag((CborTag)61);
                tagged.WriteEncodedValue(bytes);
                bytes = tagged.Encode();
            }
            return Base64UrlEncoder.Encode(bytes);
        }

        public void Dispose()
        {
            _privateKey.Dispose();
            _publicKey.Dispose();
        }
    }
}

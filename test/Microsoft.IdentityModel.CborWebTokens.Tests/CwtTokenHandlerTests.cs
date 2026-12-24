// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.Cose;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;
using Xunit;
using Microsoft.IdentityModel.CborWebTokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Tests;

public class CwtTokenHandlerTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task ProfileClaims_PreserveNamesAndValuesThroughSignatureValidation(bool binaryAudience, bool textTokenId)
    {
        // Arrange
        using var issuer = new MockIssuer();
        const string uuid = "00112233-4455-6677-8899-aabbccddeeff";
        var uuidBytes = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        var aio = new byte[] { 251, 255, 0, 1 };
        var kid = Enumerable.Range(0, 20).Select(i => (byte)i).ToArray();
        issuer.Parameters.IssuerSigningKey.KeyId = Base64UrlEncoder.Encode(kid);
        if (binaryAudience)
            issuer.Parameters.ValidAudience = uuid;
        var encoded = issuer.CreateProfileToken(binaryAudience: binaryAudience, textTokenId: textTokenId, writeExtension: writer =>
        {
            writer.WriteInt32(-65537); writer.WriteTextString("2.0");
            writer.WriteInt32(-65538); writer.WriteByteString(uuidBytes);
            writer.WriteInt32(-65539); writer.WriteUInt64(1);
            writer.WriteInt32(-65540); writer.WriteByteString(uuidBytes);
            writer.WriteInt32(-65541); writer.WriteByteString(uuidBytes);
            writer.WriteInt32(-65542); writer.WriteByteString(aio);
            writer.WriteInt32(-65543); writer.WriteTextString("Alice Example");
            writer.WriteInt32(-65544); writer.WriteTextString("alice@example.test");
            writer.WriteInt32(-65545); writer.WriteTextString("alice@example.test");
            writer.WriteInt32(-65546); writer.WriteTextString("1");
            writer.WriteInt32(-65547); writer.WriteUInt64(1700000000);
            writer.WriteInt32(-65548); writer.WriteUInt64(1700000001);
            writer.WriteInt32(-65549); writer.WriteStartArray(1); writer.WriteTextString("cp1"); writer.WriteEndArray();
            writer.WriteInt32(-65550); writer.WriteStartMap(4);
            writer.WriteTextString("custom"); writer.WriteTextString("extension");
            writer.WriteTextString("flag"); writer.WriteBoolean(true);
            writer.WriteTextString("counter"); writer.WriteInt64(42);
            writer.WriteTextString("labels"); writer.WriteStartArray(1); writer.WriteTextString("one"); writer.WriteEndArray();
            writer.WriteEndMap();
            writer.WriteInt32(-65555); writer.WriteStartArray(1); writer.WriteTextString("state"); writer.WriteEndArray();
            writer.WriteInt32(-68000); writer.WriteTextString("opaque-rh");
            writer.WriteInt32(-68002); writer.WriteStartArray(2);
            writer.WriteByteString(uuidBytes); writer.WriteTextString("text-group"); writer.WriteEndArray();
            writer.WriteInt32(-68003); writer.WriteStartArray(1); writer.WriteByteString(uuidBytes); writer.WriteEndArray();
            writer.WriteInt32(-68004); writer.WriteBoolean(true);
            writer.WriteInt32(-68006); writer.WriteStartArray(1); writer.WriteTextString("pwd"); writer.WriteEndArray();
            writer.WriteInt32(-68007); writer.WriteStartArray(1); writer.WriteTextString("c1"); writer.WriteEndArray();
            writer.WriteInt32(-68008); writer.WriteByteString(new byte[] { 192, 0, 2, 1 });
            writer.WriteInt32(-68009); writer.WriteUInt64(1700000002);
            writer.WriteInt32(-68010); writer.WriteUInt64(1);
        }, extensionCount: 24);
        var handler = new CwtTokenHandler();
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(encoded, parsed.EncodedToken);
        Assert.Equal(Base64UrlEncoder.Encode(kid), parsed.KeyId);
        Assert.Equal(issuer.Parameters.ValidAudience, Assert.Single(parsed.Audiences));
        Assert.Equal(textTokenId ? "non-base64-token-id" : "BQY", parsed.Id);
        Assert.Equal("alice", result.ClaimsIdentity.Name);
        Assert.Equal("read write", result.ClaimsIdentity.FindFirst("scp")!.Value);
        Assert.Equal("user", result.ClaimsIdentity.FindFirst("idtyp")!.Value);
        Assert.Equal(new[] { "Reader", "Writer" }, result.ClaimsIdentity.FindAll("roles").Select(c => c.Value));
        Assert.True(new ClaimsPrincipal(result.ClaimsIdentity).IsInRole("Reader"));
        Assert.Equal("2.0", result.ClaimsIdentity.FindFirst("ver")!.Value);
        foreach (var name in new[] { "azp", "oid", "tid", "wids" })
            Assert.Equal(uuid, result.ClaimsIdentity.FindFirst(name)!.Value);
        Assert.Equal(new[] { uuid, "text-group" }, result.ClaimsIdentity.FindAll("groups").Select(c => c.Value));
        Assert.Equal(Convert.ToBase64String(aio), result.ClaimsIdentity.FindFirst("aio")!.Value);
        Assert.Equal("Alice Example", result.ClaimsIdentity.FindFirst("name")!.Value);
        Assert.Equal("alice@example.test", result.ClaimsIdentity.FindFirst("preferred_username")!.Value);
        Assert.Equal("alice@example.test", result.ClaimsIdentity.FindFirst("email")!.Value);
        Assert.Equal("1", result.ClaimsIdentity.FindFirst("acr")!.Value);
        Assert.Equal("cp1", result.ClaimsIdentity.FindFirst("xms_cc")!.Value);
        Assert.Equal("state", result.ClaimsIdentity.FindFirst("signin_state")!.Value);
        Assert.Equal("opaque-rh", result.ClaimsIdentity.FindFirst("rh")!.Value);
        Assert.Equal("pwd", result.ClaimsIdentity.FindFirst("amr")!.Value);
        Assert.Equal("c1", result.ClaimsIdentity.FindFirst("acrs")!.Value);
        Assert.Equal("192.0.2.1", result.ClaimsIdentity.FindFirst("ipaddr")!.Value);
        Assert.Equal("extension", result.ClaimsIdentity.FindFirst("custom")!.Value);
        Assert.Equal("one", result.ClaimsIdentity.FindFirst("labels")!.Value);
        foreach (var name in new[] { "flag", "hasgroups" })
        {
            var claim = result.ClaimsIdentity.FindFirst(name)!;
            Assert.Equal("true", claim.Value);
            Assert.Equal(ClaimValueTypes.Boolean, claim.ValueType);
        }
        foreach (var (name, expected) in new[]
        {
            ("azpacr", 1L), ("auth_time", 1700000000L), ("xms_mfa_auth_time", 1700000001L),
            ("xms_tcdt", 1700000002L), ("xms_idrel", 1L), ("counter", 42L),
        })
        {
            Assert.True(parsed.TryGetPayloadValue<long>(name, out var value));
            Assert.Equal(expected, value);
            Assert.Equal(ClaimValueTypes.Integer64, result.ClaimsIdentity.FindFirst(name)!.ValueType);
        }
        Assert.DoesNotContain("ext_map", parsed.ClaimNames);
        Assert.True(parsed.TryGetPayloadValue<byte[]>("aio", out var exportedAio));
        exportedAio![0] ^= 1;
        Assert.True(parsed.TryGetPayloadValue<byte[]>("aio", out var unchangedAio));
        Assert.Equal(aio, unchangedAio);
        Assert.True(parsed.TryGetPayloadValue<string[]>("groups", out var exportedGroups));
        exportedGroups![0] = "Administrator";
        Assert.True(parsed.TryGetPayloadValue<string[]>("groups", out var unchangedGroups));
        Assert.Equal(uuid, unchangedGroups![0]);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileValueFallbacks_PreserveTextAndUnsignedIntegers(bool unsignedInteger)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-65538); writer.WriteTextString("text-client");
            writer.WriteInt32(-65540); writer.WriteTextString("text-object");
            writer.WriteInt32(-65541); writer.WriteTextString("text-tenant");
            writer.WriteInt32(-65542); writer.WriteTextString("opaque-aio");
            writer.WriteInt32(-68008);
            if (unsignedInteger) writer.WriteByteString(Convert.FromHexString("20010DB8000000000000000000000001"));
            else writer.WriteTextString("unparsed-address");
            writer.WriteInt32(-65539);
            if (unsignedInteger) writer.WriteUInt64(ulong.MaxValue);
            else writer.WriteTextString("non-numeric");
        }, extensionCount: 6);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal("text-client", result.ClaimsIdentity.FindFirst("azp")!.Value);
        Assert.Equal("text-object", result.ClaimsIdentity.FindFirst("oid")!.Value);
        Assert.Equal("text-tenant", result.ClaimsIdentity.FindFirst("tid")!.Value);
        Assert.Equal("opaque-aio", result.ClaimsIdentity.FindFirst("aio")!.Value);
        Assert.Equal(unsignedInteger ? "2001:db8::1" : "unparsed-address", result.ClaimsIdentity.FindFirst("ipaddr")!.Value);
        var claim = result.ClaimsIdentity.FindFirst("azpacr")!;
        Assert.Equal(unsignedInteger ? "18446744073709551615" : "non-numeric", claim.Value);
        Assert.Equal(unsignedInteger ? ClaimValueTypes.UInteger64 : ClaimValueTypes.String, claim.ValueType);
    }

    [Theory]
    [InlineData(4, true)]
    [InlineData(16, false)]
    [InlineData(42, false)]
    [InlineData(2, false)]
    public async Task CriticalHeaders_MustBeUnderstoodAndPresentInProtectedMap(int criticalLabel, bool valid)
    {
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeHeaders: writer =>
        {
            writer.WriteStartMap(4);
            writer.WriteInt32(2);
            writer.WriteStartArray(1);
            writer.WriteInt32(criticalLabel);
            writer.WriteEndArray();
            writer.WriteInt32(1); writer.WriteInt32(-7);
            writer.WriteInt32(4); writer.WriteByteString(MockIssuer.KeyIdBytes);
            writer.WriteInt32(42); writer.WriteTextString("extension");
            writer.WriteEndMap();
        });

        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);
        Assert.Equal(valid, result.IsValid);
        if (!valid)
            Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Theory]
    [InlineData("missing-alg")]
    [InlineData("empty-typ")]
    [InlineData("out-of-range-typ")]
    [InlineData("duplicate-typ")]
    [InlineData("duplicate-kid")]
    [InlineData("critical-header")]
    public async Task ProfileProtectedHeaders_RejectMalformedOrUnsupportedValues(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeHeaders: writer =>
        {
            if (mutation == "duplicate-typ")
            {
                writer.WriteStartMap(3);
                writer.WriteInt32(1); writer.WriteInt32(-7);
                writer.WriteInt32(16); writer.WriteInt32(61);
                writer.WriteInt32(16); writer.WriteInt32(61);
                writer.WriteEndMap();
                return;
            }
            writer.WriteStartMap(mutation == "missing-alg" ? 2 : 3);
            if (mutation != "missing-alg")
            {
                writer.WriteInt32(1); writer.WriteInt32(-7);
            }
            writer.WriteInt32(4);
            writer.WriteByteString(MockIssuer.KeyIdBytes);
            writer.WriteInt32(mutation switch { "duplicate-kid" => 4, "critical-header" => 2, _ => 16 });
            if (mutation == "empty-typ") writer.WriteTextString(string.Empty);
            else if (mutation == "duplicate-kid") writer.WriteByteString(new byte[] { 5 });
            else writer.WriteInt32(mutation == "out-of-range-typ" ? 65536 : 61);
            writer.WriteEndMap();
        });

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData("duplicate-role")]
    [InlineData("duplicate-scope")]
    [InlineData("oversized-label")]
    [InlineData("bad-uuid")]
    [InlineData("bad-ip")]
    [InlineData("bad-group")]
    [InlineData("uti-text-name")]
    [InlineData("nested-tag")]
    [InlineData("nested-non-text-key")]
    [InlineData("duplicate-extension")]
    [InlineData("duplicate-extension-reversed")]
    [InlineData("duplicate-extension-map")]
    public async Task ProfileClaims_RejectAmbiguityUnsupportedValuesAndBounds(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            switch (mutation)
            {
                case "duplicate-role":
                    writer.WriteTextString("roles"); writer.WriteStartArray(0); writer.WriteEndArray(); break;
                case "duplicate-scope":
                    writer.WriteTextString("scope"); writer.WriteTextString("admin"); break;
                case "oversized-label":
                    writer.WriteUInt64(ulong.MaxValue); writer.WriteTextString("unknown"); break;
                case "bad-uuid":
                    writer.WriteInt32(-65541); writer.WriteByteString(new byte[15]); break;
                case "bad-ip":
                    writer.WriteInt32(-68008); writer.WriteByteString(new byte[5]); break;
                case "bad-group":
                    writer.WriteInt32(-68002); writer.WriteStartArray(1);
                    writer.WriteByteString(new byte[17]); writer.WriteEndArray(); break;
                case "uti-text-name":
                    writer.WriteTextString("uti"); writer.WriteTextString("forged"); break;
                case "nested-tag":
                    writer.WriteTextString("extension"); writer.WriteStartArray(1);
                    writer.WriteTag(CborTag.DateTimeString); writer.WriteTextString("2020-01-01T00:00:00Z");
                    writer.WriteEndArray(); break;
                case "nested-non-text-key":
                    writer.WriteTextString("extension"); writer.WriteStartMap(1);
                    writer.WriteInt32(1); writer.WriteTextString("value"); writer.WriteEndMap(); break;
                case "duplicate-extension":
                    writer.WriteTextString("custom"); writer.WriteTextString("first");
                    writer.WriteInt32(-65550); writer.WriteStartMap(1);
                    writer.WriteTextString("custom"); writer.WriteTextString("second"); writer.WriteEndMap(); break;
                case "duplicate-extension-reversed":
                    writer.WriteInt32(-65550); writer.WriteStartMap(1);
                    writer.WriteTextString("custom"); writer.WriteTextString("first"); writer.WriteEndMap();
                    writer.WriteTextString("custom"); writer.WriteTextString("second"); break;
                case "duplicate-extension-map":
                    writer.WriteTextString("ext_map"); writer.WriteStartMap(0); writer.WriteEndMap();
                    writer.WriteInt32(-65550); writer.WriteStartMap(0); writer.WriteEndMap(); break;
            }
        }, extensionCount: mutation is "duplicate-extension" or "duplicate-extension-reversed" or "duplicate-extension-map" ? 2 : 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData("large-array")]
    [InlineData("large-groups")]
    [InlineData("many-extensions")]
    [InlineData("long-name")]
    public async Task ProfileClaims_HaveNoFixedCountOrLengthLimits(string shape)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            switch (shape)
            {
                case "large-array":
                    writer.WriteInt32(-65555); writer.WriteStartArray(300);
                    for (var i = 0; i < 300; i++) writer.WriteTextString("value");
                    writer.WriteEndArray(); break;
                case "large-groups":
                    writer.WriteInt32(-68002); writer.WriteStartArray(1000);
                    for (var i = 0; i < 1000; i++) writer.WriteByteString(new byte[16]);
                    writer.WriteEndArray(); break;
                case "many-extensions":
                    writer.WriteInt32(-65550); writer.WriteStartMap(300);
                    for (var i = 0; i < 300; i++)
                    {
                        writer.WriteTextString("extension" + i); writer.WriteTextString("value");
                    }
                    writer.WriteEndMap(); break;
                case "long-name":
                    writer.WriteTextString(new string('n', 1000)); writer.WriteTextString("value"); break;
            }
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        var expectedCount = shape switch { "large-array" => 300, "large-groups" => 1000, _ => 1 };
        var claimType = shape switch
        {
            "large-array" => "signin_state", "large-groups" => "groups", "many-extensions" => "extension299", _ => new string('n', 1000),
        };
        Assert.Equal(expectedCount, result.ClaimsIdentity.FindAll(claimType).Count());
    }

    [Fact]
    public void ProtectedKeyId_HasNoFixedLengthLimit()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var kid = new byte[129];
        var encoded = issuer.CreateProfileToken(writeHeaders: writer =>
        {
            writer.WriteStartMap(2);
            writer.WriteInt32(1); writer.WriteInt32(-7);
            writer.WriteInt32(4); writer.WriteByteString(kid);
            writer.WriteEndMap();
        });

        // Act
        var token = new CwtTokenHandler().ReadCwtToken(encoded);

        // Assert
        Assert.Equal(Base64UrlEncoder.Encode(kid), token.KeyId);
    }

    [Theory]
    [InlineData(32, true)]
    [InlineData(33, false)]
    public async Task MaximumDepth_LimitsNestedClaimValues(int depth, bool expectedValid)
    {
        // Arrange: the claims map is depth 1, so depth - 1 nested arrays give the total depth.
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteTextString("nested");
            for (var i = 1; i < depth; i++) writer.WriteStartArray(i == depth - 1 ? 0 : 1);
            for (var i = 1; i < depth; i++) writer.WriteEndArray();
        }, extensionCount: 1);
        var handler = new CwtTokenHandler();

        // Act
        var result = await handler.ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.Equal(CwtSecurityToken.DefaultMaximumDepth, handler.MaximumDepth);
        Assert.Equal(expectedValid, result.IsValid);
        if (!expectedValid)
            Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        var shallow = new CwtTokenHandler { MaximumDepth = 2 };
        Assert.Throws<SecurityTokenMalformedException>(() => shallow.ReadCwtToken(encoded));
        var parsed = new CwtTokenHandler { MaximumDepth = depth }.ReadCwtToken(encoded);
        var parsedResult = await shallow.ValidateTokenAsync(parsed, issuer.Parameters);
        Assert.False(parsedResult.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(parsedResult.Exception);
        Assert.Throws<ArgumentOutOfRangeException>(() => new CwtTokenHandler { MaximumDepth = 0 });
    }

    [Theory]
    [InlineData("9A7FFFFFFF")] // An array that declares 2^31 - 1 entries.
    [InlineData("A3010203")]  // A map that declares 3 entries but contains fewer than 6 values.
    [InlineData("81BA7FFFFFFF")] // A nested map that declares 2^31 - 1 entries.
    [InlineData("9F01FF")]  // An indefinite-length array.
    public void BoundedStructure_RejectsDeclaredLengthsLargerThanTheInput(string hex)
    {
        // Act / Assert
        var exception = Record.Exception(() => CoseSign1Reader.RequireBoundedStructure(Convert.FromHexString(hex), 32));
        Assert.True(exception is FormatException or CborContentException, exception?.ToString());
    }

    [Fact]
    public async Task TokenSize_UsesTheJwtDefaultAndTheConfiguredLimit()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-68002); writer.WriteStartArray(1000);
            for (var i = 0; i < 1000; i++) writer.WriteByteString(new byte[16]);
            writer.WriteEndArray();
        }, extensionCount: 1);
        var handler = new CwtTokenHandler();

        // Act
        var result = await handler.ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(encoded.Length > 16_384);
        Assert.Equal(TokenValidationParameters.DefaultMaximumTokenSizeInBytes, handler.MaximumTokenSizeInBytes);
        Assert.True(result.IsValid, result.Exception?.ToString());
        var limited = new CwtTokenHandler { MaximumTokenSizeInBytes = encoded.Length - 1 };
        Assert.Throws<SecurityTokenMalformedException>(() => limited.ReadCwtToken(encoded));
    }

    [Fact]
    public async Task ProfileClaims_ProjectTokenIdentifierWellKnownIdFlagAndUuidAudienceArray()
    {
        // Arrange
        using var issuer = new MockIssuer();
        issuer.Parameters.ValidAudience = "00112233-4455-6677-8899-aabbccddeeff";
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-68011); writer.WriteBoolean(true);
        }, extensionCount: 1, binaryAudience: true, audienceArray: true);
        var handler = new CwtTokenHandler();
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(new[] { "00112233-4455-6677-8899-aabbccddeeff", "api://other" }, parsed.Audiences);
        Assert.Equal("BQY", parsed.Id);
        Assert.Equal("BQY", result.ClaimsIdentity.FindFirst("uti")!.Value);
        Assert.Null(result.ClaimsIdentity.FindFirst("jti"));
        var hasWids = result.ClaimsIdentity.FindFirst("haswids")!;
        Assert.Equal("true", hasWids.Value);
        Assert.Equal(ClaimValueTypes.Boolean, hasWids.ValueType);
    }

    [Fact]
    public async Task ProfileExtensionMap_ProjectsNestedValuesAsJsonClaims()
    {
        // Arrange: the distributed-claims shape that Entra emits for group overage.
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-65550); writer.WriteStartMap(5);
            writer.WriteTextString("_claim_names"); writer.WriteStartMap(1);
            writer.WriteTextString("groups"); writer.WriteTextString("src1"); writer.WriteEndMap();
            writer.WriteTextString("_claim_sources"); writer.WriteStartMap(1);
            writer.WriteTextString("src1"); writer.WriteStartMap(1);
            writer.WriteTextString("endpoint"); writer.WriteTextString("https://graph.example.test/getMemberObjects");
            writer.WriteEndMap(); writer.WriteEndMap();
            writer.WriteTextString("mixed"); writer.WriteStartArray(3);
            writer.WriteTextString("a"); writer.WriteInt32(1); writer.WriteBoolean(false); writer.WriteEndArray();
            writer.WriteTextString("ratio"); writer.WriteDouble(0.5);
            writer.WriteTextString("empty"); writer.WriteNull();
            writer.WriteEndMap();
        }, extensionCount: 1);
        var handler = new CwtTokenHandler();
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.True(parsed.TryGetPayloadValue<JsonElement>("_claim_sources", out var sources));
        Assert.Equal("https://graph.example.test/getMemberObjects",
            sources.GetProperty("src1").GetProperty("endpoint").GetString());
        var names = result.ClaimsIdentity.FindFirst("_claim_names")!;
        Assert.Equal("JSON", names.ValueType);
        Assert.Equal("{\"groups\":\"src1\"}", names.Value);
        Assert.Equal(new[] { ("a", ClaimValueTypes.String), ("1", ClaimValueTypes.Integer64), ("false", ClaimValueTypes.Boolean) },
            result.ClaimsIdentity.FindAll("mixed").Select(c => (c.Value, c.ValueType)));
        Assert.Equal(("0.5", ClaimValueTypes.Double), result.ClaimsIdentity.FindAll("ratio").Select(c => (c.Value, c.ValueType)).Single());
        Assert.Equal(("", "JSON_NULL"), result.ClaimsIdentity.FindAll("empty").Select(c => (c.Value, c.ValueType)).Single());
    }

    [Fact]
    public void ProfileConfirmation_ReadsRfc8747IntegerKeyId()
    {
        // Arrange: Entra writes cnf as { 3: UTF-8 bytes of the key ID }.
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(8); writer.WriteStartMap(1);
            writer.WriteInt32(3); writer.WriteByteString(System.Text.Encoding.UTF8.GetBytes("pop-key-1"));
            writer.WriteEndMap();
        }, extensionCount: 1);

        // Act
        var parsed = new CwtTokenHandler().ReadCwtToken(encoded);

        // Assert
        Assert.True(parsed.TryGetPayloadValue<JsonElement>("cnf", out var confirmation));
        Assert.Equal("pop-key-1", confirmation.GetProperty("kid").GetString());
    }

    [Fact]
    public void ProfileConfirmation_RejectsIntegerAndTextKeyIdTogether()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(8); writer.WriteStartMap(2);
            writer.WriteInt32(3); writer.WriteByteString(new byte[] { 0x61 });
            writer.WriteTextString("kid"); writer.WriteTextString("b");
            writer.WriteEndMap();
        }, extensionCount: 1);

        // Act / Assert
        Assert.Throws<SecurityTokenMalformedException>(() => new CwtTokenHandler().ReadCwtToken(encoded));
    }

    [Theory]
    [InlineData(-68012, "text", "cwt_claim_-68012", "new-claim")]
    [InlineData(-67000, "text", "cwt_claim_-67000", "new-claim")]
    [InlineData(-65551, "text", "cwt_claim_-65551", "new-claim")]
    [InlineData(-69000, "integer", "cwt_claim_-69000", "42")]
    [InlineData(10, "bytes", "cwt_claim_10", "AQID")]
    [InlineData(-68012, "text-array", "cwt_claim_-68012", "a|b")]
    [InlineData(-68012, "map", "cwt_claim_-68012", "oWFhAQ")]
    public async Task UnknownIntegerLabels_ValidateAndProjectSyntheticClaims(long label, string shape, string claimType, string expected)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt64(label);
            switch (shape)
            {
                case "text": writer.WriteTextString("new-claim"); break;
                case "integer": writer.WriteInt32(42); break;
                case "bytes": writer.WriteByteString(new byte[] { 1, 2, 3 }); break;
                case "text-array":
                    writer.WriteStartArray(2); writer.WriteTextString("a"); writer.WriteTextString("b"); writer.WriteEndArray(); break;
                case "map":
                    writer.WriteStartMap(1); writer.WriteTextString("a"); writer.WriteInt32(1); writer.WriteEndMap(); break;
            }
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(expected, string.Join("|", result.ClaimsIdentity.FindAll(claimType).Select(c => c.Value)));
    }

    [Theory]
    [InlineData("cwt_claim_-68012", false)]
    [InlineData("CWT_CLAIM_-68012", false)]
    [InlineData("cwt_claim_custom", false)]
    [InlineData("cwt_claim_-68012", true)]
    public async Task TopLevelTextName_CannotUseReservedUnknownLabelPrefix(string name, bool withMatchingLabel)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteTextString(name); writer.WriteTextString("first");
            if (withMatchingLabel)
            {
                writer.WriteInt32(-68012); writer.WriteTextString("second");
            }
        }, extensionCount: withMatchingLabel ? 2 : 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
    }

    [Theory]
    [InlineData("roles")]
    [InlineData("ROLES")]
    [InlineData("tid")]
    [InlineData("appid")]
    [InlineData("uti")]
    [InlineData("cnf")]
    [InlineData("ext_map")]
    [InlineData("CWT_CLAIM_-68012")]
    public async Task ProfileExtensionMap_CannotShadowRegisteredClaimsOrAliases(string name)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-65550); writer.WriteStartMap(1);
            writer.WriteTextString(name); writer.WriteTextString("injected");
            writer.WriteEndMap();
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProfileConfirmation_CanBeInspectedButNeverAuthenticatesAsBearer(bool textValue)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(8);
            if (textValue) writer.WriteTextString("{\"kid\":\"AQID\"}");
            else
            {
                writer.WriteStartMap(1);
                writer.WriteTextString("kid"); writer.WriteByteString(new byte[] { 1, 2, 3 });
                writer.WriteEndMap();
            }
        }, extensionCount: 1);
        var handler = new CwtTokenHandler();
        var parsed = handler.ReadCwtToken(encoded);

        // Act
        var result = await handler.ValidateTokenAsync(parsed, issuer.Parameters);

        // Assert
        if (textValue)
        {
            Assert.True(parsed.TryGetPayloadValue<string>("cnf", out var confirmation));
            Assert.Equal("{\"kid\":\"AQID\"}", confirmation);
        }
        else
        {
            Assert.True(parsed.TryGetPayloadValue<JsonElement>("cnf", out var confirmation));
            Assert.Equal("AQID", confirmation.GetProperty("kid").GetString());
        }
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenValidationException>(result.Exception);
        Assert.Null(result.ClaimsIdentity);
        Assert.Null(parsed.SigningKey);
    }

    [Theory]
    [InlineData("signature", typeof(SecurityTokenInvalidSignatureException))]
    [InlineData("issuer", typeof(SecurityTokenInvalidIssuerException))]
    [InlineData("audience", typeof(SecurityTokenInvalidAudienceException))]
    [InlineData("expired", typeof(SecurityTokenExpiredException))]
    public async Task ProfileClaims_DoNotBypassSignatureOrTrustValidation(string mutation, Type exceptionType)
    {
        // Arrange
        using var issuer = new MockIssuer();
        issuer.Parameters.ValidAudience = "00112233-4455-6677-8899-aabbccddeeff";
        var encoded = issuer.CreateProfileToken(binaryAudience: true, expired: mutation == "expired");
        if (mutation == "signature")
        {
            var bytes = Base64UrlEncoder.DecodeBytes(encoded);
            bytes[^1] ^= 1;
            encoded = Base64UrlEncoder.Encode(bytes);
        }
        else if (mutation == "issuer") issuer.Parameters.ValidIssuer = "https://other.example.test";
        else if (mutation == "audience") issuer.Parameters.ValidAudience = "api://other";

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType(exceptionType, result.Exception);
        Assert.Null(result.ClaimsIdentity);
    }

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

    [Fact]
    public async Task BinaryAio_RejectsUnsupportedTags()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("aio");
            writer.WriteTag((CborTag)22);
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

    [Fact]
    public async Task Groups_AcceptTwoHundredUuidEntries()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateProfileToken(writeExtension: writer =>
        {
            writer.WriteInt32(-68002); writer.WriteStartArray(200);
            for (var i = 0; i < 200; i++) writer.WriteByteString(Convert.FromHexString(Guid.NewGuid().ToString("N")));
            writer.WriteEndArray();
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(200, result.ClaimsIdentity.FindAll("groups").Count());
    }

    [Theory]
    [InlineData("nested", "{}", "JSON")]
    [InlineData("null", "", "JSON_NULL")]
    [InlineData("bytes", "AQID", "http://www.w3.org/2001/XMLSchema#string")]
    [InlineData("array", "65", "")]
    [InlineData("map", "58", "")]
    public async Task ExtensionClaims_ProjectJsonShapesWithoutFixedBounds(string scenario, string expected, string valueType)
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
            else if (scenario == "bytes") writer.WriteByteString(new byte[] { 1, 2, 3 });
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
        Assert.True(result.IsValid, result.Exception?.ToString());
        if (scenario == "array")
            Assert.Equal(65, result.ClaimsIdentity.FindAll("extension").Count());
        else if (scenario == "map")
            Assert.Equal(58, result.ClaimsIdentity.Claims.Count(c => c.Type.StartsWith("extension", StringComparison.Ordinal)));
        else
        {
            var claim = Assert.Single(result.ClaimsIdentity.FindAll("extension"));
            Assert.Equal((expected, valueType), (claim.Value, claim.ValueType));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ExtensionClaims_MatchRegisteredIntegerRange(bool unsignedMaximum)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("counter");
            if (unsignedMaximum) writer.WriteUInt64(ulong.MaxValue);
            else writer.WriteCborNegativeIntegerRepresentation(ulong.MaxValue);
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        if (unsignedMaximum)
        {
            Assert.True(result.IsValid, result.Exception?.ToString());
            var claim = result.ClaimsIdentity.FindFirst("counter")!;
            Assert.Equal("18446744073709551615", claim.Value);
            Assert.Equal(ClaimValueTypes.UInteger64, claim.ValueType);
        }
        else
        {
            Assert.False(result.IsValid);
            Assert.IsType<SecurityTokenMalformedException>(result.Exception);
            Assert.Null(result.ClaimsIdentity);
        }
    }

    [Fact]
    public async Task EcJsonWebKey_ValidatesLikeJwt()

    {
        // Arrange
        using var issuer = new MockIssuer();
        var ecKey = (ECDsaSecurityKey)issuer.Parameters.IssuerSigningKey;
        var jwk = JsonWebKeyConverter.ConvertFromECDsaSecurityKey(ecKey);
        jwk.KeyId = MockIssuer.KeyIdText;
        issuer.Parameters.IssuerSigningKey = jwk;

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateToken(), issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(jwk, result.SecurityToken.SigningKey);
    }

    [Theory]
    [InlineData("name")]
    [InlineData("role")]
    public async Task ThrowingClaimTypeCallbacks_ReturnFailureRatherThanThrow(string callback)
    {
        // Arrange
        using var issuer = new MockIssuer();
        if (callback == "name")
            issuer.Parameters.NameClaimTypeRetriever = (_, _) => throw new InvalidOperationException("callback");
        else
            issuer.Parameters.RoleClaimTypeRetriever = (_, _) => throw new InvalidOperationException("callback");

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateToken(), issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<InvalidOperationException>(result.Exception);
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
    [InlineData("algorithm", typeof(SecurityTokenInvalidSignatureException))]
    [InlineData("transform-hook", typeof(SecurityTokenMalformedException))]
    [InlineData("audience-trailing-slash", typeof(SecurityTokenInvalidAudienceException))]
    [InlineData("audience-case", typeof(SecurityTokenInvalidAudienceException))]
    [InlineData("replay-cache-with-skew", typeof(SecurityTokenValidationException))]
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
            case "kid": issuer.Parameters.TryAllIssuerSigningKeys = false; break;
            case "algorithm": issuer.Parameters.ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 }; break;
            case "transform-hook": issuer.Parameters.TransformBeforeSignatureValidation = (_, _) => null!; break;
            case "audience-trailing-slash":
                issuer.Parameters.ValidAudience = "api://resource/";
                issuer.Parameters.IgnoreTrailingSlashWhenValidatingAudience = false;
                break;
            case "audience-case": issuer.Parameters.ValidAudience = "API://resource"; break;
            case "replay-cache-with-skew":
                issuer.Parameters.ValidateTokenReplay = true;
                issuer.Parameters.TokenReplayCache = new RecordingReplayCache();
                issuer.Parameters.ClockSkew = TimeSpan.FromMinutes(5);
                break;
        }

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType(exceptionType, result.Exception);
        if (mutation == "algorithm")
            Assert.IsType<SecurityTokenInvalidAlgorithmException>(result.Exception.InnerException);
        Assert.Null(result.ClaimsIdentity);
    }

    [Theory]
    [InlineData("optional-secondary-signature")]
    [InlineData("skew-with-replay-validator")]
    [InlineData("skew-with-replay-disabled")]
    [InlineData("issuer-hook")]
    [InlineData("async-issuer-hook")]
    public async Task SharedPolicyWithoutUnsupportedRequirements_IsAccepted(string policy)
    {
        // Arrange
        using var issuer = new MockIssuer();
        switch (policy)
        {
            case "optional-secondary-signature":
                issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters();
                break;
            case "skew-with-replay-validator":
                issuer.Parameters.ValidateTokenReplay = true;
                issuer.Parameters.TokenReplayCache = new RecordingReplayCache();
                issuer.Parameters.TokenReplayValidator = (_, _, _) => true;
                issuer.Parameters.ClockSkew = TimeSpan.FromMinutes(5);
                break;
            case "skew-with-replay-disabled":
                issuer.Parameters.TokenReplayCache = new RecordingReplayCache();
                issuer.Parameters.ClockSkew = TimeSpan.FromMinutes(5);
                break;
            case "issuer-hook": issuer.Parameters.IssuerValidator = (_, _, _) => "https://issuer.example.test"; break;
            case "async-issuer-hook": issuer.Parameters.IssuerValidatorAsync = (_, _, _) => new ValueTask<string>("https://issuer.example.test"); break;
        }

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateToken(), issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SecondarySignature_VerifiesWithConfigurationKeys(bool onlyInLastKnownGood)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        var primaryKey = issuer.Parameters.IssuerSigningKey;
        var withSecondary = new OpenIdConnectConfiguration { Issuer = issuer.Parameters.ValidIssuer };
        withSecondary.SigningKeys.Add(primaryKey);
        withSecondary.SigningKeys.Add(secondary.SecurityKey);
        var current = withSecondary;
        if (onlyInLastKnownGood)
        {
            current = new OpenIdConnectConfiguration { Issuer = issuer.Parameters.ValidIssuer };
            current.SigningKeys.Add(primaryKey);
        }
        var manager = new TestConfigurationManager(current);
        if (onlyInLastKnownGood)
            manager.LastKnownGoodConfiguration = withSecondary;
        issuer.Parameters.IssuerSigningKey = null;
        issuer.Parameters.ConfigurationManager = manager;
        issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            RequireSignature = true,
            ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateSecondaryToken(secondary), issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(secondary.SecurityKey, result.SecondarySigningKey);
        Assert.Equal(0, secondary.Calls);
        Assert.Equal(onlyInLastKnownGood ? 1 : 0, manager.RefreshCount);
    }

    [Fact]
    public async Task SecondarySignatureOverride_LkgRetriesCallbackWithoutConfigurationKey()
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        var primaryKey = issuer.Parameters.IssuerSigningKey;
        var current = new OpenIdConnectConfiguration { Issuer = issuer.Parameters.ValidIssuer };
        current.SigningKeys.Add(primaryKey);
        // The LKG snapshot has no key with the secondary key ID; the callback resolves an external key.
        var lkg = new OpenIdConnectConfiguration { Issuer = issuer.Parameters.ValidIssuer };
        lkg.SigningKeys.Add(primaryKey);
        var manager = new TestConfigurationManager(current) { LastKnownGoodConfiguration = lkg };
        var seen = new List<BaseConfiguration?>();
        issuer.Parameters.IssuerSigningKey = null;
        issuer.Parameters.ConfigurationManager = manager;
        issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            RequireSignature = true,
            ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
            SignatureValidator = (_, _, configuration, _) =>
            {
                seen.Add(configuration);
                if (ReferenceEquals(configuration, current))
                    throw new SecurityTokenSignatureKeyNotFoundException("external secondary key not available");

                return secondary.SecurityKey;
            },
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateSecondaryToken(secondary), issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(secondary.SecurityKey, result.SecondarySigningKey);
        Assert.Equal(current, seen[0]);
        Assert.Same(lkg, seen[^1]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SecondarySignature_ValidProofReturnsSecondaryKey(bool required)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            RequireSignature = required,
            ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
            SignatureValidator = secondary.Validate,
        };

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateSecondaryToken(secondary), issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Same(secondary.SecurityKey, result.SecondarySigningKey);
        Assert.Same(secondary.SecurityKey, result.SecurityToken.SecondarySigningKey);
        Assert.Equal(1, secondary.Calls);
        Assert.Equal("sec-1", result.ClaimsIdentity.FindFirst("xms_kid2")!.Value);
    }

    [Theory]
    [InlineData("tampered-signature")]
    [InlineData("tampered-claim")]
    [InlineData("signature-not-last")]
    [InlineData("missing-kid")]
    [InlineData("text-signature")]
    [InlineData("algorithm-not-allowed")]
    [InlineData("algorithm-none")]
    [InlineData("kid-mismatch")]
    [InlineData("no-validator")]
    [InlineData("required-but-absent")]
    public async Task SecondarySignature_InvalidProofFailsBeforeReplayAndIdentity(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey(mutation == "kid-mismatch" ? "other" : "sec-1");
        var replayCache = new RecordingReplayCache();
        issuer.Parameters.ValidateTokenReplay = true;
        issuer.Parameters.TokenReplayCache = replayCache;
        issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            RequireSignature = mutation == "required-but-absent",
            SignatureValidator = mutation == "no-validator" ? null : secondary.Validate,
        };
        // An empty allowlist still rejects none, as in JsonWebTokenHandler.
        if (mutation != "algorithm-none")
            issuer.Parameters.SecondarySignatureValidationParameters.ValidAlgorithms.Add(
                mutation == "algorithm-not-allowed" ? SecurityAlgorithms.RsaSha256 : SecurityAlgorithms.EcdsaSha256);
        var encoded = mutation == "required-but-absent" ? issuer.CreateToken() : issuer.CreateSecondaryToken(secondary, mutation);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        // The shared verifier reports a key-id mismatch as key-not-found, as for JWT.
        Assert.IsType(mutation == "kid-mismatch" ? typeof(SecurityTokenSignatureKeyNotFoundException)
            : typeof(SecurityTokenInvalidSignatureException), result.Exception);
        Assert.Null(result.ClaimsIdentity);
        Assert.Null(result.SecondarySigningKey);
        Assert.Empty(replayCache.Entries);
    }

    [Fact]
    public async Task SecondarySignature_WithoutPolicyClaimsAreData()
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        var encoded = issuer.CreateSecondaryToken(secondary, "tampered-signature");

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Null(result.SecondarySigningKey);
        Assert.Equal(0, secondary.Calls);
        Assert.NotNull(result.ClaimsIdentity.FindFirst("xms_sig2"));
    }

    [Fact]
    public async Task Es256_RejectsOther256BitCurveAfterP256KeyIsCached()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var handler = new CwtTokenHandler();
        var encoded = issuer.CreateProfileToken();
        var warm = await handler.ValidateTokenAsync(encoded, issuer.Parameters);
        Assert.True(warm.IsValid, warm.Exception?.ToString());
        using var brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var parameters = issuer.Parameters.Clone();
        parameters.IssuerSigningKey = new ECDsaSecurityKey(brainpool) { KeyId = issuer.Parameters.IssuerSigningKey.KeyId };

        // Act
        var result = await handler.ValidateTokenAsync(encoded, parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenInvalidSignatureException>(result.Exception);
        Assert.Contains("cannot be verified", result.Exception.Message);
    }

    [Fact]
    public async Task SecondarySignature_AccessorReturnsCopiesThatDoNotAffectValidation()
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        issuer.Parameters.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            RequireSignature = true,
            ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
            SignatureValidator = secondary.Validate,
        };
        var handler = new CwtTokenHandler();
        var token = handler.ReadCwtToken(issuer.CreateSecondaryToken(secondary));
        Assert.True(token.TryGetSecondarySignature(out var signingInput, out var signature));
        Assert.True(MemoryMarshal.TryGetArray(signingInput, out var inputArray));
        Assert.True(MemoryMarshal.TryGetArray(signature, out var signatureArray));
        inputArray.Array![inputArray.Offset] ^= 0xFF;
        signatureArray.Array![signatureArray.Offset] ^= 0xFF;

        // Act
        var result = await handler.ValidateTokenAsync(token, issuer.Parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.True(token.TryGetSecondarySignature(out var again, out _));
        Assert.NotEqual(signingInput.ToArray(), again.ToArray());
    }

    [Fact]
    public async Task SecondarySignature_ReusedTokenDoesNotKeepEarlierKey()
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var secondary = new SecondaryKey();
        var withPolicy = issuer.Parameters.Clone();
        withPolicy.SecondarySignatureValidationParameters = new SecondarySignatureValidationParameters
        {
            ValidAlgorithms = { SecurityAlgorithms.EcdsaSha256 },
            SignatureValidator = secondary.Validate,
        };
        var handler = new CwtTokenHandler();
        var token = handler.ReadCwtToken(issuer.CreateSecondaryToken(secondary));
        var first = await handler.ValidateTokenAsync(token, withPolicy);
        Assert.Same(secondary.SecurityKey, first.SecurityToken.SecondarySigningKey);

        // Act
        var second = await handler.ValidateTokenAsync(token, issuer.Parameters);

        // Assert
        Assert.True(second.IsValid, second.Exception?.ToString());
        Assert.Null(second.SecondarySigningKey);
        Assert.Null(second.SecurityToken.SecondarySigningKey);
    }

    [Fact]
    public async Task SecondarySignature_ClaimsInsideExtensionMapAreRejected()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var encoded = issuer.CreateToken(writeExtension: writer =>
        {
            writer.WriteTextString("ext_map"); writer.WriteStartMap(1);
            writer.WriteTextString("xms_kid2"); writer.WriteTextString("sec-1");
            writer.WriteEndMap();
        }, extensionCount: 1);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(encoded, issuer.Parameters);

        // Assert
        Assert.False(result.IsValid);
        Assert.IsType<SecurityTokenMalformedException>(result.Exception);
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
            "oversized" => new string('A', TokenValidationParameters.DefaultMaximumTokenSizeInBytes + 1),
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
    [InlineData(4096, false)]
    [InlineData(4096, true)]
    public async Task Ps256Cwt_SignedByNativeCose_ValidatesWithTheMatchingRsaKey(int bits, bool outerTag)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var signingKey = RSA.Create(bits);
        using var publicKey = RSA.Create(signingKey.ExportParameters(false));
        issuer.Parameters.IssuerSigningKey = new RsaSecurityKey(publicKey) { KeyId = MockIssuer.KeyIdText };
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
    public async Task Ps256Cwt_WithMismatchedKeyOrPolicy_NeverReturnsAnIdentity(string mutation)
    {
        // Arrange
        using var issuer = new MockIssuer();
        using var signingKey = RSA.Create(2048);
        using var otherKey = RSA.Create(mutation == "weak-key" ? 1024 : 2048);
        using var publicKey = RSA.Create(signingKey.ExportParameters(false));
        var ecKey = issuer.Parameters.IssuerSigningKey;
        issuer.Parameters.IssuerSigningKey = mutation == "key-type" ? ecKey
            : new RsaSecurityKey(mutation is "wrong-key" or "weak-key" ? otherKey : publicKey) { KeyId = MockIssuer.KeyIdText };
        issuer.Parameters.ValidAlgorithms = new[]
        {
            mutation == "algorithm" ? SecurityAlgorithms.RsaSha256 : SecurityAlgorithms.RsaSsaPssSha256,
        };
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

    [Theory]
    [InlineData("outer-tag")]
    [InlineData("high-s-signature")]
    public async Task Replay_EquivalentRepresentationsShareOneReplayEntry(string variant)
    {
        // Arrange
        using var issuer = new MockIssuer();
        var original = issuer.CreateToken();
        var bytes = Base64UrlEncoder.DecodeBytes(original);
        if (variant == "outer-tag")
        {
            var tagged = new CborWriter();
            tagged.WriteTag((CborTag)61);
            tagged.WriteEncodedValue(bytes);
            bytes = tagged.Encode();
        }
        else
        {
            // ECDSA accepts (r, n - s) for the same message, so the signature can be re-encoded without the key.
            var order = BigInteger.Parse("0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", NumberStyles.HexNumber);
            var s = new BigInteger(bytes.AsSpan(bytes.Length - 32), isUnsigned: true, isBigEndian: true);
            var flipped = (order - s).ToByteArray(isUnsigned: true, isBigEndian: true);
            Array.Clear(bytes, bytes.Length - 32, 32);
            flipped.CopyTo(bytes, bytes.Length - flipped.Length);
        }
        var equivalent = Base64UrlEncoder.Encode(bytes);
        Assert.NotEqual(original, equivalent);
        var handler = new CwtTokenHandler();
        var standalone = await handler.ValidateTokenAsync(equivalent, issuer.Parameters);
        Assert.True(standalone.IsValid, standalone.Exception?.ToString());
        var cache = new RecordingReplayCache();
        issuer.Parameters.TokenReplayCache = cache;
        issuer.Parameters.ValidateTokenReplay = true;

        // Act
        var first = await handler.ValidateTokenAsync(original, issuer.Parameters);
        var replay = await handler.ValidateTokenAsync(equivalent, issuer.Parameters);

        // Assert
        Assert.True(first.IsValid, first.Exception?.ToString());
        Assert.False(replay.IsValid);
        Assert.IsType<SecurityTokenReplayDetectedException>(replay.Exception);
        Assert.Single(cache.Entries);
    }

    [Fact]
    public async Task ValidatedIdentity_UsesCallerFactoryAndCarriesTheToken()
    {
        // Arrange
        using var issuer = new MockIssuer();
        var parameters = new IdentityRecordingParameters(issuer.Parameters);

        // Act
        var result = await new CwtTokenHandler().ValidateTokenAsync(issuer.CreateToken(), parameters);

        // Assert
        Assert.True(result.IsValid, result.Exception?.ToString());
        Assert.Equal(1, parameters.Calls);
        Assert.Same(issuer.Parameters.IssuerSigningKey, parameters.ObservedSigningKey);
        var identity = Assert.IsType<CaseSensitiveClaimsIdentity>(result.ClaimsIdentity);
        Assert.Same(result.SecurityToken, identity.SecurityToken);
        Assert.Equal("alice", identity.Name);
        Assert.Equal(new[] { "Reader", "Writer" }, identity.FindAll("roles").Select(c => c.Value));
    }

    private sealed class RecordingReplayCache : ITokenReplayCache
    {
        public System.Collections.Generic.Dictionary<string, DateTime> Entries { get; } = new();
        public bool TryAdd(string securityToken, DateTime expiresOn) => Entries.TryAdd(securityToken, expiresOn);
        public bool TryFind(string securityToken) => Entries.ContainsKey(securityToken);
    }

    private sealed class IdentityRecordingParameters(TokenValidationParameters other) : TokenValidationParameters(other)
    {
        public int Calls { get; private set; }
        public SecurityKey? ObservedSigningKey { get; private set; }

        public override ClaimsIdentity CreateClaimsIdentity(SecurityToken securityToken, string issuer)
        {
            Calls++;
            ObservedSigningKey = securityToken.SigningKey;
            return base.CreateClaimsIdentity(securityToken, issuer);
        }
    }

    private sealed class SecondaryKey : IDisposable
    {
        private readonly ECDsa _privateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly ECDsa _publicKey;

        public SecondaryKey(string keyId = "sec-1")
        {
            _publicKey = ECDsa.Create(_privateKey.ExportParameters(false));
            SecurityKey = new ECDsaSecurityKey(_publicKey) { KeyId = keyId };
        }

        public ECDsaSecurityKey SecurityKey { get; }
        public int Calls { get; private set; }

        public byte[] Sign(byte[] signingInput) =>
            _privateKey.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        // Verifies the proof with an external key; the test uses the internal accessor for the signing input.
        public SecurityKey Validate(SecurityToken token, SecondarySignatureValidationParameters parameters,
            BaseConfiguration? configuration, CallContext? callContext)
        {
            Calls++;
            var cwt = Assert.IsType<CwtSecurityToken>(token);
            if (!cwt.TryGetSecondarySignature(out var signingInput, out var signature)
                || !_publicKey.VerifyData(signingInput.Span, signature.Span, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
                throw new SecurityTokenInvalidSignatureException("Invalid secondary signature.");
            return SecurityKey;
        }

        public void Dispose() => _publicKey.Dispose();
    }

    private sealed class MockIssuer : IDisposable
    {
        public const string KeyIdText = "AQIDBA";
        public static readonly byte[] KeyIdBytes = { 1, 2, 3, 4 };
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
                IssuerSigningKey = new ECDsaSecurityKey(_publicKey) { KeyId = MockIssuer.KeyIdText },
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
            var headers = new CoseHeaderMap { { CoseHeaderLabel.KeyIdentifier, kid ?? MockIssuer.KeyIdBytes } };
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

        public string CreateProfileToken(Action<CborWriter>? writeExtension = null, int extensionCount = 0,
            Action<CborWriter>? writeHeaders = null, bool binaryAudience = false, bool textTokenId = false, bool expired = false,
            bool audienceArray = false)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var payload = new CborWriter(CborConformanceMode.Lax);
            payload.WriteStartMap(10 + extensionCount);
            payload.WriteInt32(1); payload.WriteTextString("https://issuer.example.test");
            payload.WriteInt32(2); payload.WriteTextString("alice");
            payload.WriteInt32(3);
            if (audienceArray) payload.WriteStartArray(2);
            if (binaryAudience) payload.WriteByteString(Convert.FromHexString("00112233445566778899AABBCCDDEEFF"));
            else payload.WriteTextString("api://resource");
            if (audienceArray)
            {
                payload.WriteTextString("api://other"); payload.WriteEndArray();
            }
            payload.WriteInt32(4); payload.WriteInt64(now + (expired ? -3600 : 3600));
            payload.WriteInt32(5); payload.WriteInt64(now - 7200);
            payload.WriteInt32(6); payload.WriteInt64(now - 7200);
            payload.WriteInt32(7);
            if (textTokenId) payload.WriteTextString("non-base64-token-id");
            else payload.WriteByteString(new byte[] { 5, 6 });
            payload.WriteInt32(9); payload.WriteTextString("read write");
            payload.WriteInt32(-68005); payload.WriteTextString("user");
            payload.WriteInt32(-68001); payload.WriteStartArray(2);
            payload.WriteTextString("Reader"); payload.WriteTextString("Writer"); payload.WriteEndArray();
            writeExtension?.Invoke(payload);
            payload.WriteEndMap();

            var headers = new CborWriter(CborConformanceMode.Lax);
            if (writeHeaders is not null) writeHeaders(headers);
            else
            {
                headers.WriteStartMap(3);
                headers.WriteInt32(1); headers.WriteInt32(-7);
                headers.WriteInt32(4); headers.WriteByteString(Base64UrlEncoder.DecodeBytes(Parameters.IssuerSigningKey.KeyId));
                headers.WriteInt32(16); headers.WriteInt32(61);
                headers.WriteEndMap();
            }
            var protectedBytes = headers.Encode();
            var payloadBytes = payload.Encode();
            var signatureInput = new CborWriter();
            signatureInput.WriteStartArray(4);
            signatureInput.WriteTextString("Signature1");
            signatureInput.WriteByteString(protectedBytes);
            signatureInput.WriteByteString(Array.Empty<byte>());
            signatureInput.WriteByteString(payloadBytes);
            signatureInput.WriteEndArray();
            var signature = _privateKey.SignData(signatureInput.Encode(), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            var token = new CborWriter();
            token.WriteTag((CborTag)61);
            token.WriteTag((CborTag)18);
            token.WriteStartArray(4);
            token.WriteByteString(protectedBytes);
            token.WriteStartMap(0); token.WriteEndMap();
            token.WriteByteString(payloadBytes);
            token.WriteByteString(signature);
            token.WriteEndArray();
            return Base64UrlEncoder.Encode(token.Encode());
        }

        // Signs xms_sig2 over the primary protected headers and the payload without its final xms_sig2 entry.
        public string CreateSecondaryToken(SecondaryKey secondary, string? mutation = null)
        {
            var exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 3600;
            var algorithm = mutation == "algorithm-none" ? SecurityAlgorithms.None : SecurityAlgorithms.EcdsaSha256;
            var includeKid = mutation != "missing-kid";

            byte[] WritePayload(byte[]? signature, string subject)
            {
                var writer = new CborWriter();
                var count = 5 + (includeKid ? 1 : 0) + (signature is null ? 0 : 1);
                writer.WriteStartMap(count);
                writer.WriteInt32(1); writer.WriteTextString("https://issuer.example.test");
                writer.WriteInt32(2); writer.WriteTextString(subject);
                writer.WriteInt32(3); writer.WriteTextString("api://resource");
                writer.WriteInt32(4); writer.WriteInt64(exp);
                writer.WriteTextString("xms_alg2"); writer.WriteTextString(algorithm);
                if (signature is not null && mutation == "signature-not-last")
                    WriteSignature(writer, signature);
                if (includeKid) { writer.WriteTextString("xms_kid2"); writer.WriteTextString("sec-1"); }
                if (signature is not null && mutation != "signature-not-last")
                    WriteSignature(writer, signature);
                writer.WriteEndMap();
                return writer.Encode();
            }

            void WriteSignature(CborWriter writer, byte[] signature)
            {
                writer.WriteTextString("xms_sig2");
                if (mutation == "text-signature") writer.WriteTextString(Base64UrlEncoder.Encode(signature));
                else writer.WriteByteString(signature);
            }

            var headers = new CborWriter();
            headers.WriteStartMap(2);
            headers.WriteInt32(1); headers.WriteInt32(-7);
            headers.WriteInt32(4); headers.WriteByteString(MockIssuer.KeyIdBytes);
            headers.WriteEndMap();
            var protectedBytes = headers.Encode();

            var secondarySignature = secondary.Sign(SignatureInput(protectedBytes, WritePayload(null, "alice")));
            if (mutation == "tampered-signature") secondarySignature[0] ^= 1;
            // The primary issuer signs the changed claim, so only the secondary proof can detect it.
            var payload = WritePayload(secondarySignature, mutation == "tampered-claim" ? "mallory" : "alice");
            var primarySignature = _privateKey.SignData(SignatureInput(protectedBytes, payload), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

            var token = new CborWriter();
            token.WriteTag((CborTag)18);
            token.WriteStartArray(4);
            token.WriteByteString(protectedBytes);
            token.WriteStartMap(0); token.WriteEndMap();
            token.WriteByteString(payload);
            token.WriteByteString(primarySignature);
            token.WriteEndArray();
            return Base64UrlEncoder.Encode(token.Encode());
        }

        private static byte[] SignatureInput(byte[] protectedBytes, byte[] payload)
        {
            var writer = new CborWriter();
            writer.WriteStartArray(4);
            writer.WriteTextString("Signature1");
            writer.WriteByteString(protectedBytes);
            writer.WriteByteString(Array.Empty<byte>());
            writer.WriteByteString(payload);
            writer.WriteEndArray();
            return writer.Encode();
        }

        public void Dispose()
        {
            _privateKey.Dispose();
            _publicKey.Dispose();
        }
    }
}

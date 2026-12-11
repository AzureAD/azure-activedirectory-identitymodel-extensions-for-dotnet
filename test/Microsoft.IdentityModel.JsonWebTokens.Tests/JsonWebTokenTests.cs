// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.IdentityModel.Tokens.Jwt.Tests;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.TestUtils;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Json.Tests;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Xunit;

namespace Microsoft.IdentityModel.JsonWebTokens.Tests
{
    public class JsonWebTokenTests
    {
        private static DateTime dateTime = new DateTime(2000, 01, 01, 0, 0, 0);
        private string jsonString = $@"{{""intarray"":[1,2,3], ""array"":[1,""2"",3], ""jobject"": {{""string1"":""string1value"",""string2"":""string2value""}},""string"":""bob"", ""float"":42, ""integer"":42, ""nill"": null, ""bool"" : true, ""dateTime"": ""{dateTime}"", ""dateTimeIso8061"": ""{dateTime.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture)}"" }}";
        // Note: We need to do some work with doubles and floats.
        // If we serialize 42.0 as a double, then when deserialized, reading as Utf8JsonReader.GetDouble() will return 42.
        // While we figure this out, the ClaimValueType for float was set to Integer32.
        private List<Claim> payloadClaims = new List<Claim>()
        {
            new Claim("intarray", @"1", "http://www.w3.org/2001/XMLSchema#integer32", "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("array", @"1", "http://www.w3.org/2001/XMLSchema#integer32", "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("jobject", @"{""string1"":""string1value"",""string2"":""string2value""}", JsonClaimValueTypes.Json, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("string", "bob", ClaimValueTypes.String, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("float", "42", ClaimValueTypes.Integer32, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("integer", "42", ClaimValueTypes.Integer32, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("nill", "", JsonClaimValueTypes.JsonNull, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("bool", "true", ClaimValueTypes.Boolean, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("dateTime", dateTime.ToString(), ClaimValueTypes.String, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
            new Claim("dateTimeIso8061", dateTime.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture), ClaimValueTypes.DateTime, "LOCAL AUTHORITY", "LOCAL AUTHORITY"),
        };

        [Fact]
        public void ByteArrayClaimsEncodedAsExpected()
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var value = new byte[] { 0x21, 0x62, 0x36, 0x34 };

            SecurityTokenDescriptor tokenDescriptor = new SecurityTokenDescriptor
            {
                SigningCredentials = creds,
                Claims = new Dictionary<string, object>
                {
                    ["byteArray"] = value
                },
            };

            JsonWebTokenHandler handler = new();
            string tokenString = handler.CreateToken(tokenDescriptor);
            JsonWebToken jsonWebToken = new JsonWebToken(tokenString);
            var claimSet = jsonWebToken.Claims;
            var expectedValue = System.Text.Json.JsonSerializer.Serialize(value).Trim('"');

            // Will throw if can't find.
            var testClaim = claimSet.First(c => c.Type == "byteArray");
            Assert.Equal(expectedValue, testClaim.Value);
        }

        [Fact]
        public void BoolClaimsEncodedAsExpected()
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new[] { new Claim("testClaim", "true", ClaimValueTypes.Boolean), new Claim("testClaim2", "True", ClaimValueTypes.Boolean) };
            SecurityTokenDescriptor tokenDescriptor = new SecurityTokenDescriptor
            {
                SigningCredentials = creds,
                Subject = new CaseSensitiveClaimsIdentity(claims),
                Expires = (new DateTime(2038, 1, 20)).ToUniversalTime(),
            };

            JsonWebTokenHandler handler = new();
            string jwt = handler.CreateToken(tokenDescriptor);
            JsonWebToken jsonWebToken = new JsonWebToken(jwt);

            var claimSet = jsonWebToken.Claims;

            // Will throw if can't find.
            var testClaim = claimSet.First(c => c.Type == "testClaim");
            Assert.Equal("true", testClaim.Value);

            var testClaim2 = claimSet.First(c => c.Type == "testClaim2");
            Assert.Equal("true", testClaim2.Value);
        }

        [Fact]
        public void DateTime2038Issue()
        {
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new[] { new Claim(ClaimTypes.NameIdentifier, "Bob") };
            SecurityTokenDescriptor tokenDescriptor = new SecurityTokenDescriptor
            {
                SigningCredentials = creds,
                Subject = new CaseSensitiveClaimsIdentity(claims),
                Expires = (new DateTime(2038, 1, 20)).ToUniversalTime(),
            };

            JsonWebTokenHandler handler = new();
            string jwt = handler.CreateToken(tokenDescriptor);
            JsonWebToken jsonWebToken = new JsonWebToken(jwt);

            Assert.Equal(jsonWebToken.ValidTo, (new DateTime(2038, 1, 20)).ToUniversalTime());
        }

        // This test is designed to test that all properties of a JWE can be accessed.
        // Some properties rely on an inner token and the Payload can be null.
        [Fact]
        public void JWETouchAllProperties()
        {
            var context = new CompareContext();
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            SecurityTokenDescriptor tokenDescriptor = new SecurityTokenDescriptor
            {
                SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
                EncryptingCredentials = KeyingMaterial.DefaultSymmetricEncryptingCreds_Aes256_Sha512_512,
                Subject = new CaseSensitiveClaimsIdentity(Default.PayloadClaims),
                TokenType = "TokenType"
            };

            string jwe = jsonWebTokenHandler.CreateToken(tokenDescriptor);
            JsonWebToken jsonWebToken = new JsonWebToken(jwe);
            JsonWebToken jsonWebToken2 = new JsonWebToken(jwe);

            IdentityComparer.AreEqual(jsonWebToken, jsonWebToken2, context);

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that the JsonWebToken.GetClaim() method is able to retrieve every Claim returned by the Claims property (with the exception 
        // of Claims that are JObjects or arrays, as those are converted to strings by the GetClaim() method).
        [Fact]
        public void CompareGetClaimAndClaims()
        {
            var context = new CompareContext();
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            var jsonWebTokenString = jsonWebTokenHandler.CreateToken(Default.PayloadString, KeyingMaterial.JsonWebKeyRsa256SigningCredentials);
            var jsonWebToken = new JsonWebToken(jsonWebTokenString);
            var claims = jsonWebToken.Claims;

            foreach (var claim in claims)
            {
                var claimFromGetClaim = jsonWebToken.GetClaim(claim.Type);
                IdentityComparer.AreEqual(claim, claimFromGetClaim, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that GetPayloadValue<Claim>() returns the same vaue as GetClaim() for every { key, 'value' } pair in the payload.
        [Fact]
        public void CompareGetClaimAndGetPayloadValue()
        {
            var context = new CompareContext();
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            var jsonWebTokenString = jsonWebTokenHandler.CreateToken(Default.PayloadString, KeyingMaterial.JsonWebKeyRsa256SigningCredentials);
            var jsonWebToken = new JsonWebToken(jsonWebTokenString);
            var claims = jsonWebToken.Claims;

            foreach (var claim in claims)
            {
                var claimFromGetClaim = jsonWebToken.GetClaim(claim.Type);
                var claimFromGetPayloadValue = jsonWebToken.GetPayloadValue<Claim>(claim.Type);
                IdentityComparer.AreEqual(claimFromGetClaim, claimFromGetPayloadValue, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that TryGetPayloadValue<Claim>() returns the same vaue as TryGetClaim() for every { key, 'value' } pair in the payload.
        [Fact]
        public void CompareTryGetClaimAndTryGetPayloadValue()
        {
            var context = new CompareContext();
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            var jsonWebTokenString = jsonWebTokenHandler.CreateToken(Default.PayloadString, KeyingMaterial.JsonWebKeyRsa256SigningCredentials);
            var jsonWebToken = new JsonWebToken(jsonWebTokenString);
            var claims = jsonWebToken.Claims;

            var tryGetClaimSucceeded = jsonWebToken.TryGetPayloadValue<Claim>("doesnotexist", out var claimFromTryGetPayloadValue);
            var tryGetPayloadSucceeded = jsonWebToken.TryGetClaim("doesnotexist", out var claimFromTryGetClaim);
            IdentityComparer.AreEqual(tryGetClaimSucceeded, tryGetPayloadSucceeded, context);
            IdentityComparer.AreEqual(claimFromTryGetClaim, claimFromTryGetPayloadValue, context);

            foreach (var claim in claims)
            {
                tryGetClaimSucceeded = jsonWebToken.TryGetPayloadValue(claim.Type, out claimFromTryGetPayloadValue);
                tryGetPayloadSucceeded = jsonWebToken.TryGetClaim(claim.Type, out claimFromTryGetClaim);
                IdentityComparer.AreEqual(tryGetClaimSucceeded, tryGetPayloadSucceeded, context);
                IdentityComparer.AreEqual(claimFromTryGetClaim, claimFromTryGetPayloadValue, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that the Claim values returned by GetClaim() are what we expect.
        // This includes JArrays and JObjects, which are converted to strings.
        [Fact]
        public void GetClaim()
        {
            var context = new CompareContext();
            var jsonWebToken = new JsonWebToken("{}", jsonString);

            foreach (var claim in payloadClaims)
            {
                var claimToCompare = jsonWebToken.GetClaim(claim.Type);
                if (!IdentityComparer.AreEqual(claim, claimToCompare, context))
                {
                    context.AddDiff($"claim.Type: '{claim.Type}'");
                }
            }

            try // Try to retrieve a value that doesn't exist in the payload.
            {
                jsonWebToken.GetClaim("doesnotexist");
            }
            catch (Exception ex)
            {
                ExpectedException.ArgumentException("IDX14304:").ProcessException(ex, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that the Claim values returned by TryGetClaim() are what we expect.
        // This includes JArrays and JObjects, which are converted to strings.
        [Fact]
        public void TryGetClaim()
        {
            var context = new CompareContext();
            var jsonWebToken = new JsonWebToken("{}", jsonString);

            // Tries to retrieve a value that does not exist in the payload.
            var success = jsonWebToken.TryGetClaim("doesnotexist", out Claim doesNotExist);
            IdentityComparer.AreEqual(null, doesNotExist, context);
            IdentityComparer.AreEqual(false, success, context);

            foreach (var claim in payloadClaims)
            {
                success = jsonWebToken.TryGetClaim(claim.Type, out var claimToCompare);
                if (!IdentityComparer.AreEqual(claim, claimToCompare, context))
                {
                    context.AddDiff($"claim.Type: '{claim.Type}'");
                }

                IdentityComparer.AreEqual(true, success, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        // Test checks to make sure that the JsonWebToken payload is correctly converted to IEnumerable<Claim>.
        [Fact]
        public void GetClaimsFromJObject()
        {
            var context = new CompareContext();
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            var jsonWebTokenString = jsonWebTokenHandler.CreateToken(Default.PayloadString, KeyingMaterial.JsonWebKeyRsa256SigningCredentials);
            var jsonWebToken = new JsonWebToken(jsonWebTokenString);
            var claims = jsonWebToken.Claims;
            IdentityComparer.AreEqual(Default.PayloadClaims, claims, context);
            TestUtilities.AssertFailIfErrors(context);
        }

        // The header-replacement constructor reuses the payload and signature of an existing token while swapping only the header.
        // When the header is unchanged, the resulting token is identical to the original.
        [Fact]
        public void JsonWebToken_ReplaceHeader_SameHeader_ProducesEquivalentToken()
        {
            // Arrange
            var context = new CompareContext();
            var handler = new JsonWebTokenHandler();
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            string jwtString = handler.CreateToken(Default.PayloadString, signingCredentials);
            JsonWebToken original = new JsonWebToken(jwtString);

            // Act
            JsonWebToken swapped = handler.ReplaceTokenHeader(original, original.EncodedHeader);

            // Assert
            Assert.Equal(original.EncodedToken, swapped.EncodedToken);
            Assert.Equal(original.EncodedHeader, swapped.EncodedHeader);
            Assert.Equal(original.EncodedPayload, swapped.EncodedPayload);
            Assert.Equal(original.EncodedSignature, swapped.EncodedSignature);
            Assert.Equal(original.Dot1, swapped.Dot1);
            Assert.Equal(original.Dot2, swapped.Dot2);
            Assert.Equal(original.IsSigned, swapped.IsSigned);
            IdentityComparer.AreEqual(original.Claims, swapped.Claims, context);
            TestUtilities.AssertFailIfErrors(context);
        }

        // When the header is changed, the payload and signature are reused and the parsed payload instance is shared (not re-parsed).
        [Fact]
        public void JsonWebToken_ReplaceHeader_DifferentHeader_ReusesPayloadAndSignature()
        {
            // Arrange
            var context = new CompareContext();
            var handler = new JsonWebTokenHandler();
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            string jwtString = handler.CreateToken(Default.PayloadString, signingCredentials);
            JsonWebToken original = new JsonWebToken(jwtString);
            string newEncodedHeader = Base64UrlEncoder.Encode(@"{""alg"":""HS256"",""typ"":""JWT"",""nonce"":""abc123""}");

            // Act
            JsonWebToken swapped = handler.ReplaceTokenHeader(original, newEncodedHeader);

            // Assert
            Assert.Equal(newEncodedHeader, swapped.EncodedHeader);
            Assert.Equal(original.EncodedPayload, swapped.EncodedPayload);
            Assert.Equal(original.EncodedSignature, swapped.EncodedSignature);
            Assert.Equal(newEncodedHeader + "." + original.EncodedPayload + "." + original.EncodedSignature, swapped.EncodedToken);
            Assert.Equal("abc123", swapped.GetHeaderValue<string>("nonce"));
            // The parsed payload instance is reused (the win: no second payload parse).
            Assert.Same(original.Payload, swapped.Payload);
            IdentityComparer.AreEqual(original.Claims, swapped.Claims, context);
            TestUtilities.AssertFailIfErrors(context);
        }

        // The reconstructed token is observably identical to one produced by re-parsing the assembled string (the path this constructor replaces).
        [Fact]
        public void JsonWebToken_ReplaceHeader_EquivalentToReparsedToken()
        {
            // Arrange
            var context = new CompareContext();
            var handler = new JsonWebTokenHandler();
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            string jwtString = handler.CreateToken(Default.PayloadString, signingCredentials);
            JsonWebToken original = new JsonWebToken(jwtString);
            string newEncodedHeader = Base64UrlEncoder.Encode(@"{""alg"":""HS256"",""typ"":""JWT"",""nonce"":""xyz""}");

            // Act
            JsonWebToken swapped = handler.ReplaceTokenHeader(original, newEncodedHeader);
            JsonWebToken reparsed = new JsonWebToken(newEncodedHeader + "." + original.EncodedPayload + "." + original.EncodedSignature);

            // Assert
            Assert.Equal(reparsed.EncodedToken, swapped.EncodedToken);
            Assert.Equal(reparsed.EncodedHeader, swapped.EncodedHeader);
            Assert.Equal(reparsed.EncodedPayload, swapped.EncodedPayload);
            Assert.Equal(reparsed.EncodedSignature, swapped.EncodedSignature);
            Assert.Equal(reparsed.Dot1, swapped.Dot1);
            Assert.Equal(reparsed.Dot2, swapped.Dot2);
            Assert.Equal(reparsed.IsSigned, swapped.IsSigned);
            Assert.Equal(reparsed.Alg, swapped.Alg);
            Assert.Equal(reparsed.Kid, swapped.Kid);
            Assert.Equal(reparsed.Issuer, swapped.Issuer);
            IdentityComparer.AreEqual(reparsed.Claims, swapped.Claims, context);
            TestUtilities.AssertFailIfErrors(context);
        }

        // The reconstructed token (same header) still passes signature validation with the original signing key.
        [Fact]
        public async Task JsonWebToken_ReplaceHeader_SameHeader_SignatureStillValidates()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128)));
            var signingCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            string jwtString = handler.CreateToken(Default.PayloadString, signingCredentials);
            JsonWebToken original = new JsonWebToken(jwtString);
            JsonWebToken swapped = handler.ReplaceTokenHeader(original, original.EncodedHeader);
            var validationParameters = new TokenValidationParameters
            {
                IssuerSigningKey = key,
                ValidateIssuer = false,
                ValidateAudience = false,
                ValidateLifetime = false,
            };

            // Act
            TokenValidationResult result = await handler.ValidateTokenAsync(swapped.EncodedToken, validationParameters);

            // Assert
            Assert.True(result.IsValid);
        }

        [Fact]
        public void JsonWebToken_ReplaceHeader_NullJsonWebToken_Throws()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            string encodedHeader = Base64UrlEncoder.Encode(@"{""alg"":""none""}");

            // Act & Assert
            var exception = Assert.Throws<ArgumentNullException>(() => handler.ReplaceTokenHeader(null, encodedHeader));
            Assert.Equal("jsonWebToken", exception.ParamName);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        public void JsonWebToken_ReplaceHeader_NullOrEmptyHeader_Throws(string encodedHeader)
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var signingCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128))), SecurityAlgorithms.HmacSha256);
            JsonWebToken jsonWebToken = new JsonWebToken(handler.CreateToken(Default.PayloadString, signingCredentials));

            // Act & Assert
            var exception = Assert.Throws<ArgumentNullException>(() => handler.ReplaceTokenHeader(jsonWebToken, encodedHeader));
            Assert.Equal("encodedHeader", exception.ParamName);
        }

        // An encrypted (JWE) token has no reusable plaintext payload, so header replacement must be rejected.
        [Fact]
        public void JsonWebToken_ReplaceHeader_EncryptedToken_Throws()
        {
            // Arrange
            var handler = new JsonWebTokenHandler();
            var signingCredentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(new string('a', 128))), SecurityAlgorithms.HmacSha256);
            var encryptingCredentials = new EncryptingCredentials(KeyingMaterial.RsaSecurityKey_2048, SecurityAlgorithms.RsaPKCS1, SecurityAlgorithms.Aes128CbcHmacSha256);
            var tokenDescriptor = new SecurityTokenDescriptor
            {
                Claims = new Dictionary<string, object> { ["sub"] = "user" },
                SigningCredentials = signingCredentials,
                EncryptingCredentials = encryptingCredentials,
            };
            JsonWebToken jwe = new JsonWebToken(handler.CreateToken(tokenDescriptor));
            string encodedHeader = Base64UrlEncoder.Encode(@"{""alg"":""none""}");

            // Act & Assert
            var exception = Assert.Throws<ArgumentException>(() => handler.ReplaceTokenHeader(jwe, encodedHeader));
            Assert.Contains("IDX14117", exception.Message);
        }

        // Test checks to make sure that the 'Audiences' claim can be successfully retrieved when multiple audiences are present.
        // It also checks that the rest of the claims match up as well
        [Fact]
        public void CompareJwtSecurityTokenWithJsonSecurityTokenMultipleAudiences()
        {
            var context = new CompareContext();
            string payload = @"{""aud"":[""http://Default.Audience.com"", ""http://Default.Audience1.com"", ""http://Default.Audience2.com"", ""http://Default.Audience3.com"", ""http://Default.Audience4.com""]}";
            string header = "{}";
            var jsonWebToken = new JsonWebToken(header, payload);
            var jwtSecurityToken = new JwtSecurityToken($"{Base64UrlEncoder.Encode(header)}.{Base64UrlEncoder.Encode(payload)}.");
            IdentityComparer.AreEqual(jsonWebToken.Claims, jwtSecurityToken.Claims);
            IdentityComparer.AreEqual(jsonWebToken.Audiences, jwtSecurityToken.Audiences, context);
            TestUtilities.AssertFailIfErrors(context);
        }

        // This test ensures audience values are skipping nulls as expected.
        [Theory, MemberData(nameof(CheckAudienceValuesTheoryData), DisableDiscoveryEnumeration = true)]
        public void CheckAudienceValues(GetPayloadValueTheoryData theoryData)
        {
            CompareContext context = TestUtilities.WriteHeader($"{this}.CheckAudienceValues", theoryData);
            try
            {
                JsonWebToken jsonWebToken = new JsonWebToken(theoryData.Json);
                MethodInfo method = typeof(JsonWebToken).GetMethod("GetPayloadValue");
                MethodInfo generic = method.MakeGenericMethod(theoryData.PropertyType);
                object[] parameters = new object[] { theoryData.PropertyName };
                var audiences = generic.Invoke(jsonWebToken, parameters);

                if (!IdentityComparer.AreEqual(jsonWebToken.Audiences, theoryData.PropertyValue, context))
                    context.AddDiff($"jsonWebToken.Audiences != theoryData.PropertyValue: '{jsonWebToken.Audiences}' != '{theoryData.PropertyValue}'.");

                if (theoryData.ClaimValue != null)
                    if (!IdentityComparer.AreEqual(audiences, theoryData.ClaimValue, context))
                        context.AddDiff($"audiences != theoryData.ClaimValue: '{audiences}' != '{theoryData.ClaimValue}'.");

                theoryData.ExpectedException.ProcessNoException(context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex.InnerException, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<GetPayloadValueTheoryData> CheckAudienceValuesTheoryData
        {
            get
            {
                var theoryData = new TheoryData<GetPayloadValueTheoryData>();

                theoryData.Add(new GetPayloadValueTheoryData("stringFromSingleAsObject")
                {
                    ClaimValue = "audience",
                    PropertyName = "aud",
                    PropertyType = typeof(object),
                    PropertyValue = new List<string> { "audience" },
                    Json = JsonUtilities.CreateUnsignedToken("aud", "audience")
                });

                theoryData.Add(new GetPayloadValueTheoryData("stringFromSingleInList")
                {
                    ClaimValue = "audience",
                    PropertyName = "aud",
                    PropertyType = typeof(string),
                    PropertyValue = new List<string> { "audience" },
                    Json = JsonUtilities.CreateUnsignedToken("aud", new List<string> { "audience" })
                });

                theoryData.Add(new GetPayloadValueTheoryData("stringFromMultipeInList")
                {
                    ClaimValue = "audience",
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "aud",
                    PropertyValue = new List<string> { "audience", "audience2" },
                    PropertyType = typeof(string),
                    Json = JsonUtilities.CreateUnsignedToken("aud", new List<string> { "audience", "audience2" })
                });

                theoryData.Add(new GetPayloadValueTheoryData("stringTwoNulloneNonNull")
                {
                    ClaimValue = "audience1",
                    PropertyName = "aud",
                    PropertyValue = new List<string> { "audience1" },
                    PropertyType = typeof(string),
                    Json = JsonUtilities.CreateUnsignedToken("aud", new List<string> { null, "audience1", null })
                });

                theoryData.Add(new GetPayloadValueTheoryData("stringFromCollection")
                {
                    ClaimValue = "audience",
                    PropertyName = "aud",
                    PropertyType = typeof(string),
                    PropertyValue = new Collection<string> { "audience" },
                    Json = JsonUtilities.CreateUnsignedToken("aud", new Collection<string> { "audience" })
                });

                theoryData.Add(new GetPayloadValueTheoryData("singleNull")
                {
                    ClaimValue = new List<string>(),
                    PropertyName = "aud",
                    PropertyValue = new List<string>(),
                    PropertyType = typeof(List<string>),
                    Json = JsonUtilities.CreateUnsignedToken("aud", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("twoNull")
                {
                    ClaimValue = new List<string>(),
                    PropertyName = "aud",
                    PropertyValue = new List<string>(),
                    PropertyType = typeof(List<string>),
                    Json = JsonUtilities.CreateUnsignedToken("aud", new List<string> { null, null })
                });

                theoryData.Add(new GetPayloadValueTheoryData("singleNonNull")
                {
                    ClaimValue = new List<string> { "audience" },
                    PropertyName = "aud",
                    PropertyValue = new List<string> { "audience" },
                    PropertyType = typeof(List<string>),
                    Json = JsonUtilities.CreateUnsignedToken("aud", "audience")
                });

                theoryData.Add(new GetPayloadValueTheoryData("twoNulloneNonNull")
                {
                    ClaimValue = new List<string> { "audience1" },
                    PropertyName = "aud",
                    PropertyValue = new List<string> { "audience1" },
                    PropertyType = typeof(List<string>),
                    Json = JsonUtilities.CreateUnsignedToken("aud", new List<string> { null, "audience1", null })
                });

                return theoryData;
            }
        }

        // Checks that null values are processed properly for strings, type mismatches throw expected exception.
        [Theory, MemberData(nameof(GetTokenPropertyTheoryData), DisableDiscoveryEnumeration = true)]
        public void GetTokenProperty(GetPayloadValueTheoryData theoryData)
        {
            CompareContext context = TestUtilities.WriteHeader($"{this}.GetTokenProperty", theoryData);
            try
            {
                JsonWebToken jsonWebToken = new JsonWebToken(theoryData.Json);
                string payload = Base64UrlEncoder.Decode(jsonWebToken.EncodedPayload);
                PropertyInfo property = typeof(JsonWebToken).GetProperty(theoryData.PropertyName, theoryData.PropertyType);
                MethodInfo method = property.GetGetMethod();
                var retVal = method.Invoke(jsonWebToken, null);

                theoryData.ExpectedException.ProcessNoException(context);
                IdentityComparer.AreEqual(retVal, theoryData.PropertyValue, context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex.InnerException, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<GetPayloadValueTheoryData> GetTokenPropertyTheoryData
        {
            get
            {
                var theoryData = new TheoryData<GetPayloadValueTheoryData>();

                #region header
                theoryData.Add(new GetPayloadValueTheoryData("Alg")
                {
                    PropertyName = "Alg",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("alg", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Alg_Int")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11022:"),
                    PropertyName = "Alg",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("alg", 1, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Cty")
                {
                    PropertyName = "Cty",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("cty", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Enc")
                {
                    PropertyName = "Enc",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("enc", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Kid")
                {
                    PropertyName = "Kid",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("kid", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Typ")
                {
                    PropertyName = "Typ",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("typ", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("X5t")
                {
                    PropertyName = "X5t",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("x5t", null, "iss", "issuer")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Zip")
                {
                    PropertyName = "Zip",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("zip", null, "iss", "issuer")
                });
                #endregion

                #region payload
                theoryData.Add(new GetPayloadValueTheoryData("Actor")
                {
                    PropertyName = "Actor",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("actort", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Audiences")
                {
                    PropertyName = "Audiences",
                    PropertyType = typeof(IEnumerable<string>),
                    PropertyValue = new List<string>(),
                    Json = JsonUtilities.CreateUnsignedToken("aud", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Azp")
                {
                    PropertyName = "Azp",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("azp", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Azp_Int")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11022:"),
                    PropertyName = "Azp",
                    PropertyType = typeof(string),
                    Json = JsonUtilities.CreateUnsignedToken("azp", 1)
                });


                theoryData.Add(new GetPayloadValueTheoryData("Issuer")
                {
                    PropertyName = "Issuer",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("iss", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IssuedAt")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11020:"),
                    PropertyName = "IssuedAt",
                    PropertyType = typeof(DateTime),
                    Json = JsonUtilities.CreateUnsignedToken("iat", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IssuedAt_String")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11020:"),
                    PropertyName = "IssuedAt",
                    PropertyType = typeof(DateTime),
                    Json = JsonUtilities.CreateUnsignedToken("iat", "apple")
                });

                theoryData.Add(new GetPayloadValueTheoryData("Id")
                {
                    PropertyName = "Id",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("jti", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Subject")
                {
                    PropertyName = "Subject",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("sub", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ValidFrom")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11020:"),
                    PropertyName = "ValidFrom",
                    PropertyType = typeof(DateTime),
                    Json = JsonUtilities.CreateUnsignedToken("nbf", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ValidTo")
                {
                    ExpectedException = new ExpectedException(typeof(System.Text.Json.JsonException), "IDX11020:"),
                    PropertyName = "ValidTo",
                    PropertyType = typeof(DateTime),
                    Json = JsonUtilities.CreateUnsignedToken("exp", null)
                });
                #endregion

                return theoryData;
            }
        }

        // This test ensures that TryGetPayloadValue does not throw
        // No need to check for equal as GetPayloadValue does that
        [Theory, MemberData(nameof(GetPayloadValueTheoryData), DisableDiscoveryEnumeration = true)]
        public void TryGetPayloadValue(GetPayloadValueTheoryData theoryData)
        {
            CompareContext context = TestUtilities.WriteHeader($"{this}.TryGetPayloadValue", theoryData);
            string payload = null;
            try
            {
                JsonWebToken jsonWebToken = new JsonWebToken(theoryData.Json);
                payload = Base64UrlEncoder.Decode(jsonWebToken.EncodedPayload);
                MethodInfo method = typeof(JsonWebToken).GetMethod("TryGetPayloadValue");
                MethodInfo generic = method.MakeGenericMethod(theoryData.PropertyType);
                object[] parameters = new object[] { theoryData.PropertyName, null };
                var retVal = generic.Invoke(jsonWebToken, parameters);
            }
            catch (Exception ex)
            {
                context.AddDiff($"TryGetPayloadValue: payload: '{payload}'.  threw an exception: {ex.GetType()}: {ex.Message}");
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<string> InvalidIntegerArrayTheoryData => new TheoryData<string>
        {
            { "[\"a\"]" },
            { "[true]" },
            { "[false]" },
            { "[null]" },
            { "[1,\"2\"]" },
            { "[\"1\",2]" },
            { "[{}]" },
            { "[[1]]" },
            { "[1.5]" },
            { "[\"1\"]" }
        };

        public static TheoryData<string, bool, int[]> IntArrayValueTheoryData
        {
            get
            {
                var theoryData = new TheoryData<string, bool, int[]>();
                foreach (string json in InvalidIntegerArrayTheoryData)
                    theoryData.Add(json, false, null);

                theoryData.Add("[2147483648]", false, null);
                theoryData.Add("[-2147483649]", false, null);
                theoryData.Add("[1,2]", true, new[] { 1, 2 });
                theoryData.Add("[2147483647,-2147483648]", true, new[] { int.MaxValue, int.MinValue });
                theoryData.Add("[0]", true, new[] { 0 });
                theoryData.Add("[-1]", true, new[] { -1 });
                theoryData.Add("[]", true, Array.Empty<int>());
                theoryData.Add("5", true, new[] { 5 });
                theoryData.Add("\"a\"", false, null);
                theoryData.Add("null", true, null);
                theoryData.Add(null, false, null);
                return theoryData;
            }
        }

        [Theory, MemberData(nameof(IntArrayValueTheoryData))]
        public void TryGetPayloadValueIntArray(string jsonValue, bool expectedFound, int[] expected)
        {
            // Arrange
            string json = jsonValue is null ? "{}" : "{\"ids\":" + jsonValue + "}";
            var token = new JsonWebToken(json, json);

            // Act
            bool payloadFound = token.TryGetPayloadValue("ids", out int[] payloadValue);
            bool headerFound = token.TryGetHeaderValue("ids", out int[] headerValue);

            // Assert
            Assert.Equal(expectedFound, payloadFound);
            Assert.Equal(expectedFound, headerFound);
            Assert.Equal(expected, payloadValue);
            Assert.Equal(expected, headerValue);
        }

        public static TheoryData<string, bool, long[]> LongArrayValueTheoryData
        {
            get
            {
                var theoryData = new TheoryData<string, bool, long[]>();
                foreach (string json in InvalidIntegerArrayTheoryData)
                    theoryData.Add(json, false, null);

                theoryData.Add("[9223372036854775808]", false, null);
                theoryData.Add("[1,2]", true, new[] { 1L, 2L });
                theoryData.Add("[9223372036854775807,-9223372036854775808]", true, new[] { long.MaxValue, long.MinValue });
                theoryData.Add("[0]", true, new[] { 0L });
                theoryData.Add("[-1]", true, new[] { -1L });
                theoryData.Add("[]", true, Array.Empty<long>());
                theoryData.Add("5", true, new[] { 5L });
                theoryData.Add("\"a\"", false, null);
                theoryData.Add("null", true, null);
                theoryData.Add(null, false, null);
                return theoryData;
            }
        }

        [Theory, MemberData(nameof(LongArrayValueTheoryData))]
        public void TryGetPayloadValueLongArray(string jsonValue, bool expectedFound, long[] expected)
        {
            // Arrange
            string json = jsonValue is null ? "{}" : "{\"ids\":" + jsonValue + "}";
            var token = new JsonWebToken(json, json);

            // Act
            bool payloadFound = token.TryGetPayloadValue("ids", out long[] payloadValue);
            bool headerFound = token.TryGetHeaderValue("ids", out long[] headerValue);

            // Assert
            Assert.Equal(expectedFound, payloadFound);
            Assert.Equal(expectedFound, headerFound);
            Assert.Equal(expected, payloadValue);
            Assert.Equal(expected, headerValue);
        }

        [Theory, MemberData(nameof(InvalidIntegerArrayTheoryData))]
        public void GetPayloadValueInvalidIntegerArray(string jsonValue)
        {
            // Arrange
            var token = new JsonWebToken("{\"alg\":\"none\"}", "{\"ids\":" + jsonValue + ",\"name\":\"Ada\"}");

            // Act
            bool found = token.TryGetPayloadValue("name", out int scalar);
            var scalarException = Assert.Throws<ArgumentException>(() => token.GetPayloadValue<int>("name"));
            var intArrayException = Assert.Throws<ArgumentException>(() => token.GetPayloadValue<int[]>("ids"));
            var longArrayException = Assert.Throws<ArgumentException>(() => token.GetPayloadValue<long[]>("ids"));

            // Assert
            Assert.False(found);
            Assert.Equal(default, scalar);
            Assert.StartsWith("IDX14305:", scalarException.Message);
            Assert.StartsWith("IDX14305:", intArrayException.Message);
            Assert.StartsWith("IDX14305:", longArrayException.Message);
        }

        public static TheoryData<string> StringCollectionDictionaryValueTheoryData => new TheoryData<string>
        {
            { "\"a\"" },
            { "5" },
            { "true" },
            { "false" },
            { "null" },
            { "{}" }
        };

        [Theory, MemberData(nameof(StringCollectionDictionaryValueTheoryData))]
        public void TryGetPayloadValueStringCollectionDictionaryRejectsNonArray(string jsonValue)
        {
            // Arrange
            string json = "{\"items\":{\"valid\":[],\"invalid\":" + jsonValue + "}}";
            var token = new JsonWebToken(json, json);

            // Act / Assert
            Assert.False(token.TryGetPayloadValue("items", out Dictionary<string, string[]> arrays));
            Assert.Null(arrays);
            Assert.False(token.TryGetPayloadValue("items", out Dictionary<string, List<string>> lists));
            Assert.Null(lists);
            Assert.False(token.TryGetPayloadValue("items", out Dictionary<string, Collection<string>> collections));
            Assert.Null(collections);
            Assert.False(token.TryGetHeaderValue("items", out Dictionary<string, string[]> headerArrays));
            Assert.Null(headerArrays);
            Assert.False(token.TryGetHeaderValue("items", out Dictionary<string, List<string>> headerLists));
            Assert.Null(headerLists);
            Assert.False(token.TryGetHeaderValue("items", out Dictionary<string, Collection<string>> headerCollections));
            Assert.Null(headerCollections);
        }

        [Fact]
        public void TryGetPayloadValueStringCollectionDictionaryPreservesArrays()
        {
            // Arrange
            var token = new JsonWebToken("{\"alg\":\"none\"}", "{\"items\":{\"values\":[\"a\",1,true,null,{},[]],\"empty\":[]}}");
            string[] expected = { "a", "1", "true", "null", "{}", "[]" };

            // Act / Assert
            Assert.True(token.TryGetPayloadValue("items", out Dictionary<string, string[]> arrays));
            Assert.Equal(expected, arrays["values"]);
            Assert.Empty(arrays["empty"]);
            Assert.True(token.TryGetPayloadValue("items", out Dictionary<string, List<string>> lists));
            Assert.Equal(expected, lists["values"]);
            Assert.Empty(lists["empty"]);
            Assert.True(token.TryGetPayloadValue("items", out Dictionary<string, Collection<string>> collections));
            Assert.Equal(expected, collections["values"]);
            Assert.Empty(collections["empty"]);
        }

        public static TheoryData<bool> IntegerArrayReaderTheoryData => new TheoryData<bool>
        {
            { false },
            { true }
        };

        [Theory, MemberData(nameof(IntegerArrayReaderTheoryData))]
        public void IntegerArrayEncodedTokenEntryPointsPreserveState(bool useHandler)
        {
            // Arrange
            string json = "{\"alg\":\"none\",\"ids\":[1,\"x\",3],\"good\":[1,2],\"IDs\":[7]}";
            string encoded = Base64UrlEncoder.Encode(json) + "." + Base64UrlEncoder.Encode(json) + ".";
            var token = useHandler ? new JsonWebTokenHandler().ReadJsonWebToken(encoded) : new JsonWebToken(encoded);
            int[] integers = { 99 };
            long[] longs = { 99 };

            // Act / Assert
            for (int i = 0; i < 2; i++)
            {
                Assert.False(token.TryGetPayloadValue("ids", out integers));
                Assert.Null(integers);
                Assert.False(token.TryGetPayloadValue("ids", out longs));
                Assert.Null(longs);
                Assert.False(token.TryGetValue("ids", out integers));
                Assert.Null(integers);
                Assert.False(token.TryGetValue("ids", out longs));
                Assert.Null(longs);
                Assert.False(token.TryGetHeaderValue("ids", out integers));
                Assert.Null(integers);
                Assert.False(token.TryGetHeaderValue("ids", out longs));
                Assert.Null(longs);
            }

            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetHeaderValue<int[]>("ids")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetHeaderValue<long[]>("ids")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetPayloadValue<int[]>("ids")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetPayloadValue<long[]>("ids")).Message);
            Assert.True(token.TryGetPayloadValue("ids", out string[] strings));
            Assert.Equal(new[] { "1", "x", "3" }, strings);
            Assert.True(token.TryGetPayloadValue("ids", out object value));
            Assert.Equal("[1,\"x\",3]", Assert.IsType<JsonElement>(value).GetRawText());
            Assert.True(token.TryGetPayloadValue("ids", out List<object> objects));
            Assert.Equal(new object[] { 1, "x", 3 }, objects);
            Assert.Equal(new[] { "1", "x", "3" }, token.GetHeaderValue<string[]>("ids"));
            Assert.Equal(new[] { "1", "x", "3" }, token.GetPayloadValue<string[]>("ids"));
            Assert.True(token.TryGetPayloadValue("good", out integers));
            Assert.Equal(new[] { 1, 2 }, integers);
            Assert.True(token.TryGetHeaderValue("good", out longs));
            Assert.Equal(new[] { 1L, 2L }, longs);
            Assert.True(token.TryGetPayloadValue("IDs", out integers));
            Assert.Equal(new[] { 7 }, integers);
        }

        public static TheoryData<string, bool, int[], long[]> IntegerArrayAdditionalValueTheoryData => new TheoryData<string, bool, int[], long[]>
        {
            { "[1,\"x\",3]", false, null, null },
            { "[" + string.Join(",", Enumerable.Range(1, 128)) + ",\"x\"]", false, null, null },
            { "[-0]", true, new[] { 0 }, new[] { 0L } },
            { "[1e2]", false, null, null },
            { "[1.0]", false, null, null },
            { "[1E+2]", false, null, null },
            { "[ 1 , 2 ]", true, new[] { 1, 2 }, new[] { 1L, 2L } },
            { "[-9223372036854775809]", false, null, null }
        };

        [Theory, MemberData(nameof(IntegerArrayAdditionalValueTheoryData))]
        public void IntegerArrayAdditionalValues(string jsonValue, bool expectedFound, int[] expectedIntegers, long[] expectedLongs)
        {
            // Arrange
            string json = "{\"ids\":" + jsonValue + "}";
            var token = new JsonWebToken(json, json);

            // Act / Assert
            Assert.Equal(expectedFound, token.TryGetPayloadValue("ids", out int[] integers));
            Assert.Equal(expectedIntegers, integers);
            Assert.Equal(expectedFound, token.TryGetPayloadValue("ids", out long[] longs));
            Assert.Equal(expectedLongs, longs);
            Assert.Equal(expectedFound, token.TryGetHeaderValue("ids", out integers));
            Assert.Equal(expectedIntegers, integers);
            Assert.Equal(expectedFound, token.TryGetHeaderValue("ids", out longs));
            Assert.Equal(expectedLongs, longs);
        }

        public static TheoryData<string, bool, int[]> IntegerArrayClaimNameTheoryData => new TheoryData<string, bool, int[]>
        {
            { "{\"ids\":[0],\"ids\":[1,2]}", true, new[] { 1, 2 } },
            { "{\"ids\":[\"x\"],\"ids\":[1,2]}", true, new[] { 1, 2 } },
            { "{\"ids\":[1,2],\"ids\":[\"x\"]}", false, null },
            { "{\"Ids\":[9]}", false, null },
            { "{\"Ids\":[9],\"ids\":[1,2]}", true, new[] { 1, 2 } },
            { "{\"ids\":[1,2],\"IDS\":[9]}", true, new[] { 1, 2 } }
        };

        [Theory, MemberData(nameof(IntegerArrayClaimNameTheoryData))]
        public void IntegerArrayClaimNames(string json, bool expectedFound, int[] expected)
        {
            // Arrange
            var token = new JsonWebToken(json, json);
            long[] expectedLongs = expected?.Select(value => (long)value).ToArray();

            // Act / Assert
            Assert.Equal(expectedFound, token.TryGetPayloadValue("ids", out int[] integers));
            Assert.Equal(expected, integers);
            Assert.Equal(expectedFound, token.TryGetHeaderValue("ids", out integers));
            Assert.Equal(expected, integers);
            Assert.Equal(expectedFound, token.TryGetPayloadValue("ids", out long[] longs));
            Assert.Equal(expectedLongs, longs);
            Assert.Equal(expectedFound, token.TryGetHeaderValue("ids", out longs));
            Assert.Equal(expectedLongs, longs);
        }

        [Theory, MemberData(nameof(StringCollectionDictionaryValueTheoryData))]
        public void StringCollectionDictionaryGettersUseConversionException(string jsonValue)
        {
            // Arrange
            string json = "{\"items\":{\"invalid\":" + jsonValue + "}}";
            var token = new JsonWebToken(json, json);

            // Act / Assert
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetPayloadValue<Dictionary<string, string[]>>("items")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetHeaderValue<Dictionary<string, string[]>>("items")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetPayloadValue<Dictionary<string, List<string>>>("items")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetHeaderValue<Dictionary<string, List<string>>>("items")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetPayloadValue<Dictionary<string, Collection<string>>>("items")).Message);
            Assert.StartsWith("IDX14305:", Assert.Throws<ArgumentException>(() => token.GetHeaderValue<Dictionary<string, Collection<string>>>("items")).Message);
        }

        [Theory, MemberData(nameof(IntegerArrayReaderTheoryData))]
        public void StringCollectionDictionaryEncodedTokenEntryPoints(bool useHandler)
        {
            // Arrange
            string json = "{\"alg\":\"none\",\"items\":{\"values\":[\"a\",1,true,null,{},[]],\"empty\":[]},\"empty\":{},\"bad\":{\"valid\":[],\"invalid\":5}}";
            string encoded = Base64UrlEncoder.Encode(json) + "." + Base64UrlEncoder.Encode(json) + ".";
            var token = useHandler ? new JsonWebTokenHandler().ReadJsonWebToken(encoded) : new JsonWebToken(encoded);
            string[] expected = { "a", "1", "true", "null", "{}", "[]" };
            var arrays = new Dictionary<string, string[]> { { "previous", expected } };
            var lists = new Dictionary<string, List<string>> { { "previous", expected.ToList() } };
            var collections = new Dictionary<string, Collection<string>> { { "previous", new Collection<string>(expected) } };

            // Act / Assert
            Assert.False(token.TryGetValue("bad", out arrays));
            Assert.Null(arrays);
            Assert.False(token.TryGetValue("bad", out lists));
            Assert.Null(lists);
            Assert.False(token.TryGetValue("bad", out collections));
            Assert.Null(collections);
            Assert.Equal(expected, token.GetHeaderValue<Dictionary<string, string[]>>("items")["values"]);
            Assert.Equal(expected, token.GetHeaderValue<Dictionary<string, List<string>>>("items")["values"]);
            Assert.Equal(expected, token.GetHeaderValue<Dictionary<string, Collection<string>>>("items")["values"]);
            Assert.Equal(expected, token.GetPayloadValue<Dictionary<string, string[]>>("items")["values"]);
            Assert.Equal(expected, token.GetPayloadValue<Dictionary<string, List<string>>>("items")["values"]);
            Assert.Equal(expected, token.GetPayloadValue<Dictionary<string, Collection<string>>>("items")["values"]);
            Assert.Empty(token.GetPayloadValue<Dictionary<string, string[]>>("empty"));
            Assert.Empty(token.GetPayloadValue<Dictionary<string, List<string>>>("empty"));
            Assert.Empty(token.GetPayloadValue<Dictionary<string, Collection<string>>>("empty"));
        }

        [Theory, MemberData(nameof(GetPayloadSubClaimValueTheoryData), DisableDiscoveryEnumeration = true)]
        public void GetPayloadSubClaimValue(GetPayloadValueTheoryData theoryData)
        {
            CompareContext context = TestUtilities.WriteHeader($"{this}.GetPayloadSubClaimValue", theoryData);
            try
            {
                JsonWebToken jsonWebToken = new JsonWebToken(theoryData.Json);
                string payload = Base64UrlEncoder.Decode(jsonWebToken.EncodedPayload);
                MethodInfo method = typeof(JsonWebToken).GetMethod("GetPayloadValue");
                MethodInfo generic = method.MakeGenericMethod(theoryData.PropertyType);
                object[] parameters = new object[] { theoryData.PropertyName };
                var retVal = generic.Invoke(jsonWebToken, parameters);

                theoryData.ExpectedException.ProcessNoException(context);
                IdentityComparer.AreEqual(retVal, theoryData.PropertyValue, context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex.InnerException, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<GetPayloadValueTheoryData> GetPayloadSubClaimValueTheoryData
        {
            get
            {
                var theoryData = new TheoryData<GetPayloadValueTheoryData>();
                string[] stringArray = new string[] { "string1", "string2" };
                object propertyValue = new Dictionary<string, string[]> { { "stringArray", stringArray } };

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsString")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(string),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("sub", null)
                });
                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsBoolTrue")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(bool),
                    PropertyValue = true,
                    Json = JsonUtilities.CreateUnsignedToken("sub", true),
                    ExpectedException = ExpectedException.JsonException("IDX11020:")
                });
                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsBoolFalse")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(bool),
                    PropertyValue = false,
                    Json = JsonUtilities.CreateUnsignedToken("sub", false),
                    ExpectedException = ExpectedException.JsonException("IDX11020:")
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsArray")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(string[]),
                    PropertyValue = stringArray,
                    Json = JsonUtilities.CreateUnsignedToken("sub", stringArray),
                    ExpectedException = ExpectedException.JsonException("IDX11020:")
                });
                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsObject")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(object),
                    PropertyValue = propertyValue,
                    Json = JsonUtilities.CreateUnsignedToken("sub", propertyValue),
                    ExpectedException = ExpectedException.JsonException("IDX11020:")
                });
                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsDouble")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(double),
                    PropertyValue = 622.101,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 622.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsDecimal")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(decimal),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsFloat")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(float),
                    PropertyValue = 42.1,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 42.1)
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsInteger")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(int),
                    PropertyValue = 42,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsUInt")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(uint),
                    PropertyValue = 540,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 540)
                });

                theoryData.Add(new GetPayloadValueTheoryData("SubjectAsUlong")
                {
                    PropertyName = "sub",
                    PropertyType = typeof(ulong),
                    PropertyValue = 642,
                    Json = JsonUtilities.CreateUnsignedToken("sub", 642)
                });

                return theoryData;
            }

        }

        // This test ensures that accessing claims from the payload works as expected.
        [Theory, MemberData(nameof(GetPayloadValueTheoryData), DisableDiscoveryEnumeration = true)]
        public void GetPayloadValue(GetPayloadValueTheoryData theoryData)
        {
            CompareContext context = TestUtilities.WriteHeader($"{this}.GetPayloadValue", theoryData);
            try
            {
                JsonWebToken jsonWebToken = new JsonWebToken(theoryData.Json);
                string payload = Base64UrlEncoder.Decode(jsonWebToken.EncodedPayload);
                MethodInfo method = typeof(JsonWebToken).GetMethod("GetPayloadValue");
                MethodInfo generic = method.MakeGenericMethod(theoryData.PropertyType);
                object[] parameters = new object[] { theoryData.PropertyName };
                var retVal = generic.Invoke(jsonWebToken, parameters);

                theoryData.ExpectedException.ProcessNoException(context);
                IdentityComparer.AreEqual(retVal, theoryData.PropertyValue, context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex.InnerException, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<GetPayloadValueTheoryData> GetPayloadValueTheoryData
        {
            get
            {
                var theoryData = new TheoryData<GetPayloadValueTheoryData>();
                DateTime dateTime = DateTime.UtcNow;

                #region simple types from string
                theoryData.Add(new GetPayloadValueTheoryData("stringFromDateTime")
                {
                    PropertyName = "stringFromDateTime",
                    PropertyType = typeof(string),
                    PropertyValue = dateTime.ToString("o", CultureInfo.InvariantCulture),
                    Json = JsonUtilities.CreateUnsignedToken("stringFromDateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("stringFromDateTimeString")
                {
                    PropertyName = "stringFromDateTime",
                    PropertyType = typeof(string),
                    PropertyValue = dateTime.ToString("o", CultureInfo.InvariantCulture),
                    Json = JsonUtilities.CreateUnsignedToken("stringFromDateTime", dateTime.ToString("o", CultureInfo.InvariantCulture))
                });

                theoryData.Add(new GetPayloadValueTheoryData("dateTimeFromString")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(DateTime),
                    PropertyValue = dateTime,
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime.ToString("o", CultureInfo.InvariantCulture))
                });

                theoryData.Add(new GetPayloadValueTheoryData("tRueFromString")
                {
                    PropertyName = "tRue",
                    PropertyType = typeof(bool),
                    PropertyValue = true,
                    Json = JsonUtilities.CreateUnsignedToken("tRue", "tRue")
                });

                theoryData.Add(new GetPayloadValueTheoryData("trueFromString")
                {
                    PropertyName = "true",
                    PropertyType = typeof(bool),
                    PropertyValue = true,
                    Json = JsonUtilities.CreateUnsignedToken("true", "true")
                });

                theoryData.Add(new GetPayloadValueTheoryData("FalseFromString")
                {
                    PropertyName = "False",
                    PropertyType = typeof(bool),
                    PropertyValue = false,
                    Json = JsonUtilities.CreateUnsignedToken("False", "False")
                });

                theoryData.Add(new GetPayloadValueTheoryData("doubleFromString")
                {
                    PropertyName = "double",
                    PropertyType = typeof(double),
                    PropertyValue = 622.101,
                    Json = JsonUtilities.CreateUnsignedToken("double", "622.101")
                });

                theoryData.Add(new GetPayloadValueTheoryData("decimalFromString")
                {
                    PropertyName = "decimal",
                    PropertyType = typeof(decimal),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("decimal", "422.101")
                });

                theoryData.Add(new GetPayloadValueTheoryData("floatFromString")
                {
                    PropertyName = "float",
                    PropertyType = typeof(float),
                    PropertyValue = 42.1,
                    Json = JsonUtilities.CreateUnsignedToken("float", "42.1")
                });

                theoryData.Add(new GetPayloadValueTheoryData("integerFromString")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(int),
                    PropertyValue = 42,
                    Json = JsonUtilities.CreateUnsignedToken("integer", "42")
                });

                theoryData.Add(new GetPayloadValueTheoryData("uintFromString")
                {
                    PropertyName = "uint",
                    PropertyType = typeof(uint),
                    PropertyValue = 540,
                    Json = JsonUtilities.CreateUnsignedToken("uint", "540")
                });

                theoryData.Add(new GetPayloadValueTheoryData("ulongFromString")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(ulong),
                    PropertyValue = 642,
                    Json = JsonUtilities.CreateUnsignedToken("ulong", "642")
                });
                #endregion

                #region simple types
                theoryData.Add(new GetPayloadValueTheoryData("dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(DateTime),
                    PropertyValue = dateTime,
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("null")
                {
                    PropertyName = "null",
                    PropertyType = typeof(object),
                    PropertyValue = null,
                    Json = JsonUtilities.CreateUnsignedToken("null", null)
                });

                theoryData.Add(new GetPayloadValueTheoryData("true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(bool),
                    PropertyValue = true,
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("false")
                {
                    PropertyName = "false",
                    PropertyType = typeof(bool),
                    PropertyValue = false,
                    Json = JsonUtilities.CreateUnsignedToken("false", false)
                });

                theoryData.Add(new GetPayloadValueTheoryData("double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(double),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("decimal")
                {
                    PropertyName = "decimal",
                    PropertyType = typeof(decimal),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("decimal", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("float")
                {
                    PropertyName = "float",
                    PropertyType = typeof(float),
                    PropertyValue = 42.1,
                    Json = JsonUtilities.CreateUnsignedToken("float", 42.1)
                });

                theoryData.Add(new GetPayloadValueTheoryData("integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(int),
                    PropertyValue = 42,
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("uint")
                {
                    PropertyName = "uint",
                    PropertyType = typeof(uint),
                    PropertyValue = 42,
                    Json = JsonUtilities.CreateUnsignedToken("uint", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(ulong),
                    PropertyValue = 42,
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(string),
                    PropertyValue = "property",
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });

                theoryData.Add(new GetPayloadValueTheoryData("enum")
                {
                    PropertyName = "enum",
                    PropertyType = typeof(SampleEnum),
                    PropertyValue = "Option1",
                    Json = JsonUtilities.CreateUnsignedToken("enum", "option1")
                });

                theoryData.Add(new GetPayloadValueTheoryData("enum_caseinsensitive")
                {
                    PropertyName = "enum",
                    PropertyType = typeof(SampleEnum),
                    PropertyValue = "option1",
                    Json = JsonUtilities.CreateUnsignedToken("enum", "option1")
                });

                Guid guid = Guid.NewGuid();
                theoryData.Add(new GetPayloadValueTheoryData("guid")
                {
                    PropertyName = "guid",
                    PropertyType = typeof(string),
                    PropertyValue = guid.ToString(),
                    Json = JsonUtilities.CreateUnsignedToken("guid", guid)
                });
                #endregion

                #region collection of strings from simple types

                #region string[]
                theoryData.Add(new GetPayloadValueTheoryData("string[]dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { dateTime.ToString("o", CultureInfo.InvariantCulture) },
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string[]true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { "True" },
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string[]double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { "422.101" },
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string[]integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string[]ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("string[]string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(string[]),
                    PropertyValue = new string[] { "property" },
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });
                #endregion

                #region List:string
                theoryData.Add(new GetPayloadValueTheoryData("List<string>dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { dateTime.ToString("o", CultureInfo.InvariantCulture) },
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("List<string>true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { "True" },
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("List<string>double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { "422.101" },
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("List<string>integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("List<string>ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("List<string>string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(List<string>),
                    PropertyValue = new List<string> { "property" },
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });
                #endregion

                #region Collection:string
                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { dateTime.ToString("o", CultureInfo.InvariantCulture) },
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { "True" },
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { "422.101" },
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("Collection<string>string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = new Collection<string> { "property" },
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });
                #endregion

                #region IList:string
                theoryData.Add(new GetPayloadValueTheoryData("IList<string>dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { dateTime.ToString("o", CultureInfo.InvariantCulture) },
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IList<string>true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { "True" },
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IList<string>double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { "422.101" },
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IList<string>integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IList<string>ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IList<string>string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = new List<string> { "property" },
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });
                #endregion

                #region ICollection:string
                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>dateTime")
                {
                    PropertyName = "dateTime",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { dateTime.ToString("o", CultureInfo.InvariantCulture) },
                    Json = JsonUtilities.CreateUnsignedToken("dateTime", dateTime)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>true")
                {
                    PropertyName = "true",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { "True" },
                    Json = JsonUtilities.CreateUnsignedToken("true", true)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>double")
                {
                    PropertyName = "double",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { "422.101" },
                    Json = JsonUtilities.CreateUnsignedToken("double", 422.101)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>integer")
                {
                    PropertyName = "integer",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("integer", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>ulong")
                {
                    PropertyName = "ulong",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { "42" },
                    Json = JsonUtilities.CreateUnsignedToken("ulong", 42)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollection<string>string")
                {
                    PropertyName = "string",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = new Collection<string> { "property" },
                    Json = JsonUtilities.CreateUnsignedToken("string", "property")
                });
                #endregion

                #endregion

                #region complex types, dictionary, list, array, collection
                List<string> listStrings = new List<string> { "listValue1", "listValue2" };
                List<object> listObjects = new List<object> { "listValue1", "listValue2" };
                Collection<string> collectionStrings = new Collection<string> { "collectionValue1", "collectionValue2" };
                Collection<object> collectionObjects = new Collection<object> { "collectionValue1", "collectionValue2" };
                string[] arrayStrings = new string[] { "arrayValue1", "arrayValue2" };
                string[] arrayIntAsStrings = new string[] { "1", "2", "3" };
                object[] arrayObjects = new object[] { "arrayValue1", "arrayValue2" };
                object[] arrayMixed = new object[] { 1, "2", 3 };
                object[] arrayIntAsObjects = new object[] { 1, 2, 3 };
                int[] arrayInts = new int[] { 1, 2, 3 };

                object propertyValue = new Dictionary<string, string[]>
                {
                    ["property1"] = arrayStrings
                };

                theoryData.Add(new GetPayloadValueTheoryData("DictionaryWithArrayOfStrings")
                {
                    PropertyName = "a",
                    PropertyType = typeof(Dictionary<string, string[]>),
                    PropertyValue = propertyValue,
                    Json = JsonUtilities.CreateUnsignedToken("a", propertyValue)
                });

                propertyValue = new Dictionary<string, List<string>>
                {
                    ["property1"] = listStrings
                };

                theoryData.Add(new GetPayloadValueTheoryData("DictionaryWithListOfStrings")
                {
                    PropertyName = "a",
                    PropertyType = typeof(Dictionary<string, List<string>>),
                    PropertyValue = propertyValue,
                    Json = JsonUtilities.CreateUnsignedToken("a", propertyValue)
                });

                propertyValue = new Dictionary<string, Collection<string>>
                {
                    ["property1"] = collectionStrings
                };

                theoryData.Add(new GetPayloadValueTheoryData("DictionaryWithCollectionOfStrings")
                {
                    PropertyName = "a",
                    PropertyType = typeof(Dictionary<string, Collection<string>>),
                    PropertyValue = propertyValue,
                    Json = JsonUtilities.CreateUnsignedToken("a", propertyValue)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ArrayOfStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(string[]),
                    PropertyValue = arrayStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayStrings)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ArrayOfObjects")
                {
                    PropertyName = "c",
                    PropertyType = typeof(object[]),
                    PropertyValue = arrayObjects,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayObjects)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ListOfStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(List<string>),
                    PropertyValue = listStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", listStrings)
                });

                theoryData.Add(new GetPayloadValueTheoryData("IListOfStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(IList<string>),
                    PropertyValue = listStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", listStrings)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ListOfObjects")
                {
                    PropertyName = "c",
                    PropertyType = typeof(List<object>),
                    PropertyValue = listObjects,
                    Json = JsonUtilities.CreateUnsignedToken("c", listObjects)
                });

                theoryData.Add(new GetPayloadValueTheoryData("CollectionOfStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(Collection<string>),
                    PropertyValue = collectionStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", collectionStrings)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ICollectionOfStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(ICollection<string>),
                    PropertyValue = collectionStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", collectionStrings)
                });

                theoryData.Add(new GetPayloadValueTheoryData("CollectionOfObjects")
                {
                    PropertyName = "c",
                    PropertyType = typeof(Collection<object>),
                    PropertyValue = collectionObjects,
                    Json = JsonUtilities.CreateUnsignedToken("c", collectionObjects)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ArrayOfMixedTypesAsObject")
                {
                    PropertyName = "c",
                    PropertyType = typeof(object[]),
                    PropertyValue = arrayMixed,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayMixed)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ArrayOfIntAsObject")
                {
                    PropertyName = "c",
                    PropertyType = typeof(object[]),
                    PropertyValue = arrayIntAsObjects,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayInts)
                });

                theoryData.Add(new GetPayloadValueTheoryData("ArrayOfIntAsStrings")
                {
                    PropertyName = "c",
                    PropertyType = typeof(string[]),
                    PropertyValue = arrayIntAsStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayInts)
                });
                #endregion

                #region unsupported types / failures
                theoryData.Add(new GetPayloadValueTheoryData("NotSupportedArray")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "c",
                    PropertyType = typeof(Array),
                    PropertyValue = arrayIntAsStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayInts)
                });

                theoryData.Add(new GetPayloadValueTheoryData("NotSupportedIList")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "c",
                    PropertyType = typeof(IList),
                    PropertyValue = arrayIntAsStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayInts)
                });

                theoryData.Add(new GetPayloadValueTheoryData("NotSupportedICollection")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "c",
                    PropertyType = typeof(ICollection),
                    PropertyValue = arrayIntAsStrings,
                    Json = JsonUtilities.CreateUnsignedToken("c", arrayInts)
                });

                theoryData.Add(new GetPayloadValueTheoryData("NotAbleToConvert")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "dic",
                    PropertyType = typeof(Dictionary<string, string[]>),
                    PropertyValue = arrayIntAsStrings,
                    Json = JsonUtilities.CreateUnsignedToken("dic", arrayInts)
                });

                theoryData.Add(new GetPayloadValueTheoryData("NotAbleToConvertToInt")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "int",
                    PropertyType = typeof(int),
                    PropertyValue = "string",
                    Json = JsonUtilities.CreateUnsignedToken("int", "string")
                });

                theoryData.Add(new GetPayloadValueTheoryData("doubleToInt")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14305:"),
                    PropertyName = "doubleToInt",
                    PropertyType = typeof(int),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("doubleToInt", 422.101),
                });

                theoryData.Add(new GetPayloadValueTheoryData("propertyNotFound")
                {
                    ExpectedException = ExpectedException.ArgumentException("IDX14304:"),
                    PropertyName = "doubleToInt",
                    PropertyType = typeof(int),
                    PropertyValue = 422.101,
                    Json = JsonUtilities.CreateUnsignedToken("propertyNotFound", 422.101),
                });
                #endregion

                return theoryData;
            }
        }

        // Time values can be floats, ints, or strings.
        // This test checks to make sure that parsing does not fault in any of the above cases.
        [Theory, MemberData(nameof(ParseTimeValuesTheoryData), DisableDiscoveryEnumeration = true)]
        public void ParseTimeValues(ParseTimeValuesTheoryData theoryData)
        {
            var context = TestUtilities.WriteHeader($"{this}.ParseTimeValues", theoryData);
            var jsonWebTokenHandler = new JsonWebTokenHandler();
            try
            {
                var token = new JsonWebToken(theoryData.Header, theoryData.Payload);
                var validFrom = token.ValidFrom;
                var validTo = token.ValidTo;
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<ParseTimeValuesTheoryData> ParseTimeValuesTheoryData
        {
            get
            {
                return new TheoryData<ParseTimeValuesTheoryData>
                {
                    new ParseTimeValuesTheoryData("DatesAsStrings")
                    {
                        Payload = Default.PayloadString,
                        Header = new JObject
                        {
                            { JwtHeaderParameterNames.Alg, SecurityAlgorithms.Sha512  },
                            { JwtHeaderParameterNames.Kid, Default.AsymmetricSigningKey.KeyId },
                            { JwtHeaderParameterNames.Typ, JwtConstants.HeaderType }
                        }.ToString(Formatting.None)
                    },
                    new ParseTimeValuesTheoryData("DatesAsLongs")
                    {
                        Payload = new JObject()
                        {
                            { JwtRegisteredClaimNames.Email, "Bob@contoso.com" },
                            { JwtRegisteredClaimNames.GivenName, "Bob" },
                            { JwtRegisteredClaimNames.Iss, Default.Issuer },
                            { JwtRegisteredClaimNames.Aud, Default.Audience },
                            { JwtRegisteredClaimNames.Nbf, EpochTime.GetIntDate(Default.NotBefore)},
                            { JwtRegisteredClaimNames.Exp, EpochTime.GetIntDate(Default.Expires) }
                        }.ToString(Formatting.None),
                        Header = new JObject
                        {
                            { JwtHeaderParameterNames.Alg, SecurityAlgorithms.Sha512  },
                            { JwtHeaderParameterNames.Kid, Default.AsymmetricSigningKey.KeyId },
                            { JwtHeaderParameterNames.Typ, JwtConstants.HeaderType }
                        }.ToString(Formatting.None)
                    },
                    new ParseTimeValuesTheoryData("DatesAsFloats")
                    {
                        Payload = new JObject()
                        {
                            { JwtRegisteredClaimNames.Email, "Bob@contoso.com" },
                            { JwtRegisteredClaimNames.GivenName, "Bob" },
                            { JwtRegisteredClaimNames.Iss, Default.Issuer },
                            { JwtRegisteredClaimNames.Aud, Default.Audience },
                            { JwtRegisteredClaimNames.Nbf, (float) EpochTime.GetIntDate(Default.NotBefore)},
                            { JwtRegisteredClaimNames.Exp, (float) EpochTime.GetIntDate(Default.Expires) }
                        }.ToString(Formatting.None),
                        Header = new JObject
                        {
                            { JwtHeaderParameterNames.Alg, SecurityAlgorithms.Sha512  },
                            { JwtHeaderParameterNames.Kid, Default.AsymmetricSigningKey.KeyId },
                            { JwtHeaderParameterNames.Typ, JwtConstants.HeaderType }
                        }.ToString(Formatting.None)
                    },
                };
            }
        }

        // Test ensures that we only try to populate a JsonWebToken from a string if it is a properly formatted JWT.
        // More specifically, we only want to try and decode
        // a JWT token if it has the correct number of (JWE or JWS) token parts.
        [Theory, MemberData(nameof(ParseTokenTheoryData), DisableDiscoveryEnumeration = true)]
        public void ParseToken(JwtTheoryData theoryData)
        {
            var context = TestUtilities.WriteHeader($"{this}.ParseToken", theoryData);
            try
            {
                var tokenFromEncodedString = new JsonWebToken(theoryData.Token);
                theoryData.ExpectedException.ProcessNoException(context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<JwtTheoryData> ParseTokenTheoryData
        {
            get
            {
                var theoryData = new TheoryData<JwtTheoryData>();

                JwtTestData.InvalidNumberOfSegmentsData(
                    new List<string>
                    {
                        "IDX14100:",
                        "IDX14120",
                        "IDX14121",
                        "IDX14121",
                        "IDX14310",
                        "IDX14122"
                    },
                    theoryData
                );
                JwtTestData.ValidEncodedSegmentsData(theoryData);

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.InvalidHeader))
                {
                    Token = EncodedJwts.InvalidHeader,
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14102:", typeof(JsonReaderException), true),
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.InvalidPayload))
                {
                    Token = EncodedJwts.InvalidPayload,
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14101:", typeof(JsonReaderException), true),
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWSEmptyHeader))
                {
                    Token = EncodedJwts.JWSEmptyHeader,
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14102:", typeof(JsonReaderException), true),
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEEmptyHeader))
                {
                    Token = EncodedJwts.JWEEmptyHeader,
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14307:"),
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEEmptyEncryptedKey))
                {
                    Token = EncodedJwts.JWEEmptyEncryptedKey,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEEmptyIV))
                {
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14308:"),
                    Token = EncodedJwts.JWEEmptyIV,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEEmptyCiphertext))
                {
                    Token = EncodedJwts.JWEEmptyCiphertext,
                    ExpectedException = ExpectedException.ArgumentException(substringExpected: "IDX14306:")
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEEmptyAuthenticationTag))
                {
                    ExpectedException = ExpectedException.SecurityTokenMalformedTokenException(substringExpected: "IDX14310:"),
                    Token = EncodedJwts.JWEEmptyAuthenticationTag,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEInvalidHeader))
                {
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14102:", typeof(FormatException), true),
                    Token = EncodedJwts.JWEInvalidHeader,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEInvalidIV))
                {
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14309:", typeof(FormatException), true),
                    Token = EncodedJwts.JWEInvalidIV,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEInvalidCiphertext))
                {
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14312:", typeof(FormatException), true),
                    Token = EncodedJwts.JWEInvalidCiphertext,
                });

                theoryData.Add(new JwtTheoryData(nameof(EncodedJwts.JWEInvalidAuthenticationTag))
                {
                    ExpectedException = new ExpectedException(typeof(ArgumentException), "IDX14311:", typeof(FormatException), true),
                    Token = EncodedJwts.JWEInvalidAuthenticationTag,
                });

                return theoryData;
            }
        }

        [Fact]
        public void DateTimeISO8061Claim()
        {
            var context = new CompareContext();
            TestUtilities.WriteHeader($"{this}.DateTimeISO8061Claim");

            DateTime dateTime = DateTime.UtcNow;
            string token = JsonUtilities.CreateUnsignedToken("dateTime", dateTime);
#pragma warning disable CS0618 // Type or member is obsolete
            var claimA = new JwtSecurityTokenHandler().ReadJwtToken(token).Claims.First();
#pragma warning restore CS0618 // Type or member is obsolete
            var claimB = new JsonWebTokenHandler().ReadJsonWebToken(token).Claims.First();

            // both claims should be equal
            IdentityComparer.AreClaimsEqual(claimA, claimB, context);
            TestUtilities.AssertFailIfErrors(context);

            // both claim value types should be DateTime
            Assert.True(string.Equals(claimA.ValueType, ClaimValueTypes.DateTime), "ClaimValueType is not DateTime.");
            // claim value shouldn't contain any quotes
            Assert.DoesNotContain("\"", claimA.Value);
        }

        [Fact]
        public void EscapedClaims()
        {
            string json = @"{""family_name"":""\u0027\u0027"",""given_name"":""\u0027\u0027"",""name"":""謝京螢""}";
            string jsonEncoded = Base64UrlEncoder.Encode("{}") + "." + Base64UrlEncoder.Encode(json) + ".";
            JsonWebToken encodedToken = new JsonWebToken(jsonEncoded);
            _ = encodedToken.Claims;
        }

        [Fact]
        public void DifferentCultureJsonWebToken()
        {
            string numericClaim = string.Empty;
            List<Claim> numericList = null;

            var thread = new Thread(() =>
            {
                CultureInfo.CurrentCulture = new CultureInfo("fr-FR");

                var handler = new JsonWebTokenHandler();
                var tokenStr = handler.CreateToken(new SecurityTokenDescriptor
                {
                    Claims = new Dictionary<string, object>
                    {
                        { "numericClaim", 10.9d },
                        { "numericList", new List<object> { 12.2, 11.1 } }
                    }
                });

                var token = new JsonWebToken(tokenStr);
                var claim = token.Claims.First(c => c.Type == "numericClaim");
                numericClaim = claim.Value;
                numericList = token.Claims.Where(c => c.Type == "numericList").ToList();
            });

            thread.Start();
            thread.Join();

            Assert.Equal("10.9", numericClaim);
            Assert.Equal("12.2", numericList[0].Value);
            Assert.Equal("11.1", numericList[1].Value);
        }

        // Test to verify equality between JsonWebTokens created from a string and an equivalent span
        [Theory, MemberData(nameof(ParseTokenTheoryData), DisableDiscoveryEnumeration = true)]
        public void StringAndMemoryConstructors_CreateEquivalentTokens(JwtTheoryData theoryData)
        {
            var context = TestUtilities.WriteHeader($"{this}.CompareJsonWebToken", theoryData);
            try
            {
                var tokenFromMemory = new JsonWebToken(theoryData.Token.AsMemory());
                var tokenFromString = new JsonWebToken(theoryData.Token);

                theoryData.ExpectedException.ProcessNoException(context);
                IdentityComparer.AreEqual(tokenFromMemory, tokenFromString, context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex, context);
            }
            TestUtilities.AssertFailIfErrors(context);
        }

        [Fact]
        public void DerivedJsonWebToken_IsCreatedCorrectly()
        {
            // Arrange - create token with custom claims
            var expectedCustomHeaderClaimValue = new CustomClaim("custom_header_claim");
            var expectedCustomPayloadClaimValue = new CustomClaim("custom_payload_claim");
            var tokenStr = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Default.Issuer,
                // The claim name is the same in the header and the payload, but the value is different.
                AdditionalHeaderClaims = new Dictionary<string, object>
                {
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomHeaderClaimValue) },
                },
                Claims = new Dictionary<string, object>
                {
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomPayloadClaimValue) },
                }
            });

            // Act - Create derived token, get custom claims
            var derivedToken = new CustomJsonWebToken(tokenStr);
            derivedToken.TryGetHeaderValue<CustomClaim>(
                CustomJsonWebToken.CustomClaimName, out CustomClaim customHeaderClaim);
            derivedToken.TryGetPayloadValue<CustomClaim>(
                CustomJsonWebToken.CustomClaimName, out CustomClaim customPayloadClaim);

            // Assert custom header claim, custom payload claim, issuer
            Assert.Equal(expectedCustomHeaderClaimValue.CustomClaimValue, derivedToken.CustomHeaderClaim.CustomClaimValue);
            Assert.Equal(expectedCustomHeaderClaimValue.CustomClaimValue, customHeaderClaim.CustomClaimValue);

            Assert.Equal(expectedCustomPayloadClaimValue.CustomClaimValue, derivedToken.CustomPayloadClaim.CustomClaimValue);
            Assert.Equal(expectedCustomPayloadClaimValue.CustomClaimValue, customPayloadClaim.CustomClaimValue);

            Assert.Equal(Default.Issuer, derivedToken.Issuer);
        }

        [Fact]
        public void ReadTokenDelegate_UsingJsonWebToken_CalledCorrectly()
        {
            // Arrange - create token with custom claims
            const string customPayloadClaimName1 = "CustomPayload1";
            var expectedCustomHeaderClaim = new CustomClaim("custom_header_claim");
            var expectedCustomPayloadClaim1 = new CustomClaim("custom_payload1");
            var expectedCustomPayloadClaim2 = new CustomClaim("custom_payload2");

            var tokenSpan = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Default.Issuer,
                // The claim name is the same in the header and the payload, but the value is different.
                AdditionalHeaderClaims = new Dictionary<string, object>
                {
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomHeaderClaim) },
                },
                Claims = new Dictionary<string, object>
                {
                    { customPayloadClaimName1, System.Text.Json.JsonSerializer.Serialize(expectedCustomPayloadClaim1) },
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomPayloadClaim2) },
                }
            }).AsMemory();

            // Arrange - create delegates to read custom claims
            CustomClaim headerClaimFromDelegate = null;
            CustomClaim payloadClaimFromDelegate1 = null;
            CustomClaim payloadClaimFromDelegate2 = null;
            bool TryReadJwtClaim(ref Utf8JsonReader reader, JwtSegmentType jwtSegmentType, string claimName, out object claimValue)
            {
                // Handle custom claims.
                switch (jwtSegmentType)
                {
                    case JwtSegmentType.Header:
                        switch (claimName)
                        {
                            case CustomJsonWebToken.CustomClaimName:
                                headerClaimFromDelegate = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = headerClaimFromDelegate;
                                return true;
                            default:
                                break;
                        }
                        break;
                    case JwtSegmentType.Payload:
                        switch (claimName)
                        {
                            case customPayloadClaimName1:
                                payloadClaimFromDelegate1 = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = payloadClaimFromDelegate1;
                                return true;
                            case CustomJsonWebToken.CustomClaimName:
                                payloadClaimFromDelegate2 = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = payloadClaimFromDelegate2;
                                return true;
                            default:
                                break;
                        }
                        break;
                }
                claimValue = null;
                return false;
            }

            // Act - create JsonWebToken with delegates to read custom claims
            var jwt = new JsonWebToken(
                tokenSpan,
                TryReadJwtClaim);

            // Assert custom header claim, custom payload claim, issuer
            Assert.True(jwt.TryGetHeaderValue<CustomClaim>(CustomJsonWebToken.CustomClaimName, out var actualHeaderClaim));
            Assert.Equal(expectedCustomHeaderClaim.CustomClaimValue, actualHeaderClaim.CustomClaimValue);
            Assert.NotNull(headerClaimFromDelegate);
            Assert.Equal(expectedCustomHeaderClaim.CustomClaimValue, headerClaimFromDelegate.CustomClaimValue);

            Assert.True(jwt.TryGetPayloadValue<CustomClaim>(customPayloadClaimName1, out var actualPayloadClaim1));
            Assert.Equal(expectedCustomPayloadClaim1.CustomClaimValue, actualPayloadClaim1.CustomClaimValue);
            Assert.NotNull(payloadClaimFromDelegate1);
            Assert.Equal(expectedCustomPayloadClaim1.CustomClaimValue, payloadClaimFromDelegate1.CustomClaimValue);

            Assert.True(jwt.TryGetPayloadValue<CustomClaim>(CustomJsonWebToken.CustomClaimName, out var actualPayloadClaim2));
            Assert.Equal(expectedCustomPayloadClaim2.CustomClaimValue, actualPayloadClaim2.CustomClaimValue);
            Assert.NotNull(payloadClaimFromDelegate2);
            Assert.Equal(expectedCustomPayloadClaim2.CustomClaimValue, payloadClaimFromDelegate2.CustomClaimValue);
        }

        [Fact]
        public async Task ReadTokenDelegate_UsingJsonWebTokenHandler_CalledCorrectly()
        {
            // Arrange - create token with custom claims
            const string customPayloadClaimName1 = "CustomPayload1";
            var expectedCustomHeaderClaim = new CustomClaim("custom_header_claim");
            var expectedCustomPayloadClaim1 = new CustomClaim("custom_payload1");
            var expectedCustomPayloadClaim2 = new CustomClaim("custom_payload2");

            var tokenSpan = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Default.Issuer,
                // The claim name is the same in the header and the payload, but the value is different.
                AdditionalHeaderClaims = new Dictionary<string, object>
                {
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomHeaderClaim) },
                },
                Claims = new Dictionary<string, object>
                {
                    { customPayloadClaimName1, System.Text.Json.JsonSerializer.Serialize(expectedCustomPayloadClaim1) },
                    { CustomJsonWebToken.CustomClaimName, System.Text.Json.JsonSerializer.Serialize(expectedCustomPayloadClaim2) },
                },
                SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
            }).AsMemory();

            // Arrange - create delegates to read custom claims
            CustomClaim headerClaimFromDelegate = null;
            CustomClaim payloadClaimFromDelegate1 = null;
            CustomClaim payloadClaimFromDelegate2 = null;
            bool TryReadJwtClaim(ref Utf8JsonReader reader, JwtSegmentType jwtSegmentType, string claimName, out object claimValue)
            {
                // Handle custom claims.
                switch (jwtSegmentType)
                {
                    case JwtSegmentType.Header:
                        switch (claimName)
                        {
                            case CustomJsonWebToken.CustomClaimName:
                                headerClaimFromDelegate = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = headerClaimFromDelegate;
                                return true;
                            default:
                                break;
                        }
                        break;
                    case JwtSegmentType.Payload:
                        switch (claimName)
                        {
                            case customPayloadClaimName1:
                                payloadClaimFromDelegate1 = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = payloadClaimFromDelegate1;
                                return true;
                            case CustomJsonWebToken.CustomClaimName:
                                payloadClaimFromDelegate2 = System.Text.Json.JsonSerializer.Deserialize<CustomClaim>(reader.GetString());
                                claimValue = payloadClaimFromDelegate2;
                                return true;
                            default:
                                break;
                        }
                        break;
                }
                claimValue = null;
                return false;
            }

            var tokenValidationParameters = new TokenValidationParameters
            {
                ValidateAudience = false,
                ValidateIssuer = false,
                ValidateLifetime = false,
                ValidateIssuerSigningKey = false,
                IssuerSigningKey = KeyingMaterial.JsonWebKeyRsa256SigningCredentials.Key,
                TryReadJwtClaim = TryReadJwtClaim,
            };

            // Act - create JsonWebTokenHandler with delegates to read custom claims
            var validationResult = await new JsonWebTokenHandler().ValidateTokenAsync(tokenSpan.ToString(), tokenValidationParameters);

            // Assert custom header claim, custom payload claims
            Assert.True(((JsonWebToken)validationResult.SecurityToken).TryGetHeaderValue<CustomClaim>(CustomJsonWebToken.CustomClaimName, out var actualHeaderClaim));
            Assert.Equal(expectedCustomHeaderClaim.CustomClaimValue, actualHeaderClaim.CustomClaimValue);
            Assert.NotNull(headerClaimFromDelegate);
            Assert.Equal(expectedCustomHeaderClaim.CustomClaimValue, headerClaimFromDelegate.CustomClaimValue);

            Assert.True(((JsonWebToken)validationResult.SecurityToken).TryGetPayloadValue<CustomClaim>(customPayloadClaimName1, out var actualPayloadClaim1));
            Assert.Equal(expectedCustomPayloadClaim1.CustomClaimValue, actualPayloadClaim1.CustomClaimValue);
            Assert.NotNull(payloadClaimFromDelegate1);
            Assert.Equal(expectedCustomPayloadClaim1.CustomClaimValue, payloadClaimFromDelegate1.CustomClaimValue);

            Assert.True(((JsonWebToken)validationResult.SecurityToken).TryGetPayloadValue<CustomClaim>(CustomJsonWebToken.CustomClaimName, out var actualPayloadClaim2));
            Assert.Equal(expectedCustomPayloadClaim2.CustomClaimValue, actualPayloadClaim2.CustomClaimValue);
            Assert.NotNull(payloadClaimFromDelegate2);
            Assert.Equal(expectedCustomPayloadClaim2.CustomClaimValue, payloadClaimFromDelegate2.CustomClaimValue);
        }

        [Fact]
        public void ReadTokenDelegate_CreatesClaimsCorrectly()
        {
            // Arrange - create token with custom claims
            const string customNullPayloadClaimName = "CustomNullPayload";
            const string customStringPayloadClaimName = "CustomStringPayload";
            const string customObjectPayloadClaimName = "CustomObjectPayload";
            var expectedCustomStringPayloadClaim = "custom_string_payload";
            var expectedCustomObjectPayloadClaim = new CustomClaim("custom_string_payload");

            var tokenSpan = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                Issuer = Default.Issuer,
                Claims = new Dictionary<string, object>
                {
                    { customNullPayloadClaimName, String.Empty },
                    { customStringPayloadClaimName, String.Empty },
                    { customObjectPayloadClaimName, String.Empty },
                }
            }).AsMemory();

            // Arrange - create delegates to read custom claims
            bool TryReadJwtClaim(ref Utf8JsonReader reader, JwtSegmentType jwtSegmentType, string claimName, out object claimValue)
            {
                // Handle custom claims.
                switch (claimName)
                {
                    case customNullPayloadClaimName:
                        claimValue = null;
                        return true;
                    case customStringPayloadClaimName:
                        claimValue = expectedCustomStringPayloadClaim;
                        return true;
                    case customObjectPayloadClaimName:
                        claimValue = expectedCustomObjectPayloadClaim;
                        return true;
                    default:
                        claimValue = null;
                        return false;
                }
            }

            // Act - create JsonWebToken with delegates to read custom claims
            var jwt = new JsonWebToken(
                tokenSpan,
                TryReadJwtClaim);

            // Assert custom claims, issuer
            Assert.True(jwt.TryGetClaim(customNullPayloadClaimName, out var actualNullPayloadClaim));
            Assert.Equal(JsonClaimValueTypes.JsonNull, actualNullPayloadClaim.ValueType);
            Assert.Equal(string.Empty, actualNullPayloadClaim.Value);

            Assert.True(jwt.TryGetClaim(customStringPayloadClaimName, out var actualStringPayloadClaim));
            Assert.Equal(ClaimValueTypes.String, actualStringPayloadClaim.ValueType);
            Assert.Equal(expectedCustomStringPayloadClaim, actualStringPayloadClaim.Value);

            Assert.True(jwt.TryGetClaim(customObjectPayloadClaimName, out var actualObjectPayloadClaim));
            Assert.Equal(ClaimValueTypes.String, actualStringPayloadClaim.ValueType);
            Assert.Equal(expectedCustomObjectPayloadClaim.ToString(), actualObjectPayloadClaim.Value);
        }

        [Fact]
        public void CreateTokenWithoutKeyIdentifiersInHeader()
        {
            string rawToken = new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
            {
                SigningCredentials = KeyingMaterial.JsonWebKeyRsa256SigningCredentials,
                IncludeKeyIdInHeader = false
            });
            var token = new JsonWebToken(rawToken);
            Assert.False(token.TryGetHeaderValue(JwtHeaderParameterNames.Kid, out string _));
            Assert.False(token.TryGetHeaderValue(JwtHeaderParameterNames.X5t, out string _));
        }
    }

    public class ParseTimeValuesTheoryData : TheoryDataBase
    {
        public ParseTimeValuesTheoryData(string testId) : base(testId) { }

        public string Payload { get; set; }

        public string Header { get; set; }
    }

    public enum SampleEnum
    {
        Option1,
        Option2
    }
}

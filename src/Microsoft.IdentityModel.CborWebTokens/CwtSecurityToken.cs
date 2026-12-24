// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental
{
    /// <summary>
    /// Represents a token in the experimental, bounded COSE_Sign1 CWT profile.
    /// Reading a token does not validate its signature or claims.
    /// </summary>
    internal sealed class CwtSecurityToken : SecurityToken, ITokenPayloadReader
    {
        /// <summary>The default maximum nesting depth of CBOR arrays and maps in the claims payload. The claims map is depth 1.</summary>
        public const int DefaultMaximumDepth = 32;
        private readonly Dictionary<string, object> _claims;

        private CwtSecurityToken(string encodedToken, CoseSign1Reader.Envelope envelope, Dictionary<string, object> claims)
        {
            EncodedToken = encodedToken;
            ProtectedHeaders = envelope.ProtectedHeaders;
            UnprotectedHeaders = envelope.UnprotectedHeaders;
            HasAdditionalHeaders = envelope.HasAdditionalHeaders;
            Payload = envelope.Payload;
            Signature = envelope.Signature;
            _claims = claims;
            Algorithm = envelope.Algorithm;
            CoseAlgorithm = envelope.CoseAlgorithm;
            KeyId = envelope.KeyId;
            HasProtectedKeyId = envelope.HasProtectedKeyId;
            RawType = envelope.Type;
        }

        /// <summary>Gets the original base64url transport string.</summary>
        public string EncodedToken { get; }
        /// <summary>Gets the JOSE signing algorithm that is equivalent to the protected COSE algorithm identifier.</summary>
        public string Algorithm { get; }
        /// <summary>Gets the normalized claim names, without authenticating the token.</summary>
        public IEnumerable<string> ClaimNames => _claims.Keys;
        internal ReadOnlyMemory<byte> ProtectedHeaders { get; }
        internal ReadOnlyMemory<byte> UnprotectedHeaders { get; }
        internal bool HasAdditionalHeaders { get; }
        internal ReadOnlyMemory<byte> Payload { get; }
        internal ReadOnlyMemory<byte> Signature { get; }
        internal int CoseAlgorithm { get; }
        internal int PayloadDepth { get; private set; }
        internal object? RawType { get; }
        internal string? Typ => RawType switch
        {
            (ushort)61 => "application/cwt",
            ushort format => format.ToString(CultureInfo.InvariantCulture),
            _ => (string?)RawType,
        };

        IEnumerable<string> ITokenPayloadReader.PayloadClaimNames => _claims.Keys;

        bool ITokenPayloadReader.TryGetPayloadValue<T>(string name, out T value) => TryGetPayloadValue(name, out value!);

        /// <summary>Gets the optional not-before time in UTC.</summary>
        public DateTime? NotBefore => GetDate("nbf");

        /// <summary>Gets the optional expiration time in UTC.</summary>
        public DateTime? Expires => GetDate("exp");

        /// <summary>Gets the token audiences without exposing mutable claim storage.</summary>
        public IEnumerable<string> Audiences
        {
            get
            {
                if (_claims.TryGetValue("aud", out var value))
                {
                    if (value is string audience)
                        yield return audience;
                    else
                        foreach (var item in (string[])value)
                            yield return item;
                }
            }
        }

        /// <inheritdoc/>
        public override string Id => GetString("uti");
        /// <inheritdoc/>
        public override string Issuer => GetString("iss");
        /// <inheritdoc/>
        public override SecurityKey SecurityKey => null!;
        /// <inheritdoc/>
        public override SecurityKey SigningKey { get; set; } = null!;
        /// <inheritdoc/>
        public override DateTime ValidFrom => NotBefore ?? DateTime.MinValue;
        /// <inheritdoc/>
        public override DateTime ValidTo => Expires ?? DateTime.MinValue;

        internal IEnumerable<Claim> GetClaims(string issuer)
            => GetClaims(issuer, null);

        internal IEnumerable<Claim> GetClaims(string issuer, ClaimsIdentity? subject)
        {
            foreach (var entry in _claims)
            {
                var name = entry.Key;
                var value = entry.Value;
                if (value is Guid[] ids)
                {
                    foreach (var id in ids)
                        yield return new Claim(name, id.ToString("D"), ClaimValueTypes.String, issuer, issuer, subject);
                }
                else if (value is string[] values)
                {
                    foreach (var item in values)
                    {
                        yield return new Claim(name, item, ClaimValueTypes.String, issuer, issuer, subject);
                    }
                }
                else if (value is long number)
                {
                    yield return new Claim(name, number.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64, issuer, issuer, subject);
                }
                else if (value is ulong unsignedNumber)
                {
                    yield return new Claim(name, unsignedNumber.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.UInteger64, issuer, issuer, subject);
                }
                else if (value is bool boolean)
                {
                    yield return new Claim(name, boolean ? "true" : "false", ClaimValueTypes.Boolean, issuer, issuer, subject);
                }
                else if (value is BinaryAio aio)
                {
                    yield return new Claim(name, aio.Text, ClaimValueTypes.String, issuer, issuer, subject);
                }
                else if (value is double real)
                {
                    yield return new Claim(name, real.ToString("R", CultureInfo.InvariantCulture), ClaimValueTypes.Double, issuer, issuer, subject);
                }
                else if (value is JsonElement { ValueKind: JsonValueKind.Array } array)
                {
                    // As for JWT, an array gives one claim for each entry.
                    foreach (var item in array.EnumerateArray())
                        yield return CreateJsonClaim(name, item, issuer);
                }
                else if (value is JsonElement json)
                {
                    yield return CreateJsonClaim(name, json, issuer);
                }
                else
                {
                    yield return new Claim(name, (string)value, ClaimValueTypes.String, issuer, issuer, subject);
                }
            }
        }

        // The claim value types that JsonWebToken uses for the same JSON values.
        private static Claim CreateJsonClaim(string name, JsonElement value, string issuer) => value.ValueKind switch
        {
            JsonValueKind.String => new Claim(name, value.GetString()!, ClaimValueTypes.String, issuer),
            JsonValueKind.True => new Claim(name, "true", ClaimValueTypes.Boolean, issuer),
            JsonValueKind.False => new Claim(name, "false", ClaimValueTypes.Boolean, issuer),
            JsonValueKind.Null => new Claim(name, string.Empty, JsonNullClaimValueType, issuer),
            JsonValueKind.Number when value.TryGetInt64(out var number)
                => new Claim(name, number.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64, issuer),
            JsonValueKind.Number => new Claim(name, value.GetRawText(), ClaimValueTypes.Double, issuer),
            JsonValueKind.Array => new Claim(name, value.GetRawText(), JsonArrayClaimValueType, issuer),
            _ => new Claim(name, value.GetRawText(), JsonClaimValueType, issuer),
        };

        // The JsonClaimValueTypes values of Microsoft.IdentityModel.JsonWebTokens, which this package does not reference.
        private const string JsonClaimValueType = "JSON";
        private const string JsonArrayClaimValueType = "JSON_ARRAY";
        private const string JsonNullClaimValueType = "JSON_NULL";

        /// <summary>Reads a typed, unvalidated claim by its normalized name.</summary>
        /// <typeparam name="T">The requested claim value type.</typeparam>
        /// <param name="name">The normalized claim name.</param>
        /// <param name="value">The value, or the default when absent or of another type.</param>
        /// <returns>Whether a value of the requested type was found.</returns>
        /// <remarks>Binary aio supports byte[] and its original base64 text. Returned arrays are copies.</remarks>
        public bool TryGetPayloadValue<T>(string name, out T? value)
        {
            if (_claims.TryGetValue(name, out var raw))
            {
                if (raw is Guid[] ids)
                {
                    if (!typeof(T).IsAssignableFrom(typeof(string[])))
                    {
                        value = default;
                        return false;
                    }
                    raw = Array.ConvertAll(ids, static id => id.ToString("D"));
                }
                else if (raw is string[] strings && raw is T)
                    raw = strings.Clone();
                else if (raw is BinaryAio aio)
                    raw = typeof(T) == typeof(byte[]) ? aio.Bytes.Clone() : aio.Text;
                if (raw is T typed)
                {
                    value = typed;
                    return true;
                }
            }

            value = default;
            return false;
        }

        /// <summary>Gets the base64url key selection hint, or an empty string when kid is absent.</summary>
        /// <remarks>Entra publishes the base64url of the certificate thumbprint as the JWKS kid and puts the raw thumbprint bytes in the COSE kid.</remarks>
        public string KeyId { get; }
        internal bool HasProtectedKeyId { get; }
        internal CwtClaimMapper? ClaimMapper { get; private set; }

        private SecondarySignatureProof? _secondaryProof;
        private int SecondarySignatureStart { get; set; }

        // Returns copies of the secondary signing input (Sig_structure without xms_sig2) and signature.
        internal bool TryGetSecondarySignature(out ReadOnlyMemory<byte> signingInput, out ReadOnlyMemory<byte> signature)
        {
            var proof = GetSecondarySignatureProof();
            if (!proof.IsPresent || proof.Error is not null)
            {
                signingInput = default;
                signature = default;
                return false;
            }

            signingInput = proof.SigningInput.ToArray();
            signature = proof.Signature.ToArray();
            return true;
        }

        internal SecondarySignatureProof GetSecondarySignatureProof() =>
            _secondaryProof ??= MicrosoftCwtClaimsProfile.CreateSecondaryProof(ProtectedHeaders, Payload, _claims, SecondarySignatureStart);

        internal sealed class SecondarySignatureProof
        {
            internal static readonly SecondarySignatureProof Absent = new(false, null);

            private SecondarySignatureProof(bool isPresent, string? error)
            {
                IsPresent = isPresent;
                Error = error;
            }

            internal SecondarySignatureProof(string algorithm, string keyId, byte[] signature, byte[] signingInput)
                : this(true, null)
            {
                Algorithm = algorithm;
                KeyId = keyId;
                Signature = signature;
                SigningInput = signingInput;
            }

            internal static SecondarySignatureProof Invalid(string error) => new(true, error);

            internal bool IsPresent { get; }
            internal string? Error { get; }
            internal string Algorithm { get; } = string.Empty;
            internal string KeyId { get; } = string.Empty;
            internal ReadOnlyMemory<byte> Signature { get; }
            internal ReadOnlyMemory<byte> SigningInput { get; }
        }

        internal sealed class BinaryAio
        {
            internal BinaryAio(byte[] bytes, string text)
            {
                Bytes = bytes;
                Text = text;
            }

            internal byte[] Bytes { get; }
            internal string Text { get; }
        }

        internal static CwtSecurityToken Read(string encodedToken, int maximumDepth = DefaultMaximumDepth)
            => Read(encodedToken, maximumDepth, null);

        internal static CwtSecurityToken Read(string encodedToken, int maximumDepth, CwtClaimMapper? mapper)
            => Read(encodedToken, maximumDepth, mapper, null);

        internal static CwtSecurityToken Read(string encodedToken, int maximumDepth, CwtClaimMapper? mapper,
            IReadOnlyDictionary<int, CwtSigningAlgorithm>? algorithms)
        {
            var envelope = CoseSign1Reader.Read(encodedToken, algorithms);
            var depth = CoseSign1Reader.MeasureDepth(envelope.Payload, maximumDepth);
            var claims = MicrosoftCwtClaimsProfile.ReadClaims(envelope.Payload, out var signatureStart, mapper);
            return new CwtSecurityToken(encodedToken, envelope, claims)
            {
                PayloadDepth = depth,
                SecondarySignatureStart = signatureStart,
                ClaimMapper = mapper,
            };
        }

        private string GetString(string name) => _claims.TryGetValue(name, out var value) ? (string)value : string.Empty;
        private DateTime? GetDate(string name) => _claims.TryGetValue(name, out var value)
            ? DateTimeOffset.FromUnixTimeSeconds((long)value).UtcDateTime : null;
    }
}

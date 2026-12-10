// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography.Cose;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.CborWebTokens
{
    /// <summary>
    /// Represents a token in the experimental, bounded COSE_Sign1 CWT profile.
    /// Reading a token does not validate its signature or claims.
    /// </summary>
    public sealed class CwtSecurityToken : SecurityToken
    {
        /// <summary>The maximum base64url token length supported by this experimental profile.</summary>
        public const int MaximumEncodedLength = 16_384;
        private readonly Dictionary<string, object> _claims;

        private CwtSecurityToken(string encodedToken, CoseSign1Message message, Dictionary<string, object> claims, string algorithm)
        {
            EncodedToken = encodedToken;
            Message = message;
            _claims = claims;
            Algorithm = algorithm;
        }

        /// <summary>Gets the original base64url transport string.</summary>
        public string EncodedToken { get; }
        /// <summary>Gets the signing algorithm mapped from the protected COSE algorithm identifier.</summary>
        public string Algorithm { get; }
        /// <summary>Gets the normalized claim names, without authenticating the token.</summary>
        public IEnumerable<string> ClaimNames => _claims.Keys;
        internal CoseSign1Message Message { get; }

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
        public override string Id => GetString("jti");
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
        {
            foreach (var (name, value) in _claims)
            {
                if (value is string[] values)
                {
                    foreach (var item in values)
                    {
                        yield return new Claim(name, item, ClaimValueTypes.String, issuer);
                    }
                }
                else if (value is long number)
                {
                    yield return new Claim(name, number.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64, issuer);
                }
                else if (value is ulong unsignedNumber)
                {
                    yield return new Claim(name, unsignedNumber.ToString(CultureInfo.InvariantCulture), ClaimValueTypes.UInteger64, issuer);
                }
                else if (value is bool boolean)
                {
                    yield return new Claim(name, boolean ? "true" : "false", ClaimValueTypes.Boolean, issuer);
                }
                else if (value is BinaryAio aio)
                {
                    yield return new Claim(name, aio.Text, ClaimValueTypes.String, issuer);
                }
                else if (value is JsonElement json)
                {
                    yield return new Claim(name, json.GetRawText(), "JSON", issuer);
                }
                else
                {
                    yield return new Claim(name, (string)value, ClaimValueTypes.String, issuer);
                }
            }
        }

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
                if (raw is string[] strings)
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

        /// <summary>Gets the protected byte-string kid encoded as base64url for configured key matching.</summary>
        public string KeyId => Base64UrlEncoder.Encode(Message.ProtectedHeaders.GetValueAsBytes(CoseHeaderLabel.KeyIdentifier));

        internal static CwtSecurityToken Read(string encodedToken)
        {
            if (encodedToken.Length > MaximumEncodedLength)
            {
                throw new FormatException("CWT exceeds the experimental size limit.");
            }

            var bytes = Base64UrlEncoder.DecodeBytes(encodedToken);
            if (!string.Equals(Base64UrlEncoder.Encode(bytes), encodedToken, StringComparison.Ordinal))
            {
                throw new FormatException("Expected canonical base64url transport encoding.");
            }

            var reader = new CborReader(bytes, CborConformanceMode.Strict);
            ReadOnlyMemory<byte> coseBytes = bytes;
            var tag = reader.ReadTag();
            if (tag == (CborTag)61)
            {
                coseBytes = bytes.AsMemory(bytes.Length - reader.BytesRemaining);
                tag = reader.ReadTag();
            }

            if (tag != (CborTag)18 || reader.ReadStartArray() != 4)
            {
                throw new FormatException("Expected tagged COSE_Sign1 with four elements.");
            }

            var algorithm = ReadProtectedHeaders(reader.ReadByteString());
            if (reader.ReadStartMap() != 0)
            {
                throw new FormatException("Unprotected headers are outside the experimental profile.");
            }

            reader.ReadEndMap();
            var payload = reader.ReadByteString();
            var signatureLength = reader.ReadByteString().Length;
            if (!(algorithm switch
            {
                SecurityAlgorithms.EcdsaSha256 => signatureLength == 64,
                SecurityAlgorithms.RsaSsaPssSha256 => signatureLength is 256 or 384,
                SecurityAlgorithms.MlDsa65 => signatureLength == 3309,
                _ => false,
            }))
            {
                throw new FormatException("Signature length does not match the supported CWT signing profile.");
            }

            reader.ReadEndArray();
            RequireEnd(reader);

            var claims = ReadClaims(payload);
            // Decode the original COSE bytes; reconstructed claims are never the signature input.
            return new CwtSecurityToken(encodedToken, CoseMessage.DecodeSign1(coseBytes.Span), claims, algorithm);
        }

        private static string ReadProtectedHeaders(byte[] bytes)
        {
            var reader = new CborReader(bytes, CborConformanceMode.Strict);
            var count = reader.ReadStartMap();
            if (count is not (2 or 3))
            {
                throw new FormatException("Expected protected alg, kid and optional CWT typ.");
            }

            var labels = new HashSet<int>();
            string algorithm = string.Empty;
            for (var i = 0; i < count; i++)
            {
                var label = reader.ReadInt32();
                if (!labels.Add(label))
                {
                    throw new FormatException("Duplicate COSE header label.");
                }

                switch (label)
                {
                    case 1:
                        algorithm = reader.ReadInt32() switch
                        {
                            -7 => SecurityAlgorithms.EcdsaSha256,
                            -37 => SecurityAlgorithms.RsaSsaPssSha256,
                            -49 => SecurityAlgorithms.MlDsa65,
                            _ => throw new FormatException("Unsupported COSE algorithm."),
                        };
                        break;
                    case 4 when reader.ReadByteString().Length is > 0 and <= 32:
                        break;
                    case 16 when reader.ReadInt32() == 61:
                        break;
                    default:
                        throw new FormatException("Unsupported COSE algorithm or header.");
                }
            }

            reader.ReadEndMap();
            RequireEnd(reader);
            if (!labels.Contains(1) || !labels.Contains(4))
                throw new FormatException("Protected alg and kid are required.");
            return algorithm;
        }

        private static Dictionary<string, object> ReadClaims(byte[] payload)
        {
            var reader = new CborReader(payload, CborConformanceMode.Strict);
            var count = reader.ReadStartMap();
            if (count is null or > 64)
            {
                throw new FormatException("Expected a definite claims map with at most 64 entries.");
            }

            var claims = new Dictionary<string, object>(StringComparer.Ordinal);
            var names = new HashSet<string>(StringComparer.Ordinal);
            for (var i = 0; i < count; i++)
            {
                var name = ReadClaimName(reader, out var isUnknownLabel);
                var normalizedName = name switch { "cti" => "jti", "scope" => "scp", _ => name };
                if (!names.Add(normalizedName))
                    throw new FormatException("Duplicate normalized claim name.");
                if (name == "ext_map")
                {
                    ReadExtensionMap(reader, claims);
                    continue;
                }

                if (name.Length is 0 or > 128)
                    throw new FormatException("Claim names must contain 1 to 128 characters.");
                if (claims.ContainsKey(normalizedName))
                {
                    throw new FormatException("Duplicate normalized claim name.");
                }

                object value = isUnknownLabel ? ReadUnknownLabelClaim(reader) : name switch
                {
                    "iss" or "sub" or "idtyp" or "scp" or "scope" or "ver" or "name"
                        or "preferred_username" or "email" or "acr" or "rh" => reader.ReadTextString(),
                    "tid" or "oid" or "azp" => ReadUuidOrText(reader),
                    "aud" when reader.PeekState() == CborReaderState.StartArray => ReadStrings(reader),
                    "aud" => ReadUuidOrText(reader),
                    "groups" or "wids" => ReadStrings(reader, 64, allowUuid: true),
                    "roles" or "amr" or "acrs" or "xms_cc" or "signin_state" => ReadStrings(reader, 64),
                    "exp" or "nbf" or "iat" => ReadDate(reader),
                    "cti" => reader.PeekState() == CborReaderState.TextString
                        ? reader.ReadTextString() : Base64UrlEncoder.Encode(reader.ReadByteString()),
                    "cnf" => ReadConfirmation(reader),
                    "ipaddr" => ReadIpAddress(reader),
                    "azpacr" or "auth_time" or "xms_mfa_auth_time" or "xms_tcdt" or "xms_idrel" => ReadIntegerOrText(reader),
                    "hasgroups" => reader.ReadBoolean(),
                    "aio" => ReadAio(reader),
                    "jti" => throw new FormatException("Use cti for the token identifier."),
                    _ => ReadExtensionClaim(reader),
                };
                claims.Add(normalizedName, value);
                if (claims.Count > 64)
                    throw new FormatException("Expanded claims exceed the bounded claim profile.");
            }

            reader.ReadEndMap();
            RequireEnd(reader);
            return claims;
        }

        private static string ReadClaimName(CborReader reader, out bool isUnknownLabel)
        {
            isUnknownLabel = false;
            if (reader.PeekState() == CborReaderState.TextString)
            {
                var text = reader.ReadTextString();
                // The prefix is reserved for unknown integer labels, so a text name cannot imitate one.
                if (text.StartsWith(CwtClaimTypeMapping.UnknownClaimPrefix, StringComparison.OrdinalIgnoreCase))
                    throw new FormatException("Text claim names must not use the reserved unknown-label prefix.");
                return text;
            }
            var name = CwtClaimTypeMapping.GetClaimName(reader.ReadInt64(), out var isKnown);
            isUnknownLabel = !isKnown;
            return name;
        }

        // Unknown labels keep scalar values and text arrays; bytes and other shapes become base64url.
        private static object ReadUnknownLabelClaim(CborReader reader)
        {
            switch (reader.PeekState())
            {
                case CborReaderState.TextString:
                    return reader.ReadTextString();
                case CborReaderState.UnsignedInteger:
                case CborReaderState.NegativeInteger:
                    return ReadInteger(reader);
                case CborReaderState.Boolean:
                    return reader.ReadBoolean();
                case CborReaderState.ByteString:
                    return Base64UrlEncoder.Encode(reader.ReadByteString());
            }

            var encoded = reader.ReadEncodedValue().ToArray();
            var arrayReader = new CborReader(encoded, CborConformanceMode.Strict);
            if (arrayReader.PeekState() == CborReaderState.StartArray
                && arrayReader.ReadStartArray() is int count and <= 64)
            {
                var values = new string[count];
                var i = 0;
                for (; i < count && arrayReader.PeekState() == CborReaderState.TextString; i++)
                    values[i] = arrayReader.ReadTextString();
                if (i == count)
                    return values;
            }

            return Base64UrlEncoder.Encode(encoded);
        }

        private static void ReadExtensionMap(CborReader reader, Dictionary<string, object> claims)
        {
            var count = reader.ReadStartMap();
            if (count is null or > 64)
                throw new FormatException("Expected a definite extension map with at most 64 entries.");
            for (var i = 0; i < count; i++)
            {
                var name = reader.ReadTextString();
                if (name.Length is 0 or > 128 || CwtClaimTypeMapping.IsProtectedExtensionClaimName(name))
                    throw new FormatException("Extension names must be bounded and must not shadow registered claims.");
                var value = ReadExtensionClaim(reader);
                if (!claims.TryAdd(name, value))
                    throw new FormatException("Duplicate normalized claim name.");
                if (claims.Count > 64)
                    throw new FormatException("Expanded claims exceed the bounded claim profile.");
            }
            reader.ReadEndMap();
        }

        private static string ReadUuidOrText(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString();
            var bytes = reader.ReadByteString();
            if (bytes.Length != 16)
                throw new FormatException("Binary UUID claims must contain exactly 16 network-order bytes.");
            return new Guid(bytes, bigEndian: true).ToString("D");
        }

        private static string ReadIpAddress(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString();
            var bytes = reader.ReadByteString();
            if (bytes.Length is not (4 or 16))
                throw new FormatException("Binary IP claims must contain 4 or 16 bytes.");
            return new IPAddress(bytes).ToString();
        }

        private static object ReadIntegerOrText(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString();
            return ReadInteger(reader);
        }

        private static object ReadInteger(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.UnsignedInteger)
            {
                var value = reader.ReadUInt64();
                return value <= long.MaxValue ? (object)(long)value : value;
            }
            return reader.ReadInt64();
        }

        private static object ReadConfirmation(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString();
            var count = reader.ReadStartMap();
            if (count is null or 0 or > 64)
                throw new FormatException("Expected a bounded confirmation map.");
            var names = new HashSet<string>(StringComparer.Ordinal);
            var buffer = new ArrayBufferWriter<byte>();
            using var jsonWriter = new Utf8JsonWriter(buffer);
            jsonWriter.WriteStartObject();
            for (var i = 0; i < count; i++)
            {
                var name = reader.ReadTextString();
                if (name.Length is 0 or > 128)
                    throw new FormatException("Confirmation names must contain 1 to 128 characters.");
                var value = reader.PeekState() == CborReaderState.TextString
                    ? reader.ReadTextString() : Base64UrlEncoder.Encode(reader.ReadByteString());
                if (!names.Add(name))
                    throw new FormatException("Duplicate confirmation name.");
                jsonWriter.WriteString(name, value);
            }
            reader.ReadEndMap();
            jsonWriter.WriteEndObject();
            jsonWriter.Flush();
            using var document = JsonDocument.Parse(buffer.WrittenMemory);
            return document.RootElement.Clone();
        }

        private sealed record BinaryAio(byte[] Bytes, string Text);

        private static object ReadAio(CborReader reader)
        {
            if (reader.PeekState() == CborReaderState.TextString)
                return reader.ReadTextString();
            var base64Url = false;
            if (reader.PeekState() == CborReaderState.Tag)
            {
                if (reader.ReadTag() != (CborTag)21)
                    throw new FormatException("Binary aio only supports the base64url conversion tag 21.");
                base64Url = true;
            }
            var bytes = reader.ReadByteString();
            return new BinaryAio(bytes, base64Url ? Base64UrlEncoder.Encode(bytes) : Convert.ToBase64String(bytes));
        }

        private static object ReadExtensionClaim(CborReader reader) => reader.PeekState() switch
        {
            CborReaderState.TextString => reader.ReadTextString(),
            CborReaderState.UnsignedInteger or CborReaderState.NegativeInteger => ReadInteger(reader),
            CborReaderState.Boolean => reader.ReadBoolean(),
            CborReaderState.StartArray => ReadStrings(reader, 64),
            _ => throw new FormatException("Extension claims support text, 64-bit integers, booleans and text arrays only."),
        };

        private static string[] ReadStrings(CborReader reader, int maximumCount = 8, bool allowUuid = false)
        {
            var count = reader.ReadStartArray();
            if (count is null || count > maximumCount)
            {
                throw new FormatException("String array exceeds the bounded claim profile.");
            }

            var values = new string[count.Value];
            for (var i = 0; i < values.Length; i++)
            {
                values[i] = allowUuid ? ReadUuidOrText(reader) : reader.ReadTextString();
            }

            reader.ReadEndArray();
            return values;
        }

        private static long ReadDate(CborReader reader)
        {
            var value = reader.ReadInt64();
            _ = DateTimeOffset.FromUnixTimeSeconds(value);
            return value;
        }

        private static void RequireEnd(CborReader reader)
        {
            if (reader.BytesRemaining != 0)
            {
                throw new FormatException("Unexpected trailing CBOR data.");
            }
        }

        private string GetString(string name) => _claims.TryGetValue(name, out var value) ? (string)value : string.Empty;
        private DateTime? GetDate(string name) => _claims.TryGetValue(name, out var value)
            ? DateTimeOffset.FromUnixTimeSeconds((long)value).UtcDateTime : null;
    }
}

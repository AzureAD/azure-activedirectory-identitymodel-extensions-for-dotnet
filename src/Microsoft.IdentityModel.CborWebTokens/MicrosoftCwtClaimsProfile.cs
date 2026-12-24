// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
#if NET9_0_OR_GREATER
using System.Buffers.Text;
#endif
#if NET6_0_OR_GREATER
using JsonBuffer = System.Buffers.ArrayBufferWriter<byte>;
#else
using JsonBuffer = System.IO.MemoryStream;
#endif
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Net;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental;

// The Microsoft claims profile: claim label aliases, UUID, IP and aio conversion, array bounds, ext_map flattening and
// the secondary-signature claims. CoseSign1Reader handles the COSE envelope; this class handles only the payload.
internal static class MicrosoftCwtClaimsProfile
{
    private const string SecondaryAlgorithmName = "xms_alg2";
    private const string SecondaryKeyIdName = "xms_kid2";
    private const string SecondarySignatureName = "xms_sig2";

    // The secondary key signs the payload map without its final xms_sig2 entry: the map header holds one entry less,
    // in shortest form, and every other entry keeps its original bytes.
    internal static CwtSecurityToken.SecondarySignatureProof ReadSecondarySignatureProof(ReadOnlyMemory<byte> protectedHeaders, ReadOnlyMemory<byte> payload)
    {
        try
        {
            CoseSign1Reader.RequireBoundedStructure(payload, CwtSecurityToken.DefaultMaximumDepth);
            var claims = ReadClaims(payload, out var signatureStart);
            return CreateSecondaryProof(protectedHeaders, payload, claims, signatureStart);
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or FormatException)
        {
            return CwtSecurityToken.SecondarySignatureProof.Invalid("Invalid secondary signature CBOR.");
        }
    }

    internal static CwtSecurityToken.SecondarySignatureProof CreateSecondaryProof(
        ReadOnlyMemory<byte> protectedHeaders, ReadOnlyMemory<byte> payload, Dictionary<string, object> claims, int signatureStart)
    {
        if (signatureStart < 0)
            return CwtSecurityToken.SecondarySignatureProof.Invalid("The secondary signature must be the final payload claim.");
        if (signatureStart == 0 && !claims.ContainsKey(SecondaryAlgorithmName)
            && !claims.ContainsKey(SecondaryKeyIdName) && !claims.ContainsKey(SecondarySignatureName))
            return CwtSecurityToken.SecondarySignatureProof.Absent;
        if (signatureStart == 0 || !claims.TryGetValue(SecondaryAlgorithmName, out var alg) || alg is not string { Length: > 0 } algorithm
            || !claims.TryGetValue(SecondaryKeyIdName, out var kid) || kid is not string { Length: > 0 } keyId)
            return CwtSecurityToken.SecondarySignatureProof.Invalid(
                "Secondary claims must be non-empty xms_alg2 and xms_kid2 text and a non-empty xms_sig2 byte string.");

        var reader = new CborReader(payload, CborConformanceMode.Strict);
        var count = reader.ReadStartMap()!.Value;
        var headerLength = payload.Length - reader.BytesRemaining;
        if (!payload.Span.Slice(0, headerLength).SequenceEqual(EncodeMapHeader(count)))
            return CwtSecurityToken.SecondarySignatureProof.Invalid("The payload map header must use the shortest encoding.");

        var signatureReader = new CborReader(payload.Slice(signatureStart), CborConformanceMode.Strict, allowMultipleRootLevelValues: true);
        signatureReader.SkipValue();
        var signature = signatureReader.ReadByteString();
        if (signature.Length == 0)
            return CwtSecurityToken.SecondarySignatureProof.Invalid("The secondary signature must not be empty.");
        var entries = payload.Span.Slice(headerLength, signatureStart - headerLength);
        return new CwtSecurityToken.SecondarySignatureProof(algorithm, keyId, signature,
            CoseSign1Reader.CreateSignatureInput(protectedHeaders.Span, EncodeMapHeader(count - 1), entries));
    }

    // The shortest-form CBOR header of a definite-length map (RFC 8949 §4.2.1).
    private static byte[] EncodeMapHeader(int count) => count switch
    {
        < 24 => new[] { (byte)(0xA0 | count) },
        <= byte.MaxValue => new[] { (byte)0xB8, (byte)count },
        <= ushort.MaxValue => new[] { (byte)0xB9, (byte)(count >> 8), (byte)count },
        _ => new[] { (byte)0xBA, (byte)(count >> 24), (byte)(count >> 16), (byte)(count >> 8), (byte)count },
    };

    // CoseSign1Reader.RequireBoundedStructure has already limited the depth and the declared lengths of the payload.
    internal static Dictionary<string, object> ReadClaims(ReadOnlyMemory<byte> payload)
        => ReadClaims(payload, out _);

    internal static Dictionary<string, object> ReadClaims(ReadOnlyMemory<byte> payload, out int signatureStart)
        => ReadClaims(payload, out signatureStart, null);

    internal static Dictionary<string, object> ReadClaims(ReadOnlyMemory<byte> payload, out int signatureStart, CwtClaimMapper? mapper)
    {
        var reader = new CborReader(payload, CborConformanceMode.Strict);
        var count = reader.ReadStartMap()
            ?? throw new FormatException("Expected a definite claims map.");

        var claims = new Dictionary<string, object>(count, StringComparer.Ordinal);
        signatureStart = 0;
        var hasExtensionMap = false;
        for (var i = 0; i < count; i++)
        {
            var entryStart = payload.Length - reader.BytesRemaining;
            var name = ReadClaimName(reader, mapper is null, out var isUnknownLabel, out var label);
            if (isUnknownLabel && mapper is not null)
            {
                var encoded = reader.ReadEncodedValue();
                var valueReader = new CborReader(encoded, CborConformanceMode.Strict);
                var mapped = mapper(label, valueReader);
                if (mapped is null)
                    AddClaim(claims, name, ReadUnknownLabelClaim(new CborReader(encoded, CborConformanceMode.Strict)));
                else
                {
                    CoseSign1Reader.RequireEnd(valueReader);
                    foreach (var claim in mapped)
                    {
                        if (CwtClaimTypeMapping.IsReservedMappingTarget(claim.Key))
                            throw new FormatException("Mapped claim names must not be empty or reserved.");
                        AddClaim(claims, claim.Key, CopyMappedValue(claim.Value));
                    }
                }
                continue;
            }
            // cti projects as uti, the name that Entra uses for the token identifier in JWT.
            var normalizedName = name switch { "cti" => "uti", "scope" => "scp", _ => name };
            if (name == "ext_map")
            {
                // Other duplicates fail when the claim is added.
                if (hasExtensionMap)
                    throw new FormatException("Duplicate normalized claim name.");
                hasExtensionMap = true;
                ReadExtensionMap(reader, claims);
                continue;
            }

            if (name.Length == 0)
                throw new FormatException("Claim names must not be empty.");
            if (name == SecondarySignatureName)
            {
                if (i != count - 1)
                    signatureStart = -1;
                else if (reader.PeekState() == CborReaderState.ByteString)
                    signatureStart = entryStart;
            }

            object value = isUnknownLabel ? ReadUnknownLabelClaim(reader) : name switch
            {
                "iss" or "sub" or "idtyp" or "scp" or "scope" or "ver" or "name"
                    or "preferred_username" or "email" or "acr" or "rh" => reader.ReadTextString(),
                "tid" or "oid" or "azp" => ReadUuidOrText(reader),
                "aud" when reader.PeekState() == CborReaderState.StartArray => ReadStrings(reader, allowUuid: true),
                "aud" => ReadUuidOrText(reader),
                "groups" or "wids" => ReadStrings(reader, allowUuid: true, retainUuids: true),
                "roles" or "amr" or "acrs" or "xms_cc" or "signin_state" => ReadStrings(reader),
                "exp" or "nbf" or "iat" => ReadDate(reader),
                "cti" => reader.PeekState() == CborReaderState.TextString
                    ? reader.ReadTextString() : Base64UrlEncoder.Encode(reader.ReadByteString()),
                "cnf" => ReadConfirmation(reader),
                "ipaddr" => ReadIpAddress(reader),
                "azpacr" or "auth_time" or "xms_mfa_auth_time" or "xms_tcdt" or "xms_idrel" => ReadIntegerOrText(reader),
                "hasgroups" or "haswids" => reader.ReadBoolean(),
                "aio" => ReadAio(reader),
                "jti" or "uti" => throw new FormatException("Use cti for the token identifier."),
                SecondarySignatureName when reader.PeekState() == CborReaderState.ByteString
                    => Base64UrlEncoder.Encode(reader.ReadByteString()),
                _ => ReadExtensionClaim(reader),
            };
            AddClaim(claims, normalizedName, value);
        }

        reader.ReadEndMap();
        CoseSign1Reader.RequireEnd(reader);
        return claims;
    }

    private static object CopyMappedValue(object value)
    {
        if (value is string[] values)
        {
            if (Array.IndexOf(values, null) >= 0)
                throw new FormatException("Mapped claim arrays cannot contain null.");
            return values.Clone();
        }
        return value switch
        {
            int number => (long)number,
            string or long or ulong or bool => value,
            double number when !double.IsNaN(number) && !double.IsInfinity(number) => number,
            JsonElement json when json.ValueKind != JsonValueKind.Undefined => json.Clone(),
            _ => throw new FormatException("Unsupported mapped claim value."),
        };
    }

    private static string ReadClaimName(CborReader reader, bool includeMicrosoftLabels, out bool isUnknownLabel, out long label)
    {
        isUnknownLabel = false;
        label = 0;
        if (reader.PeekState() == CborReaderState.TextString)
        {
            var text = reader.ReadTextString();
            // The prefix is reserved for unknown integer labels, so a text name cannot imitate one.
            if (text.StartsWith(CwtClaimTypeMapping.UnknownClaimPrefix, StringComparison.OrdinalIgnoreCase))
                throw new FormatException("Text claim names must not use the reserved unknown-label prefix.");
            return text;
        }
        label = reader.ReadInt64();
        var name = CwtClaimTypeMapping.GetClaimName(label, out var isKnown, includeMicrosoftLabels);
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

        var isArray = reader.PeekState() == CborReaderState.StartArray;
        var encoded = reader.ReadEncodedValue();
        if (isArray && TryReadTextArray(encoded) is { } values)
            return values;
#if NET9_0_OR_GREATER
        return Base64Url.EncodeToString(encoded.Span);
#else
        return Base64UrlEncoder.Encode(encoded.ToArray());
#endif
    }

    private static void AddClaim(Dictionary<string, object> claims, string name, object value)
    {
#if NET6_0_OR_GREATER
        if (!claims.TryAdd(name, value))
            throw new FormatException("Duplicate normalized claim name.");
#else
        if (claims.ContainsKey(name))
            throw new FormatException("Duplicate normalized claim name.");
        claims.Add(name, value);
#endif
    }

    private static void ReadExtensionMap(CborReader reader, Dictionary<string, object> claims)
    {
        var count = reader.ReadStartMap()
            ?? throw new FormatException("Expected a definite extension map.");
        for (var i = 0; i < count; i++)
        {
            var name = reader.ReadTextString();
            if (name.Length == 0 || CwtClaimTypeMapping.IsProtectedExtensionClaimName(name))
                throw new FormatException("Extension names must not be empty and must not shadow registered claims.");
            var value = ReadExtensionClaim(reader);
            AddClaim(claims, name, value);
        }
        reader.ReadEndMap();
    }

    private static string ReadUuidOrText(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.TextString)
            return reader.ReadTextString();
        return ReadUuid(reader).ToString("D");
    }

    private static Guid ReadUuid(CborReader reader)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (reader.PeekState() != CborReaderState.ByteString || !reader.TryReadByteString(bytes, out var written) || written != 16)
            throw new FormatException("Binary UUID claims must contain exactly 16 network-order bytes.");
#if NET8_0_OR_GREATER
        return new Guid(bytes, bigEndian: true);
#else
        bytes.Slice(0, 4).Reverse();
        bytes.Slice(4, 2).Reverse();
        bytes.Slice(6, 2).Reverse();
        return new Guid(bytes.ToArray());
#endif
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

    // RFC 8747 §3.1 registers the cnf members with integer labels; label 3 is kid, a byte string. Entra puts UTF-8 text
    // in that byte string, so a kid that is valid UTF-8 projects as that text. Text names keep the earlier projection.
    private const int ConfirmationKeyIdLabel = 3;

    private static object ReadConfirmation(CborReader reader)
    {
        if (reader.PeekState() == CborReaderState.TextString)
            return reader.ReadTextString();
        var count = reader.ReadStartMap();
        if (count is null or 0)
            throw new FormatException("Expected a definite, non-empty confirmation map.");
        var names = new HashSet<string>(StringComparer.Ordinal);
        var buffer = new JsonBuffer();
        using (var jsonWriter = new Utf8JsonWriter(buffer))
        {
            jsonWriter.WriteStartObject();
            for (var i = 0; i < count; i++)
            {
                string name;
                if (reader.PeekState() == CborReaderState.TextString)
                {
                    name = reader.ReadTextString();
                    if (name.Length == 0)
                        throw new FormatException("Confirmation names must not be empty.");
                    if (!names.Add(name))
                        throw new FormatException("Duplicate confirmation name.");
                    jsonWriter.WritePropertyName(name);
                    switch (reader.PeekState())
                    {
                        case CborReaderState.TextString:
                            jsonWriter.WriteStringValue(reader.ReadTextString());
                            break;
                        case CborReaderState.ByteString:
                            jsonWriter.WriteStringValue(Base64UrlEncoder.Encode(reader.ReadByteString()));
                            break;
                        default:
                            WriteJsonValue(reader, jsonWriter);
                            break;
                    }
                    continue;
                }

                var label = reader.ReadInt64();
                name = label == ConfirmationKeyIdLabel ? "kid" : label.ToString(System.Globalization.CultureInfo.InvariantCulture);
                if (!names.Add(name))
                    throw new FormatException("Duplicate confirmation name.");
                jsonWriter.WritePropertyName(name);
                if (label == ConfirmationKeyIdLabel)
                    jsonWriter.WriteStringValue(ReadConfirmationKeyId(reader));
                else
                    WriteJsonValue(reader, jsonWriter);
            }
            reader.ReadEndMap();
            jsonWriter.WriteEndObject();
        }

        return ParseJson(buffer);
    }

    private static string ReadConfirmationKeyId(CborReader reader)
    {
        var bytes = reader.ReadByteString();
        if (bytes.Length == 0)
            throw new FormatException("The confirmation kid must not be empty.");
        try
        {
            return StrictUtf8.GetString(bytes);
        }
        catch (System.Text.DecoderFallbackException)
        {
            return Base64UrlEncoder.Encode(bytes);
        }
    }

    private static readonly System.Text.UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // Converts one CBOR value to JSON: maps with text keys, arrays, text, integers, booleans, null, finite floats,
    // and byte strings (as base64url). Tags, undefined and other simple values have no JSON form and are rejected.
    private static void WriteJsonValue(CborReader reader, Utf8JsonWriter writer)
    {
        switch (reader.PeekState())
        {
            case CborReaderState.TextString:
                writer.WriteStringValue(reader.ReadTextString());
                break;
            case CborReaderState.ByteString:
                writer.WriteStringValue(Base64UrlEncoder.Encode(reader.ReadByteString()));
                break;
            case CborReaderState.UnsignedInteger:
                writer.WriteNumberValue(reader.ReadUInt64());
                break;
            case CborReaderState.NegativeInteger:
                writer.WriteNumberValue(reader.ReadInt64());
                break;
            case CborReaderState.Boolean:
                writer.WriteBooleanValue(reader.ReadBoolean());
                break;
            case CborReaderState.Null:
                reader.ReadNull();
                writer.WriteNullValue();
                break;
            case CborReaderState.HalfPrecisionFloat:
            case CborReaderState.SinglePrecisionFloat:
            case CborReaderState.DoublePrecisionFloat:
                writer.WriteNumberValue(ReadFiniteDouble(reader));
                break;
            case CborReaderState.StartArray:
                var length = reader.ReadStartArray()
                    ?? throw new FormatException("Indefinite-length CBOR arrays are not supported.");
                writer.WriteStartArray();
                for (var i = 0; i < length; i++)
                    WriteJsonValue(reader, writer);
                reader.ReadEndArray();
                writer.WriteEndArray();
                break;
            case CborReaderState.StartMap:
                var count = reader.ReadStartMap()
                    ?? throw new FormatException("Indefinite-length CBOR maps are not supported.");
                writer.WriteStartObject();
                var names = new HashSet<string>(StringComparer.Ordinal);
                for (var i = 0; i < count; i++)
                {
                    if (reader.PeekState() != CborReaderState.TextString)
                        throw new FormatException("Nested claim maps must use text keys.");
                    var name = reader.ReadTextString();
                    if (!names.Add(name))
                        throw new FormatException("Duplicate nested claim name.");
                    writer.WritePropertyName(name);
                    WriteJsonValue(reader, writer);
                }
                reader.ReadEndMap();
                writer.WriteEndObject();
                break;
            default:
                throw new FormatException("Claim values must not contain CBOR tags or simple values other than true, false and null.");
        }
    }

    private static double ReadFiniteDouble(CborReader reader)
    {
        var value = reader.ReadDouble();
        if (double.IsInfinity(value) || double.IsNaN(value))
            throw new FormatException("Claim values must not be NaN or infinite.");
        return value;
    }

    private static JsonElement ReadJsonElement(CborReader reader)
    {
        var buffer = new JsonBuffer();
        using (var writer = new Utf8JsonWriter(buffer))
            WriteJsonValue(reader, writer);
        return ParseJson(buffer);
    }

    private static JsonElement ParseJson(JsonBuffer buffer)
    {
#if NET6_0_OR_GREATER
        using var document = JsonDocument.Parse(buffer.WrittenMemory);
#else
        using var document = JsonDocument.Parse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length));
        buffer.Dispose();
#endif
        return document.RootElement.Clone();
    }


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
        return new CwtSecurityToken.BinaryAio(bytes, base64Url ? Base64UrlEncoder.Encode(bytes) : Convert.ToBase64String(bytes));
    }

    // Text, integers, booleans, finite floats and text arrays keep their native types. Other values (for example the
    // nested _claim_names and _claim_sources maps, mixed arrays, null and byte strings) become a JsonElement, as JWT
    // gives for nested JSON.
    private static object ReadExtensionClaim(CborReader reader)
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
            case CborReaderState.HalfPrecisionFloat:
            case CborReaderState.SinglePrecisionFloat:
            case CborReaderState.DoublePrecisionFloat:
                return ReadFiniteDouble(reader);
            case CborReaderState.StartArray:
                var encoded = reader.ReadEncodedValue();
                if (TryReadTextArray(encoded) is { } texts)
                    return texts;
                return ReadJsonElement(new CborReader(encoded, CborConformanceMode.Strict));
            default:
                return ReadJsonElement(reader);
        }
    }

    private static string[]? TryReadTextArray(ReadOnlyMemory<byte> encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Strict);
        var count = reader.ReadStartArray();
        if (count is null)
            return null;
        var values = new string[count.Value];
        for (var i = 0; i < values.Length; i++)
        {
            if (reader.PeekState() != CborReaderState.TextString)
                return null;
            values[i] = reader.ReadTextString();
        }
        return values;
    }

    private static object ReadStrings(CborReader reader, bool allowUuid = false, bool retainUuids = false)
    {
        var count = reader.ReadStartArray()
            ?? throw new FormatException("Expected a definite string array.");

        // Keep all-binary group lists compact until a caller actually needs the strings.
        Guid[]? ids = null;
        var i = 0;
        if (retainUuids && count > 0 && count <= reader.BytesRemaining / 17 && reader.PeekState() == CborReaderState.ByteString)
        {
            ids = new Guid[count];
            while (i < count && reader.PeekState() == CborReaderState.ByteString)
                ids[i++] = ReadUuid(reader);
            if (i == count)
            {
                reader.ReadEndArray();
                return ids;
            }
        }

        var values = new string[count];
        if (ids is not null)
            for (var j = 0; j < i; j++)
                values[j] = ids[j].ToString("D");
        for (; i < values.Length; i++)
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
}

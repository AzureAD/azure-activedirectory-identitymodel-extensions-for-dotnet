// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Buffers;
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
            var reader = new CborReader(payload, CborConformanceMode.Strict);
            var count = reader.ReadStartMap()!.Value;
            var headerLength = payload.Length - reader.BytesRemaining;
            string? algorithm = null;
            string? keyId = null;
            byte[]? signature = null;
            var present = false;
            var signatureStart = -1;
            for (var i = 0; i < count; i++)
            {
                var entryStart = payload.Length - reader.BytesRemaining;
                string? name = null;
                if (reader.PeekState() == CborReaderState.TextString)
                    name = reader.ReadTextString();
                else
                    reader.SkipValue();

                if (signatureStart >= 0)
                    return CwtSecurityToken.SecondarySignatureProof.Invalid("The secondary signature must be the final payload claim.");

                switch (name)
                {
                    case SecondaryAlgorithmName:
                        present = true;
                        algorithm = ReadSecondaryText(reader);
                        break;
                    case SecondaryKeyIdName:
                        present = true;
                        keyId = ReadSecondaryText(reader);
                        break;
                    case SecondarySignatureName:
                        present = true;
                        signatureStart = entryStart;
                        if (reader.PeekState() == CborReaderState.ByteString)
                            signature = reader.ReadByteString();
                        else
                            reader.SkipValue();
                        break;
                    default:
                        reader.SkipValue();
                        break;
                }
            }

            if (!present)
                return CwtSecurityToken.SecondarySignatureProof.Absent;
            if (algorithm is null || keyId is null || signature is not { Length: > 0 })
                return CwtSecurityToken.SecondarySignatureProof.Invalid(
                    "Secondary claims must be non-empty xms_alg2 and xms_kid2 text and a non-empty xms_sig2 byte string.");

            var header = EncodeMapHeader(count);
            if (!payload.Span[..headerLength].SequenceEqual(header))
                return CwtSecurityToken.SecondarySignatureProof.Invalid("The payload map header must use the shortest encoding.");

            var unsignedHeader = EncodeMapHeader(count - 1);
            var entries = payload.Span[headerLength..signatureStart];
            var unsignedPayload = new byte[unsignedHeader.Length + entries.Length];
            unsignedHeader.CopyTo(unsignedPayload, 0);
            entries.CopyTo(unsignedPayload.AsSpan(unsignedHeader.Length));
            return new CwtSecurityToken.SecondarySignatureProof(algorithm, keyId, signature,
                CoseSign1Reader.CreateSignatureInput(protectedHeaders.Span, unsignedPayload));
        }
        catch (Exception ex) when (ex is CborContentException or InvalidOperationException or FormatException)
        {
            return CwtSecurityToken.SecondarySignatureProof.Invalid("Invalid secondary signature CBOR.");
        }
    }

    private static string? ReadSecondaryText(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.TextString)
        {
            reader.SkipValue();
            return null;
        }

        var value = reader.ReadTextString();
        return value.Length == 0 ? null : value;
    }

    // Claims maps hold at most 64 entries, so the header is one or two bytes.
    private static byte[] EncodeMapHeader(int count) =>
        count < 24 ? new[] { (byte)(0xA0 | count) } : new[] { (byte)0xB8, (byte)count };
    internal static Dictionary<string, object> ReadClaims(ReadOnlyMemory<byte> payload)
    {
        var reader = new CborReader(payload, CborConformanceMode.Strict);
        var count = reader.ReadStartMap();
        if (count is null or > 64)
        {
            throw new FormatException("Expected a definite claims map with at most 64 entries.");
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal);
        var hasExtensionMap = false;
        for (var i = 0; i < count; i++)
        {
            var name = ReadClaimName(reader, out var isUnknownLabel);
            var normalizedName = name switch { "cti" => "jti", "scope" => "scp", _ => name };
            if (name == "ext_map")
            {
                // Other duplicates fail when the claim is added.
                if (hasExtensionMap)
                    throw new FormatException("Duplicate normalized claim name.");
                hasExtensionMap = true;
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
                "groups" => ReadStrings(reader, 200, allowUuid: true),
                "wids" => ReadStrings(reader, 64, allowUuid: true),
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
                SecondarySignatureName when reader.PeekState() == CborReaderState.ByteString
                    => Base64UrlEncoder.Encode(reader.ReadByteString()),
                _ => ReadExtensionClaim(reader),
            };
            claims.Add(normalizedName, value);
            if (claims.Count > 64)
                throw new FormatException("Expanded claims exceed the bounded claim profile.");
        }

        reader.ReadEndMap();
        CoseSign1Reader.RequireEnd(reader);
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
        Span<byte> bytes = stackalloc byte[16];
        if (reader.PeekState() != CborReaderState.ByteString || !reader.TryReadByteString(bytes, out var written) || written != 16)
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
}

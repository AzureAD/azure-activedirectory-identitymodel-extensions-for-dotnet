// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Security.Cryptography.Cose;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.CborWebTokens;

// The COSE_Sign1 wire format: transport encoding, tags, protected headers, the signature length and the original
// COSE bytes. It does not interpret the claims payload; MicrosoftCwtClaimsProfile does that.
internal static class CoseSign1Reader
{
    internal sealed class Envelope
    {
        internal Envelope(CoseSign1Message message, byte[] payload, string algorithm, int coseAlgorithm, string keyId)
        {
            Message = message;
            Payload = payload;
            Algorithm = algorithm;
            CoseAlgorithm = coseAlgorithm;
            KeyId = keyId;
        }

        internal CoseSign1Message Message { get; }
        internal byte[] Payload { get; }
        internal string Algorithm { get; }
        internal int CoseAlgorithm { get; }
        internal string KeyId { get; }
    }

    internal static Envelope Read(string encodedToken)
    {
        if (encodedToken.Length > CwtSecurityToken.MaximumEncodedLength)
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

        if (tag == (CborTag)17)
        {
            throw new FormatException("COSE_Mac0 (HMAC) CWTs are not supported. Only COSE_Sign1 is supported.");
        }

        if (tag != (CborTag)18 || reader.ReadStartArray() != 4)
        {
            throw new FormatException("Expected tagged COSE_Sign1 with four elements.");
        }

        var (algorithm, coseAlgorithm, keyId) = ReadProtectedHeaders(reader.ReadByteString());
        if (reader.ReadStartMap() != 0)
        {
            throw new FormatException("Unprotected headers are outside the experimental profile.");
        }

        reader.ReadEndMap();
        var payload = reader.ReadByteString();
        var signatureLength = reader.ReadByteString().Length;
        if (!IsValidSignatureLength(algorithm, signatureLength))
        {
            throw new FormatException("Signature length does not match the supported CWT signing profile.");
        }

        reader.ReadEndArray();
        RequireEnd(reader);

        // Decode the original COSE bytes; reconstructed claims are never the signature input.
        return new Envelope(CoseMessage.DecodeSign1(coseBytes.Span), payload, algorithm, coseAlgorithm, keyId);
    }

    internal static byte[] CreateSignatureInput(ReadOnlySpan<byte> protectedHeaders, ReadOnlySpan<byte> payload)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(protectedHeaders);
        writer.WriteByteString(Array.Empty<byte>());
        writer.WriteByteString(payload);
        writer.WriteEndArray();
        return writer.Encode();
    }

    // RSA signatures have the modulus length; the handler compares it with the key size.
    internal const int MinimumRsaKeySizeInBits = 2048;
    private const int MaximumRsaKeySizeInBits = 8192;

    private static bool IsValidSignatureLength(string algorithm, int length) => algorithm switch
    {
        SecurityAlgorithms.EcdsaSha256 => length == 64,
        SecurityAlgorithms.EcdsaSha384 => length == 96,
        SecurityAlgorithms.EcdsaSha512 => length == 132,
        SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.RsaSha512
            or SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.RsaSsaPssSha512
            => length is >= MinimumRsaKeySizeInBits / 8 and <= MaximumRsaKeySizeInBits / 8,
        SecurityAlgorithms.MlDsa44 => length == 2420,
        SecurityAlgorithms.MlDsa65 => length == 3309,
        SecurityAlgorithms.MlDsa87 => length == 4627,
        _ => false,
    };

    // IANA COSE Algorithms registry: RFC 8812 (RS*), RFC 8230 (PS*), RFC 9053 (ES*), RFC 9864 (ESP*), RFC 9964 (ML-DSA).
    // ES256/384/512 (-7/-35/-36) and ESP256/384/512 (-9/-51/-52) map to the same JOSE algorithm;
    // the handler requires the matching curve for both, so the fully specified meaning applies to each.
    private static string MapCoseAlgorithm(int label) => label switch
    {
        -7 or -9 => SecurityAlgorithms.EcdsaSha256,
        -35 or -51 => SecurityAlgorithms.EcdsaSha384,
        -36 or -52 => SecurityAlgorithms.EcdsaSha512,
        -37 => SecurityAlgorithms.RsaSsaPssSha256,
        -38 => SecurityAlgorithms.RsaSsaPssSha384,
        -39 => SecurityAlgorithms.RsaSsaPssSha512,
        -257 => SecurityAlgorithms.RsaSha256,
        -258 => SecurityAlgorithms.RsaSha384,
        -259 => SecurityAlgorithms.RsaSha512,
        -48 => SecurityAlgorithms.MlDsa44,
        -49 => SecurityAlgorithms.MlDsa65,
        -50 => SecurityAlgorithms.MlDsa87,
        >= 4 and <= 7 => throw new FormatException("COSE HMAC algorithms require COSE_Mac0, which is not supported."),
        _ => throw new FormatException("Unsupported COSE algorithm."),
    };

    private const int MaximumKeyIdLength = 128;

    private static (string Algorithm, int CoseAlgorithm, string KeyId) ReadProtectedHeaders(byte[] bytes)
    {
        var reader = new CborReader(bytes, CborConformanceMode.Strict);
        var count = reader.ReadStartMap();
        if (count is not (2 or 3))
        {
            throw new FormatException("Expected protected alg, kid and optional CWT typ.");
        }

        var labels = new HashSet<int>();
        string algorithm = string.Empty;
        int coseAlgorithm = 0;
        string keyId = string.Empty;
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
                    coseAlgorithm = reader.ReadInt32();
                    algorithm = MapCoseAlgorithm(coseAlgorithm);
                    break;
                case 4:
                    var kid = reader.ReadByteString();
                    if (kid.Length is 0 or > MaximumKeyIdLength)
                        throw new FormatException($"The protected kid must contain 1 to {MaximumKeyIdLength} bytes.");
                    keyId = Base64UrlEncoder.Encode(kid);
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
        return (algorithm, coseAlgorithm, keyId);
    }
    internal static void RequireEnd(CborReader reader)
    {
        if (reader.BytesRemaining != 0)
        {
            throw new FormatException("Unexpected trailing CBOR data.");
        }
    }
}

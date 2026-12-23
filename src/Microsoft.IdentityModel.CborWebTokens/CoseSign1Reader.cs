// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Formats.Cbor;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental;

// The COSE_Sign1 wire format: transport encoding, tags, protected headers, the signature length and the original
// COSE bytes. It does not interpret the claims payload; MicrosoftCwtClaimsProfile does that.
internal static class CoseSign1Reader
{
    internal sealed class Envelope
    {
        internal Envelope(ReadOnlyMemory<byte> protectedHeaders, ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> signature,
            string algorithm, int coseAlgorithm, string keyId)
        {
            ProtectedHeaders = protectedHeaders;
            Payload = payload;
            Signature = signature;
            Algorithm = algorithm;
            CoseAlgorithm = coseAlgorithm;
            KeyId = keyId;
        }

        // Slices of the original COSE bytes.
        internal ReadOnlyMemory<byte> ProtectedHeaders { get; }
        internal ReadOnlyMemory<byte> Payload { get; }
        internal ReadOnlyMemory<byte> Signature { get; }
        internal string Algorithm { get; }
        internal int CoseAlgorithm { get; }
        internal string KeyId { get; }
    }

    // The caller applies the size limit (TokenHandler.MaximumTokenSizeInBytes) before it calls this method.
    internal static Envelope Read(string encodedToken)
    {
        var bytes = DecodeCanonicalBase64Url(encodedToken);
        var reader = new CborReader(bytes, CborConformanceMode.Strict);
        var tag = reader.ReadTag();
        if (tag == (CborTag)61)
        {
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

        var protectedHeaders = ReadByteStringContent(reader);
        var (algorithm, coseAlgorithm, keyId) = ReadProtectedHeaders(protectedHeaders);
        if (reader.ReadStartMap() != 0)
        {
            throw new FormatException("Unprotected headers are outside the experimental profile.");
        }

        reader.ReadEndMap();
        var payload = ReadByteStringContent(reader);
        var signature = ReadByteStringContent(reader);
        if (!IsValidSignatureLength(algorithm, signature.Length))
        {
            throw new FormatException("Signature length does not match the supported CWT signing profile.");
        }

        reader.ReadEndArray();
        RequireEnd(reader);
        return new Envelope(protectedHeaders, payload, signature, algorithm, coseAlgorithm, keyId);
    }

    // Accepts only the unpadded base64url form that re-encodes to the same text.
    private static byte[] DecodeCanonicalBase64Url(string encodedToken)
    {
        var remainder = encodedToken.Length % 4;
        if (remainder == 1)
            throw new FormatException("Expected canonical base64url transport encoding.");

        var bytes = new byte[encodedToken.Length / 4 * 3 + (remainder == 0 ? 0 : remainder - 1)];
        if (Base64Url.DecodeFromChars(encodedToken, bytes, out _, out var written) != OperationStatus.Done || written != bytes.Length)
            throw new FormatException("Expected canonical base64url transport encoding.");

        var chars = ArrayPool<char>.Shared.Rent(encodedToken.Length);
        try
        {
            if (!Base64Url.TryEncodeToChars(bytes, chars, out var charsWritten)
                || !chars.AsSpan(0, charsWritten).SequenceEqual(encodedToken))
                throw new FormatException("Expected canonical base64url transport encoding.");
        }
        finally
        {
            ArrayPool<char>.Shared.Return(chars);
        }

        return bytes;
    }

    // Returns the content of a definite-length byte string without a copy.
    private static ReadOnlyMemory<byte> ReadByteStringContent(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.ByteString)
            throw new FormatException("Expected a COSE byte string.");

        var encoded = reader.ReadEncodedValue();
        var headerLength = (encoded.Span[0] & 0x1F) switch
        {
            < 24 => 1,
            24 => 2,
            25 => 3,
            26 => 5,
            27 => 9,
            _ => throw new FormatException("Expected a definite-length COSE byte string."),
        };
        return encoded[headerLength..];
    }
    internal static byte[] CreateSignatureInput(ReadOnlySpan<byte> protectedHeaders, ReadOnlySpan<byte> payload)
        => CreateSignatureInput(protectedHeaders, default, payload);

    internal static byte[] CreateSignatureInput(ReadOnlySpan<byte> protectedHeaders, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> payload)
    {
        // Sig_structure = ["Signature1", body_protected, external_aad = h'', payload] (RFC 9052, section 4.4), in one buffer.
        var input = new byte[1 + s_signature1Context.Length + ByteStringLength(protectedHeaders.Length) + 1 + ByteStringLength(prefix.Length + payload.Length)];
        input[0] = 0x84;
        s_signature1Context.CopyTo(input.AsSpan(1));
        var offset = 1 + s_signature1Context.Length;
        offset += WriteByteString(input.AsSpan(offset), protectedHeaders);
        input[offset++] = 0x40;
        WriteByteString(input.AsSpan(offset), payload, prefix);
        return input;
    }

    // The CBOR text string "Signature1".
    private static readonly byte[] s_signature1Context = [0x6A, .. "Signature1"u8];

    private static int ByteStringHeaderLength(int length) => length switch
    {
        < 24 => 1,
        <= byte.MaxValue => 2,
        <= ushort.MaxValue => 3,
        _ => 5,
    };

    private static int ByteStringLength(int length) => ByteStringHeaderLength(length) + length;

    private static int WriteByteString(Span<byte> destination, ReadOnlySpan<byte> value, ReadOnlySpan<byte> prefix = default)
    {
        var length = prefix.Length + value.Length;
        var headerLength = ByteStringHeaderLength(length);
        switch (headerLength)
        {
            case 1:
                destination[0] = (byte)(0x40 | length);
                break;
            case 2:
                destination[0] = 0x58;
                destination[1] = (byte)length;
                break;
            case 3:
                destination[0] = 0x59;
                BinaryPrimitives.WriteUInt16BigEndian(destination[1..], (ushort)length);
                break;
            default:
                destination[0] = 0x5A;
                BinaryPrimitives.WriteUInt32BigEndian(destination[1..], (uint)length);
                break;
        }

        prefix.CopyTo(destination[headerLength..]);
        value.CopyTo(destination[(headerLength + prefix.Length)..]);
        return headerLength + length;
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

    private static (string Algorithm, int CoseAlgorithm, string KeyId) ReadProtectedHeaders(ReadOnlyMemory<byte> bytes)
    {
        var reader = new CborReader(bytes, CborConformanceMode.Strict);
        var count = reader.ReadStartMap();
        if (count is not (2 or 3))
        {
            throw new FormatException("Expected protected alg, kid and optional CWT typ.");
        }

        var labels = 0;
        string algorithm = string.Empty;
        int coseAlgorithm = 0;
        string keyId = string.Empty;
        for (var i = 0; i < count; i++)
        {
            var label = reader.ReadInt32();
            // Only alg (1), kid (4) and typ (16) are accepted; the switch below rejects other labels.
            var flag = label switch { 1 => 1, 4 => 2, 16 => 4, _ => 0 };
            if ((labels & flag) != 0)
            {
                throw new FormatException("Duplicate COSE header label.");
            }

            labels |= flag;

            switch (label)
            {
                case 1:
                    coseAlgorithm = reader.ReadInt32();
                    algorithm = MapCoseAlgorithm(coseAlgorithm);
                    break;
                case 4:
                    var kid = reader.ReadByteString();
                    if (kid.Length == 0)
                        throw new FormatException("The protected kid must not be empty.");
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
        if ((labels & 3) != 3)
            throw new FormatException("Protected alg and kid are required.");
        return (algorithm, coseAlgorithm, keyId);
    }

    // One iterative pass before the claims are converted: it limits the nesting depth and rejects an array or map
    // that declares more entries than the remaining input can hold, so later reads never allocate for such a count.
    // Each array entry needs at least one byte and each map entry at least two.
    internal static void RequireBoundedStructure(ReadOnlyMemory<byte> data, int maximumDepth)
        => MeasureDepth(data, maximumDepth);

    internal static int MeasureDepth(ReadOnlyMemory<byte> data, int maximumDepth)
    {
        var reader = new CborReader(data, CborConformanceMode.Strict);
        var depth = 0;
        var deepest = 0;
        var started = false;
        while (!started || depth > 0)
        {
            var state = reader.PeekState();
            if (state == CborReaderState.Tag)
            {
                reader.ReadTag();
                continue;
            }

            started = true;
            switch (state)
            {
                case CborReaderState.StartArray:
                    var entries = reader.ReadStartArray()
                        ?? throw new FormatException("Indefinite-length CBOR arrays are not supported.");
                    if (entries > reader.BytesRemaining)
                        throw new FormatException("A CBOR array declares more entries than the remaining input.");
                    Enter();
                    break;
                case CborReaderState.StartMap:
                    var pairs = reader.ReadStartMap()
                        ?? throw new FormatException("Indefinite-length CBOR maps are not supported.");
                    if (2L * pairs > reader.BytesRemaining)
                        throw new FormatException("A CBOR map declares more entries than the remaining input.");
                    Enter();
                    break;
                case CborReaderState.EndArray:
                    reader.ReadEndArray();
                    depth--;
                    break;
                case CborReaderState.EndMap:
                    reader.ReadEndMap();
                    depth--;
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }

        RequireEnd(reader);

        return deepest;

        void Enter()
        {
            if (++depth > maximumDepth)
                throw new FormatException($"CBOR nesting exceeds the maximum depth of {maximumDepth}.");
            deepest = Math.Max(deepest, depth);
        }
    }

    internal static void RequireEnd(CborReader reader)
    {
        if (reader.BytesRemaining != 0)
        {
            throw new FormatException("Unexpected trailing CBOR data.");
        }
    }
}

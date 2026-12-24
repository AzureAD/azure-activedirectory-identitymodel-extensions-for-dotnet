// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Buffers.Binary;
using System.Collections.Generic;
#if NET9_0_OR_GREATER
using System.Buffers;
using System.Buffers.Text;
#endif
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
            : this(protectedHeaders, payload, signature, algorithm, coseAlgorithm, keyId, null, keyId.Length != 0)
        {
        }

        internal Envelope(ReadOnlyMemory<byte> protectedHeaders, ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> signature,
            string algorithm, int coseAlgorithm, string keyId, object? type, bool hasProtectedKeyId)
            : this(protectedHeaders, payload, signature, algorithm, coseAlgorithm, keyId, type, hasProtectedKeyId, default, false)
        {
        }

        internal Envelope(ReadOnlyMemory<byte> protectedHeaders, ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> signature,
            string algorithm, int coseAlgorithm, string keyId, object? type, bool hasProtectedKeyId,
            ReadOnlyMemory<byte> unprotectedHeaders, bool hasAdditionalHeaders)
        {
            UnprotectedHeaders = unprotectedHeaders;
            HasAdditionalHeaders = hasAdditionalHeaders;
            HasProtectedKeyId = hasProtectedKeyId;
            Type = type;
            ProtectedHeaders = protectedHeaders;
            Payload = payload;
            Signature = signature;
            Algorithm = algorithm;
            CoseAlgorithm = coseAlgorithm;
            KeyId = keyId;
        }

        // Slices of the original COSE bytes.
        internal ReadOnlyMemory<byte> ProtectedHeaders { get; }
        internal ReadOnlyMemory<byte> UnprotectedHeaders { get; }
        internal bool HasAdditionalHeaders { get; }
        internal ReadOnlyMemory<byte> Payload { get; }
        internal ReadOnlyMemory<byte> Signature { get; }
        internal string Algorithm { get; }
        internal int CoseAlgorithm { get; }
        internal string KeyId { get; }
        internal bool HasProtectedKeyId { get; }
        internal object? Type { get; }
    }

    // The caller applies the size limit (TokenHandler.MaximumTokenSizeInBytes) before it calls this method.
    internal static Envelope Read(string encodedToken)
        => Read(encodedToken, null);

    internal static Envelope Read(string encodedToken, IReadOnlyDictionary<int, CwtSigningAlgorithm>? algorithms)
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

        var protectedHeaders = reader.ReadDefiniteLengthByteString();
        var headers = new HeaderState();
        var protectedReader = new CborReader(protectedHeaders, CborConformanceMode.Strict);
        headers.ReadMap(protectedReader, isProtected: true);
        RequireEnd(protectedReader);
        var coseAlgorithm = headers.Algorithm ?? throw new FormatException("Protected alg is required.");
        var algorithm = MapCoseAlgorithm(coseAlgorithm);
        CwtSigningAlgorithm? custom = null;
        if (algorithm is null)
        {
            if (algorithms is null || !algorithms.TryGetValue(coseAlgorithm, out custom))
                throw new FormatException("Unsupported COSE algorithm.");
            algorithm = custom.Name;
        }

        var hasProtectedKeyId = headers.KeyId is not null;
        var start = bytes.Length - reader.BytesRemaining;
        headers.ReadMap(reader, isProtected: false);
        var unprotectedHeaders = bytes.AsMemory(start, bytes.Length - reader.BytesRemaining - start);
        var payload = reader.ReadDefiniteLengthByteString();
        var signature = reader.ReadDefiniteLengthByteString();
        if (signature.IsEmpty || !(custom?.IsValidLength(signature.Length) ?? IsValidSignatureLength(algorithm, signature.Length)))
        {
            throw new FormatException("Signature length does not match the supported CWT signing profile.");
        }

        reader.ReadEndArray();
        RequireEnd(reader);
        return new Envelope(protectedHeaders, payload, signature, algorithm, coseAlgorithm, headers.KeyId ?? string.Empty,
            headers.Type, hasProtectedKeyId, unprotectedHeaders, headers.HasAdditionalHeaders);
    }

    // Accepts only the unpadded base64url form that re-encodes to the same text.
    private static byte[] DecodeCanonicalBase64Url(string encodedToken)
    {
        var remainder = encodedToken.Length % 4;
        if (remainder == 1)
            throw new FormatException("Expected canonical base64url transport encoding.");

#if NET9_0_OR_GREATER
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

#else
        var bytes = Base64UrlEncoder.DecodeBytes(encodedToken);
        if (!string.Equals(Base64UrlEncoder.Encode(bytes), encodedToken, StringComparison.Ordinal))
            throw new FormatException("Expected canonical base64url transport encoding.");
#endif
        return bytes;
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
                BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(1), (ushort)length);
                break;
            default:
                destination[0] = 0x5A;
                BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(1), (uint)length);
                break;
        }

        prefix.CopyTo(destination.Slice(headerLength));
        value.CopyTo(destination.Slice(headerLength + prefix.Length));
        return headerLength + length;
    }

    // RSA signatures have the modulus length; the handler compares it with the key size.
    internal const int MinimumRsaKeySizeInBits = 2048;

    private static bool IsValidSignatureLength(string algorithm, int length) => algorithm switch
    {
        SecurityAlgorithms.EcdsaSha256 => length == 64,
        SecurityAlgorithms.EcdsaSha384 => length == 96,
        SecurityAlgorithms.EcdsaSha512 => length == 132,
        SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSha384 or SecurityAlgorithms.RsaSha512
            or SecurityAlgorithms.RsaSsaPssSha256 or SecurityAlgorithms.RsaSsaPssSha384 or SecurityAlgorithms.RsaSsaPssSha512
            => length >= MinimumRsaKeySizeInBits / 8,
        SecurityAlgorithms.MlDsa44 => length == 2420,
        SecurityAlgorithms.MlDsa65 => length == 3309,
        SecurityAlgorithms.MlDsa87 => length == 4627,
        _ => false,
    };

    // IANA COSE Algorithms registry: RFC 8812 (RS*), RFC 8230 (PS*), RFC 9053 (ES*), RFC 9864 (ESP*), RFC 9964 (ML-DSA).
    // ES256/384/512 (-7/-35/-36) and ESP256/384/512 (-9/-51/-52) map to the same JOSE algorithm;
    // the handler requires the matching curve for both, so the fully specified meaning applies to each.
    internal static string? MapCoseAlgorithm(int label) => label switch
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
        _ => null,
    };

    private struct HeaderState
    {
        private HashSet<object>? _additionalLabels;
        private HashSet<int>? _critical;
        internal int? Algorithm;
        internal string? KeyId;
        internal object? Type;
        internal bool HasAdditionalHeaders => _additionalLabels is not null || _critical is not null;

        internal void ReadMap(CborReader reader, bool isProtected)
        {
            var count = reader.ReadStartMap() ?? throw new FormatException("Expected a definite COSE header map.");
            for (var i = 0; i < count; i++)
            {
                if (reader.PeekState() == CborReaderState.TextString)
                {
                    ReadAdditional(reader.ReadTextString(), reader);
                    continue;
                }

                var label = reader.ReadInt64();
                switch (label)
                {
                    case 1 when isProtected && Algorithm is null:
                        Algorithm = reader.ReadInt32();
                        break;
                    case 2 when isProtected && _critical is null:
                        ReadCritical(reader);
                        break;
                    case 4 when KeyId is null:
                        KeyId = ReadKeyId(reader);
                        break;
                    case 16 when isProtected && Type is null:
                        Type = reader.PeekState() switch
                        {
                            CborReaderState.UnsignedInteger => checked((ushort)reader.ReadUInt32()),
                            CborReaderState.TextString => reader.ReadTextString(),
                            _ => throw new FormatException("Expected a COSE media type or content format."),
                        };
                        if (Type is string text && string.IsNullOrWhiteSpace(text))
                            throw new FormatException("The protected typ must not be empty.");
                        break;
                    case 1 or 2 or 4 or 16:
                        throw new FormatException("Duplicate or incorrectly placed COSE header.");
                    default:
                        ReadAdditional(label, reader);
                        break;
                }
            }
            reader.ReadEndMap();

            if (isProtected && _critical is not null
                && ((_critical.Contains(4) && KeyId is null) || (_critical.Contains(16) && Type is null)))
                throw new FormatException("A critical header is missing from the protected map.");
        }

        private void ReadCritical(CborReader reader)
        {
            var count = reader.ReadStartArray();
            if (count is null or 0)
                throw new FormatException("Expected a nonempty critical header array.");
            _critical = new HashSet<int>();
            for (var i = 0; i < count; i++)
            {
                var label = reader.ReadInt32();
                if (label is not (1 or 4 or 16) || !_critical.Add(label))
                    throw new FormatException("Unsupported or duplicate critical COSE header.");
            }
            reader.ReadEndArray();
        }

        private void ReadAdditional(object label, CborReader reader)
        {
            if (!(_additionalLabels ??= new HashSet<object>()).Add(label))
                throw new FormatException("Duplicate COSE header label.");
            RequireBoundedStructure(reader.ReadEncodedValue(), CwtSecurityToken.DefaultMaximumDepth);
        }
    }

    private static string ReadKeyId(CborReader reader)
    {
        var kid = reader.ReadDefiniteLengthByteString();
        if (kid.IsEmpty)
            throw new FormatException("The kid must not be empty.");
        return Base64UrlEncoder.Encode(kid.ToArray());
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

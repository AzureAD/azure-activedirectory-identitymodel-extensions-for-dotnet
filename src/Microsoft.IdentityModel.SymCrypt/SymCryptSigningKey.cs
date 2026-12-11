// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Microsoft.IdentityModel.SymCrypt
{
    /// <summary>A SymCrypt ML-DSA or Composite ML-DSA parameter set.</summary>
    public enum SymCryptSignatureAlgorithm
    {
        /// <summary>ML-DSA-44.</summary>
        MlDsa44,
        /// <summary>ML-DSA-65.</summary>
        MlDsa65,
        /// <summary>ML-DSA-87.</summary>
        MlDsa87,
        /// <summary>Composite ML-DSA-44 with ECDSA P-256 and SHA-256.</summary>
        MlDsa44EcdsaP256Sha256,
        /// <summary>Composite ML-DSA-65 with ECDSA P-256 and SHA-512.</summary>
        MlDsa65EcdsaP256Sha512,
        /// <summary>Composite ML-DSA-65 with ECDSA P-384 and SHA-512.</summary>
        MlDsa65EcdsaP384Sha512,
        /// <summary>Composite ML-DSA-87 with ECDSA P-384 and SHA-512.</summary>
        MlDsa87EcdsaP384Sha512
    }

    /// <summary>Owns a native ML-DSA or Composite ML-DSA key. Operations use an empty context.</summary>
    public sealed partial class SymCryptSigningKey : IDisposable
    {
        private const uint SignatureVerificationFailure = 0x8010;

        private readonly NativeFunctions _functions;
        private readonly int _parameters;
        private readonly int _minimumCompositeSignatureSize;
        private readonly bool _hasPrivateKey;
        private readonly KeyHandle _handle;

        private SymCryptSigningKey(SymCryptSignatureAlgorithm algorithm, bool hasPrivateKey)
        {
            (_functions, _parameters) = algorithm switch
            {
                SymCryptSignatureAlgorithm.MlDsa44 => (s_pure, 1),
                SymCryptSignatureAlgorithm.MlDsa65 => (s_pure, 2),
                SymCryptSignatureAlgorithm.MlDsa87 => (s_pure, 3),
                SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256 => (s_composite, 1),
                SymCryptSignatureAlgorithm.MlDsa65EcdsaP256Sha512 => (s_composite, 2),
                SymCryptSignatureAlgorithm.MlDsa65EcdsaP384Sha512 => (s_composite, 3),
                SymCryptSignatureAlgorithm.MlDsa87EcdsaP384Sha512 => (s_composite, 4),
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };
            _hasPrivateKey = hasPrivateKey;
            // A composite signature contains the fixed-size ML-DSA signature and a non-empty ECDSA signature.
            _minimumCompositeSignatureSize = algorithm switch
            {
                SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256 => 2421,
                SymCryptSignatureAlgorithm.MlDsa65EcdsaP256Sha512 or SymCryptSignatureAlgorithm.MlDsa65EcdsaP384Sha512 => 3310,
                SymCryptSignatureAlgorithm.MlDsa87EcdsaP384Sha512 => 4628,
                _ => 0
            };
            ReleaseKey release = _functions.Free.Value;
            _handle = new KeyHandle(release);
            _handle.Initialize(_functions.Allocate.Value(_parameters));
            if (_handle.IsInvalid)
                throw new OutOfMemoryException("SymCrypt could not allocate a signature key.");
        }

        private bool IsComposite => _functions == s_composite;
        private int PublicKeyFormat => IsComposite ? 2 : 3;
        private int PrivateKeyFormat => IsComposite ? 1 : 2;

        /// <summary>Generates a key pair. The private key remains in the native handle.</summary>
        public static SymCryptSigningKey Generate(SymCryptSignatureAlgorithm algorithm)
        {
            var key = new SymCryptSigningKey(algorithm, hasPrivateKey: true);
            try
            {
                SymCryptNativeModule.Check(key._functions.Generate.Value(key._handle, 0), SymCryptFailureStage.KeyGeneration);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        /// <summary>Imports a raw public key for signature verification.</summary>
        public static SymCryptSigningKey ImportPublicKey(SymCryptSignatureAlgorithm algorithm, byte[] publicKey) =>
            Import(algorithm, publicKey, nameof(publicKey), hasPrivateKey: false);

        /// <summary>Imports an expanded pure ML-DSA key or a serialised Composite ML-DSA key (ML-DSA seed followed by the encoded ECDSA private key).</summary>
        /// <remarks>The caller owns the input buffer and must clear it after use. This API does not export a provider key or change its policy.</remarks>
        public static SymCryptSigningKey ImportPrivateKey(SymCryptSignatureAlgorithm algorithm, byte[] privateKey) =>
            Import(algorithm, privateKey, nameof(privateKey), hasPrivateKey: true);

        /// <summary>Imports a raw 32-byte private seed for pure ML-DSA.</summary>
        /// <remarks>The caller owns the input buffer and must clear it after use.</remarks>
        public static SymCryptSigningKey ImportPrivateSeed(SymCryptSignatureAlgorithm algorithm, byte[] privateSeed)
        {
            if (privateSeed is null)
                throw new ArgumentNullException(nameof(privateSeed));

            if (algorithm is not (SymCryptSignatureAlgorithm.MlDsa44 or SymCryptSignatureAlgorithm.MlDsa65 or SymCryptSignatureAlgorithm.MlDsa87))
                throw new ArgumentOutOfRangeException(nameof(algorithm), "Private seed import requires a pure ML-DSA parameter set.");

            if (privateSeed.Length != 32)
                throw new ArgumentException("The ML-DSA private seed must be 32 bytes.", nameof(privateSeed));

            return Import(algorithm, privateSeed, nameof(privateSeed), hasPrivateKey: true, formatOverride: MlDsaPrivateSeedFormat);
        }

        private static SymCryptSigningKey Import(
            SymCryptSignatureAlgorithm algorithm, byte[] value, string parameterName, bool hasPrivateKey, int? formatOverride = null)
        {
            if (value is null)
                throw new ArgumentNullException(parameterName);

            var key = new SymCryptSigningKey(algorithm, hasPrivateKey);
            try
            {
                int format = formatOverride ?? (hasPrivateKey ? key.PrivateKeyFormat : key.PublicKeyFormat);
                if ((UIntPtr)value.Length != key.GetKeySize(format, SymCryptFailureStage.KeyImport))
                    throw new ArgumentException("The raw key length does not match the parameter set and format.", parameterName);

                SymCryptNativeModule.Check(key._functions.Import.Value(value, (UIntPtr)value.Length, format, 0, key._handle), SymCryptFailureStage.KeyImport);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        /// <summary>Exports the raw public key, not a certificate or SubjectPublicKeyInfo.</summary>
        public byte[] ExportPublicKey()
        {
            ThrowIfDisposed();
            var result = new byte[checked((int)GetKeySize(PublicKeyFormat, SymCryptFailureStage.PublicKeyExport).ToUInt64())];
            SymCryptNativeModule.Check(_functions.Export.Value(_handle, result, (UIntPtr)result.Length, PublicKeyFormat, 0), SymCryptFailureStage.PublicKeyExport);
            return result;
        }

        /// <summary>Signs the full message and returns the raw signature.</summary>
        public byte[] SignData(byte[] data)
        {
            ThrowIfDisposed();
            if (data is null)
                throw new ArgumentNullException(nameof(data));
            if (!_hasPrivateKey)
                throw new InvalidOperationException("Signing requires a private key.");

            var result = new byte[checked((int)GetSignatureSize(SymCryptFailureStage.Signing).ToUInt64())];
            if (IsComposite)
            {
                SymCryptNativeModule.Check(s_compositeSign.Value(_handle, data, (UIntPtr)data.Length, IntPtr.Zero, UIntPtr.Zero, 0,
                    result, (UIntPtr)result.Length, out UIntPtr written), SymCryptFailureStage.Signing);
                if (written == UIntPtr.Zero || written.ToUInt64() > (ulong)result.Length)
                    throw SymCryptNativeModule.Failure(SymCryptFailureStage.Signing);

                Array.Resize(ref result, (int)written.ToUInt64());
            }
            else
            {
                SymCryptNativeModule.Check(s_pureSign.Value(_handle, data, (UIntPtr)data.Length, IntPtr.Zero, UIntPtr.Zero, 0,
                    result, (UIntPtr)result.Length), SymCryptFailureStage.Signing);
            }

            return result;
        }

        /// <summary>Verifies a raw signature over the full message.</summary>
        /// <returns><see langword="false"/> for an invalid signature.</returns>
        public bool VerifyData(byte[] data, byte[] signature)
        {
            ThrowIfDisposed();
            if (data is null)
                throw new ArgumentNullException(nameof(data));
            if (signature is null)
                throw new ArgumentNullException(nameof(signature));
            if (signature.Length == 0)
                return false;

            ulong maximum = GetSignatureSize(SymCryptFailureStage.Verification).ToUInt64();
            if ((ulong)signature.Length > maximum ||
                (IsComposite ? signature.Length < _minimumCompositeSignatureSize : (ulong)signature.Length != maximum))
                return false;

            uint result = _functions.Verify.Value(_handle, data, (UIntPtr)data.Length, IntPtr.Zero, UIntPtr.Zero,
                signature, (UIntPtr)signature.Length, 0);
            if (result == SignatureVerificationFailure)
                return false;

            SymCryptNativeModule.Check(result, SymCryptFailureStage.Verification);
            return true;
        }

        /// <summary>Releases the native key and its private material, if present.</summary>
        public void Dispose() => _handle.Dispose();

        private void ThrowIfDisposed()
        {
            if (_handle.IsClosed)
                throw new ObjectDisposedException(nameof(SymCryptSigningKey));
        }

        private UIntPtr GetKeySize(int format, SymCryptFailureStage stage)
        {
            SymCryptNativeModule.Check(_functions.KeySize.Value(_parameters, format, out UIntPtr size), stage);
            return size;
        }

        private UIntPtr GetSignatureSize(SymCryptFailureStage stage)
        {
            SymCryptNativeModule.Check(_functions.SignatureSize.Value(_parameters, out UIntPtr size), stage);
            return size;
        }

        private static Lazy<T> Bind<T>(string name) where T : Delegate => new Lazy<T>(() => SymCryptNativeModule.Bind<T>(name));

        private sealed class NativeFunctions
        {
            internal NativeFunctions(string allocate, string free, string generate, string import,
                string export, string keySize, string signatureSize, string verify)
            {
                Allocate = Bind<AllocateKey>(allocate);
                Free = Bind<ReleaseKey>(free);
                Generate = Bind<GenerateKey>(generate);
                Import = Bind<ImportKey>(import);
                Export = Bind<ExportKey>(export);
                KeySize = Bind<GetKeyFormatSize>(keySize);
                SignatureSize = Bind<GetNativeSignatureSize>(signatureSize);
                Verify = Bind<VerifySignature>(verify);
            }

            internal readonly Lazy<AllocateKey> Allocate;
            internal readonly Lazy<ReleaseKey> Free;
            internal readonly Lazy<GenerateKey> Generate;
            internal readonly Lazy<ImportKey> Import;
            internal readonly Lazy<ExportKey> Export;
            internal readonly Lazy<GetKeyFormatSize> KeySize;
            internal readonly Lazy<GetNativeSignatureSize> SignatureSize;
            internal readonly Lazy<VerifySignature> Verify;
        }

        private sealed class KeyHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            private readonly ReleaseKey _release;
            internal KeyHandle(ReleaseKey release) : base(true) => _release = release;
            internal void Initialize(IntPtr value) => SetHandle(value);

            protected override bool ReleaseHandle()
            {
                _release(handle);
                return true;
            }
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr AllocateKey(int parameters);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void ReleaseKey(IntPtr key);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint GenerateKey(KeyHandle key, uint flags);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint ImportKey([In] byte[] source, UIntPtr size, int format, uint flags, KeyHandle key);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint ExportKey(KeyHandle key, [Out] byte[] destination, UIntPtr size, int format, uint flags);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint GetKeyFormatSize(int parameters, int format, out UIntPtr size);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint GetNativeSignatureSize(int parameters, out UIntPtr size);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint VerifySignature(KeyHandle key, [In] byte[] data, UIntPtr size, IntPtr context, UIntPtr contextSize,
            [In] byte[] signature, UIntPtr signatureSize, uint flags);
    }
}

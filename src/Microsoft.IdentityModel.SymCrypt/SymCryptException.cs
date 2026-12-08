// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Security.Cryptography;

namespace Microsoft.IdentityModel.SymCrypt
{
    /// <summary>The operation that failed during an explicit SymCrypt operation.</summary>
    public enum SymCryptFailureStage
    {
        /// <summary>The operating system is unsupported.</summary>
        Platform,
        /// <summary>The process architecture is unsupported.</summary>
        Architecture,
        /// <summary>No native asset was found in the constrained deployment paths.</summary>
        AssetMissing,
        /// <summary>The native asset or one of its dependencies could not be loaded.</summary>
        NativeLoad,
        /// <summary>The native exports or API version are incompatible.</summary>
        Abi,
        /// <summary>The original provider could not export the expanded private key.</summary>
        Export,
        /// <summary>Allocation, import, or public-key matching failed.</summary>
        KeyImport,
        /// <summary>Native signing failed.</summary>
        Signing,
        /// <summary>Native key generation failed.</summary>
        KeyGeneration,
        /// <summary>Native public-key export failed.</summary>
        PublicKeyExport,
        /// <summary>Native verification failed for a reason other than an invalid signature.</summary>
        Verification
    }

    /// <summary>A SymCrypt failure with safe stage and numeric diagnostics and the original cause.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032:Implement standard exception constructors",
        Justification = "A stage is mandatory and arbitrary provider messages must not become safe diagnostics.")]
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA2237:Mark ISerializable types with serializable",
        Justification = "New exceptions do not support legacy binary serialization.")]
    public sealed class SymCryptException : CryptographicException
    {
        /// <summary>Creates a failure without including provider messages or key material in its message.</summary>
        /// <param name="stage">The failed operation.</param>
        /// <param name="innerException">The original cause, if available. Its message can contain provider data.</param>
        /// <param name="nativeErrorCode">The optional SymCrypt status.</param>
        /// <param name="osErrorCode">The optional operating system status.</param>
        public SymCryptException(SymCryptFailureStage stage, Exception innerException = null,
            uint? nativeErrorCode = null, int? osErrorCode = null)
            : base("SymCrypt operation failed at stage " + stage + ".", innerException)
        {
            if (!Enum.IsDefined(typeof(SymCryptFailureStage), stage))
                throw new ArgumentOutOfRangeException(nameof(stage));
            Stage = stage;
            NativeErrorCode = nativeErrorCode;
            OsErrorCode = osErrorCode;
        }

        /// <summary>Gets the failed operation.</summary>
        public SymCryptFailureStage Stage { get; }
        /// <summary>Gets the SymCrypt status, when reported.</summary>
        public uint? NativeErrorCode { get; }
        /// <summary>Gets the operating system status, when reported.</summary>
        public int? OsErrorCode { get; }
    }
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;

namespace Microsoft.IdentityModel.SymCrypt
{
    public sealed partial class SymCryptSigningKey
    {
        private static readonly NativeFunctions s_composite = new NativeFunctions(
            allocate: "SymCryptCompositeMlDsakeyAllocate",
            free: "SymCryptCompositeMlDsakeyFree",
            generate: "SymCryptCompositeMlDsakeyGenerate",
            import: "SymCryptCompositeMlDsakeySetValue",
            export: "SymCryptCompositeMlDsakeyGetValue",
            keySize: "SymCryptCompositeMlDsaSizeofKeyFormatFromParams",
            signatureSize: "SymCryptCompositeMlDsaSizeofSignatureFromParams",
            verify: "SymCryptCompositeMlDsaVerify");

        private static readonly Lazy<CompositeSign> s_compositeSign = Bind<CompositeSign>("SymCryptCompositeMlDsaSign");

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint CompositeSign(KeyHandle key, [In] byte[] data, UIntPtr size, IntPtr context, UIntPtr contextSize,
            uint flags, [Out] byte[] signature, UIntPtr signatureSize, out UIntPtr written);
    }
}

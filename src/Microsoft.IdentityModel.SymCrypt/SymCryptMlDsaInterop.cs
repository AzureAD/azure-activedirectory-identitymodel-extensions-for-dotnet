// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Runtime.InteropServices;

namespace Microsoft.IdentityModel.SymCrypt
{
    public sealed partial class SymCryptSigningKey
    {
        private const int MlDsaPrivateSeedFormat = 1;

        private static readonly NativeFunctions s_pure = new NativeFunctions(
            allocate: "SymCryptMlDsakeyAllocate",
            free: "SymCryptMlDsakeyFree",
            generate: "SymCryptMlDsakeyGenerate",
            import: "SymCryptMlDsakeySetValue",
            export: "SymCryptMlDsakeyGetValue",
            keySize: "SymCryptMlDsaSizeofKeyFormatFromParams",
            signatureSize: "SymCryptMlDsaSizeofSignatureFromParams",
            verify: "SymCryptMlDsaVerify");

        private static readonly Lazy<PureSign> s_pureSign = Bind<PureSign>("SymCryptMlDsaSign");

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint PureSign(KeyHandle key, [In] byte[] data, UIntPtr size, IntPtr context, UIntPtr contextSize,
            uint flags, [Out] byte[] signature, UIntPtr signatureSize);
    }
}

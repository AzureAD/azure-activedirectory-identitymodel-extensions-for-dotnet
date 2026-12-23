// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System.Security.Cryptography;
using Xunit;

namespace Microsoft.IdentityModel.SymCrypt.Tests
{
    internal sealed class BclMlDsaFactAttribute : FactAttribute
    {
        public BclMlDsaFactAttribute()
        {
            if (!MLDsa.IsSupported)
                Skip = ".NET ML-DSA is not supported on this platform.";
        }
    }

#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006 // CompositeMLDsa is experimental.
    internal sealed class BclCompositeMlDsaFactAttribute : FactAttribute
    {
        public BclCompositeMlDsaFactAttribute()
        {
            if (!CompositeMLDsa.IsSupported ||
                !CompositeMLDsa.IsAlgorithmSupported(CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256))
                Skip = ".NET Composite ML-DSA-44 with ECDSA P-256 is not supported on this platform.";
        }
    }
#pragma warning restore SYSLIB5006
#endif
}

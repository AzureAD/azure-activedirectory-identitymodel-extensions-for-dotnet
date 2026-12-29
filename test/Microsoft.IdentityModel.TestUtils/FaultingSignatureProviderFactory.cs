// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.IO;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.IdentityModel.TestUtils
{
    public sealed class FaultingSignatureProviderFactory : CryptoProviderFactory
    {
        private readonly string _failure;

        public FaultingSignatureProviderFactory(string failure)
        {
            _failure = failure;
            FailureException = new IOException("secondary provider " + failure);
        }

        public Exception FailureException { get; }
        public int CreationCount { get; private set; }
        public int ReleaseCount { get; private set; }

        public override bool IsSupportedAlgorithm(string algorithm, SecurityKey key)
        {
            if (_failure == "support")
                throw FailureException;

            return true;
        }

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm)
        {
            CreationCount++;
            if (_failure == "create")
                throw FailureException;
            if (_failure == "null")
                return null;

            return new FaultingSignatureProvider(key, algorithm, this);
        }

        public override void ReleaseSignatureProvider(SignatureProvider signatureProvider)
        {
            ReleaseCount++;
            signatureProvider.Dispose();
            if (_failure == "release")
                throw FailureException;
            if (_failure == "verify-and-release")
                throw new IOException("secondary provider release");
        }

        private sealed class FaultingSignatureProvider : SignatureProvider
        {
            private readonly FaultingSignatureProviderFactory _factory;

            internal FaultingSignatureProvider(SecurityKey key, string algorithm, FaultingSignatureProviderFactory factory)
                : base(key, algorithm) => _factory = factory;

            public override bool Verify(byte[] input, byte[] signature)
            {
                if (_factory._failure == "verify" || _factory._failure == "verify-and-release")
                    throw _factory.FailureException;

                return true;
            }

            public override bool Verify(byte[] input, int inputOffset, int inputLength, byte[] signature, int signatureOffset, int signatureLength)
                => Verify(input, signature);

            public override byte[] Sign(byte[] input) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
            }
        }
    }
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
#if NET10_0_OR_GREATER
using System.Formats.Asn1;
#endif
using System.Security.Cryptography;
using Xunit;

namespace Microsoft.IdentityModel.SymCrypt.Tests
{
    [Trait("SymCryptNative", "true")]
    public class SymCryptSigningKeyTests
    {
        [Theory]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa44)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa65)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa87)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa65EcdsaP256Sha512)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa65EcdsaP384Sha512)]
        [InlineData(SymCryptSignatureAlgorithm.MlDsa87EcdsaP384Sha512)]
        public void GeneratedKeySignsMultipleMessagesAndExportedKeyVerifies(SymCryptSignatureAlgorithm algorithm)
        {
            using var signer = SymCryptSigningKey.Generate(algorithm);
            using var verifier = SymCryptSigningKey.ImportPublicKey(algorithm, signer.ExportPublicKey());

            byte[] message = { 1, 2, 3 };
            byte[] signature = signer.SignData(message);
            byte[] emptyMessageSignature = signer.SignData(Array.Empty<byte>());

            Assert.True(verifier.VerifyData(message, signature));
            Assert.True(verifier.VerifyData(Array.Empty<byte>(), emptyMessageSignature));
            Assert.False(verifier.VerifyData(new byte[] { 1, 2, 4 }, signature));
            signature[0] ^= 1;
            Assert.False(verifier.VerifyData(message, signature));
            signature[0] ^= 1;
            signature[signature.Length - 1] ^= 1;
            Assert.False(verifier.VerifyData(message, signature));
            Assert.False(verifier.VerifyData(message, Array.Empty<byte>()));
            Assert.False(verifier.VerifyData(message, new byte[1]));
            Assert.Throws<InvalidOperationException>(() => verifier.SignData(message));
        }

        [BclMlDsaFact]
        public void ImportedExpandedKeyCrossVerifiesWithDotNet()
        {
            using var original = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
            byte[] expanded = original.ExportMLDsaPrivateKey();
            try
            {
                using var imported = SymCryptSigningKey.ImportPrivateKey(SymCryptSignatureAlgorithm.MlDsa44, expanded);
                byte[] message = { 1, 2, 3 };

                Assert.Equal(original.ExportMLDsaPublicKey(), imported.ExportPublicKey());
                Assert.True(original.VerifyData(message, imported.SignData(message)));
                Assert.True(imported.VerifyData(message, original.SignData(message)));
            }
            finally
            {
                Array.Clear(expanded, 0, expanded.Length);
            }
        }

        [BclMlDsaFact]
        public void ImportedSeedCrossVerifiesWithDotNet()
        {
            using var original = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
            byte[] seed = original.ExportMLDsaPrivateSeed();
            try
            {
                using var imported = SymCryptSigningKey.ImportPrivateSeed(SymCryptSignatureAlgorithm.MlDsa44, seed);
                byte[] message = { 1, 2, 3 };

                Assert.Equal(original.ExportMLDsaPublicKey(), imported.ExportPublicKey());
                Assert.True(original.VerifyData(message, imported.SignData(message)));
                Assert.True(imported.VerifyData(message, original.SignData(message)));
            }
            finally
            {
                Array.Clear(seed, 0, seed.Length);
            }
        }

#if NET10_0_OR_GREATER
        [BclCompositeMlDsaFact]
        public void ImportedCompositePkcs8PayloadCrossVerifiesWithDotNet()
        {
#pragma warning disable SYSLIB5006 // Use the .NET Composite implementation as an independent reference.
            using var original = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256);
#pragma warning restore SYSLIB5006
            byte[] pkcs8 = original.ExportPkcs8PrivateKey();
            byte[] serializedKey = null;
            try
            {
                var reader = new AsnReader(pkcs8, AsnEncodingRules.DER);
                AsnReader keyInfo = reader.ReadSequence();
                reader.ThrowIfNotEmpty();
                keyInfo.ReadInteger();
                keyInfo.ReadSequence();
                serializedKey = keyInfo.ReadOctetString();

                using var imported = SymCryptSigningKey.ImportPrivateKey(SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256, serializedKey);
                byte[] message = { 1, 2, 3 };
                Assert.True(original.VerifyData(message, imported.SignData(message), Array.Empty<byte>()));
                Assert.True(imported.VerifyData(message, original.SignData(message, Array.Empty<byte>())));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
                if (serializedKey is not null)
                    CryptographicOperations.ZeroMemory(serializedKey);
            }
        }
#endif

        [Fact]
        public void RejectsWrongPublicKeyLengthAndDisposedKey()
        {
            const SymCryptSignatureAlgorithm Algorithm = SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256;
            Assert.Throws<ArgumentException>(() => SymCryptSigningKey.ImportPublicKey(Algorithm, new byte[1]));

            SymCryptSigningKey key = SymCryptSigningKey.Generate(Algorithm);
            key.Dispose();
            Assert.Throws<ObjectDisposedException>(() => key.ExportPublicKey());
        }
    }
}

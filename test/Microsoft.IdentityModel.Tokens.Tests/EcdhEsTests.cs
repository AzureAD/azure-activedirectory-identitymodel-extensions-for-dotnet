// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
#if NET472 || NET6_0_OR_GREATER
using System.Security.Cryptography;
#endif
#if NET8_0_OR_GREATER
using System.IO;
using System.Linq;
using System.Text;
#endif
using Microsoft.IdentityModel.TestUtils;
using Xunit;

using KEY = Microsoft.IdentityModel.TestUtils.KeyingMaterial;

#pragma warning disable CS3016 // Arrays as attribute arguments is not CLS-compliant
#if NET472 || NET6_0_OR_GREATER
namespace Microsoft.IdentityModel.Tokens.Tests
{
    public class EcdhEsTests
    {
        public static TheoryData<string, int> DirectEncryptionTestCases => new TheoryData<string, int>
        {
            { SecurityAlgorithms.Aes128Gcm, 128 },
            { SecurityAlgorithms.Aes192Gcm, 192 },
            { SecurityAlgorithms.Aes256Gcm, 256 },
            { SecurityAlgorithms.Aes128CbcHmacSha256, 256 },
            { SecurityAlgorithms.Aes192CbcHmacSha384, 384 },
            { SecurityAlgorithms.Aes256CbcHmacSha512, 512 }
        };

        public static TheoryData<string, int> CbcHmacTestCases => new TheoryData<string, int>
        {
            { SecurityAlgorithms.Aes128CbcHmacSha256, 256 },
            { SecurityAlgorithms.Aes192CbcHmacSha384, 384 },
            { SecurityAlgorithms.Aes256CbcHmacSha512, 512 }
        };

        [Theory, MemberData(nameof(CbcHmacTestCases))]
        public void EcdhEsCbcHmacKeySizeTests(string enc, int expectedBits)
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, enc);
            Assert.Equal(expectedBits, provider.KeyDataLen);

            // Act
            var key = (SymmetricSecurityKey)provider.GenerateKdf();

            // Assert
            Assert.Equal(expectedBits, key.KeySize);
        }

        [Theory, MemberData(nameof(CbcHmacTestCases))]
        public void EcdhEsCbcHmacEncryptionTests(string enc, int expectedBits)
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, enc);
            byte[] plaintext = { 1, 2, 3, 4, 5 };
            byte[] authenticatedData = { 6, 7, 8 };
            var key = (SymmetricSecurityKey)provider.GenerateKdf();
            using var encryptionProvider = new AuthenticatedEncryptionProvider(key, enc);

            // Act
            var encrypted = encryptionProvider.Encrypt(plaintext, authenticatedData);
            byte[] decrypted = encryptionProvider.Decrypt(encrypted.Ciphertext, authenticatedData, encrypted.IV, encrypted.AuthenticationTag);

            // Assert
            Assert.Equal(expectedBits, key.KeySize);
            Assert.Equal(plaintext, decrypted);
        }

        [Theory, MemberData(nameof(DirectEncryptionTestCases))]
        public void EcdhEsBothPartiesAgreeTests(string enc, int expectedBits)
        {
            foreach (bool withPartyInfo in new[] { false, true })
            {
                // Arrange
                var alice = CreateProvider(SecurityAlgorithms.EcdhEs, enc);
                var bob = new EcdhKeyExchangeProvider(ECDH_ES.BobEphereralPrivateKey, ECDH_ES.AliceEphereralPublicKey, SecurityAlgorithms.EcdhEs, enc);
                string apu = withPartyInfo ? ECDH_ES.Apu : null;
                string apv = withPartyInfo ? ECDH_ES.Apv : null;

                // Act
                var aliceKey = (SymmetricSecurityKey)alice.GenerateKdf(apu, apv);
                var bobKey = (SymmetricSecurityKey)bob.GenerateKdf(apu, apv);

                // Assert
                Assert.Equal(expectedBits, aliceKey.KeySize);
                Assert.Equal(aliceKey.Key, bobKey.Key);
            }
        }

        public static TheoryData<string, string, string, string> RegressionTestCases => new TheoryData<string, string, string, string>
        {
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128Gcm, "u5erXQ6FbY-PwD4mWyQqfQ", "VqqN6vgjbSBcIijNcacQGg" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes192Gcm, "jwOAN1qz_5uOTrKU91yJ_HuH_t4dWJQd", "7lHSXT1M424WRVgI9WY0gf_ldevLI9Gx" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256Gcm, "sn4a5FuGA19w_9WEuHo1U71fFW7At1TNTQ909lYtNTU", "_VpjYu4u855R2KndssmFBzkLWo9qO8FK9HxH0bWOO2A" },
            // ECDH-ES with AES-CBC-HMAC derives combined authentication and encryption keys of 256, 384, or 512 bits.
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128CbcHmacSha256, "9BOt8XlWPLc2HlT-6e9ULUCHzjNTgW_oQfIJoXL62GI", "pFbcswReTQoJg4PpP0Jaue8uwkpyajoYE7Pb-cbRzcM" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes192CbcHmacSha384, "9xZuyOr8V34EBLhL0kjzM_6wua0NuoabvQr0B8PYU1Vy-sKzix0FrDctT8pOuLQa", "YFl7v565kcUWLxnzcownRAp0YC-ias5IeWtqkyLdE8vCbVC-M0KZLcy0XIGntdW3" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512, "PwLneEx4vxan6p1dYjR71gC_JHjkl6FZ71ZLTS5LoShzbDzjECiuWuFHk8Ntc3jucAYqx9hv6sy_LtLl699QLQ", "OYaqefY5ZCDlgOXTiQ9iP-5dRSIweSnrme40JaAB7MF1sXVOP7ZEzoJQNLViUj6aiAa8qNdq-oYem3lRWAMiXQ" },
            { SecurityAlgorithms.EcdhEsA128kw, SecurityAlgorithms.Aes128CbcHmacSha256, "vYCTzYEM5pJykuaMrfH9Gw", "PPIpxRmqlZFiLBGVFGOyWg" },
            { SecurityAlgorithms.EcdhEsA192kw, SecurityAlgorithms.Aes128CbcHmacSha256, "XXUEbSIsuyHQovR0GdSVUJuyQe6mA9Yf", "DWUs0735lRAx63PAf1WYN_bKTaKsqlSB" },
            { SecurityAlgorithms.EcdhEsA256kw, SecurityAlgorithms.Aes128CbcHmacSha256, "iauDhjN1eAW9Z4yxZPJCd3aCTo94QVLyN0cJZEmSH0Y", "jPbrGa9q4JbGATtcezUK3KuIZ-Jvwo-npGamnceSVSE" }
        };

        [Theory, MemberData(nameof(RegressionTestCases))]
        public void EcdhEsExistingKeyRegressionTests(string alg, string enc, string expectedWithoutPartyInfo, string expectedWithPartyInfo)
        {
            // Arrange
            var provider = CreateProvider(alg, enc);

            // Act
            var withoutPartyInfo = (SymmetricSecurityKey)provider.GenerateKdf();
            var withPartyInfo = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);

            // Assert
            Assert.Equal(expectedWithoutPartyInfo, Base64UrlEncoder.Encode(withoutPartyInfo.Key));
            Assert.Equal(expectedWithPartyInfo, Base64UrlEncoder.Encode(withPartyInfo.Key));
        }

        [Fact]
        public void EcdhEsEqualPartyInfoThrowsTests()
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128Gcm);

            // Act
            var exception = Assert.Throws<ArgumentException>(() => provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apu));

            // Assert
            Assert.Contains("IDX11001", exception.Message);
        }

        [Theory]
        [InlineData("unsupported", SecurityAlgorithms.Aes128Gcm, "IDX10652")]
        [InlineData(SecurityAlgorithms.EcdhEs, "unsupported", "IDX10715")]
        public void EcdhEsUnsupportedAlgorithmThrowsTests(string alg, string enc, string expectedCode)
        {
            // Arrange / Act
            var exception = Assert.Throws<NotSupportedException>(() => CreateProvider(alg, enc));

            // Assert
            Assert.Contains(expectedCode, exception.Message);
        }

        [Theory]
        [InlineData(512)]
        [InlineData(1024)]
        public void EcdhEsExplicitKeyDataLenTests(int bits)
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128Gcm);
            provider.KeyDataLen = bits;
#if NET8_0_OR_GREATER
            byte[] expected = ReferenceConcatKdfBlocks(SecurityAlgorithms.Aes128Gcm, bits, ECDH_ES.Apu, ECDH_ES.Apv).SelectMany(block => block).ToArray();
#endif

            // Act
            var actual = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);

            // Assert
            Assert.Equal(bits, actual.KeySize);
#if NET8_0_OR_GREATER
            Assert.Equal(expected, actual.Key);
#endif
        }

        [Theory]
        [InlineData(256)]
        [InlineData(384)]
        [InlineData(521)]
        public void EcdhEsCurveEncryptionTests(int curveBits)
        {
            // Arrange
            ECCurve curve = curveBits == 256 ? ECCurve.NamedCurves.nistP256 :
                curveBits == 384 ? ECCurve.NamedCurves.nistP384 : ECCurve.NamedCurves.nistP521;
            using var alice = ECDsa.Create(curve);
            using var bob = ECDsa.Create(curve);
            using var alicePublic = ECDsa.Create(alice.ExportParameters(false));
            using var bobPublic = ECDsa.Create(bob.ExportParameters(false));
            byte[] plaintext = { 1, 2, 3 };
            byte[] authenticatedData = { 4, 5, 6 };

            foreach (var item in CbcHmacTestCases)
            {
                string enc = (string)item[0];
                var sender = new EcdhKeyExchangeProvider(new ECDsaSecurityKey(alice), new ECDsaSecurityKey(bobPublic), SecurityAlgorithms.EcdhEs, enc);
                var receiver = new EcdhKeyExchangeProvider(new ECDsaSecurityKey(bob), new ECDsaSecurityKey(alicePublic), SecurityAlgorithms.EcdhEs, enc);

                // Act
                var senderKey = (SymmetricSecurityKey)sender.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);
                var receiverKey = (SymmetricSecurityKey)receiver.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);
                using var encryptor = new AuthenticatedEncryptionProvider(senderKey, enc);
                using var decryptor = new AuthenticatedEncryptionProvider(receiverKey, enc);
                var encrypted = encryptor.Encrypt(plaintext, authenticatedData);
                byte[] decrypted = decryptor.Decrypt(encrypted.Ciphertext, authenticatedData, encrypted.IV, encrypted.AuthenticationTag);

                // Assert
                Assert.Equal((int)item[1], senderKey.KeySize);
                Assert.Equal(senderKey.Key, receiverKey.Key);
                Assert.Equal(plaintext, decrypted);
            }
        }

        private static EcdhKeyExchangeProvider CreateProvider(string alg, string enc)
        {
            return new EcdhKeyExchangeProvider(ECDH_ES.AliceEphereralPrivateKey, ECDH_ES.BobEphereralPublicKey, alg, enc);
        }

#if NET8_0_OR_GREATER
        public static TheoryData<string, string, int> ConcatKdfTestCases
        {
            get
            {
                var data = new TheoryData<string, string, int>();
                foreach (var item in DirectEncryptionTestCases)
                    data.Add(SecurityAlgorithms.EcdhEs, (string)item[0], (int)item[1]);

                foreach (var item in DirectEncryptionTestCases)
                {
                    string enc = (string)item[0];
                    data.Add(SecurityAlgorithms.EcdhEsA128kw, enc, 128);
                    data.Add(SecurityAlgorithms.EcdhEsA192kw, enc, 192);
                    data.Add(SecurityAlgorithms.EcdhEsA256kw, enc, 256);
                }

                return data;
            }
        }

        [Theory, MemberData(nameof(ConcatKdfTestCases))]
        public void EcdhEsReferenceConcatKdfTests(string alg, string enc, int expectedBits)
        {
            foreach (var partyInfo in new[]
            {
                (Apu: (string)null, Apv: (string)null),
                (Apu: "", Apv: ""),
                (Apu: ECDH_ES.Apu, Apv: (string)null),
                (Apu: (string)null, Apv: ECDH_ES.Apv),
                (Apu: ECDH_ES.Apu, Apv: ECDH_ES.Apv),
                (Apu: Base64UrlEncoder.Encode(new byte[] { 0, 128, 255 }), Apv: ECDH_ES.Apv)
            })
            {
                // Arrange
                var provider = CreateProvider(alg, enc);
                string algorithmId = alg == SecurityAlgorithms.EcdhEs ? enc : alg;
                byte[] expected = ReferenceConcatKdfBlocks(algorithmId, expectedBits, partyInfo.Apu, partyInfo.Apv)
                    .SelectMany(block => block).Take(expectedBits / 8).ToArray();

                // Act
                var actual = (SymmetricSecurityKey)provider.GenerateKdf(partyInfo.Apu, partyInfo.Apv);

                // Assert
                Assert.Equal(expectedBits, provider.KeyDataLen);
                Assert.Equal(expected, actual.Key);
            }
        }

        [Theory]
        [InlineData(8)]
        [InlineData(248)]
        [InlineData(256)]
        [InlineData(264)]
        [InlineData(504)]
        [InlineData(512)]
        [InlineData(520)]
        [InlineData(65544)]
        public void EcdhEsBlockBoundaryTests(int bits)
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128Gcm);
            provider.KeyDataLen = bits;
            byte[] expected = ReferenceConcatKdfBlocks(SecurityAlgorithms.Aes128Gcm, bits, ECDH_ES.Apu, ECDH_ES.Apv)
                .SelectMany(block => block).Take(bits / 8).ToArray();

            // Act
            var actual = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);

            // Assert
            Assert.Equal(bits / 8, actual.Key.Length);
            Assert.Equal(expected, actual.Key);
        }

        [Fact]
        public void EcdhEsRepeatedDerivationTests()
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512);
            var first = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);
            byte[] original = first.Key.ToArray();

            // Act
            provider.KeyDataLen = 384;
            var changedLength = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);
            provider.KeyDataLen = 512;
            var changedPartyInfo = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apv, ECDH_ES.Apu);
            var repeated = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);

            // Assert
            Assert.Equal(ReferenceConcatKdfBlocks(SecurityAlgorithms.Aes256CbcHmacSha512, 384, ECDH_ES.Apu, ECDH_ES.Apv)
                .SelectMany(block => block).Take(48), changedLength.Key);
            Assert.Equal(ReferenceConcatKdfBlocks(SecurityAlgorithms.Aes256CbcHmacSha512, 512, ECDH_ES.Apv, ECDH_ES.Apu)
                .SelectMany(block => block), changedPartyInfo.Key);
            Assert.Equal(original, first.Key);
            Assert.Equal(original, repeated.Key);
            Assert.NotSame(first.Key, repeated.Key);
        }

        [Fact]
        public void EcdhEsMultiBlockTruncationTests()
        {
            // Arrange
            var provider = CreateProvider(SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes192CbcHmacSha384);
            byte[][] blocks = ReferenceConcatKdfBlocks(SecurityAlgorithms.Aes192CbcHmacSha384, 384, ECDH_ES.Apu, ECDH_ES.Apv);

            // Act
            var actual = (SymmetricSecurityKey)provider.GenerateKdf(ECDH_ES.Apu, ECDH_ES.Apv);

            // Assert
            Assert.Equal(48, actual.Key.Length);
            Assert.Equal(blocks[0], actual.Key.Take(32));
            Assert.Equal(blocks[1].Take(16), actual.Key.Skip(32));
        }

        private static byte[][] ReferenceConcatKdfBlocks(string algorithmId, int bits, string apu, string apv)
        {
            using var alice = new ECDsaSecurityKey(ECDH_ES.AliceEphereralPrivateKey, true).ECDsa;
            using var bob = new ECDsaSecurityKey(ECDH_ES.BobEphereralPublicKey, false).ECDsa;
            using var privateKey = ECDiffieHellman.Create(alice.ExportParameters(true));
            using var publicKey = ECDiffieHellman.Create(bob.ExportParameters(false));
            byte[] secret = privateKey.DeriveRawSecretAgreement(publicKey.PublicKey);
            using var otherInfo = new MemoryStream();
            foreach (byte[] value in new[] { Encoding.ASCII.GetBytes(algorithmId),
                string.IsNullOrEmpty(apu) ? Array.Empty<byte>() : Base64UrlEncoder.DecodeBytes(apu),
                string.IsNullOrEmpty(apv) ? Array.Empty<byte>() : Base64UrlEncoder.DecodeBytes(apv) })
            {
                WriteBigEndian(otherInfo, value.Length);
                otherInfo.Write(value, 0, value.Length);
            }

            WriteBigEndian(otherInfo, bits);
            byte[] append = otherInfo.ToArray();
            var blocks = new byte[(bits / 8 + 31) / 32][];
            for (int i = 0; i < blocks.Length; i++)
            {
                using var input = new MemoryStream();
                WriteBigEndian(input, i + 1);
                input.Write(secret, 0, secret.Length);
                input.Write(append, 0, append.Length);
                blocks[i] = SHA256.HashData(input.ToArray());
            }

            return blocks;
        }

        private static void WriteBigEndian(Stream stream, int value)
        {
            stream.WriteByte((byte)(value >> 24));
            stream.WriteByte((byte)(value >> 16));
            stream.WriteByte((byte)(value >> 8));
            stream.WriteByte((byte)value);
        }
#endif

        [Theory]
        [InlineData("1.2.840.10045.3.1.7", "1.3.132.0.34")]
        [InlineData("1.2.840.10045.3.1.7", "1.3.132.0.35")]
        [InlineData("1.3.132.0.34", "1.3.132.0.35")]
        public void Constructor_RejectsMismatchedNamedCurves(string privateCurveOid, string publicCurveOid)
        {
            // Arrange
            using ECDsa privateKey = ECDsa.Create(ECCurve.CreateFromValue(privateCurveOid));
            using ECDsa publicKey = ECDsa.Create(ECCurve.CreateFromValue(publicCurveOid));

            // Act
            ArgumentException exception = Assert.Throws<ArgumentException>(() => new EcdhKeyExchangeProvider(
                new ECDsaSecurityKey(privateKey),
                new ECDsaSecurityKey(publicKey),
                SecurityAlgorithms.EcdhEsA256kw,
                SecurityAlgorithms.Aes128CbcHmacSha256));

            // Assert
            Assert.Equal("privateKey", exception.ParamName);
            Assert.Contains("IDX11000:", exception.Message);
            Assert.Contains(privateCurveOid, exception.Message);
            Assert.Contains(publicCurveOid, exception.Message);
            Assert.DoesNotContain(typeof(ECCurve).FullName, exception.Message);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Constructor_MatchingNamedCurves_DerivesMatchingKeys(bool shareCurveInstance)
        {
            // Arrange
            using ECDsa sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa recipient = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters senderParameters = sender.ExportParameters(true);
            ECParameters recipientParameters = recipient.ExportParameters(true);
            if (shareCurveInstance)
                recipientParameters.Curve = senderParameters.Curve;

            // Act & Assert
            AssertMatchingDerivedKeys(senderParameters, recipientParameters);
        }

        [Fact]
        public void Constructor_NameOnlyAndOidNamedCurves_DerivesMatchingKeys()
        {
            // Arrange
            using ECDsa sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa recipient = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters senderParameters = sender.ExportParameters(true);
            ECParameters recipientParameters = recipient.ExportParameters(true);
            recipientParameters.Curve = ECCurve.CreateFromOid(new Oid(null, "nistP256"));

            // Act & Assert
            AssertMatchingDerivedKeys(senderParameters, recipientParameters);
        }

        [Fact]
        public void Constructor_MatchingExplicitCurves_DerivesMatchingKeys()
        {
            // Arrange
            using ECDsa sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa recipient = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            ECParameters senderParameters = sender.ExportExplicitParameters(true);
            ECParameters recipientParameters = recipient.ExportExplicitParameters(true);
            recipientParameters.Curve = senderParameters.Curve;

            // Act & Assert
            AssertMatchingDerivedKeys(senderParameters, recipientParameters);
        }

        [Fact]
        public void Constructor_NamedAndExplicitCurves_DerivesMatchingKeys()
        {
            // Arrange
            using ECDsa sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa recipient = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            // Act & Assert
            AssertMatchingDerivedKeys(sender.ExportParameters(true), recipient.ExportExplicitParameters(true));
        }

        private static void AssertMatchingDerivedKeys(ECParameters senderParameters, ECParameters recipientParameters)
        {
            using var sender = new ECDsaWithParameters(senderParameters);
            using var recipient = new ECDsaWithParameters(recipientParameters);
            var senderProvider = new EcdhKeyExchangeProvider(
                new ECDsaSecurityKey(sender),
                new ECDsaSecurityKey(recipient),
                SecurityAlgorithms.EcdhEsA256kw,
                SecurityAlgorithms.Aes128CbcHmacSha256);
            var recipientProvider = new EcdhKeyExchangeProvider(
                new ECDsaSecurityKey(recipient),
                new ECDsaSecurityKey(sender),
                SecurityAlgorithms.EcdhEsA256kw,
                SecurityAlgorithms.Aes128CbcHmacSha256);

            Assert.Equal(
                ((SymmetricSecurityKey)senderProvider.GenerateKdf()).Key,
                ((SymmetricSecurityKey)recipientProvider.GenerateKdf()).Key);
        }

        private sealed class ECDsaWithParameters : ECDsa
        {
            private readonly ECParameters _parameters;

            public ECDsaWithParameters(ECParameters parameters)
            {
                _parameters = parameters;
            }

            public override ECParameters ExportParameters(bool includePrivateParameters)
            {
                ECParameters parameters = _parameters;
                if (!includePrivateParameters)
                    parameters.D = null;

                return parameters;
            }

            public override byte[] SignHash(byte[] hash) => throw new NotSupportedException();

            public override bool VerifyHash(byte[] hash, byte[] signature) => throw new NotSupportedException();
        }

        [Theory, MemberData(nameof(CreateEcdhEsTestCases), DisableDiscoveryEnumeration = true)]
        public void EcdhEsKeyExchangeProviderTests(EcdhEsTheoryData theoryData)
        {
            var context = new CompareContext();
            // arrange
            string alg = theoryData.Algorithm;
            string enc = theoryData.Encryption;
            string apuProducer = theoryData.ApuProducer;
            string apvProducer = theoryData.ApvProducer;
            string apuConsumer = theoryData.ApuConsumer;
            string apvConsumer = theoryData.ApvConsumer;

            var aliceKeyExchangeProvider = new EcdhKeyExchangeProvider(theoryData.PrivateKeySender, theoryData.PublicKeyReceiver, alg, enc);
            var bobKeyExchangeProvider = new EcdhKeyExchangeProvider(theoryData.PrivateKeyReceiver, theoryData.PublicKeySender, alg, enc);

            // act
            SecurityKey aliceCek = aliceKeyExchangeProvider.GenerateKdf(apuProducer, apvProducer);
            SecurityKey bobCek = bobKeyExchangeProvider.GenerateKdf(apuConsumer, apvConsumer);

            // assert
            // compare KDFs are the same
            if (theoryData.MatchingKdfs && !Utility.AreEqual(((SymmetricSecurityKey)aliceCek).Key, ((SymmetricSecurityKey)bobCek).Key))
                context.AddDiff($"theoryData.MatchingKdfs && !Utility.AreEqual(aliceCek, bobCek)");
            if (!theoryData.MatchingKdfs && Utility.AreEqual(((SymmetricSecurityKey)aliceCek).Key, ((SymmetricSecurityKey)bobCek).Key))
                context.AddDiff($"!theoryData.MatchingKdfs && Utility.AreEqual(aliceCek, bobCek)");

            TestUtilities.AssertFailIfErrors(context);
        }


        [Theory, MemberData(nameof(CreateEcdhEsTestCases), DisableDiscoveryEnumeration = true)]
        public void CreateEcdhEsTests(EcdhEsTheoryData theoryData)
        {
            var context = TestUtilities.WriteHeader($"{this}.CreateEcdhEsTests", theoryData);
            try
            {
                theoryData.ExpectedException.ProcessNoException(context);
            }
            catch (Exception ex)
            {
                theoryData.ExpectedException.ProcessException(ex, context);
            }

            TestUtilities.AssertFailIfErrors(context);
        }

        public static TheoryData<EcdhEsTheoryData> CreateEcdhEsTestCases
        {
            get
            {
                TheoryData<EcdhEsTheoryData> theoryData = new TheoryData<EcdhEsTheoryData>();
                theoryData.Add(KeyExchangeEcdhEsA256kwTestPass());
                theoryData.Add(KeyExchangeEcdhEsA256kwTestPassNullApuApv());
                theoryData.Add(KeyExchangeEcdhEsA256kwTestFailDifferentApu());
                theoryData.Add(KeyExchangeEcdhEsA256kwTestFailDifferentApv());
                theoryData.Add(KeyExchangeEcdhEsA256kwTestFailDifferentApuApv());
                return theoryData;
            }
        }

        private static EcdhEsTheoryData KeyExchangeEcdhEsA256kwTestPass() => new EcdhEsTheoryData("KeyExchangeEcdhEsA256kwTestPass")
        {
            First = true,
            Algorithm = SecurityAlgorithms.EcdhEsA256kw,
            Encryption = SecurityAlgorithms.Aes128CbcHmacSha256,
            ApuProducer = KEY.ApuExample1,
            ApvProducer = KEY.ApvExample1,
            ApuConsumer = KEY.ApuExample1,
            ApvConsumer = KEY.ApvExample1,
            PrivateKeySender = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            PublicKeyReceiver = KEY.JsonWebKeyP256_Public,
            PublicKeySender = KEY.JsonWebKeyP256_Public,
            PrivateKeyReceiver = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            MatchingKdfs = true
        };

        private static EcdhEsTheoryData KeyExchangeEcdhEsA256kwTestPassNullApuApv() => new EcdhEsTheoryData("KeyExchangeEcdhEsA256kwTestPassNullApuApv")
        {
            Algorithm = SecurityAlgorithms.EcdhEsA256kw,
            Encryption = SecurityAlgorithms.Aes128CbcHmacSha256,
            ApuProducer = null,
            ApvProducer = null,
            ApuConsumer = null,
            ApvConsumer = null,
            PrivateKeySender = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            PublicKeyReceiver = KEY.JsonWebKeyP256_Public,
            PublicKeySender = KEY.JsonWebKeyP256_Public,
            PrivateKeyReceiver = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            MatchingKdfs = true
        };

        private static EcdhEsTheoryData KeyExchangeEcdhEsA256kwTestFailDifferentApu() => new EcdhEsTheoryData("KeyExchangeEcdhEsA256kwTestFailDifferentApu")
        {
            Algorithm = SecurityAlgorithms.EcdhEsA256kw,
            Encryption = SecurityAlgorithms.Aes128CbcHmacSha256,
            ApuProducer = KEY.ApuExample1,
            ApvProducer = KEY.ApvExample1,
            ApuConsumer = KEY.ApuExample2,
            ApvConsumer = KEY.ApvExample1,
            PrivateKeySender = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            PublicKeyReceiver = KEY.JsonWebKeyP256_Public,
            PublicKeySender = KEY.JsonWebKeyP256_Public,
            PrivateKeyReceiver = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            MatchingKdfs = false
        };

        private static EcdhEsTheoryData KeyExchangeEcdhEsA256kwTestFailDifferentApv() => new EcdhEsTheoryData("KeyExchangeEcdhEsA256kwTestFailDifferentApv")
        {
            Algorithm = SecurityAlgorithms.EcdhEsA256kw,
            Encryption = SecurityAlgorithms.Aes128CbcHmacSha256,
            ApuProducer = KEY.ApuExample1,
            ApvProducer = KEY.ApvExample1,
            ApuConsumer = KEY.ApuExample1,
            ApvConsumer = KEY.ApvExample2,
            PrivateKeySender = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            PublicKeyReceiver = KEY.JsonWebKeyP256_Public,
            PublicKeySender = KEY.JsonWebKeyP256_Public,
            PrivateKeyReceiver = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            MatchingKdfs = false
        };

        private static EcdhEsTheoryData KeyExchangeEcdhEsA256kwTestFailDifferentApuApv() => new EcdhEsTheoryData("KeyExchangeEcdhEsA256kwTestFailDifferentApuApv")
        {
            Algorithm = SecurityAlgorithms.EcdhEsA256kw,
            Encryption = SecurityAlgorithms.Aes128CbcHmacSha256,
            ApuProducer = KEY.ApuExample1,
            ApvProducer = KEY.ApvExample1,
            ApuConsumer = KEY.ApuExample2,
            ApvConsumer = KEY.ApvExample2,
            PrivateKeySender = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            PublicKeyReceiver = KEY.JsonWebKeyP256_Public,
            PublicKeySender = KEY.JsonWebKeyP256_Public,
            PrivateKeyReceiver = new ECDsaSecurityKey(KEY.JsonWebKeyP256, true),
            MatchingKdfs = false
        };

        public class EcdhEsTheoryData : TheoryDataBase
        {
            public EcdhEsTheoryData(string testId)
            {
                TestId = testId;
            }
            public ECDsaSecurityKey PrivateKeySender { get; set; }
            public ECDsaSecurityKey PrivateKeyReceiver { get; set; }
            public JsonWebKey PublicKeyReceiver { get; set; }
            public JsonWebKey PublicKeySender { get; set; }
            public string Algorithm { get; set; }
            public string Encryption { get; set; }
            public string ApuProducer { get; set; }
            public string ApvProducer { get; set; }
            public string ApuConsumer { get; set; }
            public string ApvConsumer { get; set; }
            public bool MatchingKdfs { get; set; }
        }
    }
}
#endif
#pragma warning restore CS3016 // Arrays as attribute arguments is not CLS-compliant

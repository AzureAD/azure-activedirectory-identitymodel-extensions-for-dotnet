// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#if NET472 || NET6_0_OR_GREATER
using System;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Microsoft.IdentityModel.Tokens.Tests
{
    // Regression tests for #3654: alg=ECDH-ES derived the wrong key size for AES-CBC-HMAC.
    // Expected values were produced by an independent Concat KDF implementation
    // (RFC 7518 section 4.6.2) and the A128GCM value is the published RFC 7518 Appendix C result.
    public class EcdhKeyExchangeProviderKdfTests
    {
        private const string Apu = "QWxpY2U"; // "Alice"
        private const string Apv = "Qm9i";    // "Bob"

        // RFC 7518 Appendix C key pairs (P-256)
        private static ECDsaSecurityKey AlicePrivate() => CreateKey("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0", "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps", "0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo");
        private static ECDsaSecurityKey AlicePublic() => CreateKey("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0", "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps", null);
        private static ECDsaSecurityKey BobPrivate() => CreateKey("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ", "e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck", "VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw");
        private static ECDsaSecurityKey BobPublic() => CreateKey("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ", "e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck", null);

        private static ECDsaSecurityKey CreateKey(string x, string y, string d)
        {
            var parameters = new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = Base64UrlEncoder.DecodeBytes(x), Y = Base64UrlEncoder.DecodeBytes(y) },
                D = d == null ? null : Base64UrlEncoder.DecodeBytes(d),
            };

            return new ECDsaSecurityKey(ECDsa.Create(parameters));
        }

        public static TheoryData<string, string, int, string> KnownAnswerData => new TheoryData<string, string, int, string>
        {
            // ECDH-ES (direct key agreement): AES-GCM must stay byte-identical to before the fix.
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128Gcm, 128, "VqqN6vgjbSBcIijNcacQGg" }, // RFC 7518 Appendix C
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes192Gcm, 192, "7lHSXT1M424WRVgI9WY0gf_ldevLI9Gx" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256Gcm, 256, "_VpjYu4u855R2KndssmFBzkLWo9qO8FK9HxH0bWOO2A" },

            // ECDH-ES (direct key agreement): AES-CBC-HMAC - the bug. 1 block, 2 blocks (truncated), 2 blocks (full).
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes128CbcHmacSha256, 256, "pFbcswReTQoJg4PpP0Jaue8uwkpyajoYE7Pb-cbRzcM" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes192CbcHmacSha384, 384, "YFl7v565kcUWLxnzcownRAp0YC-ias5IeWtqkyLdE8vCbVC-M0KZLcy0XIGntdW3" },
            { SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512, 512, "OYaqefY5ZCDlgOXTiQ9iP-5dRSIweSnrme40JaAB7MF1sXVOP7ZEzoJQNLViUj6aiAa8qNdq-oYem3lRWAMiXQ" },

            // ECDH-ES+A*KW: the KDF output is the key-wrap key; must stay byte-identical. enc does not affect it.
            { SecurityAlgorithms.EcdhEsA128kw, SecurityAlgorithms.Aes128CbcHmacSha256, 128, "PPIpxRmqlZFiLBGVFGOyWg" },
            { SecurityAlgorithms.EcdhEsA192kw, SecurityAlgorithms.Aes192CbcHmacSha384, 192, "DWUs0735lRAx63PAf1WYN_bKTaKsqlSB" },
            { SecurityAlgorithms.EcdhEsA256kw, SecurityAlgorithms.Aes256CbcHmacSha512, 256, "jPbrGa9q4JbGATtcezUK3KuIZ-Jvwo-npGamnceSVSE" },
            { SecurityAlgorithms.EcdhEsA256kw, SecurityAlgorithms.Aes256Gcm, 256, "jPbrGa9q4JbGATtcezUK3KuIZ-Jvwo-npGamnceSVSE" },
        };

        [Theory, MemberData(nameof(KnownAnswerData))]
        public void GenerateKdf_MatchesRfc7518ConcatKdf_BothParties(string alg, string enc, int expectedKeyDataLen, string expectedKey)
        {
            var producer = new EcdhKeyExchangeProvider(AlicePrivate(), BobPublic(), alg, enc);
            var consumer = new EcdhKeyExchangeProvider(BobPrivate(), AlicePublic(), alg, enc);

            Assert.Equal(expectedKeyDataLen, producer.KeyDataLen);

            var producerKey = (SymmetricSecurityKey)producer.GenerateKdf(Apu, Apv);
            var consumerKey = (SymmetricSecurityKey)consumer.GenerateKdf(Apu, Apv);

            Assert.Equal(expectedKeyDataLen, producerKey.KeySize);
            Assert.Equal(expectedKey, Base64UrlEncoder.Encode(producerKey.Key));
            Assert.Equal(producerKey.Key, consumerKey.Key);
        }

        // AES-GCM CEKs are covered by the known-answer tests above. AuthenticatedEncryptionProvider supports
        // AES-GCM for decryption only (Encrypt throws IDX10715), so the round trip covers AES-CBC-HMAC, the #3654 case.
        [Theory]
        [InlineData(SecurityAlgorithms.Aes128CbcHmacSha256)]
        [InlineData(SecurityAlgorithms.Aes192CbcHmacSha384)]
        [InlineData(SecurityAlgorithms.Aes256CbcHmacSha512)]
        public void GenerateKdf_EcdhEs_CbcHmacCekWorksWithAuthenticatedEncryptionProvider(string enc)
        {
            // Fresh random keys, no apu/apv: the path from the issue's repro.
            var bob = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
            var bobPublic = new ECDsaSecurityKey(ECDsa.Create(bob.ECDsa.ExportParameters(false)));
            var alice = new ECDsaSecurityKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
            var alicePublic = new ECDsaSecurityKey(ECDsa.Create(alice.ECDsa.ExportParameters(false)));

            var senderCek = new EcdhKeyExchangeProvider(alice, bobPublic, SecurityAlgorithms.EcdhEs, enc).GenerateKdf();
            var receiverCek = new EcdhKeyExchangeProvider(bob, alicePublic, SecurityAlgorithms.EcdhEs, enc).GenerateKdf();

            byte[] plaintext = Encoding.UTF8.GetBytes("hello");
            byte[] aad = Encoding.ASCII.GetBytes("header");

            AuthenticatedEncryptionResult result;
            using (var sender = new AuthenticatedEncryptionProvider(senderCek, enc))
                result = sender.Encrypt(plaintext, aad);

            using (var receiver = new AuthenticatedEncryptionProvider(receiverCek, enc))
                Assert.Equal(plaintext, receiver.Decrypt(result.Ciphertext, aad, result.IV, result.AuthenticationTag));
        }

        [Fact]
        public void GenerateKdf_KeyDataLenOverride_DerivesMoreThanTwoBlocks()
        {
            // Previously threw "Source array was not long enough" for anything above 256.
            var provider = new EcdhKeyExchangeProvider(AlicePrivate(), BobPublic(), SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512)
            {
                KeyDataLen = 1024
            };

            var key = (SymmetricSecurityKey)provider.GenerateKdf(Apu, Apv);

            Assert.Equal(1024, key.KeySize);
            Assert.Equal(
                "nFzQ1sWihcj45oIiGSx5_49flNvQNDox7In9-JAPjJLUc6IJUwaUR6pyJyw3DN-bWUmNh64yz8v_qGfWDmulJh4uXuqXoeD45kUaI5tm5BQ8Bre0DmBWKu7bmyZrauvhYtbxAVRDy5Id_mQpX9G1XK8cbhv-qqiQEYfNrrluJxI",
                Base64UrlEncoder.Encode(key.Key));
        }

        [Fact]
        public void GenerateKdf_OtherInfoAppliesToEveryBlock()
        {
            // If apu/apv were only mixed into block 1, the second 32 bytes would match.
            var provider = new EcdhKeyExchangeProvider(AlicePrivate(), BobPublic(), SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512);

            byte[] withPartyInfo = ((SymmetricSecurityKey)provider.GenerateKdf(Apu, Apv)).Key;
            byte[] withoutPartyInfo = ((SymmetricSecurityKey)provider.GenerateKdf()).Key;

            Assert.NotEqual(SecondBlock(withPartyInfo), SecondBlock(withoutPartyInfo));
            Assert.Equal(withPartyInfo, ((SymmetricSecurityKey)provider.GenerateKdf(Apu, Apv)).Key); // deterministic
        }

        private static byte[] SecondBlock(byte[] key)
        {
            byte[] block = new byte[32];
            Array.Copy(key, 32, block, 0, 32);
            return block;
        }

        [Fact]
        public void GenerateKdf_SameApuAndApv_StillThrows()
        {
            var provider = new EcdhKeyExchangeProvider(AlicePrivate(), BobPublic(), SecurityAlgorithms.EcdhEs, SecurityAlgorithms.Aes256CbcHmacSha512);
            var ex = Assert.Throws<ArgumentException>(() => provider.GenerateKdf(Apu, Apu));
            Assert.Contains("IDX11001", ex.Message);
        }
    }
}
#endif

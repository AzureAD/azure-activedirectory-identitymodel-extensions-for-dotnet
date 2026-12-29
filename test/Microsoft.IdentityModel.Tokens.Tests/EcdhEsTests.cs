// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Security.Cryptography;
using Microsoft.IdentityModel.TestUtils;
using Xunit;

using KEY = Microsoft.IdentityModel.TestUtils.KeyingMaterial;

#pragma warning disable CS3016 // Arrays as attribute arguments is not CLS-compliant
#if NET472 || NET6_0_OR_GREATER
namespace Microsoft.IdentityModel.Tokens.Tests
{
    public class EcdhEsTests
    {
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

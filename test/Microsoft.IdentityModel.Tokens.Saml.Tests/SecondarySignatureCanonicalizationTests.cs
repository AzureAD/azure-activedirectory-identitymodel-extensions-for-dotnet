// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Microsoft.IdentityModel.Xml;
using Xunit;

namespace Microsoft.IdentityModel.Tokens.Saml2.Tests
{
    public class SecondarySignatureCanonicalizationTests
    {
        private const string AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
        private const string SignatureNamespace = "http://www.w3.org/2000/09/xmldsig#";
        private const string SecondaryNamespace = "urn:secondary-signature:poc:v1";
        private const string DescriptorNamespace = "urn:Microsoft:identity:saml:secondary-signature:descriptor-poc:v1";
        private const string DescriptorProfile = "urn:Microsoft:identity:saml:secondary-signature:assertion-nested-sha512-exc-c14n:v1";
        private const string Issuer = "https://issuer.example";
        private const string Audience = "secondary-signature-test";
        private const string PrimaryAlgorithm = SecurityAlgorithms.RsaSha256Signature;
        private const string SecondaryAlgorithm = SecurityAlgorithms.RsaSha512Signature;

        [Theory]
        [InlineData(0, false, 0)]
        [InlineData(0, true, 0)]
        [InlineData(1, false, 0)]
        [InlineData(1, true, 0)]
        [InlineData(2, false, 0)]
        [InlineData(2, true, 0)]
        [InlineData(3, false, 4097)]
        [InlineData(3, true, 4097)]
        public void SingleCanonicalization_RoundTripsWithUnchangedValidator(int namespaceVariant, bool whitespace, int extraLength)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            var creation = new Canonicalizer();
            string valuePrefix = namespaceVariant == 1 ? "v" : "alt";
            byte[] empty = creation.Canonicalize(Assertion(namespaceVariant, whitespace, extraLength));

            // Act
            byte[] secondarySignature = Sign(empty, secondaryKey, SecondaryAlgorithm);
            byte[] completed = WithValue(empty, valuePrefix, Convert.ToBase64String(secondarySignature));
            string token = AddPrimarySignature(completed, primaryKey, creation);
            ValidatePrimary(token, primaryKey);

            // Assert
            Assert.Equal(1, creation.AssertionCalls);
            Assert.Equal(1, creation.SignedInfoCalls);
            XmlDocument received = WithoutPrimarySignature(token);
            var verification = new Canonicalizer();
            byte[] receivedCanonical = verification.Canonicalize(received);
            Assert.Equal(completed, receivedCanonical);
            Assert.True(VerifyPrimaryFromCachedAssertion(token, receivedCanonical, primaryKey, verification));
            byte[] secondaryInput = WithValue(receivedCanonical, valuePrefix, string.Empty);
            Assert.Equal(empty, secondaryInput);
            Assert.True(Verify(secondaryInput, Convert.FromBase64String(SecondaryValue(received).InnerText), secondaryKey, SecondaryAlgorithm));
            Assert.Equal(1, verification.AssertionCalls);
            Assert.Equal(1, verification.SignedInfoCalls);

            // Independent oracle: normalise the final parsed XML, not the pre-signing fixture.
            XmlElement value = SecondaryValue(received);
            value.InnerText = string.Empty;
            Assert.Equal(secondaryInput, new Canonicalizer().Canonicalize(received));
        }

        [Theory]
        [InlineData("Value")]
        [InlineData("Algorithm")]
        [InlineData("KeyId")]
        [InlineData("Profile")]
        public void ChangingSecondaryExtension_InvalidatesOrdinaryPrimarySignature(string field)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            var canonicalizer = new Canonicalizer();
            byte[] empty = canonicalizer.Canonicalize(Assertion(0, false, 0));
            string signature = Convert.ToBase64String(Sign(empty, secondaryKey, SecondaryAlgorithm));
            string token = AddPrimarySignature(WithValue(empty, "alt", signature), primaryKey, canonicalizer);
            ValidatePrimary(token, primaryKey);

            // Act
            XmlDocument tampered = Parse(token);
            XmlElement value = SecondaryValue(tampered);
            if (field == "Value")
            {
                char[] changedSignature = signature.ToCharArray();
                changedSignature[0] = signature[0] == 'A' ? 'B' : 'A';
                value.InnerText = new string(changedSignature);
            }
            else
            {
                var extension = Assert.IsType<XmlElement>(value.ParentNode);
                extension.SetAttribute(field, extension.GetAttribute(field) + "-changed");
            }

            // Assert
            Assert.ThrowsAny<SecurityTokenException>(() => ValidatePrimary(tampered.OuterXml, primaryKey));
        }

        [Fact]
        public void ValidPrimary_DoesNotMakeInvalidSecondaryValid()
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            var canonicalizer = new Canonicalizer();
            byte[] empty = canonicalizer.Canonicalize(Assertion(0, false, 0));
            byte[] invalidSignature = Sign(empty, secondaryKey, SecondaryAlgorithm);
            invalidSignature[0] ^= 1;

            // Act
            string token = AddPrimarySignature(
                WithValue(empty, "alt", Convert.ToBase64String(invalidSignature)), primaryKey, canonicalizer);
            ValidatePrimary(token, primaryKey);
            var verification = new Canonicalizer();
            byte[] received = verification.Canonicalize(WithoutPrimarySignature(token));

            // Assert
            Assert.True(VerifyPrimaryFromCachedAssertion(token, received, primaryKey, verification));
            Assert.False(Verify(WithValue(received, "alt", string.Empty), invalidSignature, secondaryKey, SecondaryAlgorithm));
        }

        [Theory]
        [InlineData(0, false)]
        [InlineData(0, true)]
        [InlineData(3, false)]
        [InlineData(3, true)]
        public void XmlDescriptorAdvice_RoundTripsWithUnchangedValidator(int namespaceVariant, bool whitespace)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            XmlDocument assertion = DescriptorAssertion(namespaceVariant, whitespace);
            var creation = new Canonicalizer();

            // Act
            AddSecondaryDescriptor(assertion, secondaryKey, creation);
            string token = AddPrimarySignature(creation.Canonicalize(assertion), primaryKey, creation);

            // Assert
            ValidatePrimary(token, primaryKey);
            Assert.True(VerifySecondaryDescriptor(token, secondaryKey));
            Assert.Equal(2, creation.AssertionCalls);
            Assert.Equal(1, creation.DescriptorCalls);
            Assert.Equal(1, creation.SignedInfoCalls);
        }

        [Theory]
        [InlineData("SecondaryKeyId")]
        [InlineData("SecondarySignatureValue")]
        public void XmlDescriptorAdvice_ChangesInvalidatePrimary(string field)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            XmlDocument assertion = DescriptorAssertion(0, false);
            var canonicalizer = new Canonicalizer();
            AddSecondaryDescriptor(assertion, secondaryKey, canonicalizer);
            string token = AddPrimarySignature(canonicalizer.Canonicalize(assertion), primaryKey, canonicalizer);
            ValidatePrimary(token, primaryKey);

            // Act
            XmlDocument changed = Parse(token);
            changed.GetElementsByTagName(field, DescriptorNamespace)[0].InnerText = "changed";

            // Assert
            Assert.ThrowsAny<SecurityTokenException>(() => ValidatePrimary(changed.OuterXml, primaryKey));
        }

        [Theory]
        [InlineData("SecondarySignatureValue", DescriptorNamespace)]
        [InlineData("AttributeValue", AssertionNamespace)]
        [InlineData("SecondarySignature", "urn:unrelated-advice")]
        [InlineData("NameID", AssertionNamespace)]
        public void XmlDescriptorAdvice_ValidPrimaryDoesNotHideSecondaryFailure(string field, string ns)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            XmlDocument assertion = DescriptorAssertion(0, false);
            var canonicalizer = new Canonicalizer();
            AddSecondaryDescriptor(assertion, secondaryKey, canonicalizer);
            XmlNodeList nodes = assertion.GetElementsByTagName(field, ns);

            // Act
            if (field == "SecondarySignatureValue")
            {
                byte[] signature = Convert.FromBase64String(nodes[0].InnerText);
                signature[0] ^= 1;
                nodes[0].InnerText = Convert.ToBase64String(signature);
            }
            else
            {
                nodes[nodes.Count - 1].InnerText += "-changed";
            }

            string token = AddPrimarySignature(canonicalizer.Canonicalize(assertion), primaryKey, canonicalizer);

            // Assert
            ValidatePrimary(token, primaryKey);
            Assert.False(VerifySecondaryDescriptor(token, secondaryKey));
        }

        [Theory]
        [InlineData("Target")]
        [InlineData("TargetNamespace")]
        [InlineData("TargetLocalName")]
        [InlineData("Profile")]
        [InlineData("SecondaryCanonicalizationMethod")]
        [InlineData("SecondaryDigestMethod")]
        [InlineData("SecondarySignatureMethod")]
        [InlineData("SecondaryKeyId")]
        [InlineData("SecondaryDigestValue")]
        public void XmlDescriptorAdvice_RejectsSignedInvalidBindingOrProfile(string field)
        {
            // Arrange
            using RSA primaryRsa = CreateRsa();
            using RSA secondaryRsa = CreateRsa();
            var primaryKey = Key(primaryRsa, "primary");
            var secondaryKey = Key(secondaryRsa, "secondary");
            XmlDocument assertion = DescriptorAssertion(0, false);
            var canonicalizer = new Canonicalizer();

            // Act
            AddSecondaryDescriptor(assertion, secondaryKey, canonicalizer, descriptor =>
            {
                if (descriptor.HasAttribute(field))
                    descriptor.SetAttribute(field, "urn:unexpected");
                else if (field == "SecondaryDigestMethod")
                    DescriptorChild(descriptor, field).SetAttribute("Algorithm", SecurityAlgorithms.Sha256Digest);
                else if (field.EndsWith("Method", StringComparison.Ordinal))
                    DescriptorChild(descriptor, field).SetAttribute("Algorithm", "urn:unsupported");
                else
                    DescriptorChild(descriptor, field).InnerText = "unexpected";
            });
            string token = AddPrimarySignature(canonicalizer.Canonicalize(assertion), primaryKey, canonicalizer);

            // Assert
            ValidatePrimary(token, primaryKey);
            XmlElement received = DescriptorChild(DescriptorExtension(Parse(token)), "SecondarySignedDescriptor");
            byte[] signature = Convert.FromBase64String(
                DescriptorChild(DescriptorExtension(Parse(token)), "SecondarySignatureValue").InnerText);
            Assert.True(Verify(new Canonicalizer().Canonicalize(received), signature, secondaryKey, SecondaryAlgorithm));
            Assert.False(VerifySecondaryDescriptor(token, secondaryKey));
        }

        [Fact]
        public void DsObject_PreservesReferenceContentButIsRejectedByReader()
        {
            // Arrange
            using RSA rsa = CreateRsa();
            var key = Key(rsa, "primary");
            var canonicalizer = new Canonicalizer();
            byte[] content = canonicalizer.Canonicalize(DescriptorAssertion(0, false));
            string token = AddPrimarySignature(content, key, canonicalizer);
            ValidatePrimary(token, key);
            XmlDocument document = Parse(token);
            XmlNode signature = document.GetElementsByTagName("Signature", SignatureNamespace)[0];
            XmlDocument payload = Parse($"<ds:Object xmlns:ds=\"{SignatureNamespace}\"><alt:SecondarySignature xmlns:alt=\"{DescriptorNamespace}\"/></ds:Object>");

            // Act
            signature.AppendChild(document.ImportNode(payload.DocumentElement, true));

            // Assert
            Assert.Equal(content, canonicalizer.Canonicalize(WithoutPrimarySignature(document.OuterXml)));
            Assert.True(VerifyPrimaryFromCachedAssertion(document.OuterXml, content, key, canonicalizer));
            Exception error = Assert.ThrowsAny<SecurityTokenException>(() => ValidatePrimary(document.OuterXml, key));
            Assert.Contains("IDX30025", error.ToString(), StringComparison.Ordinal);
            Console.WriteLine("ds:Object parser rejection: " + error.GetBaseException().Message);
        }

        [Fact]
        public void OrdinarySecondDsSignatureInAdvice_IsRejectedByReader()
        {
            // Arrange
            using RSA rsa = CreateRsa();
            var key = Key(rsa, "primary");
            var canonicalizer = new Canonicalizer();
            XmlDocument document = DescriptorAssertion(0, false);
            XmlDocument fixture = Parse(AddPrimarySignature(canonicalizer.Canonicalize(document), key, canonicalizer));
            XmlNode additionalSignature = fixture.GetElementsByTagName("Signature", SignatureNamespace)[0];
            document.GetElementsByTagName("Advice", AssertionNamespace)[0].AppendChild(document.ImportNode(additionalSignature, true));

            // Act
            string token = AddPrimarySignature(canonicalizer.Canonicalize(document), key, canonicalizer);

            // Assert
            Exception error = Assert.ThrowsAny<SecurityTokenException>(() => ValidatePrimary(token, key));
            Assert.Contains("IDX30019", error.ToString(), StringComparison.Ordinal);
            Console.WriteLine("Additional ds:Signature parser rejection: " + error.GetBaseException().Message);
        }

        private static XmlDocument DescriptorAssertion(int namespaceVariant, bool whitespace)
        {
            XmlDocument document = Assertion(namespaceVariant, whitespace, 0);
            XmlElement compact = Assert.IsType<XmlElement>(SecondaryValue(document).ParentNode);
            XmlNode advice = compact.ParentNode;
            advice.RemoveChild(compact);
            XmlDocument unrelated = Parse("<other:SecondarySignature xmlns:other=\"urn:unrelated-advice\">keep this content</other:SecondarySignature>");
            advice.AppendChild(document.ImportNode(unrelated.DocumentElement, true));
            XmlDocument nested = Parse(
                $"<saml:Assertion xmlns:saml=\"{AssertionNamespace}\" ID=\"_nested\" Version=\"2.0\" IssueInstant=\"{DateTime.UtcNow:o}\">"
                + $"<saml:Issuer>{Issuer}/nested</saml:Issuer><saml:Subject><saml:NameID>nested</saml:NameID></saml:Subject></saml:Assertion>");
            advice.AppendChild(document.ImportNode(nested.DocumentElement, true));
            return document;
        }

        private static void AddSecondaryDescriptor(
            XmlDocument assertion, SecurityKey key, Canonicalizer canonicalizer, Action<XmlElement> changeDescriptor = null)
        {
            using var hash = SHA512.Create();
            string digest = Convert.ToBase64String(hash.ComputeHash(canonicalizer.Canonicalize(assertion)));
            string xml = Serialize(writer =>
            {
                writer.WriteStartElement("alt", "SecondarySignature", DescriptorNamespace);
                writer.WriteStartElement("alt", "SecondarySignedDescriptor", DescriptorNamespace);
                writer.WriteAttributeString("Profile", DescriptorProfile);
                writer.WriteAttributeString("Target", "#" + assertion.DocumentElement.GetAttribute("ID"));
                writer.WriteAttributeString("TargetNamespace", AssertionNamespace);
                writer.WriteAttributeString("TargetLocalName", "Assertion");
                foreach (var method in new[]
                {
                    ("SecondaryCanonicalizationMethod", SecurityAlgorithms.ExclusiveC14n),
                    ("SecondaryDigestMethod", SecurityAlgorithms.Sha512Digest),
                    ("SecondarySignatureMethod", SecondaryAlgorithm)
                })
                {
                    writer.WriteStartElement("alt", method.Item1, DescriptorNamespace);
                    writer.WriteAttributeString("Algorithm", method.Item2);
                    writer.WriteEndElement();
                }

                writer.WriteElementString("alt", "SecondaryDigestValue", DescriptorNamespace, digest);
                writer.WriteElementString("alt", "SecondaryKeyId", DescriptorNamespace, key.KeyId);
                writer.WriteEndElement();
                writer.WriteElementString("alt", "SecondarySignatureValue", DescriptorNamespace, string.Empty);
                writer.WriteEndElement();
            });
            XmlNode extension = assertion.ImportNode(Parse(xml).DocumentElement, true);
            assertion.GetElementsByTagName("Advice", AssertionNamespace)[0].AppendChild(extension);
            XmlElement descriptor = DescriptorChild(extension, "SecondarySignedDescriptor");
            changeDescriptor?.Invoke(descriptor);
            byte[] bytes = canonicalizer.Canonicalize(descriptor);
            Assert.Equal(bytes, new Canonicalizer().Canonicalize(Parse(descriptor.OuterXml)));
            DescriptorChild(extension, "SecondarySignatureValue").InnerText =
                Convert.ToBase64String(Sign(bytes, key, SecondaryAlgorithm));
        }

        private static bool VerifySecondaryDescriptor(string token, SecurityKey key)
        {
            XmlDocument assertion = WithoutPrimarySignature(token);
            XmlElement extension = DescriptorExtension(assertion);
            XmlElement descriptor = DescriptorChild(extension, "SecondarySignedDescriptor");
            if (descriptor.GetAttribute("Target") != "#" + assertion.DocumentElement.GetAttribute("ID")
                || descriptor.GetAttribute("TargetNamespace") != assertion.DocumentElement.NamespaceURI
                || descriptor.GetAttribute("TargetLocalName") != assertion.DocumentElement.LocalName
                || descriptor.GetAttribute("Profile") != DescriptorProfile
                || DescriptorChild(descriptor, "SecondaryCanonicalizationMethod").GetAttribute("Algorithm") != SecurityAlgorithms.ExclusiveC14n
                || DescriptorChild(descriptor, "SecondaryDigestMethod").GetAttribute("Algorithm") != SecurityAlgorithms.Sha512Digest
                || DescriptorChild(descriptor, "SecondarySignatureMethod").GetAttribute("Algorithm") != SecondaryAlgorithm
                || DescriptorChild(descriptor, "SecondaryKeyId").InnerText != key.KeyId)
                return false;

            byte[] signature = Convert.FromBase64String(DescriptorChild(extension, "SecondarySignatureValue").InnerText);
            if (!Verify(new Canonicalizer().Canonicalize(descriptor), signature, key, SecondaryAlgorithm))
                return false;

            string expectedDigest = DescriptorChild(descriptor, "SecondaryDigestValue").InnerText;
            extension.ParentNode.RemoveChild(extension);
            using var hash = SHA512.Create();
            string digest = Convert.ToBase64String(hash.ComputeHash(new Canonicalizer().Canonicalize(assertion)));
            return StringComparer.Ordinal.Equals(expectedDigest, digest);
        }

        private static XmlElement DescriptorExtension(XmlDocument document)
        {
            XmlNodeList extensions = document.GetElementsByTagName("SecondarySignature", DescriptorNamespace);
            Assert.Equal(1, extensions.Count);
            var extension = Assert.IsType<XmlElement>(extensions[0]);
            Assert.Equal("Advice", extension.ParentNode.LocalName);
            Assert.Equal(AssertionNamespace, extension.ParentNode.NamespaceURI);
            Assert.Same(document.DocumentElement, extension.ParentNode.ParentNode);
            return extension;
        }

        private static XmlElement DescriptorChild(XmlNode parent, string name)
        {
            var namespaces = new XmlNamespaceManager(parent.OwnerDocument.NameTable);
            namespaces.AddNamespace("alt", DescriptorNamespace);
            XmlNodeList nodes = parent.SelectNodes("alt:" + name, namespaces);
            Assert.Equal(1, nodes.Count);
            return Assert.IsType<XmlElement>(nodes[0]);
        }

        private static RSA CreateRsa()
        {
#if NETFRAMEWORK
            return new RSACryptoServiceProvider(2048);
#else
            return RSA.Create(2048);
#endif
        }

        private static RsaSecurityKey Key(RSA rsa, string id) => new RsaSecurityKey(rsa)
        {
            KeyId = id,
            CryptoProviderFactory = new CryptoProviderFactory { CacheSignatureProviders = false }
        };

        private static XmlDocument Assertion(int namespaceVariant, bool whitespace, int extraLength)
        {
            string prefix = namespaceVariant == 3 ? string.Empty : "saml:";
            string assertionDeclaration = namespaceVariant == 3
                ? $"xmlns=\"{AssertionNamespace}\"" : $"xmlns:saml=\"{AssertionNamespace}\"";
            string altDeclaration = namespaceVariant == 2 ? "urn:unrelated" : SecondaryNamespace;
            string localAlt = namespaceVariant == 2 ? $" xmlns:alt=\"{SecondaryNamespace}\"" : string.Empty;
            string valuePrefix = namespaceVariant == 1 ? "v" : "alt";
            string valueDeclaration = namespaceVariant == 1 ? $" xmlns:v=\"{SecondaryNamespace}\"" : string.Empty;
            string separator = whitespace ? "\r\n  " : string.Empty;
            DateTime now = DateTime.UtcNow;
            return Parse(
                $"<{prefix}Assertion {assertionDeclaration} xmlns:alt=\"{altDeclaration}\" ID=\"_secondary\" Version=\"2.0\" IssueInstant=\"{now:o}\">"
                + separator + $"<{prefix}Issuer>{Issuer}</{prefix}Issuer>"
                + separator + $"<{prefix}Subject><{prefix}NameID>subject</{prefix}NameID></{prefix}Subject>"
                + separator + $"<{prefix}Conditions NotBefore=\"{now.AddMinutes(-1):o}\" NotOnOrAfter=\"{now.AddHours(1):o}\">"
                + $"<{prefix}AudienceRestriction><{prefix}Audience>{Audience}</{prefix}Audience></{prefix}AudienceRestriction></{prefix}Conditions>"
                + separator + $"<{prefix}Advice><alt:SecondarySignature{localAlt} Profile=\"empty-value-exclusive-v1\" Algorithm=\"{SecondaryAlgorithm}\" KeyId=\"secondary\">"
                + separator + $"<{valuePrefix}:Value{valueDeclaration}></{valuePrefix}:Value>"
                + separator + $"</alt:SecondarySignature></{prefix}Advice>"
                + separator + $"<{prefix}AttributeStatement><{prefix}Attribute Name=\"description\"><{prefix}AttributeValue>"
                + "caf\u00e9 &#x1F680; &amp; &lt;text&gt;" + new string('x', extraLength)
                + $"</{prefix}AttributeValue></{prefix}Attribute></{prefix}AttributeStatement>"
                + separator + $"</{prefix}Assertion>");
        }

        private static byte[] WithValue(byte[] canonical, string prefix, string value)
        {
            // Controlled fixtures have one text-only Value. These byte offsets are not a general XML parser.
            var parsed = Parse(Encoding.UTF8.GetString(canonical));
            XmlElement element = SecondaryValue(parsed);
            Assert.Equal(prefix, element.Prefix);
            Assert.True(element.ChildNodes.Count == 0
                || (element.ChildNodes.Count == 1 && element.FirstChild.NodeType == XmlNodeType.Text));
            byte[] endTag = Encoding.UTF8.GetBytes($"</{prefix}:Value>");
            int end = canonical.AsSpan().IndexOf(endTag);
            Assert.True(end >= 0);
            Assert.Equal(-1, canonical.AsSpan(end + endTag.Length).IndexOf(endTag));
            int start = canonical.AsSpan(0, end).LastIndexOf((byte)'>') + 1;
            byte[] text = Encoding.ASCII.GetBytes(value);
            byte[] result = new byte[canonical.Length - (end - start) + text.Length];
            Buffer.BlockCopy(canonical, 0, result, 0, start);
            Buffer.BlockCopy(text, 0, result, start, text.Length);
            Buffer.BlockCopy(canonical, end, result, start + text.Length, canonical.Length - end);
            return result;
        }

        private static string AddPrimarySignature(byte[] canonicalAssertion, SecurityKey key, Canonicalizer canonicalizer)
        {
            using var hash = SHA256.Create();
            var reference = new Reference(new EnvelopedSignatureTransform(), new ExclusiveCanonicalizationTransform())
            {
                Uri = "#_secondary",
                DigestMethod = SecurityAlgorithms.Sha256Digest,
                DigestValue = Convert.ToBase64String(hash.ComputeHash(canonicalAssertion))
            };
            var signedInfo = new SignedInfo(reference)
            {
                CanonicalizationMethod = SecurityAlgorithms.ExclusiveC14n,
                SignatureMethod = PrimaryAlgorithm
            };
            XmlDocument info = Parse(Serialize(writer => DSigSerializer.Default.WriteSignedInfo(writer, signedInfo)));
            var signature = new Signature
            {
                SignedInfo = signedInfo,
                KeyInfo = new KeyInfo(key),
                SignatureValue = Convert.ToBase64String(Sign(canonicalizer.Canonicalize(info), key, PrimaryAlgorithm))
            };
            XmlDocument document = Parse(Encoding.UTF8.GetString(canonicalAssertion));
            XmlDocument signatureDocument = Parse(Serialize(writer => DSigSerializer.Default.WriteSignature(writer, signature)));
            XmlNode issuer = document.GetElementsByTagName("Issuer", AssertionNamespace)[0];
            document.DocumentElement.InsertAfter(document.ImportNode(signatureDocument.DocumentElement, true), issuer);
            return document.OuterXml;
        }

        private static byte[] Sign(byte[] input, SecurityKey key, string algorithm)
        {
            CryptoProviderFactory factory = key.CryptoProviderFactory;
            SignatureProvider provider = factory.CreateForSigning(key, algorithm);
            try
            {
                return provider.Sign(input);
            }
            finally
            {
                factory.ReleaseSignatureProvider(provider);
            }
        }

        private static bool Verify(byte[] input, byte[] signature, SecurityKey key, string algorithm)
        {
            CryptoProviderFactory factory = key.CryptoProviderFactory;
            SignatureProvider provider = factory.CreateForVerifying(key, algorithm);
            try
            {
                return provider.Verify(input, signature);
            }
            finally
            {
                factory.ReleaseSignatureProvider(provider);
            }
        }

        private static bool VerifyPrimaryFromCachedAssertion(string token, byte[] canonicalAssertion, SecurityKey key, Canonicalizer canonicalizer)
        {
            XmlDocument document = Parse(token);
            var namespaces = new XmlNamespaceManager(document.NameTable);
            namespaces.AddNamespace("ds", SignatureNamespace);
            XmlNode signedInfo = document.DocumentElement.SelectSingleNode("ds:Signature/ds:SignedInfo", namespaces);
            XmlNodeList references = signedInfo.SelectNodes("ds:Reference", namespaces);
            Assert.Equal(1, references.Count);
            Assert.Equal("#_secondary", references[0].Attributes["URI"].Value);
            Assert.Equal(SecurityAlgorithms.ExclusiveC14n,
                signedInfo.SelectSingleNode("ds:CanonicalizationMethod/@Algorithm", namespaces).Value);
            Assert.Equal(PrimaryAlgorithm, signedInfo.SelectSingleNode("ds:SignatureMethod/@Algorithm", namespaces).Value);
            Assert.Equal(SecurityAlgorithms.Sha256Digest,
                references[0].SelectSingleNode("ds:DigestMethod/@Algorithm", namespaces).Value);
            XmlNodeList transforms = references[0].SelectNodes("ds:Transforms/ds:Transform/@Algorithm", namespaces);
            Assert.Equal(2, transforms.Count);
            Assert.Equal(SignatureNamespace + "enveloped-signature", transforms[0].Value);
            Assert.Equal(SecurityAlgorithms.ExclusiveC14n, transforms[1].Value);
            using var hash = SHA256.Create();
            Assert.Equal(
                Convert.FromBase64String(references[0].SelectSingleNode("ds:DigestValue", namespaces).InnerText),
                hash.ComputeHash(canonicalAssertion));
            byte[] signature = Convert.FromBase64String(
                document.DocumentElement.SelectSingleNode("ds:Signature/ds:SignatureValue", namespaces).InnerText);
            return Verify(canonicalizer.Canonicalize(Parse(signedInfo.OuterXml)), signature, key, PrimaryAlgorithm);
        }

        private static void ValidatePrimary(string token, SecurityKey key)
        {
            var handler = new Saml2SecurityTokenHandler();
            handler.ValidateToken(token, new TokenValidationParameters
            {
                ValidIssuer = Issuer,
                ValidAudience = Audience,
                IssuerSigningKey = key,
                ValidAlgorithms = new[] { PrimaryAlgorithm }
            }, out SecurityToken validated);
            Assert.IsType<Saml2SecurityToken>(validated);
        }

        private static XmlDocument WithoutPrimarySignature(string token)
        {
            XmlDocument document = Parse(token);
            XmlNodeList signatures = document.GetElementsByTagName("Signature", SignatureNamespace);
            Assert.Equal(1, signatures.Count);
            Assert.Same(document.DocumentElement, signatures[0].ParentNode);
            document.DocumentElement.RemoveChild(signatures[0]);
            return document;
        }

        private static XmlElement SecondaryValue(XmlDocument document)
        {
            XmlNodeList values = document.GetElementsByTagName("Value", SecondaryNamespace);
            Assert.Equal(1, values.Count);
            return Assert.IsType<XmlElement>(values[0]);
        }

        private static XmlDocument Parse(string xml)
        {
            var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            using var text = new StringReader(xml);
            using var reader = XmlReader.Create(text, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            document.Load(reader);
            return document;
        }

        private static string Serialize(Action<XmlWriter> write)
        {
            using var stream = new MemoryStream();
            using (var writer = XmlDictionaryWriter.CreateTextWriter(stream, Encoding.UTF8, ownsStream: false))
                write(writer);

            return Encoding.UTF8.GetString(stream.ToArray());
        }

        private sealed class Canonicalizer
        {
            public int AssertionCalls { get; private set; }
            public int SignedInfoCalls { get; private set; }
            public int DescriptorCalls { get; private set; }

            public byte[] Canonicalize(XmlNode node)
            {
                XmlNode element = node is XmlDocument document ? document.DocumentElement : node;
                if (element.LocalName == "Assertion")
                    AssertionCalls++;
                else if (element.LocalName == "SignedInfo")
                    SignedInfoCalls++;
                else if (element.LocalName == "SecondarySignedDescriptor" && element.NamespaceURI == DescriptorNamespace)
                    DescriptorCalls++;
                else
                    throw new InvalidOperationException("Unexpected canonicalisation target.");

                using var output = new MemoryStream();
                using var writer = XmlDictionaryWriter.CreateTextWriter(Stream.Null);
                using var reader = new XmlNodeReader(node);
                reader.MoveToContent();
                writer.StartCanonicalization(output, includeComments: false, inclusivePrefixes: null);
                writer.WriteNode(reader, false);
                writer.EndCanonicalization();
                writer.Flush();
                return output.ToArray();
            }
        }
    }
}

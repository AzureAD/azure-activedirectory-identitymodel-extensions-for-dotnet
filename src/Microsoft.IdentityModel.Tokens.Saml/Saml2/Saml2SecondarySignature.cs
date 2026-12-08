// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Telemetry;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Tokens.Saml;
using Microsoft.IdentityModel.Xml;
using TokenLogMessages = Microsoft.IdentityModel.Tokens.LogMessages;

namespace Microsoft.IdentityModel.Tokens.Saml2
{
    // Provisional custom assertion-only profile, not a second XMLDSig signature.
    internal static class Saml2SecondarySignature
    {
        internal const string Namespace = "urn:Microsoft:identity:saml:secondary-signature:v1";
        internal const string Profile = "urn:Microsoft:identity:saml:secondary-signature:assertion-nested-sha512-exc-c14n:v1";
        private const string SignatureNamespace = "http://www.w3.org/2000/09/xmldsig#";

        internal static void ValidateCredentials(SigningCredentials primary, SigningCredentials secondary)
        {
            if (primary == null || string.IsNullOrEmpty(secondary.Key.KeyId) || secondary.Algorithm == SecurityAlgorithms.None)
                throw new SecurityTokenInvalidSignatureException(LogMessages.IDX13960);
        }

        internal static void Write(XmlWriter writer, Saml2Assertion assertion, Saml2Serializer serializer, DSigSerializer dsigSerializer)
        {
            SigningCredentials secondary = assertion.SecondarySigningCredentials;
            ValidateCredentials(assertion.SigningCredentials, secondary);
            XmlDocument document;
            using (var buffer = new MemoryStream())
            {
                using (var unsignedWriter = XmlDictionaryWriter.CreateTextWriter(buffer, System.Text.Encoding.UTF8, false))
                    serializer.WriteAssertionCore(unsignedWriter, assertion, false);

                buffer.Position = 0;
                document = Load(buffer, int.MaxValue);
            }

            XmlElement root = document.DocumentElement;
            XmlElement advice = Children(root).FirstOrDefault(e => Is(e, "Advice", Saml2Constants.Namespace));
            if (advice == null)
            {
                advice = document.CreateElement(root.Prefix, "Advice", Saml2Constants.Namespace);
                XmlElement preceding = Children(root).Last(e => e.NamespaceURI == Saml2Constants.Namespace
                    && (e.LocalName == "Issuer" || e.LocalName == "Subject" || e.LocalName == "Conditions"));
                root.InsertAfter(advice, preceding);
            }

            if (FindEnvelope(root) != null)
                throw Invalid();

            string digest;
            using (var hash = SHA512.Create())
                digest = Convert.ToBase64String(hash.ComputeHash(Canonicalize(root)));

            XmlElement envelope = Add(advice, "SecondarySignature");
            XmlElement descriptor = Add(envelope, "SecondarySignedDescriptor");
            descriptor.SetAttribute("Profile", Profile);
            descriptor.SetAttribute("Target", "#" + assertion.Id.Value);
            descriptor.SetAttribute("TargetNamespace", Saml2Constants.Namespace);
            descriptor.SetAttribute("TargetLocalName", "Assertion");
            Add(descriptor, "SecondaryCanonicalizationMethod").SetAttribute("Algorithm", SecurityAlgorithms.ExclusiveC14n);
            Add(descriptor, "SecondaryDigestMethod").SetAttribute("Algorithm", SecurityAlgorithms.Sha512Digest);
            Add(descriptor, "SecondarySignatureMethod").SetAttribute("Algorithm", secondary.Algorithm);
            Add(descriptor, "SecondaryDigestValue").InnerText = digest;
            Add(descriptor, "SecondaryKeyId").InnerText = secondary.Key.KeyId;
            XmlElement value = Add(envelope, "SecondarySignatureValue");
            CryptoProviderFactory factory = secondary.CryptoProviderFactory ?? secondary.Key.CryptoProviderFactory;
            SignatureProvider provider = null;
            try
            {
                provider = factory.CreateForSigning(secondary.Key, secondary.Algorithm);
                if (provider == null)
                    throw Invalid();

                value.InnerText = Convert.ToBase64String(provider.Sign(Canonicalize(descriptor)));
            }
            finally
            {
                if (provider != null)
                    factory.ReleaseSignatureProvider(provider);
            }

            // The ordinary primary writer signs the completed proof in its final XML context.
            using (var signedWriter = new EnvelopedSignatureWriter(writer, assertion.SigningCredentials,
                assertion.Id.Value, assertion.InclusiveNamespacesPrefixList))
            {
                signedWriter.DSigSerializer = dsigSerializer;
                signedWriter.WriteStartElement(root.Prefix, root.LocalName, root.NamespaceURI);
                foreach (XmlAttribute attribute in root.Attributes)
                    attribute.WriteTo(signedWriter);

                foreach (XmlNode child in root.ChildNodes)
                {
                    child.WriteTo(signedWriter);
                    if (child is XmlElement element && Is(element, "Issuer", Saml2Constants.Namespace))
                        signedWriter.WriteSignature();
                }

                signedWriter.WriteEndElement();
            }
        }

        // Classic pipelines have no call context; default key lookup requires trusted configuration.
        internal static ValidationError Validate(Saml2Assertion assertion, SecondarySignatureValidationParameters parameters,
            CryptoProviderFactory cryptoProviderFactory, int maximumSize, string consumedId,
            SecurityToken securityToken, TimeProvider timeProvider, TimeSpan clockSkew, ITelemetryClient telemetryClient,
            BaseConfiguration configuration, CallContext callContext, out SecurityKey validatedKey)
        {
            securityToken.SecondarySigningKey = null;
            validatedKey = null;
            if (parameters is null)
                return null;

            XmlTokenStream stream = assertion.XmlTokenStream;
            // Keep the existing primary-only path free of DOM construction and reserialization.
            if (stream == null || !stream.HasElementInNamespace(Namespace))
            {
                if (parameters.RequireSignature || assertion.SecondarySigningCredentials != null)
                    throw Invalid();

                return null;
            }

            try
            {
                // This profile uses the same canonicalisation as the cached assertion snapshot.
                // Reuse it instead of writing the token stream to another XML buffer.
                string canonical = assertion.CanonicalString;
                if (System.Text.Encoding.UTF8.GetByteCount(canonical) > maximumSize)
                    throw Invalid();

                byte[] canonicalBytes = Encoding.UTF8.GetBytes(canonical);
                XmlDocument document = LoadCanonical(canonicalBytes, maximumSize, out int[] boundaries);

                XmlElement root = document.DocumentElement;
                XmlElement envelope = FindEnvelope(root);
                if (envelope == null)
                {
                    if (parameters.RequireSignature)
                        throw Invalid();

                    return null;
                }

                if (assertion.Signature == null || assertion.Id.Value != consumedId
                    || root.GetAttribute("ID") != consumedId)
                    throw Invalid();

                Attributes(envelope);
                XmlElement[] fields = Shape(envelope, "SecondarySignedDescriptor", "SecondarySignatureValue");
                XmlElement descriptor = fields[0];
                Attributes(descriptor, "Profile", "Target", "TargetNamespace", "TargetLocalName");
                if (descriptor.GetAttribute("Profile") != Profile
                    || descriptor.GetAttribute("Target") != "#" + consumedId
                    || descriptor.GetAttribute("TargetNamespace") != Saml2Constants.Namespace
                    || descriptor.GetAttribute("TargetLocalName") != "Assertion")
                    throw Invalid();

                XmlElement[] metadata = Shape(descriptor, "SecondaryCanonicalizationMethod", "SecondaryDigestMethod",
                    "SecondarySignatureMethod", "SecondaryDigestValue", "SecondaryKeyId");
                string canonicalization = Method(metadata[0]);
                string digestMethod = Method(metadata[1]);
                string algorithm = Method(metadata[2]);
                string expectedDigest = Text(metadata[3]);
                string keyId = Text(metadata[4]);
                byte[] signature = Decode(Text(fields[1]));
                if (canonicalization != SecurityAlgorithms.ExclusiveC14n || digestMethod != SecurityAlgorithms.Sha512Digest)
                    throw Invalid();

                if (algorithm == SecurityAlgorithms.None
                    || (parameters.ValidAlgorithms.Count > 0
                        && !parameters.ValidAlgorithms.Any(a => string.Equals(a, algorithm, StringComparison.Ordinal))))
                {
                    CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                        TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, assertion.Issuer.Value, algorithm, null);
                    throw Invalid();
                }

                XmlElement[] primary = Children(root).Where(e => Is(e, "Signature", SignatureNamespace)).ToArray();
                if (primary.Length != 1)
                    throw Invalid();

                byte[] digest = Decode(expectedDigest);
                if (digest.Length != 64 || !Utility.AreEqual(digest, ComputeDigest(canonicalBytes, boundaries)))
                    throw Invalid();

                if (parameters.SignatureValidator is not null)
                {
                    SecurityKey key;
                    try
                    {
                        key = parameters.SignatureValidator(securityToken, parameters, configuration, callContext);
                    }
#pragma warning disable CA1031 // Convert exceptions from application callbacks to explicit validation failures.
                    catch (Exception exception)
#pragma warning restore CA1031
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed, assertion.Issuer.Value, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(TokenLogMessages.IDX10283), SignatureValidationFailure.ValidatorThrew,
                            ValidationError.GetCurrentStackFrame(), exception);
                    }

                    if (key is null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, assertion.Issuer.Value, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(TokenLogMessages.IDX10284), SignatureValidationFailure.ValidationFailed,
                            ValidationError.GetCurrentStackFrame(), null);
                    }

                    if (!string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, assertion.Issuer.Value, algorithm, null);
                        return new SignatureValidationError(
                            new MessageDetail(TokenLogMessages.IDX10286), SignatureValidationFailure.SigningKeyNotFound,
                            ValidationError.GetCurrentStackFrame(), null);
                    }

                    CryptoProviderFactory factory = cryptoProviderFactory ?? key.CryptoProviderFactory;
                    var supportError = ValidateAlgorithmSupport(factory, algorithm, key, assertion, telemetryClient);
                    if (supportError is not null)
                    {
                        // Metadata recovery can only change a key taken from this configuration snapshot.
                        if (!IsConfigurationKey(key, configuration))
                            supportError.IsConfigurationIndependent = true;

                        return supportError;
                    }

                    var algorithmError = Validators.ValidateSecondaryAlgorithm(algorithm, key, securityToken, parameters);
                    if (algorithmError is not null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, assertion.Issuer.Value, algorithm, key);
                        return algorithmError;
                    }

                    var keyError = Validators.ValidateSecondarySigningKey(key, securityToken, parameters, timeProvider, clockSkew);
                    CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                        keyError is null ? TelemetryConstants.SignatureValidationErrors.None : TelemetryConstants.SignatureValidationErrors.Other,
                        assertion.Issuer.Value, algorithm, key);
                    if (keyError is null)
                    {
                        validatedKey = key;
                        securityToken.SecondarySigningKey = key;
                    }

                    return keyError;
                }

                if (configuration is null || configuration.SigningKeys.Count == 0)
                {
                    CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                        TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, assertion.Issuer.Value, null, null);
                    throw Invalid();
                }

                byte[] descriptorBytes = Canonicalize(descriptor);
                ValidationError policyError = null;
                Exception cryptoException = null;
                bool matchingKeyFound = false;
                foreach (SecurityKey key in configuration.SigningKeys)
                {
                    if (key == null || !string.Equals(key.KeyId, keyId, StringComparison.Ordinal))
                        continue;

                    matchingKeyFound = true;
                    CryptoProviderFactory factory = cryptoProviderFactory ?? key.CryptoProviderFactory;
                    var supportError = ValidateAlgorithmSupport(factory, algorithm, key, assertion, telemetryClient);
                    if (supportError is not null)
                    {
                        if (supportError.InnerException is not null)
                            return supportError;

                        continue;
                    }

                    var algorithmError = Validators.ValidateSecondaryAlgorithm(algorithm, key, securityToken, parameters);
                    if (algorithmError is not null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, assertion.Issuer.Value, algorithm, key);
                        if (algorithmError.InnerException is not null)
                            return algorithmError;

                        policyError = algorithmError;
                        continue;
                    }

                    SignatureProvider provider = null;
                    bool verified = false;
                    bool abortValidation = false;
                    Exception providerException = null;
                    string providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed;
                    try
                    {
                        provider = factory.CreateForVerifying(key, algorithm);
                        if (provider is null)
                        {
                            CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                                TelemetryConstants.SignatureValidationErrors.SignatureProviderCreationFailed, assertion.Issuer.Value, algorithm, key);
                            continue;
                        }

                        providerFailure = TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed;
                        verified = provider.Verify(descriptorBytes, signature);
                    }
#pragma warning disable CA1031 // Contain provider failures while retaining retries for expected candidate crypto failures.
                    catch (Exception exception)
#pragma warning restore CA1031
                    {
                        providerException = exception;
                        abortValidation = exception is not (ArgumentException or CryptographicException
                            or NotSupportedException or InvalidOperationException);
                    }
                    finally
                    {
                        if (provider is not null)
                        {
                            try
                            {
                                factory.ReleaseSignatureProvider(provider);
                            }
#pragma warning disable CA1031 // Preserve the original failure when provider cleanup also fails.
                            catch (Exception exception)
#pragma warning restore CA1031
                            {
                                if (providerException is null)
                                {
                                    providerException = exception;
                                    providerFailure = TelemetryConstants.SignatureValidationErrors.Other;
                                }
                                else
                                {
                                    LogHelper.LogExceptionMessage(exception);
                                }

                                abortValidation = true;
                            }
                        }
                    }

                    if (providerException is not null)
                    {
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            providerFailure, assertion.Issuer.Value, algorithm, key);
                        if (abortValidation)
                            return new SignatureValidationError(
                                new MessageDetail(LogMessages.IDX13960), SignatureValidationFailure.ValidationFailed,
                                ValidationError.GetCurrentStackFrame(), providerException);

                        cryptoException = providerException;
                        continue;
                    }

                    if (!verified)
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            TelemetryConstants.SignatureValidationErrors.SignatureVerificationFailed, assertion.Issuer.Value, algorithm, key);

                    if (verified)
                    {
                        var keyError = Validators.ValidateSecondarySigningKey(key, securityToken, parameters, timeProvider, clockSkew);
                        CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                            keyError is null ? TelemetryConstants.SignatureValidationErrors.None : TelemetryConstants.SignatureValidationErrors.Other,
                            assertion.Issuer.Value, algorithm, key);
                        if (keyError is null)
                        {
                            validatedKey = key;
                            securityToken.SecondarySigningKey = key;
                        }

                        if (keyError is null || keyError.InnerException is not null)
                            return keyError;

                        policyError = keyError;
                    }
                }

                if (!matchingKeyFound)
                    CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                        TelemetryConstants.SignatureValidationErrors.SigningKeyNotFound, assertion.Issuer.Value, algorithm, null);

                if (policyError is not null)
                    return policyError;

                throw new SecurityTokenInvalidSignatureException(LogMessages.IDX13960, cryptoException);
            }
            catch (Exception exception) when (exception is System.Xml.XmlException || exception is ArgumentException
                || exception is FormatException || exception is CryptographicException
                || exception is InvalidOperationException || exception is NotSupportedException)
            {
                throw new SecurityTokenInvalidSignatureException(LogMessages.IDX13960, exception);
            }
        }

        private static bool IsConfigurationKey(SecurityKey key, BaseConfiguration configuration)
        {
            if (configuration is null)
                return false;

            foreach (SecurityKey configurationKey in configuration.SigningKeys)
            {
                if (ReferenceEquals(configurationKey, key))
                    return true;
            }

            return false;
        }

        private static ValidationError ValidateAlgorithmSupport(
            CryptoProviderFactory factory, string algorithm, SecurityKey key, Saml2Assertion assertion, ITelemetryClient telemetryClient)
        {
            bool supported;
            try
            {
                supported = factory.IsSupportedAlgorithm(algorithm, key);
            }
#pragma warning disable CA1031 // Convert exceptions from external crypto providers to explicit validation failures.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                    TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, assertion.Issuer.Value, algorithm, key);
                return new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX13960), SignatureValidationFailure.ValidationFailed,
                    ValidationError.GetCurrentStackFrame(), exception);
            }

            if (supported)
                return null;

            CryptoTelemetry.RecordSecondarySignatureValidation(telemetryClient,
                TelemetryConstants.SignatureValidationErrors.AlgorithmNotSupported, assertion.Issuer.Value, algorithm, key);
            return new SignatureValidationError(
                new MessageDetail(TokenLogMessages.IDX10285, LogHelper.MarkAsNonPII(algorithm)),
                SignatureValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(), null);
        }

        // Capture the ranges while the existing bounded reader populates the DOM.
        // Only the profile's canonical snapshot may be passed to this reader.
        internal static XmlDocument LoadCanonical(byte[] canonicalBytes, int maximumSize, out int[] boundaries)
        {
            if (canonicalBytes.Length > maximumSize)
                throw Invalid();

            // The array overload keeps line offsets stable; the stream overload
            // can relocate its input buffer while reading.
            using (var bounded = XmlDictionaryReader.CreateTextReader(canonicalBytes, BoundedXmlDictionaryReaderQuotas.Quotas))
            using (var reader = new CanonicalReader(bounded, canonicalBytes))
            {
                var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
                document.Load(reader);
                boundaries = reader.Boundaries;
                return document;
            }
        }

        // Invoked only after DOM shape/binding/trust validation. Exclusive C14N
        // scopes namespaces to subtrees, so removing these complete subtrees
        // leaves every retained byte (including whitespace and nested proofs) intact.
        internal static byte[] ComputeDigest(byte[] canonicalBytes, int[] boundaries)
        {
            if (boundaries == null || boundaries.Length != 4
                || boundaries[0] < 0 || boundaries[1] < boundaries[0]
                || boundaries[2] < boundaries[1] || boundaries[3] < boundaries[2]
                || boundaries[3] > canonicalBytes.Length)
                throw Invalid();

            using (var hash = SHA512.Create())
            {
                int offset = 0;
                for (int i = 0; i < boundaries.Length; i += 2)
                {
                    hash.TransformBlock(canonicalBytes, offset, boundaries[i] - offset, null, 0);
                    offset = boundaries[i + 1];
                }

                hash.TransformBlock(canonicalBytes, offset, canonicalBytes.Length - offset, null, 0);
                hash.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                return hash.Hash;
            }
        }

        private sealed class CanonicalReader : DelegatingXmlDictionaryReader
        {
            private readonly byte[] _bytes;
            private readonly int[] _boundaries = new int[4];
            private int _count;
            private int _excludedDepth = -1;
            private bool _ownAdvice;
            private int _line = 1;
            private int _lineStart;
            private int _position;

            internal CanonicalReader(XmlDictionaryReader reader, byte[] bytes)
            {
                InnerReader = reader;
                _bytes = bytes;
            }

            internal int[] Boundaries => _count == 4 && _excludedDepth < 0 ? _boundaries : null;

            public override bool Read()
            {
                int start = _position;
                if (!base.Read())
                    return false;

                // DOM validation still examines the whole document, including
                // duplicate proofs/signatures; no more offsets are needed here.
                if (_count >= 4)
                    return true;

                // Unlike XmlReader.Create, the native UTF-8 dictionary reader
                // reports byte positions just AFTER the node, not QName positions.
                // Save each Read endpoint before DOM attribute traversal can alter
                // the reader's current node. Canonical XML has LF line endings.
                int lineNumber = LineNumber;
                int linePosition = LinePosition;
                if (lineNumber < _line || linePosition < 1)
                    throw Invalid();

                while (_line < lineNumber)
                {
                    int newline = Array.IndexOf(_bytes, (byte)'\n', _lineStart);
                    if (newline < 0)
                        throw Invalid();

                    _lineStart = newline + 1;
                    _line++;
                }

                if (linePosition - 1 > _bytes.Length - _lineStart)
                    throw Invalid();

                _position = _lineStart + linePosition - 1;
                if (_position < start)
                    throw Invalid();

                if (NodeType == XmlNodeType.Element && _excludedDepth < 0)
                {
                    if (Depth == 1)
                        _ownAdvice = LocalName == "Advice" && NamespaceURI == Saml2Constants.Namespace;

                    bool primary = Depth == 1 && LocalName == "Signature" && NamespaceURI == SignatureNamespace;
                    bool secondary = Depth == 2 && _ownAdvice && LocalName == "SecondarySignature" && NamespaceURI == Namespace;
                    if (!primary && !secondary)
                        return true;

                    if (IsEmptyElement)
                    {
                        _count = 5;
                        return true;
                    }

                    if (start >= _bytes.Length || _position <= start
                        || _bytes[start] != (byte)'<' || _bytes[_position - 1] != (byte)'>')
                        throw Invalid();

                    _boundaries[_count++] = start;
                    _excludedDepth = Depth;
                }
                else if (NodeType == XmlNodeType.EndElement && Depth == _excludedDepth)
                {
                    if (start > _bytes.Length - 2 || _position <= start + 1
                        || _bytes[start] != (byte)'<' || _bytes[start + 1] != (byte)'/' || _bytes[_position - 1] != (byte)'>')
                        throw Invalid();

                    _boundaries[_count++] = _position;
                    _excludedDepth = -1;
                }

                return true;
            }
        }

        private static XmlDocument Load(Stream stream, int maximumSize)
        {
            if (stream.Length > maximumSize)
                throw Invalid();

            // The text dictionary reader prohibits DTDs and enforces depth and string quotas
            // while loading, rather than checking an already allocated DOM.
            using (var bounded = XmlDictionaryReader.CreateTextReader(stream, BoundedXmlDictionaryReaderQuotas.Quotas))
            {
                var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
                document.Load(bounded);
                return document;
            }
        }

        private static XmlElement FindEnvelope(XmlElement root)
        {
            XmlElement found = null;
            foreach (XmlElement advice in Children(root).Where(e => Is(e, "Advice", Saml2Constants.Namespace)))
            {
                foreach (XmlElement child in Children(advice))
                {
                    if (child.NamespaceURI == Namespace)
                    {
                        if (!Is(child, "SecondarySignature", Namespace) || found != null)
                            throw Invalid();

                        found = child;
                    }
                    else
                        RejectReservedDescendants(child);
                }
            }

            return found;
        }

        private static void RejectReservedDescendants(XmlElement element)
        {
            // Nested assertions are independent carriers and remain part of the outer digest.
            if (Is(element, "Assertion", Saml2Constants.Namespace))
                return;

            if (element.NamespaceURI == Namespace)
                throw Invalid();

            foreach (XmlElement child in Children(element))
                RejectReservedDescendants(child);
        }

        private static byte[] Canonicalize(XmlElement element)
        {
            using (var output = new MemoryStream())
            using (var writer = XmlDictionaryWriter.CreateTextWriter(Stream.Null))
            using (var reader = new XmlNodeReader(element))
            {
                reader.MoveToContent();
                writer.StartCanonicalization(output, false, null);
                writer.WriteNode(reader, false);
                writer.EndCanonicalization();
                writer.Flush();
                return output.ToArray();
            }
        }

        private static XmlElement Add(XmlElement parent, string name)
        {
            XmlElement child = parent.OwnerDocument.CreateElement("alt", name, Namespace);
            parent.AppendChild(child);
            return child;
        }

        private static IEnumerable<XmlElement> Children(XmlElement parent) => parent.ChildNodes.OfType<XmlElement>();

        private static bool Is(XmlElement element, string name, string ns) => element.LocalName == name && element.NamespaceURI == ns;

        private static void Attributes(XmlElement element, params string[] names)
        {
            foreach (XmlAttribute attribute in element.Attributes)
                if (attribute.NamespaceURI != "http://www.w3.org/2000/xmlns/"
                    && (attribute.NamespaceURI.Length != 0 || !names.Contains(attribute.LocalName, StringComparer.Ordinal)))
                    throw Invalid();

            foreach (string name in names)
                if (string.IsNullOrEmpty(element.GetAttribute(name)))
                    throw Invalid();
        }

        private static XmlElement[] Shape(XmlElement parent, params string[] names)
        {
            foreach (XmlNode node in parent.ChildNodes)
                if (!(node is XmlElement) && !((node.NodeType == XmlNodeType.Whitespace || node.NodeType == XmlNodeType.SignificantWhitespace
                    || node.NodeType == XmlNodeType.Text) && string.IsNullOrWhiteSpace(node.Value)))
                    throw Invalid();

            XmlElement[] children = Children(parent).ToArray();
            if (children.Length != names.Length)
                throw Invalid();

            for (int i = 0; i < names.Length; i++)
                if (!Is(children[i], names[i], Namespace))
                    throw Invalid();

            return children;
        }

        private static string Text(XmlElement element)
        {
            Attributes(element);
            foreach (XmlNode child in element.ChildNodes)
                if (child.NodeType != XmlNodeType.Text)
                    throw Invalid();

            if (string.IsNullOrEmpty(element.InnerText))
                throw Invalid();

            return element.InnerText;
        }

        private static string Method(XmlElement element)
        {
            Attributes(element, "Algorithm");
            Shape(element);
            return element.GetAttribute("Algorithm");
        }

        private static byte[] Decode(string value)
        {
            byte[] bytes = Convert.FromBase64String(value);
            if (Convert.ToBase64String(bytes) != value)
                throw Invalid();

            return bytes;
        }

        private static SecurityTokenInvalidSignatureException Invalid() => new SecurityTokenInvalidSignatureException(LogMessages.IDX13960);
    }
}

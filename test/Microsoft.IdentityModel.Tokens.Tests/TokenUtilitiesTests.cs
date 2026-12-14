// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using Microsoft.IdentityModel.Tokens.Experimental;
using Xunit;

namespace Microsoft.IdentityModel.Tokens.Tests
{
    public class TokenUtilitiesTests
    {
        [Theory]
        [InlineData(true, false, true)]
        [InlineData(true, true, false)]
        [InlineData(false, false, false)]
        [InlineData(false, true, false)]
        public void ConfigurationRecovery_CombinesFailureCategoryAndErrorVeto(
            bool signatureFailure, bool configurationIndependent, bool expected)
        {
            // Arrange
            ValidationError error = signatureFailure
                ? new SignatureValidationError(new MessageDetail("signature failure"),
                    SignatureValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame())
                : new AlgorithmValidationError(new MessageDetail("algorithm failure"),
                    AlgorithmValidationFailure.ValidationFailed, ValidationError.GetCurrentStackFrame(),
                    SecurityAlgorithms.RsaSha256, null);
            error.IsConfigurationIndependent = configurationIndependent;

            // Act / Assert
            Assert.Equal(expected, TokenUtilities.IsRecoverableValidationError(error, false));
            Assert.Equal(expected, TokenUtilities.IsRecoverableException(error.GetException(), false));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void IsRecoverableValidationError_DecryptionRequiresConfigurationKeys(bool configContainsDecryptionKeys)
        {
            // Arrange
            var error = new ValidationError(new MessageDetail("decryption failure"),
                ValidationFailureType.TokenDecryptionFailed, ValidationError.GetCurrentStackFrame());

            // Act
            bool result = TokenUtilities.IsRecoverableValidationError(error, configContainsDecryptionKeys);

            // Assert
            Assert.Equal(configContainsDecryptionKeys, result);
        }

        [Theory]
        [InlineData(typeof(SecurityTokenInvalidSignatureException), false, true)]
        [InlineData(typeof(SecurityTokenInvalidIssuerException), false, true)]
        [InlineData(typeof(SecurityTokenSignatureKeyNotFoundException), false, true)]
        [InlineData(typeof(SecurityTokenDecryptionFailedException), false, false)]
        [InlineData(typeof(SecurityTokenDecryptionFailedException), true, true)]
        [InlineData(typeof(ArgumentNullException), false, false)]
        [InlineData(typeof(ArgumentException), false, false)]
        [InlineData(typeof(SecurityTokenValidationException), false, false)]
        public void IsRecoverableException_ReturnsExpectedResult(Type exceptionType, bool configContainsDecryptionKeys, bool expected)
        {
            Exception exception = (Exception)Activator.CreateInstance(exceptionType);

            bool result = TokenUtilities.IsRecoverableException(exception, configContainsDecryptionKeys);

            Assert.Equal(expected, result);
        }

        [Fact]
        public void IsRecoverableException_WithoutDecryptionKeysParameter_ReturnsFalse()
        {
            var exception = new SecurityTokenDecryptionFailedException();

            bool result = TokenUtilities.IsRecoverableException(exception);

            Assert.False(result);
        }

        [Fact]
        public void IsRecoverableException_WithNullException_ReturnsFalse()
        {
            bool result = TokenUtilities.IsRecoverableException(null);

            Assert.False(result);
        }

        [Theory]
        [InlineData(typeof(SecurityTokenInvalidSignatureException), false, true)]
        [InlineData(typeof(SecurityTokenInvalidIssuerException), false, true)]
        [InlineData(typeof(SecurityTokenSignatureKeyNotFoundException), false, true)]
        [InlineData(typeof(SecurityTokenDecryptionFailedException), false, false)]
        [InlineData(typeof(SecurityTokenDecryptionFailedException), true, true)]
        [InlineData(typeof(ArgumentNullException), false, false)]
        [InlineData(typeof(ArgumentException), false, false)]
        [InlineData(typeof(SecurityTokenValidationException), false, false)]
        [InlineData(null, false, false)]
        public void IsRecoverableExceptionType_ReturnsExpectedResult(Type exceptionType, bool configContainsDecryptionKeys, bool expected)
        {
            bool result = TokenUtilities.IsRecoverableExceptionType(exceptionType, configContainsDecryptionKeys);

            Assert.Equal(expected, result);
        }

        [Fact]
        public void IsRecoverableExceptionType_WithoutDecryptionKeysParameter_ReturnsFalse()
        {
            var exceptionType = typeof(SecurityTokenDecryptionFailedException);

            bool result = TokenUtilities.IsRecoverableExceptionType(exceptionType);

            Assert.False(result);
        }
    }
}

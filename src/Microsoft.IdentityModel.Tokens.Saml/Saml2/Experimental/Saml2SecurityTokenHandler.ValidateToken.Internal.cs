// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Tokens.Saml;
using Microsoft.IdentityModel.Tokens.Saml2.Experimental;

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Saml2
{
    /// <summary>
    /// A <see cref="SecurityTokenHandler"/> designed for creating and validating Saml2 Tokens. See: http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
    /// </summary>
    public partial class Saml2SecurityTokenHandler : SecurityTokenHandler, IResultBasedValidation
    {
        /// <inheritdoc/>
        internal override async Task<ValidationResult<ValidatedToken, ValidationError>> ValidateTokenAsync(
            string token,
            ValidationParameters validationParameters,
            CallContext callContext,
            CancellationToken cancellationToken)
        {
            if (token is null)
                return ValidationError.NullParameter(nameof(token), ValidationError.GetCurrentStackFrame());

            if (validationParameters is null)
                return ValidationError.NullParameter(nameof(validationParameters), ValidationError.GetCurrentStackFrame());

            var tokenReadingResult = ReadSaml2Token(token, callContext);
            if (!tokenReadingResult.Succeeded)
                return tokenReadingResult.Error!.AddCurrentStackFrame();

            return await ValidateTokenAsync(tokenReadingResult.Result!, validationParameters, callContext, cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        internal async override Task<ValidationResult<ValidatedToken, ValidationError>> ValidateTokenAsync(
            SecurityToken securityToken,
            ValidationParameters validationParameters,
            CallContext callContext,
            CancellationToken cancellationToken)
        {
            if (securityToken is null)
            {
                return ValidationError.NullParameter(
                    nameof(securityToken),
                    ValidationError.GetCurrentStackFrame());
            }

            if (validationParameters is null)
            {
                return ValidationError.NullParameter(
                    nameof(validationParameters),
                    ValidationError.GetCurrentStackFrame());
            }

            if (securityToken is not Saml2SecurityToken samlToken)
            {
                return new ValidationError(
                    new MessageDetail(
                        Saml.LogMessages.IDX11400,
                        this,
                        typeof(Saml2SecurityToken),
                        securityToken.GetType()),
                        ValidationFailureType.SecurityTokenNotExpectedType,
                        ValidationError.GetCurrentStackFrame());
            }

            samlToken.SecondarySigningKey = null;
            if (samlToken.Assertion is null)
            {
                return new ValidationError(
                    new MessageDetail(Saml.LogMessages.IDX11315),
                    ValidationFailureType.SecurityTokenNotExpectedType,
                    ValidationError.GetCurrentStackFrame());
            }

            ValidationResult<ValidatedLifetime, ValidationError> lifetimeResult =
                Validators.ValidateLifetimeInternal(
                    samlToken.Assertion.Conditions?.NotBefore,
                    samlToken.Assertion.Conditions?.NotOnOrAfter,
                    samlToken,
                    validationParameters,
                    callContext);

            if (!lifetimeResult.Succeeded)
                return lifetimeResult.Error!.AddCurrentStackFrame();

            ValidationResult<string, ValidationError>? audienceResult = null;
            if (samlToken.Assertion?.Conditions is not null)
            {
                foreach (var audienceRestriction in samlToken.Assertion!.Conditions.AudienceRestrictions)
                {
                    List<string> audiences = audienceRestriction.Audiences as List<string>
                        ?? [.. audienceRestriction.Audiences];

                    audienceResult = Validators.ValidateAudienceInternal(
                        audiences,
                        samlToken,
                        validationParameters,
                        callContext);

                    if (!audienceResult.Value.Succeeded)
                        return audienceResult.Value.Error!.AddCurrentStackFrame();
                }
            }

            audienceResult ??= Validators.ValidateAudienceInternal(
                    [],
                    samlToken,
                    validationParameters,
                    callContext);

            if (!audienceResult.Value.Succeeded)
                return audienceResult.Value.Error!.AddCurrentStackFrame();

            ValidationResult<ValidatedIssuer, ValidationError> issuerResult =
                await Validators.ValidateIssuerInternalAsync(
                    samlToken.Issuer,
                    samlToken,
                    validationParameters,
                    callContext,
                    cancellationToken).ConfigureAwait(false);

            if (!issuerResult.Succeeded)
                return issuerResult.Error!.AddCurrentStackFrame();

            ValidationResult<string, ValidationError> algorithmResult =
                Validators.ValidateAlgorithmInternal(
                    samlToken!.Assertion!.Signature?.SignedInfo?.SignatureMethod,
                    samlToken,
                    validationParameters,
                    callContext);

            if (!algorithmResult.Succeeded)
                return algorithmResult.Error!.AddCurrentStackFrame();

            BaseConfiguration? configuration = null;
            if (validationParameters.ConfigurationManager is not null)
            {
                try
                {
                    configuration = await validationParameters.ConfigurationManager.GetBaseConfigurationAsync(cancellationToken).ConfigureAwait(false);
                }
#pragma warning disable CA1031 // Do not catch general exception types
                catch
#pragma warning restore CA1031 // Do not catch general exception types
                {
                    // The exception is tracked and dismissed as the ValidationParameters may have the issuer
                    // and signing key set directly on them, allowing the library to continue with token validation.
                }
            }

            var signatureCanonicalStringResult = ReadCanonicalString(samlToken.Assertion!);
            if (!signatureCanonicalStringResult.Succeeded)
                return signatureCanonicalStringResult.Error!.AddCurrentStackFrame();

            var signatureResult = SamlTokenUtilities.ValidateSignature(
                samlToken,
                samlToken.Assertion.Signature,
                signatureCanonicalStringResult.Result!,
                validationParameters,
                configuration,
                callContext,
                TelemetryClient);

            if (!signatureResult.Succeeded)
                return signatureResult.Error!.AddCurrentStackFrame();

            SecurityKey? secondarySigningKey;
            try
            {
                var secondaryResult = Saml2SecondarySignature.Validate(samlToken.Assertion, validationParameters.SecondarySignatureValidationParameters,
                    validationParameters.CryptoProviderFactory, MaximumTokenSizeInBytes, samlToken.Assertion.Id.Value,
                    samlToken, validationParameters.TimeProvider, validationParameters.ClockSkew, TelemetryClient, configuration, callContext);
                if (secondaryResult.Error is not null)
                    return secondaryResult.Error.AddCurrentStackFrame();

                secondarySigningKey = secondaryResult.Key;
            }
            catch (Exception exception) when (exception is SecurityTokenException)
            {
                return new SignatureValidationError(
                    new MessageDetail(LogMessages.IDX13960),
                    SignatureValidationFailure.ValidationFailed,
                    ValidationError.GetCurrentStackFrame(),
                    exception);
            }

            ValidationResult<ValidatedSignatureKey, ValidationError> signingKeyResult =
                Validators.ValidateSignatureKeyInternal(
                    samlToken.SigningKey,
                    samlToken,
                    validationParameters,
                    callContext);

            if (!signingKeyResult.Succeeded)
                return signingKeyResult.Error!.AddCurrentStackFrame();

            var conditionsResult = ValidateConditions(samlToken, validationParameters, callContext);

            if (!conditionsResult.Succeeded)
                return conditionsResult.Error!.AddCurrentStackFrame();

            if (!conditionsResult.Result)
            {
                var canonicalStringResult = ReadCanonicalString(samlToken.Assertion);
                if (!canonicalStringResult.Succeeded)
                    return canonicalStringResult.Error!.AddCurrentStackFrame();

                ValidationResult<DateTime?, ValidationError> tokenReplayResult = Validators.ValidateTokenReplayInternal(
                    samlToken.Assertion.Conditions?.NotOnOrAfter,
                    samlToken.Assertion.CanonicalString!,
                    validationParameters,
                    callContext);

                if (!tokenReplayResult.Succeeded)
                    return tokenReplayResult.Error!.AddCurrentStackFrame();
            }

            return new ValidatedToken(samlToken, this, validationParameters)
            {
                ValidatedAudience = audienceResult.Value.Result,
                ValidatedAlgorithm = algorithmResult.Result,
                ValidatedLifetime = lifetimeResult.Result,
                ValidatedIssuer = issuerResult.Result,
                ValidatedSignatureKey = signatureResult.Result,
                ValidatedSecondarySignatureKey = secondarySigningKey
            };

            static ValidationResult<string, ValidationError> ReadCanonicalString(Saml2Assertion assertion)
            {
                try
                {
                    return assertion.CanonicalString;
                }
                catch (Saml2SecurityTokenReadException ex)
                {
                    return new ValidationError(
                        new MessageDetail(LogMessages.IDX13004),
                        ValidationFailureType.TokenReadingFailed,
                        ValidationError.GetCurrentStackFrame(),
                        ex);
                }
            }
        }

        /// <summary>
        /// Validates the <see cref="Saml2Conditions"/> of a <see cref="Saml2SecurityToken"/>.
        /// </summary>
        /// <param name="samlToken">A <see cref="Saml2SecurityToken"/> that contains the <see cref="Saml2Conditions"/>.</param>
        /// <param name="validationParameters">The <see cref="ValidationParameters"/> to be used for validating the token.</param>
        /// <param name="callContext">The <see cref="CallContext"/> that contains call information.</param>
        /// <returns>
        /// A successful result containing <see langword="true"/> if replay validation is complete, or
        /// <see langword="false"/> if the caller must perform replay validation; otherwise, a <see cref="ValidationError"/>.
        /// </returns>
        protected virtual ValidationResult<bool, ValidationError> ValidateConditions(
            Saml2SecurityToken samlToken,
            ValidationParameters validationParameters,
            CallContext callContext)
        {
            if (samlToken is null)
                return ValidationError.NullParameter(nameof(samlToken), ValidationError.GetCurrentStackFrame());

            if (validationParameters is null)
                return ValidationError.NullParameter(nameof(validationParameters), ValidationError.GetCurrentStackFrame());

            if (samlToken.Assertion is null)
            {
                return new ValidationError(
                    new MessageDetail(Saml.LogMessages.IDX11315),
                    ValidationFailureType.SecurityTokenNotExpectedType,
                    ValidationError.GetCurrentStackFrame());
            }

            Saml2Conditions? conditions = samlToken.Assertion.Conditions;
            if (conditions is null)
                return false;

            bool replayValidationComplete = false;
            if (conditions.OneTimeUse)
            {
                var oneTimeUseResult = ValidateOneTimeUseCondition(samlToken, validationParameters, callContext);
                if (!oneTimeUseResult.Succeeded)
                    return oneTimeUseResult.Error!.AddCurrentStackFrame();

                replayValidationComplete = oneTimeUseResult.Result;
            }

            if (conditions.ProxyRestriction is not null)
            {
                ValidationError? proxyRestrictionError = ValidateProxyRestriction(samlToken, validationParameters, callContext);
                if (proxyRestrictionError is not null)
                    return proxyRestrictionError.AddCurrentStackFrame();
            }

            return replayValidationComplete;
        }

        /// <summary>
        /// Validates the <see cref="Saml2Conditions.ProxyRestriction"/> condition of a <see cref="Saml2SecurityToken"/>.
        /// </summary>
        /// <param name="samlToken">The <see cref="Saml2SecurityToken"/> that is being validated.</param>
        /// <param name="validationParameters">The <see cref="ValidationParameters"/> to be used for validating the token.</param>
        /// <param name="callContext">The <see cref="CallContext"/> that contains call information.</param>
        /// <returns>A <see cref="ValidationError"/> if validation fails; otherwise, <see langword="null"/>.</returns>
        protected virtual ValidationError? ValidateProxyRestriction(
            Saml2SecurityToken samlToken,
            ValidationParameters validationParameters,
            CallContext callContext)
        {
            return new ValidationError(
                new MessageDetail(LogMessages.IDX13511),
                Saml2ValidationFailure.ProxyRestrictionConditionNotSupported,
                ValidationError.GetCurrentStackFrame());
        }

        /// <summary>
        /// Validates the <see cref="Saml2Conditions.OneTimeUse"/> condition of a <see cref="Saml2SecurityToken"/>.
        /// </summary>
        /// <param name="samlToken">The <see cref="Saml2SecurityToken"/> that is being validated.</param>
        /// <param name="validationParameters">The <see cref="ValidationParameters"/> to be used for validating the token.</param>
        /// <param name="callContext">The <see cref="CallContext"/> that contains call information.</param>
        /// <returns>
        /// A successful result containing <see langword="true"/> if replay validation is complete, or
        /// <see langword="false"/> if the caller must perform replay validation; otherwise, a <see cref="ValidationError"/>.
        /// </returns>
        /// <remarks>
        /// The default implementation rejects OneTimeUse with IDX13510, regardless of the configured
        /// replay cache or replay validator. Override this method to supply a OneTimeUse policy.
        /// An override returning <see langword="true"/> owns replay enforcement; returning
        /// <see langword="false"/> leaves the normal replay validator to run after condition validation.
        /// </remarks>
        protected virtual ValidationResult<bool, ValidationError> ValidateOneTimeUseCondition(
            Saml2SecurityToken samlToken,
            ValidationParameters validationParameters,
            CallContext callContext)
        {
            return new ValidationError(
                new MessageDetail(LogMessages.IDX13510),
                Saml2ValidationFailure.OneTimeUseConditionNotSupported,
                ValidationError.GetCurrentStackFrame());
        }

        #region Explicit Interface Implementations
        async Task<ValidationResult<ValidatedToken, ValidationError>> IResultBasedValidation.ValidateTokenAsync(
            string token,
            ValidationParameters validationParameters,
            CallContext callContext)
        {
            return await ValidateTokenAsync(
                token,
                validationParameters,
                callContext,
                default).ConfigureAwait(false);
        }

        async Task<ValidationResult<ValidatedToken, ValidationError>> IResultBasedValidation.ValidateTokenAsync(
            string token,
            ValidationParameters validationParameters,
            CallContext callContext,
            CancellationToken cancellationToken)
        {
            return await ValidateTokenAsync(
                token,
                validationParameters,
                callContext,
                cancellationToken).ConfigureAwait(false);
        }

        async Task<ValidationResult<ValidatedToken, ValidationError>> IResultBasedValidation.ValidateTokenAsync(
            SecurityToken token,
            ValidationParameters validationParameters,
            CallContext callContext)
        {
            return await ValidateTokenAsync(
                token,
                validationParameters,
                callContext,
                default).ConfigureAwait(false);
        }

        async Task<ValidationResult<ValidatedToken, ValidationError>> IResultBasedValidation.ValidateTokenAsync(
            SecurityToken token,
            ValidationParameters validationParameters,
            CallContext callContext,
            CancellationToken cancellationToken)
        {
            return await ValidateTokenAsync(
                token,
                validationParameters,
                callContext,
                cancellationToken).ConfigureAwait(false);
        }
        #endregion
    }
}
#nullable restore

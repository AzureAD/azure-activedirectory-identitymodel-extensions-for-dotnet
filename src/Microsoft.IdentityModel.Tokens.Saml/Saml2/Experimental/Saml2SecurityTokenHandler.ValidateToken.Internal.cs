// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens.Experimental;
using Microsoft.IdentityModel.Tokens.Saml;
using TokenLogMessages = Microsoft.IdentityModel.Tokens.LogMessages;

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Saml2
{
    /// <summary>
    /// A <see cref="SecurityTokenHandler"/> designed for creating and validating Saml2 Tokens. See: http://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
    /// </summary>
    public partial class Saml2SecurityTokenHandler : SecurityTokenHandler, IResultBasedValidation
    {
        private static readonly ConditionalWeakTable<ITokenReplayCache, object> s_replayCacheLocks = new();

        [ThreadStatic]
        private static bool t_oneTimeUseHandledReplayCache;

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

            List<string> audiences = [];
            if (samlToken.Assertion?.Conditions is not null)
            {

                foreach (var audienceRestriction in samlToken.Assertion!.Conditions.AudienceRestrictions)
                {
                    // AudienceRestriction.Audiences is a List<string> but returned as ICollection<string>
                    // no conversion occurs, ToList() is never called but we have to account for the possibility.
                    if (audienceRestriction.Audiences is not List<string> audiencesAsList)
                    {
                        if (audiences == null)
                            audiences = [.. audienceRestriction.Audiences];
                        else
                            foreach (string audience in audienceRestriction.Audiences)
                                audiences.Add(audience);
                    }
                    else
                    {
                        if (audiences == null)
                        {
                            audiences = audiencesAsList;
                        }
                        else
                            foreach (string audience in audienceRestriction.Audiences)
                                audiences.Add(audience);
                    }
                }
            }

            ValidationResult<string, ValidationError> audienceResult =
                Validators.ValidateAudienceInternal(
                    audiences,
                    samlToken,
                    validationParameters,
                    callContext);

            if (!audienceResult.Succeeded)
                return audienceResult.Error!.AddCurrentStackFrame();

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

            var signatureResult = SamlTokenUtilities.ValidateSignature(
                samlToken,
                samlToken.Assertion.Signature,
                samlToken.Assertion.CanonicalString,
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

            bool oneTimeUseHandledReplayCache;
            ValidationError? conditionsError;
            t_oneTimeUseHandledReplayCache = false;
            try
            {
                conditionsError = ValidateConditions(samlToken, validationParameters, callContext);
                oneTimeUseHandledReplayCache = t_oneTimeUseHandledReplayCache;
            }
            finally
            {
                t_oneTimeUseHandledReplayCache = false;
            }

            if (conditionsError is not null)
                return conditionsError.AddCurrentStackFrame();

            if (!oneTimeUseHandledReplayCache)
            {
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
                ValidatedAudience = audienceResult.Result,
                ValidatedAlgorithm = algorithmResult.Result,
                ValidatedLifetime = lifetimeResult.Result,
                ValidatedIssuer = issuerResult.Result,
                ValidatedSignatureKey = signatureResult.Result,
                ValidatedSecondarySignatureKey = secondarySigningKey
            };
        }

        /// <summary>
        /// Validates the <see cref="Saml2Conditions"/> of a <see cref="Saml2SecurityToken"/>.
        /// </summary>
        /// <param name="samlToken">A <see cref="Saml2SecurityToken"/> that contains the <see cref="Saml2Conditions"/>.</param>
        /// <param name="validationParameters">The <see cref="ValidationParameters"/> to be used for validating the token.</param>
        /// <param name="callContext">The <see cref="CallContext"/> that contains call information.</param>
        /// <returns>A <see cref="ValidationError"/> if condition validation fails; otherwise, <see langword="null"/>.</returns>
        protected virtual ValidationError? ValidateConditions(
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
                return null;

            // Evaluate ProxyRestriction before OneTimeUse so an assertion carrying an unsupported
            // ProxyRestriction fails without consuming a OneTimeUse replay-cache entry.
            if (conditions.ProxyRestriction is not null)
            {
                ValidationError? proxyRestrictionError = ValidateProxyRestriction(samlToken, validationParameters, callContext);
                if (proxyRestrictionError is not null)
                    return proxyRestrictionError.AddCurrentStackFrame();
            }

            if (conditions.OneTimeUse)
            {
                ValidationError? oneTimeUseError = ValidateOneTimeUseCondition(samlToken, validationParameters, callContext);
                if (oneTimeUseError is not null)
                    return oneTimeUseError.AddCurrentStackFrame();
            }

            return null;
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
        /// <returns>A <see cref="ValidationError"/> if validation fails; otherwise, <see langword="null"/>.</returns>
        protected virtual ValidationError? ValidateOneTimeUseCondition(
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

            if (validationParameters.TokenReplayCache is not null)
            {
                DateTime? expires = samlToken.Assertion.Conditions?.NotOnOrAfter;
                string? assertionId = samlToken.Assertion.Id?.Value;
                if (string.IsNullOrWhiteSpace(assertionId))
                {
                    return new ValidationError(
                        new MessageDetail(LogMessages.IDX13510),
                        Saml2ValidationFailure.OneTimeUseConditionNotSupported,
                        ValidationError.GetCurrentStackFrame());
                }

                if (expires is null)
                {
                    return new TokenReplayValidationError(
                        new MessageDetail(
                            TokenLogMessages.IDX10227,
                            assertionId),
                        TokenReplayValidationFailure.NoExpiration,
                        ValidationError.GetCurrentStackFrame(),
                        expires);
                }

                string replayCacheKey = CreateOneTimeUseReplayCacheKey(samlToken.Issuer, assertionId!);
                ITokenReplayCache replayCache = validationParameters.TokenReplayCache;
                object cacheLock = s_replayCacheLocks.GetValue(replayCache, static _ => new object());

                try
                {
                    lock (cacheLock)
                    {
                        if (replayCache.TryFind(replayCacheKey))
                        {
                            return new TokenReplayValidationError(
                                new MessageDetail(
                                    TokenLogMessages.IDX10228,
                                    replayCacheKey),
                                TokenReplayValidationFailure.TokenFoundInCache,
                                ValidationError.GetCurrentStackFrame(),
                                expires);
                        }

                        if (!replayCache.TryAdd(replayCacheKey, expires.Value))
                        {
                            return new TokenReplayValidationError(
                                new MessageDetail(
                                    TokenLogMessages.IDX10229,
                                    replayCacheKey),
                                TokenReplayValidationFailure.AddToCacheFailed,
                                ValidationError.GetCurrentStackFrame(),
                                expires);
                        }
                    }
                }
#pragma warning disable CA1031 // Do not catch general exception types
                catch (Exception ex)
#pragma warning restore CA1031 // Do not catch general exception types
                {
                    return new TokenReplayValidationError(
                        new MessageDetail(TokenLogMessages.IDX10276),
                        TokenReplayValidationFailure.ValidatorThrew,
                        ValidationError.GetCurrentStackFrame(),
                        expires,
                        ex);
                }

                if (validationParameters.TokenReplayValidator is DefaultTokenReplayValidator or NoOpTokenReplayValidator)
                    t_oneTimeUseHandledReplayCache = true;

                return null;
            }

            if (validationParameters.TokenReplayValidator is not DefaultTokenReplayValidator and not NoOpTokenReplayValidator)
                return null;

            return new ValidationError(
                new MessageDetail(LogMessages.IDX13510),
                Saml2ValidationFailure.OneTimeUseConditionNotSupported,
                ValidationError.GetCurrentStackFrame());
        }

        private static string CreateOneTimeUseReplayCacheKey(string? issuer, string assertionId)
        {
            return string.Concat("Saml2OneTimeUse:", issuer ?? string.Empty, ":", assertionId);
        }

        private sealed class Saml2ValidationFailure : ValidationFailureType
        {
            private Saml2ValidationFailure(string name) : base(name)
            {
            }

            internal static readonly Saml2ValidationFailure OneTimeUseConditionNotSupported = new(nameof(OneTimeUseConditionNotSupported));
            internal static readonly Saml2ValidationFailure ProxyRestrictionConditionNotSupported = new(nameof(ProxyRestrictionConditionNotSupported));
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

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Microsoft.IdentityModel.Tokens.Experimental;

#nullable enable
internal sealed class NoOpAlgorithmValidator : IAlgorithmValidator
{
    public ValidationResult<string, ValidationError> ValidateAlgorithm(
        string? algorithm,
        SecurityToken securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return algorithm ?? string.Empty;
    }
}

internal sealed class NoOpAudienceValidator : IAudienceValidator
{
    public ValidationResult<string, ValidationError> ValidateAudience(
        IList<string> tokenAudiences,
        SecurityToken? securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return "skipped";
    }
}

internal sealed class NoOpIssuerValidator : IIssuerValidator
{
    public Task<ValidationResult<ValidatedIssuer, ValidationError>> ValidateIssuerAsync(
        string issuer,
        SecurityToken securityToken,
        ValidationParameters validationParameters,
        BaseConfiguration? configuration,
        CallContext callContext,
        CancellationToken cancellationToken)
    {
        return Task.FromResult(new ValidationResult<ValidatedIssuer, ValidationError>(
            new ValidatedIssuer(issuer, IssuerValidationSource.NotValidated)));
    }
}

internal sealed class NoOpSignatureKeyValidator : ISignatureKeyValidator
{
    public ValidationResult<ValidatedSignatureKey, ValidationError> ValidateSignatureKey(
        SecurityKey signingKey,
        SecurityToken securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return new ValidatedSignatureKey(null, null, null);
    }
}

internal sealed class NoOpLifetimeValidator : ILifetimeValidator
{
    public ValidationResult<ValidatedLifetime, ValidationError> ValidateLifetime(
        DateTime? notBefore,
        DateTime? expires,
        SecurityToken? securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return new ValidatedLifetime(notBefore, expires);
    }
}

internal sealed class NoOpSignatureValidator : ISignatureValidator
{
    public ValidationResult<SecurityKey, ValidationError> ValidateSignature(
        SecurityToken token,
        ValidationParameters validationParameters,
        BaseConfiguration? configuration,
        CallContext callContext)
    {
        // A placeholder key satisfies the result contract; no signature is verified.
        return new ValidationResult<SecurityKey, ValidationError>(new JsonWebKey());
    }
}

internal sealed class NoOpTokenReplayValidator : ITokenReplayValidator
{
    public ValidationResult<DateTime?, ValidationError> ValidateTokenReplay(
        DateTime? expirationTime,
        string securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return expirationTime;
    }
}

internal sealed class NoOpTokenTypeValidator : ITokenTypeValidator
{
    public ValidationResult<ValidatedTokenType, ValidationError> ValidateTokenType(
        string? type,
        SecurityToken? securityToken,
        ValidationParameters validationParameters,
        CallContext callContext)
    {
        return new ValidatedTokenType("skipped", 0);
    }
}
#nullable restore

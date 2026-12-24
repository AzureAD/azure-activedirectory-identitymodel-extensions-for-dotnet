// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.ObjectPool;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Logging;
using Microsoft.IdentityModel.Tokens;
using Microsoft.IdentityModel.Tokens.Experimental;

namespace Microsoft.IdentityModel.Protocols.SignedHttpRequest;

/// <summary>
/// A class which contains useful methods related to processing of SignedHttpRequest protocol.
/// </summary>
public static partial class SignedHttpRequestUtilities
{
    private static readonly ObjectPool<StringBuilder> s_pool = new DefaultObjectPoolProvider().CreateStringBuilderPool();

    internal static async Task<ValidationResult<JsonWebKey, ValidationError>> DecryptSymmetricPopKeyAsync(JsonWebTokenHandler jwtTokenHandler, string jwe, Experimental.SignedHttpRequestValidationContext signedHttpRequestValidationContext, CancellationToken cancellationToken)
    {
        if (jwtTokenHandler is null)
            return ValidationError.NullParameter(nameof(jwtTokenHandler), ValidationError.GetCurrentStackFrame());

        if (string.IsNullOrEmpty(jwe))
            return ValidationError.NullParameter(nameof(jwe), ValidationError.GetCurrentStackFrame());

        if (signedHttpRequestValidationContext is null)
            return ValidationError.NullParameter(nameof(signedHttpRequestValidationContext), ValidationError.GetCurrentStackFrame());

        ValidationResult<SecurityToken, ValidationError> readResult = JsonWebTokenHandler.ReadToken(jwe, signedHttpRequestValidationContext.CallContext);
        if (!readResult.Succeeded)
            return readResult.Error.AddCurrentStackFrame();

        var jweJwt = (JsonWebToken)readResult.Result;
        string decryptionKeyIds = string.Empty;

        try
        {
            IEnumerable<SecurityKey> resolvedKeys;
            if (signedHttpRequestValidationContext.SignedHttpRequestValidationParameters.CnfDecryptionKeysResolver != null)
                resolvedKeys = await signedHttpRequestValidationContext.SignedHttpRequestValidationParameters.CnfDecryptionKeysResolver.ResolveDecryptionKeysAsync(jweJwt, cancellationToken).ConfigureAwait(false);
            else
                resolvedKeys = signedHttpRequestValidationContext.SignedHttpRequestValidationParameters.CnfDecryptionKeys;

            List<SecurityKey> decryptionKeys = resolvedKeys?.ToList();
            if (decryptionKeys is null || decryptionKeys.Count == 0)
                return new Experimental.SignedHttpRequestValidationError(
                    new MessageDetail(LogMessages.IDX23017),
                    Experimental.SignedHttpRequestValidationFailure.InvalidPopKey,
                    ValidationError.GetCurrentStackFrame());

            var decryptionKeyIdsBuilder = s_pool.Get();
            try
            {
                for (int i = 0; i < decryptionKeys.Count; i++)
                {
                    if (i > 0)
                        decryptionKeyIdsBuilder.Append(", ");

                    decryptionKeyIdsBuilder.Append(decryptionKeys[i]?.KeyId ?? "Null");
                }

                decryptionKeyIds = decryptionKeyIdsBuilder.ToString();
            }
            finally
            {
                s_pool.Return(decryptionKeyIdsBuilder);
            }

            var tokenDecryptionParameters = new ValidationParameters();

            foreach (SecurityKey decryptionKey in decryptionKeys)
                tokenDecryptionParameters.DecryptionKeys.Add(decryptionKey);

            ValidationResult<string, ValidationError> result = jwtTokenHandler.DecryptToken(jweJwt, tokenDecryptionParameters, null, signedHttpRequestValidationContext.CallContext);
            if (!result.Succeeded)
                return result.Error.AddCurrentStackFrame();

            return new JsonWebKey(result.Result);
        }
#pragma warning disable CA1031 // Translate exceptions from resolvers, key enumeration, cryptography and JSON parsing into validation errors.
        catch (Exception e)
#pragma warning restore CA1031
        {
            return new Experimental.SignedHttpRequestValidationError(
                new MessageDetail(
                    LogMessages.IDX23018,
                    LogHelper.MarkAsNonPII(decryptionKeyIds),
                    e),
                Experimental.SignedHttpRequestValidationFailure.InvalidPopKey,
                ValidationError.GetCurrentStackFrame(),
                e);
        }
    }
}

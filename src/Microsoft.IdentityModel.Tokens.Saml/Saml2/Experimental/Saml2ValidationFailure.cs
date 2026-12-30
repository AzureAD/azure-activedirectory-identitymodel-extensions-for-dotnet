// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using Microsoft.IdentityModel.Tokens.Experimental;

#nullable enable
namespace Microsoft.IdentityModel.Tokens.Saml2
{
    /// <summary>
    /// Failures that occur during validation of the conditions of a <see cref="Saml2SecurityToken"/>.
    /// </summary>
    public abstract class Saml2ValidationFailure : ValidationFailureType
    {
        /// <summary>
        /// Creates an instance of <see cref="Saml2ValidationFailure"/>.
        /// </summary>
        /// <param name="name">The name of the validation failure.</param>
        protected Saml2ValidationFailure(string name) : base(name) { }

        /// <summary>
        /// The assertion specifies an unsupported <see cref="Saml2Conditions.OneTimeUse"/> condition.
        /// </summary>
        public static readonly Saml2ValidationFailure OneTimeUseConditionNotSupported = new OneTimeUseConditionNotSupportedType(nameof(OneTimeUseConditionNotSupported));
        private sealed class OneTimeUseConditionNotSupportedType : Saml2ValidationFailure { internal OneTimeUseConditionNotSupportedType(string name) : base(name) { } }

        /// <summary>
        /// The assertion specifies an unsupported <see cref="Saml2Conditions.ProxyRestriction"/> condition.
        /// </summary>
        public static readonly Saml2ValidationFailure ProxyRestrictionConditionNotSupported = new ProxyRestrictionConditionNotSupportedType(nameof(ProxyRestrictionConditionNotSupported));
        private sealed class ProxyRestrictionConditionNotSupportedType : Saml2ValidationFailure { internal ProxyRestrictionConditionNotSupportedType(string name) : base(name) { } }
    }
}
#nullable restore

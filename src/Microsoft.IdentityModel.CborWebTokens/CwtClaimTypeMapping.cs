// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Collections.Generic;
using System.Formats.Cbor;
using System.Globalization;

namespace Microsoft.IdentityModel.CborWebTokens.Experimental;

/// <summary>Maps a nonstandard integer label using a reader scoped to its single, unvalidated CBOR value.</summary>
/// <remarks>Return null for the default cwt_claim_ projection, or consume the value and return
/// zero or more named values. A string array produces one claim per element.</remarks>
internal delegate IReadOnlyDictionary<string, object>? CwtClaimMapper(long label, CborReader value);

internal static class CwtClaimTypeMapping
{
    private static readonly Dictionary<int, string> IanaClaimNamesByLabel = new()
    {
        [(int)CwtClaimKey.Issuer] = "iss",
        [(int)CwtClaimKey.Subject] = "sub",
        [(int)CwtClaimKey.Audience] = "aud",
        [(int)CwtClaimKey.ExpirationTime] = "exp",
        [(int)CwtClaimKey.NotBefore] = "nbf",
        [(int)CwtClaimKey.IssuedAt] = "iat",
        [(int)CwtClaimKey.CwtId] = "cti",
        [(int)CwtClaimKey.Confirmation] = "cnf",
        [(int)CwtClaimKey.Scope] = "scp",
    };

    private static readonly Dictionary<int, string> MicrosoftClaimNamesByLabel = new()
    {
        [(int)MicrosoftClaimKey.Version] = "ver",
        [(int)MicrosoftClaimKey.AuthorizedParty] = "azp",
        [(int)MicrosoftClaimKey.AuthorizedPartyAuthenticationClassReference] = "azpacr",
        [(int)MicrosoftClaimKey.ObjectId] = "oid",
        [(int)MicrosoftClaimKey.TenantId] = "tid",
        [(int)MicrosoftClaimKey.Aio] = "aio",
        [(int)MicrosoftClaimKey.Name] = "name",
        [(int)MicrosoftClaimKey.PreferredUsername] = "preferred_username",
        [(int)MicrosoftClaimKey.Email] = "email",
        [(int)MicrosoftClaimKey.AuthenticationContextClassReference] = "acr",
        [(int)MicrosoftClaimKey.AuthenticationTime] = "auth_time",
        [(int)MicrosoftClaimKey.MultifactorAuthenticationTime] = "xms_mfa_auth_time",
        [(int)MicrosoftClaimKey.ClientCapabilities] = "xms_cc",
        [(int)MicrosoftClaimKey.ExtensionMap] = "ext_map",
        [(int)MicrosoftClaimKey.SignInState] = "signin_state",
        [(int)MicrosoftClaimKey.Rh] = "rh",
        [(int)MicrosoftClaimKey.Roles] = "roles",
        [(int)MicrosoftClaimKey.Groups] = "groups",
        [(int)MicrosoftClaimKey.WellKnownIds] = "wids",
        [(int)MicrosoftClaimKey.HasGroups] = "hasgroups",
        [(int)MicrosoftClaimKey.IdentityType] = "idtyp",
        [(int)MicrosoftClaimKey.AuthenticationMethods] = "amr",
        [(int)MicrosoftClaimKey.AuthenticationContexts] = "acrs",
        [(int)MicrosoftClaimKey.IpAddress] = "ipaddr",
        [(int)MicrosoftClaimKey.TenantCreationTime] = "xms_tcdt",
        [(int)MicrosoftClaimKey.IdentityRelationship] = "xms_idrel",
        [(int)MicrosoftClaimKey.HasWellKnownIds] = "haswids",
    };

    private static readonly HashSet<string> ReservedMappingTargets = new(IanaClaimNamesByLabel.Values, StringComparer.OrdinalIgnoreCase)
    {
        "jti", "uti", "scope", "ext_map", "xms_alg2", "xms_kid2", "xms_sig2",
    };
    private static readonly HashSet<string> ProtectedExtensionClaimNames = CreateProtectedExtensionClaimNames();

    internal const string UnknownClaimPrefix = "cwt_claim_";

    // Forward compatibility: an unrecognized label must not fail validation, so it is
    // projected under a synthetic name. A label marked critical is rejected by the protected header check.
    internal static string GetClaimName(long label, out bool isKnown)
        => GetClaimName(label, out isKnown, includeMicrosoftLabels: true);

    internal static string GetClaimName(long label, out bool isKnown, bool includeMicrosoftLabels)
    {
        string? name = null;
        isKnown = label is >= int.MinValue and <= int.MaxValue
            && (IanaClaimNamesByLabel.TryGetValue((int)label, out name)
                || (includeMicrosoftLabels && MicrosoftClaimNamesByLabel.TryGetValue((int)label, out name)));
        return isKnown ? name! : UnknownClaimPrefix + label.ToString(CultureInfo.InvariantCulture);
    }

    internal static bool IsReservedMappingTarget(string name) =>
        string.IsNullOrWhiteSpace(name) || name.StartsWith(UnknownClaimPrefix, StringComparison.OrdinalIgnoreCase)
        || ReservedMappingTargets.Contains(name);

    internal static bool IsProtectedExtensionClaimName(string name) =>
        ProtectedExtensionClaimNames.Contains(name) || name.StartsWith(UnknownClaimPrefix, StringComparison.OrdinalIgnoreCase);

    private static HashSet<string> CreateProtectedExtensionClaimNames()
    {
        var names = new HashSet<string>(ReservedMappingTargets, StringComparer.OrdinalIgnoreCase);
        names.UnionWith(MicrosoftClaimNamesByLabel.Values);
        names.UnionWith(new[] { "appid", "appidacr", "xms_mfa_time", "xms_kw" });
        return names;
    }

    // Proposed Microsoft private-use assignments, not IANA registrations.
    private enum MicrosoftClaimKey
    {
        Version = -65537,
        AuthorizedParty = -65538,
        AuthorizedPartyAuthenticationClassReference = -65539,
        ObjectId = -65540,
        TenantId = -65541,
        Aio = -65542,
        Name = -65543,
        PreferredUsername = -65544,
        Email = -65545,
        AuthenticationContextClassReference = -65546,
        AuthenticationTime = -65547,
        MultifactorAuthenticationTime = -65548,
        ClientCapabilities = -65549,
        ExtensionMap = -65550,
        SignInState = -65555,
        Rh = -68000,
        Roles = -68001,
        Groups = -68002,
        WellKnownIds = -68003,
        HasGroups = -68004,
        IdentityType = -68005,
        AuthenticationMethods = -68006,
        AuthenticationContexts = -68007,
        IpAddress = -68008,
        TenantCreationTime = -68009,
        IdentityRelationship = -68010,
        HasWellKnownIds = -68011,
    }
}

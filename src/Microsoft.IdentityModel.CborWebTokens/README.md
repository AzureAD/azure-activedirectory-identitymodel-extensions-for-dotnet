# Experimental CWT validation

This .NET 10-only experiment reads canonical base64url COSE_Sign1 CWTs and returns
the existing IdentityModel `TokenValidationResult`/claims model. It is not complete
RFC 8392 support, a production eSTS adapter, or a token issuer.

`CwtClaimKey` names the supported [IANA CWT claim keys](https://www.iana.org/assignments/cwt/):
`iss=1`, `sub=2`, `aud=3`, `exp=4`, `nbf=5`, `iat=6`, `cti=7`, `cnf=8`, and `scope=9`.
Scope is projected as `scp`. The reader also accepts text claim names and rejects
duplicate normalized names, including mixed integer/text spellings. This enum
contains IANA labels only; it is not a complete copy of the registry.

The reader additionally recognizes the proposed Microsoft private-use labels:

| Labels | Projected claim names, in label order |
|---|---|
| -65537 through -65550 | `ver`, `azp`, `azpacr`, `oid`, `tid`, `aio`, `name`, `preferred_username`, `email`, `acr`, `auth_time`, `xms_mfa_auth_time`, `xms_cc`, `ext_map` |
| -65555 | `signin_state` |
| -68000 through -68010 | `rh`, `roles`, `groups`, `wids`, `hasgroups`, `idtyp`, `amr`, `acrs`, `ipaddr`, `xms_tcdt`, `xms_idrel` |

These are experimental issuer-contract mappings, not IANA registrations or a
stable Microsoft protocol commitment. Following the registry forward-compatibility
rule (MSFT-ID-CWT-CLAIMS-001 §4.5), an unknown integer label, including an unassigned
or tombstoned label, does not fail validation. It projects as `cwt_claim_<label>`
(for example `cwt_claim_-68011`): text, integers and booleans keep their value, text
arrays become one claim per entry, byte strings become base64url, and other values
become their encoded CBOR as base64url. The `cwt_claim_` prefix is reserved for this
projection: top-level text names and `ext_map` names that use it (any case) are rejected.
Labels outside the signed 64-bit range are rejected.
`CwtClaimTypeMapping` keeps the IANA and proposed Microsoft lookups separate from
the token reader, with named Microsoft labels and shared extension-name protection.

The bounded profile supports ES256/P-256 (-7), PS256/RSA-2048 or RSA-3072 (-37),
and ML-DSA-65 (-49, native platform support required). It requires protected alg and byte-string kid,
embedded claims, empty unprotected headers/external AAD, integer dates and a limited
claim set. The optional protected `typ` header (label 16) must be integer 61;
unknown/critical headers, duplicate headers, and missing alg/kid are rejected.
Maps contain at most 64 claims after extension expansion, with names of 1-128 characters.
Extension claims retain text names and support text, signed 64-bit integers,
booleans and text arrays of at most 64 entries. Booleans remain native CBOR values
and project to authenticated claims with `ClaimValueTypes.Boolean`.
`ext_map` is a bounded text-keyed map whose entries are flattened into ordinary
extension claims. It cannot shadow registered names or their aliases, even with
different casing. Collisions with top-level extension names are also rejected.
Nested extension values, nulls and floating-point values are unsupported.
Audience arrays retain their eight-entry limit; other supported arrays allow up to
64 entries. An optional outer tag 61 is accepted. Configured `ECDsaSecurityKey`, `RsaSecurityKey` or
`MlDsaSecurityKey` instances must match the algorithm; `KeyId` must match base64url kid.
Signature verification uses the original COSE protected headers and payload with
the existing IdentityModel crypto providers. ML-DSA uses the empty context required
by RFC 9964, not prehashed ML-DSA.

For proposed eSTS wire compatibility, `aud`, `azp`, `oid`, and `tid` also accept
exactly 16 UUID bytes in network order and project to lowercase dashed UUID text.
`groups` and `wids` arrays accept a mixture of these UUID bytes and text.
`ipaddr` accepts text or 4/16 address bytes. Numeric-string claims `azpacr`,
`auth_time`, `xms_mfa_auth_time`, `xms_tcdt`, and `xms_idrel` accept text or
integers, preserving signed/unsigned integer types.
Byte-string `cti` projects to base64url `jti`; the issuer's text fallback is
preserved verbatim as `jti`. `Id` exposes that same value. Unlike the eSTS decoder,
this keeps the existing `jti` projection rather than renaming it to `uti`.
Binary `aud` and text `cti` are issuer-compatibility extensions, not the IANA
registered value types.

`cnf` supports inspection of text or a bounded map of text names to text/byte-string
values. Map values project to a `JsonElement`, with bytes represented as base64url.
Validation rejects every token containing `cnf`: accepting a confirmation claim
does not validate possession of its key. A separate proof-of-possession integration
is required before these tokens can authenticate.

The experimental `aio` representation additionally accepts a CBOR byte
string (projected as standard padded base64) or tag 21 plus a byte string
(projected as unpadded base64url). Legacy text `aio` remains supported.
`TryGetPayloadValue<byte[]>("aio", ...)` returns a copy; string reads and
authenticated claims expose the reversible base64 text. Signature verification
still uses the original COSE bytes, never the projected claim text. This is not a
standardized CWT claim mapping or interpretation of the opaque `aio` data.

The retained COSE ES256 (-7) profile is deprecated by RFC 9864 in favor of ESP256
(-9). ESP256 is not implemented here; JWT/JOSE ES256 is unaffected.

Use `CwtTokenHandler.ReadCwtToken` only to inspect unvalidated data. Authenticate
with `ValidateTokenAsync` and check `IsValid` before using its identity. Configure
issuer, audience, allowed algorithms, lifetime, signing-key validation and public
keys. The caller owns key lifetimes. Metadata discovery/refresh, JWT-specific
hooks (including `TransformBeforeSignatureValidation`), encrypted/MACed CWTs and
token creation are unsupported and fail explicitly.
Audiences use exact, case-sensitive matching (RFC 8392 / RFC 7519 StringOrURI):
the trailing-slash tolerance is turned off and `IgnoreCaseWhenValidatingAudience` is rejected.
The replay cache (used when `ValidateTokenReplay` is true) and `TokenReplayValidator` receive the base64url SHA-256 of the COSE
signature input (protected headers and payload), not the transport string. The value
is recorded only after the signature, issuer, audience and lifetime checks pass. Optional tag 61 and ECDSA signature
re-encoding therefore cannot replay the same signed content.
The identity comes from `TokenValidationParameters.CreateClaimsIdentity`, so
`ClaimsIdentity.SecurityToken` is the validated `CwtSecurityToken`.
Token identity-type policy (for example app-only) belongs to the consuming service.

CBOR/COSE dependencies are separate from the JWT package and must stay patched.
Bearer integration and application authorization belong to consuming frameworks.
No live eSTS issuance or production-readiness claim is made by this experiment.

Please verify the content before acting on it.

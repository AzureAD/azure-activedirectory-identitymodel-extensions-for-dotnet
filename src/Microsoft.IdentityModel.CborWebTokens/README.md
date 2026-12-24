# Experimental CWT validation

This experiment targets the standard Wilson frameworks. It reads canonical base64url COSE_Sign1 CWTs and returns
the existing IdentityModel `TokenValidationResult`/claims model. It is not complete
RFC 8392 support, a production issuer adapter, or a token issuer.

All types are internal and are in the `Microsoft.IdentityModel.CborWebTokens.Experimental`
namespace. The package has no public API while the experiment continues. The types and
examples below describe the internal contract and can change without notice.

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
| -68000 through -68011 | `rh`, `roles`, `groups`, `wids`, `hasgroups`, `idtyp`, `amr`, `acrs`, `ipaddr`, `xms_tcdt`, `xms_idrel`, `haswids` |

These are experimental issuer-contract mappings, not IANA registrations or a
stable Microsoft protocol commitment. Following the label set's forward-compatibility
rule, an unknown integer label, including an unassigned
or tombstoned label, does not fail validation. It projects as `cwt_claim_<label>`
(for example `cwt_claim_-68012`): text, integers and booleans keep their value, text
arrays become one claim per entry, byte strings become base64url, and other values
become their encoded CBOR as base64url. The `cwt_claim_` prefix is reserved for this
projection: top-level text names and `ext_map` names that use it (any case) are rejected.
Labels outside the signed 64-bit range are rejected.
`CwtClaimTypeMapping` keeps the IANA and proposed Microsoft lookups separate from
the token reader, with named Microsoft labels and shared extension-name protection.

By default, the reader applies the Microsoft mappings above. For another issuer,
set `CwtTokenHandler.ClaimMapper` before reading tokens. The mapper replaces the Microsoft
integer-label table, not the supported IANA labels or text names. It receives the original
integer label and a `CborReader` limited to that one unvalidated value. For example:

```csharp
handler.ClaimMapper = (label, value) => label == -68001
    ? new Dictionary<string, object> { ["level"] = value.ReadInt64() }
    : null;
```

Return `null` to use `cwt_claim_<label>`. Otherwise consume the value and return a
dictionary of claim names and values. A string array produces multiple claims.
Duplicate names and attempts to replace registered validation or secondary proof
claims are rejected. Select the mapper from trusted configuration, not unverified claims.
Parsed tokens, including callback results, must use the validating handler's mapper.
Parsing is not authentication. Mapping does not change the bytes used for verification.

The profile requires protected alg, embedded claims, empty external AAD, integer dates and a limited
claim set. The optional protected `typ` header (label 16) accepts nonempty text or an unsigned
16-bit content format. For `ValidTypes`, `TypeValidator` and `TokenValidationResult.TokenType`,
61 maps to `application/cwt`, other numbers to decimal strings, and text stays unchanged.
The type validator can override the result. Unsupported headers,
duplicate headers, and missing alg are rejected.
Maps and arrays must have a definite length. Before the claims are converted, one pass over the payload
rejects nesting deeper than `CwtTokenHandler.MaximumDepth` (default 32; the claims map is depth 1) and any
array or map that declares more entries than the remaining input can hold, so no allocation follows such a count.
There are no fixed limits on the number of claims, array entries or name length. The size of the token
is limited by `TokenHandler.MaximumTokenSizeInBytes`, which has the JWT default
(`TokenValidationParameters.DefaultMaximumTokenSizeInBytes`) and counts base64url characters.
Extension claims retain text names. Text, signed 64-bit integers, booleans, finite floats and text arrays
keep their native type. Booleans project to authenticated claims with `ClaimValueTypes.Boolean`.
Other values (nested maps with text keys, mixed arrays, null and byte strings) project to a `JsonElement`,
with bytes as base64url. As for nested JSON in a JWT, an array gives one claim for each entry, a map gives
one claim of type `JSON`, and null gives an empty claim of type `JSON_NULL`. Tags, undefined, NaN and infinite
values, and maps with non-text keys are rejected.
`ext_map` is a text-keyed map whose entries are flattened into ordinary extension claims,
for example `_claim_names` and `_claim_sources` for group overage. It cannot shadow registered names or their aliases, even with
different casing. Collisions with top-level extension names are also rejected.
An optional outer tag 61 is accepted.

## Algorithms

Each COSE algorithm label maps to the IdentityModel algorithm with the same meaning
([IANA COSE Algorithms](https://www.iana.org/assignments/cose/)). `TokenValidationParameters.ValidAlgorithms`,
`AlgorithmValidator` and the `CryptoProviderFactory` then apply, as for JWT.

| COSE label | IdentityModel algorithm | Key constraint (COSE) |
|---|---|---|
| -7 (ES256), -9 (ESP256) | ES256 | EC P-256 |
| -35 (ES384), -51 (ESP384) | ES384 | EC P-384 |
| -36 (ES512), -52 (ESP512) | ES512 | EC P-521 |
| -37 / -38 / -39 | PS256 / PS384 / PS512 | RSA, at least 2048 bits (RFC 8230) |
| -257 / -258 / -259 | RS256 / RS384 / RS512 | RSA, at least 2048 bits (RFC 8812) |
| -48 / -49 / -50 | ML-DSA-44 / ML-DSA-65 / ML-DSA-87 | The same ML-DSA parameter set (RFC 9964); native platform support is necessary |

- RFC 9864 deprecates ES256/384/512 in COSE because they do not specify the curve.
  The handler requires the matching curve for both label sets, so -7 and -9 have the same meaning here.
  `System.Security.Cryptography.Cose` cannot sign or verify the ESP labels; the handler uses the
  IdentityModel crypto providers, so it is not affected.
- The signature length must agree with the algorithm (64, 96 or 132 bytes for ECDSA; the RSA modulus length for RSA).
- These IdentityModel algorithms have no COSE_Sign1 equivalent and are rejected:
  - HS256/384/512: COSE uses COSE_Mac0 (tag 17) for HMAC. COSE_Mac0 and HMAC labels 4–7 are rejected.
  - The composite ML-DSA algorithms: no COSE label is registered.
  - `none` and the encryption algorithms: COSE_Sign1 cannot carry them.
- EdDSA (-8, Ed25519 -19) is not an IdentityModel signing algorithm and is rejected.
- ML-DSA uses the empty context required by RFC 9964, not prehashed ML-DSA.

## Signing keys

The optional kid is a non-empty byte string in either the protected or unprotected map,
never both. No other unprotected header is accepted. It is only a hint, not proof of identity.
The handler compares its base64url encoding with
`SecurityKey.KeyId`. This agrees with Entra: the JWKS `kid` is the base64url of the certificate thumbprint,
and the COSE kid contains the raw thumbprint bytes. RFC 9052 does not define a JWK-to-COSE kid mapping.

The handler gets keys in the same sequence as `JsonWebTokenHandler`. When a resolver is set,
it uses `IssuerSigningKeyResolverUsingConfiguration` or `IssuerSigningKeyResolver`. Otherwise it finds the
kid first in the configuration `SigningKeys`, then in `IssuerSigningKey` and `IssuerSigningKeys`.
When kid is absent, resolvers receive an empty key ID. When `TryAllIssuerSigningKeys` is true
and kid is absent or unmatched, the handler tries the configured keys. Without a resolved
key or fallback, validation fails. The signature must still verify.
`ECDsaSecurityKey`, `RsaSecurityKey`, `X509SecurityKey` (RSA, EC or ML-DSA), `JsonWebKey` and
`MlDsaSecurityKey` are supported.

These rules are different from JWT:

- Two keys with the same kid and the same JWK thumbprint are one key. This occurs when `JsonWebKeySet`
  makes an `X509SecurityKey` and an `RsaSecurityKey` from one JWK with `x5c`. The handler selects the
  `X509SecurityKey`, which keeps the certificate for key-issuer checks.
- A kid need not be unique (RFC 9052 §3.1). The handler tries distinct matching keys
  in order, metadata before static keys, and retains the key that verifies the signature.
- The key must agree with the COSE key constraint in the table. A different key gives
  `SecurityTokenInvalidSignatureException` with an inner `SecurityTokenInvalidAlgorithmException`.

For each candidate key, the handler checks the provider support and the COSE key constraint,
applies the algorithm policy, gets a verification provider, verifies the original COSE `Sig_structure`,
and releases the provider. Signature telemetry reports `SigningKeyNotFound`, `AlgorithmNotSupported`,
`SignatureProviderCreationFailed` or `SignatureVerificationFailed`, as for JWT.

## Issuer-bound policy

`CwtValidationPolicy` binds one issuer to its signing keys and audiences:

```csharp
var policy = new CwtValidationPolicy(issuer, new[] { audience }, configurationManager);
var result = await new CwtTokenHandler().ValidateTokenAsync(token, policy);
```

- The token `iss` must equal `Issuer` (ordinal). Another issuer fails before metadata retrieval.
- With static keys, only `SigningKeys` can verify the signature.
- With a configuration manager, a configuration is used only when its `Issuer` equals the policy issuer.
  The keys come only from that configuration. A current, refreshed or last-known-good configuration
  that names another issuer is not used. Refresh and last-known-good recovery otherwise operate as below.
- The policy has no issuer list, issuer callbacks or key resolvers, so it cannot accept other issuers or keys.
- Lifetime validation has no clock skew, so a replay cache keeps each entry for the full time that the token is valid.
- The result is a `TokenValidationResult`, as for `TokenValidationParameters`.

`TokenValidationParameters` remain supported for JWT parity and for multi-tenant issuers, for example
with `AadIssuerValidator`. With `TokenValidationParameters`, as for JWT, `ValidIssuer` and the configuration
keys are independent: a key from the configuration can verify a token whose issuer matches `ValidIssuer`.

## Metadata and issuer policy

When `TokenValidationParameters.ConfigurationManager` is set, the handler uses the JWT sequence:

1. Get the configuration. When this fails, continue with the static parameters, as JWT does.
2. Validate with that configuration. Key resolution, `IssuerValidatorUsingConfiguration`,
   `IssuerSigningKeyValidatorUsingConfiguration` and the resolver all receive the same `BaseConfiguration`.
3. If the failure can change with the configuration (for example an unknown kid or a wrong issuer),
   request a refresh. Validate again only when the refreshed configuration is a different object.
4. If this also fails, try each valid last-known-good configuration.
   On success, the configuration becomes the last-known-good configuration.

Static keys and issuers without a `ConfigurationManager` continue to work.

The Entra validators in `Microsoft.IdentityModel.Validators` support CWT: `AadIssuerValidator`
and `EnableAadSigningKeyIssuerValidation` read the tenant from `tid` (label -65541, text or UUID bytes),
then from `tenantid`, then from the issuer, as for JWT.

For compatibility with the proposed issuer encoding, `aud` (a single value or each array entry), `azp`, `oid`, and `tid` also accept
exactly 16 UUID bytes in network order and project to lowercase dashed UUID text.
`groups` and `wids` arrays accept a mixture of these UUID bytes and text.
`ipaddr` accepts text or 4/16 address bytes. Numeric-string claims `azpacr`,
`auth_time`, `xms_mfa_auth_time`, `xms_tcdt`, and `xms_idrel` accept text or
integers, preserving signed/unsigned integer types. `hasgroups` and `haswids` are booleans.
`cti` projects to `uti`, the name that Entra uses for the token identifier in a JWT:
a byte string becomes base64url, and the issuer's text fallback is kept verbatim. `Id` returns that value.
Top-level text `jti` and `uti` are rejected, so they cannot replace `cti`.
Binary `aud` and text `cti` are issuer-compatibility extensions, not the IANA
registered value types.

`cnf` supports inspection of text or a map. Integer keys follow RFC 8747: label 3 projects as `kid`;
a UTF-8 byte string becomes text, other bytes become base64url. Other integer labels project as the
decimal label. Text keys keep text values, and byte strings become base64url. Other values become nested
JSON, as for extension claims. Two keys with the same projected name (for example label 3 and text `kid`) are rejected.
The map projects to a `JsonElement`.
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

Use `CwtTokenHandler.ReadCwtToken` only to inspect unvalidated data. Authenticate
with `ValidateTokenAsync` and check `IsValid` before using its identity. Configure
issuer, audience, allowed algorithms, lifetime, signing-key validation and public
keys or a `ConfigurationManager`. The caller owns key lifetimes, and signing keys must be immutable after first use.
To rotate a key, supply a new key object. Do not replace the key material of an existing
`ECDsa`, `RSA` or `MLDsa` object (for example with `ImportParameters` or `GenerateKey`):
the handler remembers the curve of each `ECDsa` object, and the signature-provider
cache is keyed on a thumbprint computed on first use. Encrypted/MACed CWTs and token creation are unsupported.

Shared validators honor their flags and custom callbacks. Disabling signing-key validation
does not disable signature verification. `RequireSignedTokens=false` does not add an unsigned
wire format. `ValidateActor` remains unsupported.

`TokenReader` applies only to string input. It and `TransformBeforeSignatureValidation` must
return a CWT. Built-in verification covers the resulting token's original bytes and honors
`ValidateSignatureLast`. For opaque keys, the configured provider must enforce key constraints.
`SignatureValidatorUsingConfiguration` takes precedence over `SignatureValidator`. These
delegates replace built-in signature verification and must return the same encoded CWT
they verified. Replay registration follows all required proofs.

`CwtValidationPolicy` uses exact, case-sensitive audience matching. `TokenValidationParameters`
honors the same case and trailing-slash options as JWT. For exact matching, set both
`IgnoreTrailingSlashWhenValidatingAudience` and `IgnoreCaseWhenValidatingAudience` to false.

The validating handler enforces its own size and depth limits even for an already parsed token.
For multiple failed signature attempts, the outer exception retains an `AggregateException`
with each key's `KeyId` and `FailureType` in `Data` and the original cause in `InnerException`.
A single attempt retains the original cause directly.

The default path creates the claims identity on first access. Custom identity factories and
name or role retrievers run during validation so that their failures still return an invalid result.

The replay cache (used when `ValidateTokenReplay` is true) and `TokenReplayValidator` receive the base64url SHA-256 of the COSE
signature input (protected headers and payload), not the transport string. The value
is recorded only after the signature, issuer, audience and lifetime checks pass. Optional tag 61 and ECDSA signature
re-encoding therefore cannot replay the same signed content.
The built-in replay cache stores each entry until `exp`, but lifetime validation accepts the token until
`exp + ClockSkew`. When `ValidateTokenReplay` is true and `TokenReplayCache` is set without a
`TokenReplayValidator`, `ClockSkew` must therefore be zero.
Secondary-signature configuration and proof access are internal and available only to friend assemblies.
They are not part of this package's public API.
When `SecondarySignatureValidationParameters` is set, the handler validates a secondary signature,
the same as `JsonWebTokenHandler`. This experimental profile is not defined by an RFC or by an issuer:

- The payload carries top-level `xms_alg2` (JOSE algorithm name), `xms_kid2` (text), and
  `xms_sig2` (CBOR byte string). As for JWT, `xms_sig2` must be the last map entry. These names are not
  allowed in `ext_map`.
- The secondary key signs the COSE `Sig_structure` of the primary protected headers and the payload
  without `xms_sig2`: the map header holds one entry less, and all other entries keep their original bytes.
- When `SecondarySignatureValidationParameters.SignatureValidator` is set, it replaces key selection and
  signature verification, as for JWT. The delegate must verify the proof and return the key that it used.
  The token has no accessor for the secondary signing input; the delegate builds it from
  `EncodedToken` as described above. The handler then applies the secondary algorithm and key policy
  to the returned key, and requires that its `KeyId` equals `xms_kid2`.
- Without a `SignatureValidator`, the handler verifies the proof with the configuration
  `SigningKeys` whose kid equals `xms_kid2`, and can recover with a last-known-good configuration, as for JWT.
- With no secondary claims, validation fails only when `RequireSignature` is true.
- The secondary check runs after lifetime validation and before replay detection. A valid result sets
  `TokenValidationResult.SecondarySigningKey`. Without a policy, the claims are ordinary data.

The identity comes from `TokenValidationParameters.CreateClaimsIdentity`, so
`ClaimsIdentity.SecurityToken` is the validated `CwtSecurityToken`. `SigningKey` is set directly
after signature verification, so later callbacks (for example `LifetimeValidator`, `NameClaimTypeRetriever`
and `CreateClaimsIdentity`) can read it.
Token identity-type policy (for example app-only) belongs to the consuming service.

CBOR/COSE dependencies are separate from the JWT package and must stay patched.
Bearer integration and application authorization belong to consuming frameworks.
No live issuance or production-readiness claim is made by this experiment.

Please verify the content before acting on it.

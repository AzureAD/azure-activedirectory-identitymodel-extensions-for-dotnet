# Experimental CWT validation

This .NET 10-only experiment reads canonical base64url COSE_Sign1 CWTs and returns
the existing IdentityModel `TokenValidationResult`/claims model. It is not complete
RFC 8392 support, a production eSTS adapter, or a token issuer.

`CwtClaimKey` names the supported [IANA CWT claim keys](https://www.iana.org/assignments/cwt/):
`iss=1`, `sub=2`, `aud=3`, `exp=4`, `nbf=5`, `iat=6`, and `cti=7`.
The reader accepts these integer keys or their text names with the same value
types, normalizes them identically, and rejects duplicate normalized names.
Other registered integer keys are outside this bounded profile; this enum is not
a complete copy of the registry. Unknown extension names remain text keys.

The bounded profile supports ES256/P-256 (-7), PS256/RSA-2048 or RSA-3072 (-37),
and ML-DSA-65 (-49, native platform support required). It requires protected alg and byte-string kid,
embedded claims, empty unprotected headers/external AAD, integer dates and a limited
claim set. Maps contain at most 64 claims, with names of 1-128 characters.
Extension claims retain text names and support text, signed 64-bit integers,
booleans and text arrays of at most 64 entries. Booleans remain native CBOR values
and project to authenticated claims with `ClaimValueTypes.Boolean`.
Nested values, nulls and floating-point values are unsupported. Standard claim types remain strict; audience arrays retain
their eight-entry limit and role arrays allow up to 64 entries. An optional outer tag 61 is accepted. `cti` maps to base64url `jti` as an
experimental choice. Configured `ECDsaSecurityKey`, `RsaSecurityKey` or
`MlDsaSecurityKey` instances must match the algorithm; `KeyId` must match base64url kid.
Signature verification uses the original COSE protected headers and payload with
the existing IdentityModel crypto providers. ML-DSA uses the empty context required
by RFC 9964, not prehashed ML-DSA.

The experimental `aio` representation additionally accepts a CBOR byte
string (projected as standard padded base64) or tag 21 plus a byte string
(projected as unpadded base64url). Legacy text `aio` remains supported.
`TryGetPayloadValue<byte[]>("aio", ...)` returns a copy; string reads and
authenticated claims expose the reversible base64 text. Signature verification
still uses the original COSE bytes, never the projected claim text. This is not a
standardized eSTS/CWT claim mapping or interpretation of the opaque `aio` data.

The retained COSE ES256 (-7) profile is deprecated by RFC 9864 in favor of ESP256
(-9). ESP256 is not implemented here; JWT/JOSE ES256 is unaffected.

Use `CwtTokenHandler.ReadCwtToken` only to inspect unvalidated data. Authenticate
with `ValidateTokenAsync` and check `IsValid` before using its identity. Configure
issuer, audience, allowed algorithms, lifetime, signing-key validation and public
keys. The caller owns key lifetimes. Metadata discovery/refresh, JWT-specific
hooks, encrypted/MACed CWTs and token creation are unsupported and fail explicitly.
Token identity-type policy (for example app-only) belongs to the consuming service.

CBOR/COSE dependencies are separate from the JWT package and must stay patched.
Bearer integration and application authorization belong to consuming frameworks.
No live eSTS issuance or production-readiness claim is made by this experiment.

Please verify the content before acting on it.

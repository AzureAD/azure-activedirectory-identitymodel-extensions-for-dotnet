# Microsoft.IdentityModel.SymCrypt

Explicit synchronous ML-DSA and Composite ML-DSA key generation, signing and
verification, with no native-first policy or JWT handling:

```csharp
var algorithm = SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256;
using var signer = SymCryptSigningKey.Generate(algorithm);
byte[] publicKey = signer.ExportPublicKey();
byte[] proofSignature = signer.SignData(data);

using var verifier = SymCryptSigningKey.ImportPublicKey(algorithm, publicKey);
bool valid = verifier.VerifyData(data, proofSignature);
```

Generated private keys remain in disposable native handles. Raw private-key
import is also available for callers that already own the expanded ML-DSA or
SymCrypt Composite ML-DSA bytes; the caller is responsible for clearing that
buffer. Operations use an empty context and return raw signatures. Composite
signatures can vary in length; only the bytes written by SymCrypt are returned.

The existing BCL-key overload supports pure ML-DSA:

```csharp
byte[] signature = SymCryptMlDsa.SignData(key, expectedRawPublicKey, data);
```

ML-DSA-44, -65, and -87 use the full input, empty context, and raw signatures.
The original provider must permit expanded-private-key export. No seed is required
and export policy is never weakened. Inputs are borrowed, not retained or disposed;
do not mutate arrays or dispose the key concurrently with the call.
Temporary expanded key bytes are pinned and cleared on every path.

`SymCryptException` reports `Stage`, optional `NativeErrorCode` and `OsErrorCode`,
and the original `InnerException`. Its own message contains no provider text.
Do not log the original cause without considering provider-sensitive data.

Native initialization is lazy per loaded assembly and retains initialization
failure. Correct deployment and restart after initialization failure. Assets are
loaded only from absolute host native-probe paths or application deployment paths,
never CWD, PATH, or downloads.

The solution's ordinary test lane excludes tests tagged `SymCryptNative`. The
dedicated native lane stages the checksum-pinned 103.13.0 release binary and
runs those tests without using a production native NuGet package.

**Not released.** Production packing requires an approved `Microsoft.SymCrypt`
version. Source tag 103.13.0 and nuspec placeholder 0.0.0 are not such a version.
Explicit local `-symcrypt-validation.*` packages may include pinned official
validation assets only when `SymCryptNonShippingValidation=true` and an explicit
`SymCryptValidationAssets` directory are supplied. Never publish them. This is
not validation of an approved native NuGet dependency or its deployment targets.
The Wilson maintainers own normal production release after native approval.
MSAL adoption then requires the actual published Wilson package and clean
intended-feed validation. A local Windows x64 .NET 10 NativeAOT invoking consumer
passed for all three variants; this is not cross-platform AOT or release
qualification. ARM64 execution remains unqualified.

Local actual-package validation also passed on Debian 13.7 x64, OpenSSL 3.5.7,
and .NET 10 (ordinary, RID and single-file deployment). On that host .NET 8
cannot generate the native ML-DSA credential; its successful expanded-only
fixture interop, including the netstandard asset, proves direct signing only.
It does not establish certificate acquisition, natural fallback, or live
token-service acceptance.

In the current validation package, NuGet `ExcludeAssets="native"` on this package
removes its native assets. Filtering only an upstream dependency edge works only
when no unfiltered alternative dependency path restores those assets. Removing
the filter re-enables deployment. This is not a custom `native=false` switch;
repeat these checks against the actual approved native dependency before release.

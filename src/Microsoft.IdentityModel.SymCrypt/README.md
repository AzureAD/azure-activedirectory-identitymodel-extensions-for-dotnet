# Microsoft.IdentityModel.SymCrypt

Explicit synchronous pure ML-DSA signing, with no native-first policy or JWT handling:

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

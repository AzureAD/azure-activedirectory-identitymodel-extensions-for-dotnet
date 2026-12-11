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

Generated private keys remain in disposable native handles. For pure ML-DSA,
use `ImportPrivateSeed` with the raw 32-byte seed, or `ImportPrivateKey` with
the expanded private key. For Composite ML-DSA, use `ImportPrivateKey` with the
complete serialised key: the ML-DSA seed followed by the encoded ECDSA private
key ([RFC 10073 §4.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-4.2)).
Do not pass the enclosing PKCS#8 structure. The caller owns and clears the input
buffer. Operations use an empty context and return raw signatures. Composite
signatures can vary in length; only the bytes written by SymCrypt are returned.

The package does not require a .NET `MLDsa` instance or perform certificate/PFX
loading. When signing with imported certificate key material, callers must verify
that the imported key's public key matches the certificate.

`SymCryptException` reports `Stage`, optional `NativeErrorCode` and `OsErrorCode`,
and the original `InnerException`. Its own message contains no provider text.
Do not log the original cause without considering provider-sensitive data.

Native initialization is lazy per loaded assembly and retains initialization
failure. Correct deployment and restart after initialization failure. Assets are
loaded only from absolute host native-probe paths or application deployment paths,
never CWD, PATH, or downloads.

## Native dependency

The package has a normal transitive dependency on
[`Microsoft.Native.Cryptography.SymCrypt.SymCrypt` 103.13.1-git4862cabd.166581233](https://www.nuget.org/packages/Microsoft.Native.Cryptography.SymCrypt.SymCrypt/103.13.1-git4862cabd.166581233).
Its version is centralized in `build/dependencies.props`. Native binaries are
not copied into or repackaged by the managed NuGet package.

The native preview supplies `win-x64`, `win-arm64`, `linux-x64`, and `linux-arm64`
runtime assets; Linux includes an unversioned `libsymcrypt.so`. Windows native
assets also include import libraries and debugging symbols. NuGet and the .NET
SDK select and deploy these assets. For a Windows x64 .NET Framework executable,
set `PlatformTarget` to `x64` so restore selects matching native assets. No custom
copy target bypasses NuGet's asset filtering.

NuGet `ExcludeAssets="native"` on this package suppresses native deployment while
retaining its managed API. Calling a native operation without deployed assets
reports `SymCryptFailureStage.AssetMissing`. Filtering an upstream edge works only
when no unfiltered alternative dependency path restores those assets. Removing
the filter re-enables deployment. This is not a custom `native=false` switch.

## Validation and release status

The solution's ordinary test lane excludes tests tagged `SymCryptNative`. The
dedicated native lane runs those tests against the published NuGet dependency,
not the older archive fixture. `build/symcrypt/test-package.ps1` exercises an
actual managed nupkg and its transitive native dependency using a fresh package
cache. It checks the native package signature, loaded DLL hashes, Windows x64
deployment modes, and native exclusion/re-enablement on each consumer TFM.
.NET Framework execution requires a fully signed managed validation assembly;
the repository's default delay-signed build is not a production-signed package.

**Not released.** This native dependency is a prerelease, not production
qualification. Packing requires a prerelease managed package while the native
dependency remains a prerelease. Archive embedding through
`SymCryptValidationAssets` is rejected. Local validation packages are not releases.
Production adoption still requires native approval, the Wilson maintainers'
normal release, and downstream validation against that actual published package.
Previous archive-based results do not qualify this dependency or the current
API. ARM64, NativeAOT, MSAL integration, and live token-service acceptance remain
separate qualification work.

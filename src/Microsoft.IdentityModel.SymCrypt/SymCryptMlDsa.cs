// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace Microsoft.IdentityModel.SymCrypt
{
#pragma warning disable SYSLIB5006 // The public API deliberately accepts the BCL ML-DSA type.
    /// <summary>Explicit pure ML-DSA signing using SymCrypt, without backend selection or token policy.</summary>
    public static partial class SymCryptMlDsa
    {
        private const int PrivateKeyFormat = 2;
        private const int PublicKeyFormat = 3;
        private static readonly Lazy<NativeApi> s_api = new Lazy<NativeApi>(() => new NativeApi());
        private static readonly Lazy<NativeModule> s_module = new Lazy<NativeModule>(() => new NativeModule());
        /// <summary>Signs the complete data with an empty context and returns a raw ML-DSA signature.</summary>
        /// <param name="key">The original provider's ML-DSA-44, -65, or -87 private key.</param>
        /// <param name="expectedPublicKey">The matching raw public key.</param>
        /// <param name="data">The complete data to sign; empty data is permitted.</param>
        /// <returns>A newly allocated raw signature.</returns>
        /// <remarks>
        /// Inputs are borrowed: they are never retained, mutated, or disposed. Do not mutate the
        /// arrays or dispose the key concurrently with this call. Expanded private-key export
        /// must be permitted by the original provider; this operation never changes export policy.
        /// This method always uses SymCrypt and never invokes the key's native SignData operation.
        /// </remarks>
        /// <exception cref="ArgumentNullException">An input is null.</exception>
        /// <exception cref="ArgumentException">The algorithm or raw public-key length is invalid.</exception>
        /// <exception cref="SymCryptException">A cryptographic operation or native initialization failed.</exception>
        public static byte[] SignData(MLDsa key, byte[] expectedPublicKey, byte[] data)
        {
            if (key is null) throw new ArgumentNullException(nameof(key));
            if (expectedPublicKey is null) throw new ArgumentNullException(nameof(expectedPublicKey));
            if (data is null) throw new ArgumentNullException(nameof(data));
            int parameters = GetParameters(key.Algorithm);
            if (expectedPublicKey.Length != key.Algorithm.PublicKeySizeInBytes)
                throw new ArgumentException("The raw public-key length does not match the ML-DSA algorithm.", nameof(expectedPublicKey));
            SymCryptFailureStage stage = SymCryptFailureStage.Export;
            try
            {
#if !NETSTANDARD2_0
                // MLDsaCng is absent from the netstandard reference surface. Export below still
                // goes through the owning provider and never changes its export policy.
                if (key is MLDsaCng cng)
                {
                    using (CngKey providerKey = cng.GetKey())
                    {
                        if ((providerKey.ExportPolicy & (CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport)) == 0)
                        {
                            throw new CryptographicException("The ML-DSA provider cannot sign and its private key is not exportable.");
                        }
                    }
                }
#endif

                stage = SymCryptFailureStage.NativeLoad;
                NativeApi api = s_api.Value;
                stage = SymCryptFailureStage.KeyImport;
                using (SafeMlDsaKey imported = api.Allocate(parameters))
                {
                    byte[] privateKey = new byte[key.Algorithm.PrivateKeySizeInBytes];
                    GCHandle pin = default;
                    try
                    {
                        pin = GCHandle.Alloc(privateKey, GCHandleType.Pinned);
                        // The supported BCL API exports FIPS 204 expanded bytes, not PFX/PKCS#8 or a presumed seed.
                        // It enforces the owning provider's export policy; it is never changed here.
                        stage = SymCryptFailureStage.Export;
                        key.ExportMLDsaPrivateKey(privateKey.AsSpan());
                        stage = SymCryptFailureStage.KeyImport;
                        Check(api.SetValue(privateKey, (UIntPtr)privateKey.Length, PrivateKeyFormat, 0, imported), SymCryptFailureStage.KeyImport);
                    }
                    finally
                    {
#if NET8_0_OR_GREATER
                        CryptographicOperations.ZeroMemory(privateKey);
#else
                        Array.Clear(privateKey, 0, privateKey.Length);
#endif
                        if (pin.IsAllocated) pin.Free();
                    }

                    byte[] publicKey = new byte[key.Algorithm.PublicKeySizeInBytes];
                    Check(api.GetValue(imported, publicKey, (UIntPtr)publicKey.Length, PublicKeyFormat, 0), SymCryptFailureStage.KeyImport);
                    if (!publicKey.SequenceEqual(expectedPublicKey))
                    {
                        throw new CryptographicException("The imported ML-DSA private key does not match the expected public key.");
                    }

                    byte[] signature = new byte[key.Algorithm.SignatureSizeInBytes];
                    // Pure ML-DSA, complete input, empty context, raw signature.
                    stage = SymCryptFailureStage.Signing;
                    Check(api.Sign(imported, data, (UIntPtr)data.Length, IntPtr.Zero, UIntPtr.Zero, 0,
                        signature, (UIntPtr)signature.Length), SymCryptFailureStage.Signing);
                    return signature;
                }
            }
            catch (Exception exception) when (exception is not SymCryptException)
            {
                throw Failure(stage, exception);
            }
        }

        internal static SymCryptException Failure(SymCryptFailureStage stage, Exception cause = null, uint? nativeError = null) =>
            new SymCryptException(stage, cause, nativeError, (cause as Win32Exception)?.NativeErrorCode);

        private static string GetRuntimeIdentifier(bool windows, bool linux, string architecture)
        {
            if (!windows && !linux)
            { throw Failure(SymCryptFailureStage.Platform); }
            if (architecture != "x64" && architecture != "arm64")
            { throw Failure(SymCryptFailureStage.Architecture); }
            return (windows ? "win-" : "linux-") + architecture;
        }

        private static bool IsFullyQualifiedNativePath(string path, bool windows) =>
            !string.IsNullOrEmpty(path) && (windows ?
                (path.Length >= 3 && char.IsLetter(path[0]) && path[1] == ':' &&
                    (path[2] == '\\' || path[2] == '/')) ||
                path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal) :
                path[0] == '/');

        private static string GetCurrentRuntimeIdentifier(out bool windows)
        {
            windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
            string architecture = RuntimeInformation.ProcessArchitecture switch
            {
                Architecture.X64 => "x64",
                Architecture.Arm64 => "arm64",
                _ => "unsupported"
            };
            return GetRuntimeIdentifier(windows, RuntimeInformation.IsOSPlatform(OSPlatform.Linux), architecture);
        }

        private static int GetParameters(MLDsaAlgorithm algorithm) => algorithm.Name switch
        {
            "ML-DSA-44" => 1,
            "ML-DSA-65" => 2,
            "ML-DSA-87" => 3,
            _ => throw new ArgumentException("Unsupported ML-DSA parameter set.", nameof(algorithm))
        };

        internal static void Check(uint error, SymCryptFailureStage operation)
        {
            if (error != 0)
            {
                throw Failure(operation, nativeError: error);
            }
        }

        private sealed class SafeMlDsaKey : SafeHandleZeroOrMinusOneIsInvalid
        {
            private readonly FreeKey _free;

            internal SafeMlDsaKey(IntPtr handle, FreeKey free) : base(true)
            {
                _free = free;
                SetHandle(handle);
            }

            protected override bool ReleaseHandle()
            {
                _free(handle);
                return true;
            }
        }

        // ABI: microsoft/SymCrypt v103.13.0, inc/symcrypt.h and module exports.
        // Delegates and the loaded module live for the process; private-key handles do not.
        private sealed class NativeApi
        {
            private readonly AllocateKey _allocate;
            private readonly FreeKey _free;

            internal readonly ImportKey SetValue;
            internal readonly ExportKey GetValue;
            internal readonly NativeSignData Sign;

            internal NativeApi()
            {
                NativeModule module = s_module.Value;
                _allocate = module.Bind<AllocateKey>("SymCryptMlDsakeyAllocate");
                _free = module.Bind<FreeKey>("SymCryptMlDsakeyFree");
                SetValue = module.Bind<ImportKey>("SymCryptMlDsakeySetValue");
                GetValue = module.Bind<ExportKey>("SymCryptMlDsakeyGetValue");
                Sign = module.Bind<NativeSignData>("SymCryptMlDsaSign");
            }

            internal SafeMlDsaKey Allocate(int parameters)
            {
                IntPtr key = _allocate(parameters);
                if (key == IntPtr.Zero)
                {
                    throw new OutOfMemoryException("SymCrypt could not allocate an ML-DSA key.");
                }
                return new SafeMlDsaKey(key, _free);
            }
        }

        internal static T Bind<T>(string name) where T : Delegate => s_module.Value.Bind<T>(name);

        private sealed class NativeModule
        {
            private readonly IntPtr _module;
            private readonly bool _windows;

            internal NativeModule()
            {
                string rid = GetCurrentRuntimeIdentifier(out bool windows);
                string fileName = windows ? "symcrypt.dll" : "libsymcrypt.so";
                string path = null;
#if NET8_0_OR_GREATER || NETSTANDARD2_0
                // The host supplies absolute native probe directories, including single-file extraction.
                // Load an absolute asset from those directories; a bare-name load can fall through to
                // ambient OS search paths on Unix, even with DllImportSearchPath restrictions.
                foreach (string directory in ((string)AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES") ?? string.Empty)
                    .Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (IsFullyQualifiedNativePath(directory, windows))
                    {
                        string candidate = FindAsset(Path.GetFullPath(directory), rid, fileName);
                        if (candidate is not null)
                        {
                            path = candidate;
                            break;
                        }
                    }
                }
#endif
                path ??= FindAsset(AppContext.BaseDirectory, rid, fileName);
#if NETFRAMEWORK
                if (path is null)
                {
                    // Framework shadow-copies managed assemblies, not their native assets.
                    // Use configured original private-bin directories, never the shadow cache or working directory.
                    string applicationBase = Path.GetFullPath(AppContext.BaseDirectory)
                        .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                    foreach (string entry in (AppDomain.CurrentDomain.RelativeSearchPath ?? string.Empty)
                        .Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        bool rooted = Path.IsPathRooted(entry);
                        bool absolute = (entry.Length >= 3 && char.IsLetter(entry[0]) && entry[1] == ':' &&
                            (entry[2] == '\\' || entry[2] == '/')) ||
                            entry.StartsWith(@"\\", StringComparison.Ordinal) || entry.StartsWith("//", StringComparison.Ordinal);
                        // A drive-relative or current-drive-rooted entry depends on ambient process state.
                        if (rooted && !absolute)
                        {
                            continue;
                        }

                        string directory = Path.GetFullPath(rooted ? entry : Path.Combine(applicationBase, entry));
                        string boundedDirectory = directory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                            + Path.DirectorySeparatorChar;
                        if (!boundedDirectory.StartsWith(applicationBase, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        path = FindAsset(directory, rid, fileName);
                        if (path is not null)
                        {
                            break;
                        }
                    }
                }
#endif
                if (path is null)
                {
                    throw Failure(SymCryptFailureStage.AssetMissing);
                }

                IntPtr module;
                try
                {
                    if (windows)
                    {
                        module = WindowsNativeLibrary.Load(path, 0x00000100 | 0x00000800); // DLL directory and System32 only.
                    }
                    else
                    {
#if NET8_0_OR_GREATER
                        module = NativeLibrary.Load(path);
#else
                        module = Dlopen(path, 2); // RTLD_NOW | RTLD_LOCAL, absolute application-owned path.
#endif
                    }
                    if (module == IntPtr.Zero)
                    {
                        throw new DllNotFoundException();
                    }
                }
                catch (Exception exception) { throw Failure(SymCryptFailureStage.NativeLoad, exception); }

                _module = module;
                _windows = windows;
                try
                {
                    Check(Bind<Initialize>("SymCryptModuleInitEx")(103, 13), SymCryptFailureStage.Abi);
                }
                catch
                {
                    if (windows) WindowsNativeLibrary.Free(module);
                    else
                    {
#if NET8_0_OR_GREATER
                        NativeLibrary.Free(module);
#else
                        _ = Dlclose(module);
#endif
                    }
                    throw;
                }
            }

            internal T Bind<T>(string name) where T : Delegate
            {
                try
                {
                    IntPtr address;
                    if (_windows)
                    {
                        address = GetProcAddress(_module, name);
                    }
                    else
                    {
#if NET8_0_OR_GREATER
                        address = NativeLibrary.GetExport(_module, name);
#else
                        address = Dlsym(_module, name);
#endif
                    }
                    if (address == IntPtr.Zero)
                    {
                        throw new EntryPointNotFoundException("The packaged SymCrypt asset does not export " + name + ".");
                    }
                    return Marshal.GetDelegateForFunctionPointer<T>(address);
                }
                catch (Exception exception) { throw Failure(SymCryptFailureStage.Abi, exception); }
            }

            private static string FindAsset(string directory, string rid, string fileName)
            {
                string path = Path.Combine(directory, "runtimes", rid, "native", fileName);
                if (!File.Exists(path))
                {
                    // Runtime-specific publish can flatten the native asset.
                    path = Path.Combine(directory, fileName);
                }
                return File.Exists(path) ? path : null;
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true, BestFitMapping = false, ThrowOnUnmappableChar = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);

#if !NET8_0_OR_GREATER
        [DllImport("libdl.so.2", EntryPoint = "dlopen", CharSet = CharSet.Ansi, BestFitMapping = false, ThrowOnUnmappableChar = true)]
        private static extern IntPtr Dlopen(string path, int flags);

        [DllImport("libdl.so.2", EntryPoint = "dlsym", CharSet = CharSet.Ansi, BestFitMapping = false, ThrowOnUnmappableChar = true)]
        private static extern IntPtr Dlsym(IntPtr module, string name);

        [DllImport("libdl.so.2", EntryPoint = "dlclose")]
        private static extern int Dlclose(IntPtr module);
#endif

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint Initialize(uint api, uint minor);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate IntPtr AllocateKey(int parameters);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate void FreeKey(IntPtr key);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint ImportKey([In] byte[] source, UIntPtr size, int format, uint flags, SafeMlDsaKey key);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint ExportKey(SafeMlDsaKey key, [Out] byte[] destination, UIntPtr size, int format, uint flags);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate uint NativeSignData(SafeMlDsaKey key, [In] byte[] data, UIntPtr size, IntPtr context, UIntPtr contextSize,
            uint flags, [Out] byte[] signature, UIntPtr signatureSize);
    }
#pragma warning restore SYSLIB5006
}

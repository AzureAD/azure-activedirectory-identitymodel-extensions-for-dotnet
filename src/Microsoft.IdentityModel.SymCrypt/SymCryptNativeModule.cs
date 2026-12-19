// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace Microsoft.IdentityModel.SymCrypt
{
    internal static partial class SymCryptNativeModule
    {
        private static readonly Lazy<NativeModule> s_module = new Lazy<NativeModule>(() => new NativeModule());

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

        internal static void Check(uint error, SymCryptFailureStage operation)
        {
            if (error != 0)
            {
                throw Failure(operation, nativeError: error);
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
    }
}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Microsoft.IdentityModel.SymCrypt;

#pragma warning disable SYSLIB5006 // Explicit package API validation.
internal static class Program
{
    internal static int Main(string[] args)
    {
#if NETFRAMEWORK
        if (args.Length == 3 && args[0] == "framework-host")
        {
            var setup = new AppDomainSetup
            {
                ApplicationBase = Path.GetFullPath(args[1]),
                PrivateBinPath = "bin",
                ConfigurationFile = Path.Combine(Path.GetFullPath(args[1]), "bin", "Microsoft.IdentityModel.SymCrypt.PackageTests.exe.config"),
                ShadowCopyFiles = args[2] == "shadow-copy" ? "true" : "false",
                CachePath = Path.Combine(Path.GetFullPath(args[1]), "shadow-cache")
            };
            AppDomain domain = AppDomain.CreateDomain("SymCryptPackageProbe", null, setup);
            try
            {
                var probe = (PackageProbe)domain.CreateInstanceAndUnwrap(typeof(PackageProbe).Assembly.FullName, typeof(PackageProbe).FullName);
                return probe.Run();
            }
            finally { AppDomain.Unload(domain); }
        }
#endif
        try
        {
            string mode = args.Length == 0 ? "sign" : args[0];
            if (mode == "expanded-fixture")
            {
                int result = ExpandedFixtureProbe.SignFromPipe();
                Console.Error.WriteLine("managedTarget=" + typeof(SymCryptSigningKey).Assembly.GetCustomAttribute<TargetFrameworkAttribute>().FrameworkName);
                Console.Error.WriteLine("nativePath=" + NativePath());
                return result;
            }
            if (mode == "cross-runtime") return ExpandedFixtureProbe.VerifyChild(args[1]);
            if (mode == "algorithm-contract")
            {
                Console.WriteLine("algorithmSealed=" + typeof(MLDsaAlgorithm).IsSealed);
                Console.WriteLine("publicConstructors=" + typeof(MLDsaAlgorithm).GetConstructors().Length);
                Console.WriteLine("algorithmFactories=" + string.Join(",", typeof(MLDsaAlgorithm).GetProperties(BindingFlags.Public | BindingFlags.Static)
                    .Where(property => property.PropertyType == typeof(MLDsaAlgorithm)).Select(property => property.Name)));
                return 0;
            }
            Assembly assembly = typeof(SymCryptSigningKey).Assembly;
            Console.WriteLine("managedVersion=" + assembly.GetName().Version);
            Console.WriteLine("managedTarget=" + assembly.GetCustomAttribute<TargetFrameworkAttribute>().FrameworkName);
            Console.WriteLine("nativeProbes=" + AppContext.GetData("NATIVE_DLL_SEARCH_DIRECTORIES"));
            if (NativePath() is not null) throw new Exception("Native module loaded before explicit signing.");
            if (mode == "lazy") return 0;
            if (mode != "sign")
            {
                SymCryptException first = null;
                for (int i = 0; i < 2; i++)
                {
                    try { using var key = SymCryptSigningKey.Generate(SymCryptSignatureAlgorithm.MlDsa44); }
                    catch (SymCryptException failure)
                    {
                        if (failure.Stage.ToString() != mode) throw;
                        if (first is not null && !ReferenceEquals(first, failure))
                            throw new Exception("Failed module initialization was not retained.");
                        first = failure;
                    }
                }
                if (first is null) throw new Exception("Expected native initialization failure.");
                if (NativePath() is not null) throw new Exception("Failed initialization retained a native module.");
                Console.WriteLine("failureStage=" + first.Stage);
                Console.WriteLine("osError=" + first.OsErrorCode);
                return 0;
            }

            foreach (SymCryptSignatureAlgorithm algorithm in Enum.GetValues(typeof(SymCryptSignatureAlgorithm)))
            {
                using var signer = SymCryptSigningKey.Generate(algorithm);
                byte[] publicKey = signer.ExportPublicKey();
                using var verifier = SymCryptSigningKey.ImportPublicKey(algorithm, publicKey);
                MLDsaAlgorithm bclAlgorithm = algorithm switch
                {
                    SymCryptSignatureAlgorithm.MlDsa44 => MLDsaAlgorithm.MLDsa44,
                    SymCryptSignatureAlgorithm.MlDsa65 => MLDsaAlgorithm.MLDsa65,
                    SymCryptSignatureAlgorithm.MlDsa87 => MLDsaAlgorithm.MLDsa87,
                    _ => null
                };
                using var independentVerifier = bclAlgorithm is not null && MLDsa.IsSupported
                    ? MLDsa.ImportMLDsaPublicKey(bclAlgorithm, publicKey) : null;
                byte[] data = { 1, 2, 3 };
                for (int i = 0; i < 3; i++)
                {
                    byte[] signature = signer.SignData(data);
                    if (!verifier.VerifyData(data, signature) ||
                        (independentVerifier is not null && !independentVerifier.VerifyData(data, signature)))
                        throw new Exception("Signature verification failed.");
                }
                Console.WriteLine((bclAlgorithm?.Name ?? algorithm.ToString()) + "=PASS");
            }
            string path = NativePath() ?? throw new Exception("No loaded SymCrypt module.");
            Console.WriteLine("nativePath=" + path);
            using (SHA256 sha = SHA256.Create())
            using (Stream stream = File.OpenRead(path))
                Console.WriteLine("nativeSha256=" + BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", ""));
            return 0;
        }
        catch (Exception failure)
        {
            Console.Error.WriteLine("FAIL type=" + failure.GetType().FullName + "; hresult=" + failure.HResult);
            if (failure is SymCryptException crypto) Console.Error.WriteLine("stage=" + crypto.Stage);
            return 1;
        }
    }

    private static string NativePath() => Process.GetCurrentProcess().Modules.Cast<ProcessModule>()
        .Select(module => module.FileName).FirstOrDefault(path =>
            Path.GetFileName(path).Equals("symcrypt.dll", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(path).StartsWith("libsymcrypt.so", StringComparison.Ordinal));
}

#if NETFRAMEWORK
public sealed class PackageProbe : MarshalByRefObject
{
    public int Run() => Program.Main(Array.Empty<string>());
}
#endif

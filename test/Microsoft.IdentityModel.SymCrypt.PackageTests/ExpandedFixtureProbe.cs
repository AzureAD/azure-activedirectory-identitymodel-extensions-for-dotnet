// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using Microsoft.IdentityModel.SymCrypt;

#pragma warning disable SYSLIB5006 // Package-only interop fixture; private bytes use anonymous pipes, never files.
internal static class ExpandedFixtureProbe
{
    internal static int VerifyChild(string childAssembly)
    {
        if (!MLDsa.IsSupported)
        {
            Console.WriteLine("expanded-fixture-interop=SKIP; parent runtime does not support .NET ML-DSA");
            return 0;
        }

        foreach (MLDsaAlgorithm algorithm in new[] { MLDsaAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87 })
            using (MLDsa original = MLDsa.GenerateKey(algorithm))
            using (var child = Process.Start(new ProcessStartInfo("dotnet", "\"" + childAssembly + "\" expanded-fixture")
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            }))
            {
                byte[] expanded = original.ExportMLDsaPrivateKey();
                try
                {
                    using (var input = new BinaryWriter(child.StandardInput.BaseStream))
                    {
                        input.Write(algorithm == MLDsaAlgorithm.MLDsa44 ? 44 : algorithm == MLDsaAlgorithm.MLDsa65 ? 65 : 87);
                        input.Write(expanded);
                        input.Write(original.ExportMLDsaPublicKey());
                    }
                }
                finally { Array.Clear(expanded, 0, expanded.Length); }
                byte[] signature;
                using (var output = new BinaryReader(child.StandardOutput.BaseStream))
                    signature = output.ReadBytes(algorithm.SignatureSizeInBytes);
                string diagnostics = child.StandardError.ReadToEnd();
                child.WaitForExit();
                if (child.ExitCode != 0 || !original.VerifyData(new byte[] { 1, 2, 3 }, signature))
                    throw new Exception("Expanded-fixture child failed: " + diagnostics);
                Console.WriteLine(algorithm.Name + ": expanded-fixture-interop=PASS; certificate-acquisition=NOT_TESTED");
                Console.WriteLine(diagnostics);
            }
        return 0;
    }

    internal static int SignFromPipe()
    {
        using (var input = new BinaryReader(Console.OpenStandardInput()))
        {
            int bits = input.ReadInt32();
            MLDsaAlgorithm algorithm = bits == 44 ? MLDsaAlgorithm.MLDsa44 : bits == 65 ? MLDsaAlgorithm.MLDsa65 :
                bits == 87 ? MLDsaAlgorithm.MLDsa87 : throw new ArgumentException("Unknown fixture algorithm.");
            SymCryptSignatureAlgorithm nativeAlgorithm = bits == 44 ? SymCryptSignatureAlgorithm.MlDsa44 :
                bits == 65 ? SymCryptSignatureAlgorithm.MlDsa65 : SymCryptSignatureAlgorithm.MlDsa87;
            byte[] expanded = input.ReadBytes(algorithm.PrivateKeySizeInBytes);
            try
            {
                byte[] publicKey = input.ReadBytes(algorithm.PublicKeySizeInBytes);
                using var key = SymCryptSigningKey.ImportPrivateKey(nativeAlgorithm, expanded);
                if (!publicKey.SequenceEqual(key.ExportPublicKey())) throw new Exception("Imported key does not match the fixture.");
                byte[] signature = key.SignData(new byte[] { 1, 2, 3 });
                using (Stream output = Console.OpenStandardOutput()) output.Write(signature, 0, signature.Length);
            }
            finally { Array.Clear(expanded, 0, expanded.Length); }
        }
        return 0;
    }

}

// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using Microsoft.IdentityModel.SymCrypt;

#pragma warning disable SYSLIB5006 // Package-only interop fixture; private bytes use anonymous pipes, never files.
internal static class ExpandedFixtureProbe
{
    internal static int VerifyChild(string childAssembly)
    {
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
            using (var key = new FixtureKey(algorithm, input.ReadBytes(algorithm.PrivateKeySizeInBytes), input.ReadBytes(algorithm.PublicKeySizeInBytes)))
            {
                byte[] signature = SymCryptMlDsa.SignData(key, key.PublicKey, new byte[] { 1, 2, 3 });
                using (Stream output = Console.OpenStandardOutput()) output.Write(signature, 0, signature.Length);
            }
        }
        return 0;
    }

    private sealed class FixtureKey : MLDsa
    {
        private readonly byte[] _expanded;
        internal readonly byte[] PublicKey;
        internal FixtureKey(MLDsaAlgorithm algorithm, byte[] expanded, byte[] publicKey) : base(algorithm)
        { _expanded = expanded; PublicKey = publicKey; }
        protected override void Dispose(bool disposing) { Array.Clear(_expanded, 0, _expanded.Length); base.Dispose(disposing); }
        protected override void ExportMLDsaPrivateKeyCore(Span<byte> destination) => _expanded.AsSpan().CopyTo(destination);
        protected override void ExportMLDsaPublicKeyCore(Span<byte> destination) => PublicKey.AsSpan().CopyTo(destination);
        protected override void ExportMLDsaPrivateSeedCore(Span<byte> destination) => throw new NotSupportedException();
        protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten) => throw new NotSupportedException();
        protected override void SignDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, Span<byte> destination) => throw new NotSupportedException();
        protected override bool VerifyDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
        protected override void SignPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string oid, Span<byte> destination) => throw new NotSupportedException();
        protected override bool VerifyPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string oid, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
        protected override void SignMuCore(ReadOnlySpan<byte> mu, Span<byte> destination) => throw new NotSupportedException();
        protected override bool VerifyMuCore(ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
    }
}

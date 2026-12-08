// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Xunit;

namespace Microsoft.IdentityModel.SymCrypt.Tests
{
#pragma warning disable SYSLIB5006 // Exercise the BCL ML-DSA contract.
    public class SymCryptMlDsaTests
    {
        private static MLDsaAlgorithm Algorithm(int bits) => bits switch
        {
            44 => MLDsaAlgorithm.MLDsa44,
            65 => MLDsaAlgorithm.MLDsa65,
            _ => MLDsaAlgorithm.MLDsa87
        };

        [Theory]
        [InlineData(44)]
        [InlineData(65)]
        [InlineData(87)]
        [Trait("SymCryptNative", "true")]
        public void SeedOriginAndExpandedOnlyKeysCrossVerify(int bits)
        {
            // Arrange. Required native tests deliberately fail, rather than silently skip.
            Assert.True(MLDsa.IsSupported, "This lane requires an ML-DSA-capable independent provider.");
            using (MLDsa generated = MLDsa.GenerateKey(Algorithm(bits)))
            {
                byte[] expanded = generated.ExportMLDsaPrivateKey();
                try
                {
                    using (MLDsa seedless = MLDsa.ImportMLDsaPrivateKey(Algorithm(bits), expanded))
                    using (MLDsa wrongKey = MLDsa.GenerateKey(Algorithm(bits)))
                    using (MLDsa verifier = MLDsa.ImportMLDsaPublicKey(Algorithm(bits), generated.ExportMLDsaPublicKey()))
                    {
                        foreach (MLDsa key in new[] { generated, seedless })
                            foreach (byte[] data in new[] { Array.Empty<byte>(), new byte[] { 1, 2, 3 } })
                            {
                                byte[] publicKey = key.ExportMLDsaPublicKey();
                                byte[] originalPublic = (byte[])publicKey.Clone();
                                byte[] originalData = (byte[])data.Clone();
                                // Act
                                byte[] signature = SymCryptMlDsa.SignData(key, publicKey, data);
                                // Assert: independent provider, ownership, context, wrong data/signature/key.
                                Assert.Equal(key.Algorithm.SignatureSizeInBytes, signature.Length);
                                Assert.True(verifier.VerifyData(data, signature));
                                Assert.False(verifier.VerifyData(data, signature, new byte[] { 1 }));
                                Assert.False(verifier.VerifyData(new byte[] { 9 }, signature));
                                Assert.False(wrongKey.VerifyData(data, signature));
                                Assert.Equal(originalPublic, publicKey);
                                Assert.Equal(originalData, data);
                                Assert.True(verifier.VerifyData(data, key.SignData(data)));
                                signature[0] ^= 1;
                                Assert.False(verifier.VerifyData(data, signature));
                            }
                        Assert.Throws<CryptographicException>(() => seedless.ExportMLDsaPrivateSeed());
                    }
                }
                finally { Array.Clear(expanded, 0, expanded.Length); }
            }
        }

        [Fact]
        public void NullAndRawLengthChecksPrecedeNativeInitialization()
        {
            using (var key = new DeniedKey())
            {
                Assert.Throws<ArgumentNullException>(() => SymCryptMlDsa.SignData(null, new byte[0], new byte[0]));
                Assert.Throws<ArgumentNullException>(() => SymCryptMlDsa.SignData(key, null, new byte[0]));
                Assert.Throws<ArgumentNullException>(() => SymCryptMlDsa.SignData(key, new byte[1312], null));
                Assert.Throws<ArgumentException>(() => SymCryptMlDsa.SignData(key, new byte[1311], new byte[0]));
                Assert.Equal(0, key.Exports);
            }
        }

        [Fact]
        [Trait("SymCryptNative", "true")]
        public void ExportFailurePreservesCauseAndBorrowedKey()
        {
            using (var key = new DeniedKey())
            {
                SymCryptException error = Assert.Throws<SymCryptException>(() =>
                    SymCryptMlDsa.SignData(key, new byte[1312], Array.Empty<byte>()));
                Assert.Equal(SymCryptFailureStage.Export, error.Stage);
                Assert.Same(key.Failure, error.InnerException);
                Assert.DoesNotContain("SENSITIVE", error.Message);
                Assert.Equal(1, key.Exports);
                Assert.False(key.Disposed);
            }
        }

#if NETFRAMEWORK
        [Theory]
        [InlineData(44)]
        [InlineData(65)]
        [InlineData(87)]
        [Trait("SymCryptNative", "true")]
        public void CngNonexportablePolicyIsPreserved(int bits)
        {
            var parameters = new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None };
            parameters.Parameters.Add(new CngProperty("ParameterSetName",
                System.Text.Encoding.Unicode.GetBytes(bits.ToString(System.Globalization.CultureInfo.InvariantCulture) + "\0"),
                CngPropertyOptions.None));
            using (CngKey provider = CngKey.Create(new CngAlgorithm("ML-DSA"), "SymCrypt-Policy-Test-" + Guid.NewGuid().ToString("N"), parameters))
            try
            {
                using (MLDsa key = new MLDsaCng(provider))
                {
                    byte[] data = new byte[] { 1 };
                    byte[] publicKey = key.ExportMLDsaPublicKey();
                    SymCryptException failure = Assert.Throws<SymCryptException>(() => SymCryptMlDsa.SignData(key, publicKey, data));
                    Assert.Equal(SymCryptFailureStage.Export, failure.Stage);
                    Assert.Equal(CngExportPolicies.None, provider.ExportPolicy);
                    Assert.True(key.VerifyData(data, key.SignData(data)));
                }
            }
            finally { provider.Delete(); }
        }
#endif

        [Fact]
        [Trait("SymCryptNative", "true")]
        public void MismatchedAndDisposedKeysFailWithoutReplacingCredential()
        {
            using (MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44))
            using (MLDsa different = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44))
            {
                byte[] publicKey = different.ExportMLDsaPublicKey();
                Assert.Equal(SymCryptFailureStage.KeyImport, Assert.Throws<SymCryptException>(() =>
                    SymCryptMlDsa.SignData(key, publicKey, new byte[] { 1 })).Stage);
                key.Dispose();
                SymCryptException error = Assert.Throws<SymCryptException>(() =>
                    SymCryptMlDsa.SignData(key, publicKey, new byte[] { 1 }));
                Assert.IsType<ObjectDisposedException>(error.InnerException);
            }
        }

        [Theory]
        [InlineData(44)]
        [InlineData(65)]
        [InlineData(87)]
        [Trait("SymCryptNative", "true")]
        public void ConcurrentCallsHaveIndependentHandles(int bits)
        {
            Parallel.For(0, 16, _ =>
            {
                using (MLDsa key = MLDsa.GenerateKey(Algorithm(bits)))
                {
                    byte[] data = new byte[] { 1, 2, 3 };
                    byte[] signature = SymCryptMlDsa.SignData(key, key.ExportMLDsaPublicKey(), data);
                    Assert.True(key.VerifyData(data, signature));
                }
            });
        }

        [Theory]
        [InlineData(true, @"C:\host", true)]
        [InlineData(true, @"\\server\share", true)]
        [InlineData(true, "C:relative", false)]
        [InlineData(true, @"\current-drive", false)]
        [InlineData(false, "/host/extracted", true)]
        [InlineData(false, "relative", false)]
        public void NativeProbePathsAreAbsolute(bool windows, string path, bool expected) =>
            Assert.Equal(expected, Invoke("IsFullyQualifiedNativePath", path, windows));

        [Theory]
        [InlineData(false, false, "x64", SymCryptFailureStage.Platform)]
        [InlineData(true, false, "x86", SymCryptFailureStage.Architecture)]
        public void UnsupportedTargetsReportTypedStage(bool windows, bool linux, string architecture, SymCryptFailureStage stage)
        {
            var error = Assert.Throws<TargetInvocationException>(() => Invoke("GetRuntimeIdentifier", windows, linux, architecture));
            Assert.Equal(stage, Assert.IsType<SymCryptException>(error.InnerException).Stage);
        }

        [Theory]
        [InlineData(SymCryptFailureStage.Abi)]
        [InlineData(SymCryptFailureStage.KeyImport)]
        [InlineData(SymCryptFailureStage.Signing)]
        public void NativeErrorsRetainStageAndCode(SymCryptFailureStage stage)
        {
            var error = Assert.Throws<TargetInvocationException>(() => Invoke("Check", 0x8001U, stage));
            SymCryptException typed = Assert.IsType<SymCryptException>(error.InnerException);
            Assert.Equal(stage, typed.Stage);
            Assert.Equal(0x8001U, typed.NativeErrorCode);
            Assert.Empty(typed.Data);
        }

        [Theory]
        [InlineData("allocation")]
        [InlineData("import")]
        [InlineData("signing")]
        [InlineData("export")]
        [Trait("SymCryptNative", "true")]
        public void NativeFailuresClearExpandedBytesAndReleaseAllocatedHandles(string failure)
        {
            using (MLDsa generated = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44))
            using (var denied = new DeniedKey())
            {
                // This class runs serially. Restore every private delegate even when an assertion fails.
                object lazy = typeof(SymCryptMlDsa).GetField("s_api", BindingFlags.NonPublic | BindingFlags.Static).GetValue(null);
                object api = lazy.GetType().GetProperty("Value").GetValue(lazy);
                string[] names = { "_allocate", "_free", "SetValue", "Sign" };
                FieldInfo[] fields = names.Select(name => api.GetType().GetField(name,
                    BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance)).ToArray();
                Delegate[] originals = fields.Select(field => (Delegate)field.GetValue(api)).ToArray();
                int allocations = 0, frees = 0;
                byte[] exported = null;
                Func<int, IntPtr> allocate = parameter =>
                {
                    if (failure == "allocation") return IntPtr.Zero;
                    allocations++;
                    return (IntPtr)originals[0].DynamicInvoke(parameter);
                };
                Action<IntPtr> free = pointer => { frees++; originals[1].DynamicInvoke(pointer); };
                Func<byte[], UIntPtr, int, uint, SafeHandle, uint> import = (source, size, format, flags, handle) =>
                {
                    exported = source;
                    return failure == "import" ? 0x8001U :
                        (uint)originals[2].DynamicInvoke(source, size, format, flags, handle);
                };
                Func<SafeHandle, byte[], UIntPtr, IntPtr, UIntPtr, uint, byte[], UIntPtr, uint> sign =
                    (handle, data, size, context, contextSize, flags, signature, signatureSize) => 0x8002U;
                Delegate[] replacements = { allocate, free, import, sign };
                try
                {
                    for (int i = 0; i < fields.Length; i++)
                        fields[i].SetValue(api, Delegate.CreateDelegate(fields[i].FieldType, replacements[i].Target, replacements[i].Method));
                    SymCryptException error = Assert.Throws<SymCryptException>(() => SymCryptMlDsa.SignData(
                        failure == "export" ? denied : generated, generated.ExportMLDsaPublicKey(), new byte[] { 1 }));
                    Assert.Equal(failure == "signing" ? SymCryptFailureStage.Signing :
                        failure == "export" ? SymCryptFailureStage.Export : SymCryptFailureStage.KeyImport, error.Stage);
                    Assert.Equal(allocations, frees);
                    if (failure == "allocation") Assert.IsType<OutOfMemoryException>(error.InnerException);
                    if (failure == "import" || failure == "signing")
                    {
                        Assert.NotNull(exported);
                        Assert.All(exported, value => Assert.Equal((byte)0, value));
                        Assert.Equal(failure == "import" ? 0x8001U : 0x8002U, error.NativeErrorCode);
                    }
                    Assert.False(denied.Disposed);
                }
                finally
                {
                    for (int i = 0; i < fields.Length; i++) fields[i].SetValue(api, originals[i]);
                }
            }
        }

        [Fact]
        [Trait("SymCryptNative", "true")]
        public void PartiallyWrittenExportBufferIsClearedWhenProviderThrows()
        {
            using (MLDsa warmup = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44))
                SymCryptMlDsa.SignData(warmup, warmup.ExportMLDsaPublicKey(), Array.Empty<byte>());

            using (var key = new DeniedKey { CaptureBuffer = true })
            {
                // Keep the captured address valid after the product frees its pin. No GC, async work,
                // or native pointer dereference is permitted outside this short test-only region.
                Assert.True(GC.TryStartNoGCRegion(16 * 1024 * 1024));
                try
                {
                    SymCryptException failure = Assert.Throws<SymCryptException>(() =>
                        SymCryptMlDsa.SignData(key, new byte[1312], Array.Empty<byte>()));
                    Assert.Same(key.Failure, failure.InnerException);
                    Assert.NotEqual(IntPtr.Zero, key.BufferAddress);
                    byte[] observed = new byte[key.Algorithm.PrivateKeySizeInBytes];
                    Marshal.Copy(key.BufferAddress, observed, 0, observed.Length);
                    Assert.All(observed, value => Assert.Equal((byte)0, value));
                    Assert.False(key.Disposed);
                }
                finally { key.BufferAddress = IntPtr.Zero; GC.EndNoGCRegion(); }
            }
        }

        private static object Invoke(string method, params object[] args) =>
            typeof(SymCryptMlDsa).GetMethod(method, BindingFlags.NonPublic | BindingFlags.Static).Invoke(null, args);

        private sealed class DeniedKey : MLDsa
        {
            internal readonly Exception Failure = new CryptographicException("SENSITIVE_PROVIDER_MESSAGE");
            internal int Exports;
            internal bool Disposed;
            internal bool CaptureBuffer;
            internal IntPtr BufferAddress;
            internal DeniedKey() : base(MLDsaAlgorithm.MLDsa44) { }
            protected override void Dispose(bool disposing) { Disposed = true; base.Dispose(disposing); }
            protected override unsafe void ExportMLDsaPrivateKeyCore(Span<byte> destination)
            {
                Exports++;
                destination.Fill(0xAA);
                if (CaptureBuffer)
                    fixed (byte* address = destination) BufferAddress = (IntPtr)address;
                throw Failure;
            }
            protected override void ExportMLDsaPublicKeyCore(Span<byte> destination) => throw new NotSupportedException();
            protected override void ExportMLDsaPrivateSeedCore(Span<byte> destination) => throw new NotSupportedException();
            protected override bool TryExportPkcs8PrivateKeyCore(Span<byte> destination, out int bytesWritten) => throw new NotSupportedException();
            protected override void SignDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, Span<byte> destination) => throw new InvalidOperationException("Explicit SymCrypt signing must not invoke native signing.");
            protected override bool VerifyDataCore(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
            protected override void SignPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string oid, Span<byte> destination) => throw new NotSupportedException();
            protected override bool VerifyPreHashCore(ReadOnlySpan<byte> hash, ReadOnlySpan<byte> context, string oid, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
            protected override void SignMuCore(ReadOnlySpan<byte> mu, Span<byte> destination) => throw new NotSupportedException();
            protected override bool VerifyMuCore(ReadOnlySpan<byte> mu, ReadOnlySpan<byte> signature) => throw new NotSupportedException();
        }
    }
#pragma warning restore SYSLIB5006
}

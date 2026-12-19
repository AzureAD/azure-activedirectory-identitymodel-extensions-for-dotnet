// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

using System;
using System.Reflection;
using Xunit;

namespace Microsoft.IdentityModel.SymCrypt.Tests
{
    public class SymCryptNativeModuleTests
    {
        [Fact]
        public void SeedImportRejectsInvalidInputs()
        {
            Assert.Throws<ArgumentOutOfRangeException>("algorithm",
                () => SymCryptSigningKey.ImportPrivateSeed(SymCryptSignatureAlgorithm.MlDsa44EcdsaP256Sha256, new byte[32]));
            Assert.Throws<ArgumentException>("privateSeed",
                () => SymCryptSigningKey.ImportPrivateSeed(SymCryptSignatureAlgorithm.MlDsa44, new byte[31]));
        }

        [Theory]
        [InlineData(true, @"C:\host\extracted", true)]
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

        private static object Invoke(string method, params object[] args) =>
            typeof(SymCryptSigningKey).Assembly.GetType("Microsoft.IdentityModel.SymCrypt.SymCryptNativeModule", throwOnError: true)
                .GetMethod(method, BindingFlags.NonPublic | BindingFlags.Static).Invoke(null, args);
    }
}

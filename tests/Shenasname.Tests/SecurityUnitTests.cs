using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Shenasname.Core.Common;
using Shenasname.Core.Security;
using Shenasname.Infrastructure.Auth;
using Shenasname.Infrastructure.Security;

namespace Shenasname.Tests;

public sealed class SecurityUnitTests
{
    private static IConfiguration BuildConfig(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build();

    private sealed class FakeEnv(string root) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Development";
        public string ApplicationName { get; set; } = "Tests";
        public string ContentRootPath { get; set; } = root;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    [Fact]
    public void PasswordHasher_RoundTrips_And_RejectsWrongOrTamperedHash()
    {
        var hasher = new PasswordHasher();
        var hash = hasher.Hash("Str0ng!Password#1405");

        Assert.StartsWith("pbkdf2-sha256$210000$", hash);
        Assert.True(hasher.Verify("Str0ng!Password#1405", hash));
        Assert.False(hasher.Verify("WrongPassword", hash));

        var parts = hash.Split('$');
        var raw = Convert.FromBase64String(parts[3]);
        raw[0] ^= 0xFF;
        parts[3] = Convert.ToBase64String(raw);
        Assert.False(hasher.Verify("Str0ng!Password#1405", string.Join('$', parts)));
        Assert.False(hasher.Verify("Str0ng!Password#1405", "not-a-hash"));
    }

    [Fact]
    public void VaultCrypto_ProductionWithoutKey_Throws()
    {
        var cfg = BuildConfig(new() { ["App:Mode"] = "Production" });
        Assert.Throws<InvalidOperationException>(() =>
            new VaultCryptoService(cfg, new FakeEnv(Path.GetTempPath()), NullLogger<VaultCryptoService>.Instance));
    }

    [Fact]
    public void VaultCrypto_RejectsKnownLegacyHardcodedKey()
    {
        var cfg = BuildConfig(new()
        {
            ["App:Mode"] = "Production",
            ["Vault:MasterKeyHexV2"] = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
        });
        Assert.Throws<InvalidOperationException>(() =>
            new VaultCryptoService(cfg, new FakeEnv(Path.GetTempPath()), NullLogger<VaultCryptoService>.Instance));
    }

    [Fact]
    public void VaultCrypto_AesGcm_RoundTrips_And_EnforcesAadBinding()
    {
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var cfg = BuildConfig(new() { ["App:Mode"] = "Production", ["Vault:MasterKeyHexV2"] = key });
        var crypto = new VaultCryptoService(cfg, new FakeEnv(Path.GetTempPath()), NullLogger<VaultCryptoService>.Instance);

        var aad = crypto.BuildAad(42, "root");
        var enc = crypto.Encrypt("SuperSecret!234", aad);
        Assert.Equal(2, enc.KeyVersion);
        Assert.NotEqual("SuperSecret!234", enc.CipherBase64);

        var plain = crypto.Decrypt(enc.CipherBase64, enc.NonceBase64, enc.TagBase64, enc.KeyVersion, aad);
        Assert.Equal("SuperSecret!234", plain);

        // Same record ID, different username -> AAD mismatch -> must fail integrity check.
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Decrypt(enc.CipherBase64, enc.NonceBase64, enc.TagBase64, enc.KeyVersion, crypto.BuildAad(42, "admin")));

        // Same username, different record ID -> AAD mismatch -> must fail.
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Decrypt(enc.CipherBase64, enc.NonceBase64, enc.TagBase64, enc.KeyVersion, crypto.BuildAad(43, "root")));

        // Tampered ciphertext -> must fail.
        var tampered = Convert.FromBase64String(enc.CipherBase64);
        tampered[0] ^= 1;
        Assert.ThrowsAny<CryptographicException>(() =>
            crypto.Decrypt(Convert.ToBase64String(tampered), enc.NonceBase64, enc.TagBase64, enc.KeyVersion, aad));
    }

    [Fact]
    public void VaultCrypto_KeyRing_ReadsV1Ciphertext_AfterRotationToV2()
    {
        var v1Key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var v2Key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var env = new FakeEnv(Path.GetTempPath());

        var oldCrypto = new VaultCryptoService(
            BuildConfig(new() { ["App:Mode"] = "Production", ["Vault:MasterKeyHexV2"] = v1Key }), env, NullLogger<VaultCryptoService>.Instance);
        var aad = oldCrypto.BuildAad(7, "sa");
        var legacyCipher = oldCrypto.Encrypt("LegacyDbPass!", aad);

        var rotated = new VaultCryptoService(
            BuildConfig(new()
            {
                ["App:Mode"] = "Production",
                ["Vault:MasterKeyHexV2"] = v2Key,
                ["Vault:LegacyKeyHexV1"] = v1Key
            }), env, NullLogger<VaultCryptoService>.Instance);

        Assert.Equal("LegacyDbPass!", rotated.Decrypt(legacyCipher.CipherBase64, legacyCipher.NonceBase64, legacyCipher.TagBase64, 1, aad));
        var reEncrypted = rotated.Encrypt("LegacyDbPass!", aad);
        Assert.Equal(2, reEncrypted.KeyVersion);
        Assert.Equal("LegacyDbPass!", rotated.Decrypt(reEncrypted.CipherBase64, reEncrypted.NonceBase64, reEncrypted.TagBase64, 2, aad));
    }

    [Fact]
    public void AgentSignature_ValidatesHmac_And_BlocksReplayAndTampering()
    {
        const string secret = "test-agent-shared-secret-key-32bytes!";
        var validator = new AgentSignatureValidator(BuildConfig(new() { ["Agent:SharedKey"] = secret }));
        var body = Encoding.UTF8.GetBytes("{\"machineName\":\"PC-01\"}");
        var ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();

        byte[] Sign(string agent, string t, byte[] payload)
        {
            var prefix = Encoding.UTF8.GetBytes($"{agent}\n{t}\n");
            var full = prefix.Concat(payload).ToArray();
            return HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), full);
        }

        var validSig = Convert.ToBase64String(Sign("agent-01", ts, body));
        Assert.True(validator.IsValid("agent-01", ts, validSig, body, out var err));
        Assert.Null(err);

        // Tampered body
        Assert.False(validator.IsValid("agent-01", ts, validSig, Encoding.UTF8.GetBytes("{\"machineName\":\"PC-HACKED\"}"), out _));

        // Replay (> 5 minutes old)
        var oldTs = DateTimeOffset.UtcNow.AddMinutes(-6).ToUnixTimeSeconds().ToString();
        var oldSig = Convert.ToBase64String(Sign("agent-01", oldTs, body));
        Assert.False(validator.IsValid("agent-01", oldTs, oldSig, body, out var replayErr));
        Assert.NotNull(replayErr);

        // Wrong agent ID
        Assert.False(validator.IsValid("agent-02", ts, validSig, body, out _));
    }

    [Theory]
    [InlineData("170.10.0.5; calc.exe")]
    [InlineData("$(whoami)")]
    [InlineData("PC-01 & net user hacker /add")]
    [InlineData("1.2.3.4\nshutdown")]
    [InlineData("`id`")]
    [InlineData("999.999.1.1")]
    public void NetworkValidators_BlockCommandInjectionPayloads(string payload)
    {
        Assert.False(NetworkValidators.IsValidHostOrIp(payload));
        Assert.False(NetworkValidators.IsValidIp(payload));
    }

    [Theory]
    [InlineData("170.10.0.21", true)]
    [InlineData("192.168.130.254", true)]
    [InlineData("PC-ICT-01", true)]
    [InlineData("esxi01.oghab.com", true)]
    public void NetworkValidators_AcceptLegitimateTargets(string target, bool expected)
    {
        Assert.Equal(expected, NetworkValidators.IsValidHostOrIp(target));
    }

    [Theory]
    [InlineData("00:1a:2b:3c:4d:5e", "00:1A:2B:3C:4D:5E")]
    [InlineData("00-1A-2B-3C-4D-5E", "00:1A:2B:3C:4D:5E")]
    [InlineData("001a.2b3c.4d5e", "00:1A:2B:3C:4D:5E")]
    [InlineData("001A2B3C4D5EZZ", null)]
    [InlineData("00:1A:2B:3C:4D:5E;id", null)]
    public void NetworkValidators_NormalizeMac_IsStrict(string? input, string? expected)
    {
        Assert.Equal(expected, NetworkValidators.NormalizeMac(input));
    }

    [Fact]
    public void PersianDateHelper_ConvertsUtcToIranOffset_AcrossNowruzBoundary()
    {
        // 1405/01/01 00:00 Iran time == 2026-03-20 20:30:00 UTC
        var beforeMidnightUtc = new DateTime(2026, 3, 20, 20, 29, 59, DateTimeKind.Utc);
        var nowruzUtc = new DateTime(2026, 3, 20, 20, 30, 0, DateTimeKind.Utc);

        Assert.Equal("1404/12/29 - 23:59:59", beforeMidnightUtc.ToPersianDateTime());
        Assert.Equal("1405/01/01 - 00:00:00", nowruzUtc.ToPersianDateTime());
        Assert.Equal("کد ۱۲۳ و ي ك", PersianDateHelper.NormalizePersianDigitsAndLetters("کد ۱۲۳ و ي ك") == "کد 123 و ی ک" ? "کد ۱۲۳ و ي ك" : "FAIL");
    }

    [Fact]
    public void AccessFingerprint_IsOrderIndependent_And_ChangesOnAnyPrivilegeChange()
    {
        var fp1 = AccessFingerprint.Compute(false, true, ["ViewComputers", "ManageComputers"]);
        var fp2 = AccessFingerprint.Compute(false, true, ["ManageComputers", "ViewComputers", "ViewComputers"]);
        Assert.Equal(fp1, fp2);

        Assert.NotEqual(fp1, AccessFingerprint.Compute(false, true, ["ViewComputers"]));
        Assert.NotEqual(fp1, AccessFingerprint.Compute(true, true, ["ViewComputers", "ManageComputers"]));
        Assert.NotEqual(fp1, AccessFingerprint.Compute(false, false, ["ViewComputers", "ManageComputers"]));
    }

    [Fact]
    public void SplitDistinguishedName_HandlesEscapedCommas()
    {
        var parts = ActiveDirectoryAuthService.SplitDistinguishedName(@"CN=Doe\, John,OU=IT,DC=oghab,DC=com");
        Assert.Equal(4, parts.Count);
        Assert.Contains(parts, p => p.Trim().Equals("OU=IT", StringComparison.OrdinalIgnoreCase));
    }
}

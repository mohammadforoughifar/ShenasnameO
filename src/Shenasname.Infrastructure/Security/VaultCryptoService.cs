using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Shenasname.Core.Abstractions;

namespace Shenasname.Infrastructure.Security;

/// <summary>
/// AES-256-GCM with versioned key ring and mandatory AAD binding (record id + username).
/// - Production: master key MUST come from environment variable Vault__MasterKeyHexV2 (64 hex chars = 32 random bytes).
/// - Demo: if no key is configured, generates a cryptographically random key once and persists it in App_Data (0600),
///   never hardcoded in source. Known weak/legacy keys (0123456789ABCDEF...) are explicitly rejected.
/// </summary>
public sealed class VaultCryptoService : IVaultCryptoService
{
    public const int CurrentKeyVersion = 2;
    private const string ForbiddenLegacyKey = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    private readonly Dictionary<int, byte[]> _keyRing = new();

    public VaultCryptoService(IConfiguration config, IHostEnvironment env, ILogger<VaultCryptoService> logger)
    {
        var isDemo = string.Equals(config["App:Mode"], "Demo", StringComparison.OrdinalIgnoreCase);

        var v2Hex = config["Vault:MasterKeyHexV2"];
        if (string.IsNullOrWhiteSpace(v2Hex))
        {
            if (!isDemo)
                throw new InvalidOperationException(
                    "متغیر محیطی Vault__MasterKeyHexV2 در حالت عملیاتی الزامی است (۶۴ کاراکتر Hex معادل ۳۲ بایت تصادفی).");

            var dataDir = Path.Combine(env.ContentRootPath, "App_Data");
            Directory.CreateDirectory(dataDir);
            var keyFile = Path.Combine(dataDir, "vault-demo-v2.key");
            if (File.Exists(keyFile))
            {
                v2Hex = (File.ReadAllText(keyFile)).Trim();
            }
            else
            {
                v2Hex = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
                File.WriteAllText(keyFile, v2Hex);
                if (!OperatingSystem.IsWindows())
                    File.SetUnixFileMode(keyFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                logger.LogInformation("یک کلید اصلی تصادفی جدید برای خزانه دمو در App_Data ساخته شد.");
            }
        }

        _keyRing[CurrentKeyVersion] = ParseAndValidateKey(v2Hex, "V2");

        // Optional legacy V1 key allows reading old records and transparently re-encrypting on next save.
        var v1Hex = config["Vault:LegacyKeyHexV1"];
        if (!string.IsNullOrWhiteSpace(v1Hex) && !v1Hex.Equals(ForbiddenLegacyKey, StringComparison.OrdinalIgnoreCase))
            _keyRing[1] = ParseAndValidateKey(v1Hex, "V1");
    }

    private static byte[] ParseAndValidateKey(string hex, string label)
    {
        hex = hex.Trim();
        if (hex.Equals(ForbiddenLegacyKey, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException($"کلید {label} ناامن است (کلید تکراری آسیب‌پذیر نسخه قدیمی). لطفاً کلید تصادفی جدید بسازید.");
        if (hex.Length != 64 || !Uri.IsHexDigit(hex[0]))
            throw new InvalidOperationException($"کلید {label} باید دقیقاً ۶۴ کاراکتر Hex (۳۲ بایت) باشد.");
        try
        {
            return Convert.FromHexString(hex);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException($"کلید {label} باید دقیقاً ۶۴ کاراکتر Hex (۳۲ بایت) باشد.");
        }
    }

    public string BuildAad(int credentialId, string username) =>
        $"VaultCredential:{credentialId}:{username.Trim()}";

    public (string CipherBase64, string NonceBase64, string TagBase64, int KeyVersion) Encrypt(string plaintext, string aad)
    {
        ArgumentException.ThrowIfNullOrEmpty(plaintext);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var aadBytes = Encoding.UTF8.GetBytes(aad);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plainBytes.Length];
        var tag = new byte[16];

        using (var aes = new AesGcm(_keyRing[CurrentKeyVersion], 16))
            aes.Encrypt(nonce, plainBytes, cipher, tag, aadBytes);

        CryptographicOperations.ZeroMemory(plainBytes);
        return (Convert.ToBase64String(cipher), Convert.ToBase64String(nonce), Convert.ToBase64String(tag), CurrentKeyVersion);
    }

    public string Decrypt(string cipherBase64, string nonceBase64, string tagBase64, int keyVersion, string aad)
    {
        if (!_keyRing.TryGetValue(keyVersion, out var key))
            throw new CryptographicException($"نسخه کلید {keyVersion} در حلقه کلیدهای سرور موجود نیست.");

        var cipher = Convert.FromBase64String(cipherBase64);
        var nonce = Convert.FromBase64String(nonceBase64);
        var tag = Convert.FromBase64String(tagBase64);
        var plain = new byte[cipher.Length];
        var aadBytes = Encoding.UTF8.GetBytes(aad);

        using (var aes = new AesGcm(key, 16))
            aes.Decrypt(nonce, cipher, tag, plain, aadBytes); // Throws CryptographicException on tamper / AAD swap

        try { return Encoding.UTF8.GetString(plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}

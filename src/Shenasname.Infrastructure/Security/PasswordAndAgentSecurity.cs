using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Shenasname.Core.Abstractions;

namespace Shenasname.Infrastructure.Security;

public sealed class PasswordHasher : IPasswordHasher
{
    private const int Iterations = 210_000;
    private const int SaltSize = 16;
    private const int KeySize = 32;

    public string Hash(string password)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(password);
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
    }

    public bool Verify(string password, string storedHash)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(storedHash)) return false;
        var parts = storedHash.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256" || !int.TryParse(parts[1], out var iterations)) return false;
        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (FormatException) { return false; }
    }
}

/// <summary>
/// Authenticates Windows inventory agents via HMAC-SHA256 over "{timestamp}\n{rawBody}".
/// Enforces a ±5 minute clock-skew window against replay attacks and uses fixed-time comparison.
/// </summary>
public sealed class AgentSignatureValidator(IConfiguration config) : IAgentSignatureValidator
{
    public bool IsValid(string? agentId, string? timestampHeader, string? signatureBase64, ReadOnlySpan<byte> rawBody, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(timestampHeader) || string.IsNullOrWhiteSpace(signatureBase64))
        {
            error = "هدرهای احراز هویت Agent ناقص است.";
            return false;
        }

        if (!long.TryParse(timestampHeader, out var unixSeconds))
        {
            error = "زمان‌سنج درخواست نامعتبر است.";
            return false;
        }

        var skew = DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
        if (Math.Abs(skew.TotalMinutes) > 5)
        {
            error = "اختلاف ساعت درخواست بیش از ۵ دقیقه است (احتمال Replay).";
            return false;
        }

        var secret = config[$"Agent:Keys:{agentId}"] ?? config["Agent:SharedKey"];
        if (string.IsNullOrWhiteSpace(secret) || secret.Length < 16)
        {
            error = "شناسه Agent یا کلید آن معتبر نیست.";
            return false;
        }

        byte[] provided;
        try { provided = Convert.FromBase64String(signatureBase64); }
        catch (FormatException) { error = "امضا نامعتبر است."; return false; }

        var keyBytes = Encoding.UTF8.GetBytes(secret);
        var prefix = Encoding.UTF8.GetBytes($"{agentId}\n{timestampHeader}\n");
        var payload = new byte[prefix.Length + rawBody.Length];
        prefix.CopyTo(payload, 0);
        rawBody.CopyTo(payload.AsSpan(prefix.Length));

        var expected = HMACSHA256.HashData(keyBytes, payload);
        if (!CryptographicOperations.FixedTimeEquals(expected, provided))
        {
            error = "امضای درخواست معتبر نیست.";
            return false;
        }
        return true;
    }
}

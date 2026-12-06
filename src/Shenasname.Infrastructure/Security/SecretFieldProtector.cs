using Shenasname.Core.Abstractions;

namespace Shenasname.Infrastructure.Security;

/// <summary>
/// Encrypts operational secrets stored outside the Vault (e.g. SNMPv2c community strings on switches / antennas)
/// with the same versioned AES-256-GCM key ring and entity-bound AAD. Plaintext communities are never sent to the UI.
/// </summary>
public sealed class SecretFieldProtector(IVaultCryptoService crypto)
{
    public (string Cipher, string Nonce, string Tag, int Version) Protect(string entityKind, int id, string plaintext) =>
        crypto.Encrypt(plaintext, BuildAad(entityKind, id));

    public string Unprotect(string entityKind, int id, string cipher, string nonce, string tag, int version) =>
        crypto.Decrypt(cipher, nonce, tag, version, BuildAad(entityKind, id));

    private static string BuildAad(string entityKind, int id) => $"SnmpSecret:{entityKind}:{id}";
}

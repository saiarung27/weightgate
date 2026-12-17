#if canImport(Security)
import Foundation
import Security

/// Signs receipts with a P-256 key that lives in the Secure Enclave and
/// never leaves it.
///
/// ```swift
/// let signer = try SecureEnclaveReceiptSigner.loadOrCreate(tag: "com.example.weightgate.receipts")
/// let (verdict, receipt) = try gate.checkAndSign(model: m, signature: s, signer: signer)
/// ```
public final class SecureEnclaveReceiptSigner: ReceiptSigner {
    private let privateKey: SecKey
    public let publicKeySPKIDER: Data

    /// DER prefix of a P-256 SubjectPublicKeyInfo; followed by the 65-byte
    /// uncompressed point that `SecKeyCopyExternalRepresentation` returns.
    static let p256SPKIPrefix = Data([
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ])

    /// Wraps an existing P-256 private key (Secure Enclave or software).
    public init(privateKey: SecKey) throws {
        guard let pub = SecKeyCopyPublicKey(privateKey) else {
            throw WeightgateError.receipt("no public key for this private key")
        }
        var err: Unmanaged<CFError>?
        guard let raw = SecKeyCopyExternalRepresentation(pub, &err) as Data? else {
            throw WeightgateError.receipt("cannot export public key: \(String(describing: err?.takeRetainedValue()))")
        }
        guard raw.count == 65, raw.first == 0x04 else {
            throw WeightgateError.receipt("receipt key must be ECDSA P-256")
        }
        self.privateKey = privateKey
        self.publicKeySPKIDER = Self.p256SPKIPrefix + raw
    }

    /// Finds the key with this application tag, or creates it in the
    /// Secure Enclave.
    public static func loadOrCreate(tag: String) throws -> SecureEnclaveReceiptSigner {
        let tagData = Data(tag.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        var item: CFTypeRef?
        if SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let found = item {
            return try SecureEnclaveReceiptSigner(privateKey: found as! SecKey)
        }
        var err: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, &err)
        else {
            throw WeightgateError.receipt("cannot create access control: \(String(describing: err?.takeRetainedValue()))")
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: access,
            ],
        ]
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw WeightgateError.receipt("cannot create Secure Enclave key: \(String(describing: err?.takeRetainedValue()))")
        }
        return try SecureEnclaveReceiptSigner(privateKey: key)
    }

    public func sign(_ message: Data) throws -> Data {
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(
            privateKey, .ecdsaSignatureMessageX962SHA256, message as CFData, &err) as Data?
        else {
            throw WeightgateError.receipt("signing failed: \(String(describing: err?.takeRetainedValue()))")
        }
        return sig
    }
}
#endif

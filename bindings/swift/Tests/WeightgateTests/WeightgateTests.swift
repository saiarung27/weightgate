import CryptoKit
import Foundation
import Security
import XCTest

@testable import Weightgate

/// Runs against the shared fixtures in tests/fixtures (macOS host).
final class WeightgateTests: XCTestCase {
    let fx = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("tests/fixtures")

    func policy() throws -> String {
        let pem = try String(contentsOf: fx.appendingPathComponent("keys/p256.pub.pem"), encoding: .utf8)
        let obj: [String: Any] = [
            "version": 1,
            "trusted_keys": [["id": "release", "pem": pem]],
            "license": ["on_missing": "allow"],
            "ignore_paths": ["ignore-me"],
            "sigstore": [
                "trusted_root": "production",
                "identities": [[
                    "id": "upstream",
                    "issuer": "https://sigstore.verify.ibm.com/oauth2",
                    "identity": "stefanb@us.ibm.com",
                ]],
            ],
        ]
        return String(data: try JSONSerialization.data(withJSONObject: obj), encoding: .utf8)!
    }

    func testVersion() {
        XCTAssertFalse(WeightGate.version.isEmpty)
    }

    func testKeySignedModelLoadsAndWrongSignatureRefused() throws {
        let gate = try WeightGate(policyJSON: policy())
        let model = fx.appendingPathComponent("models/dir-model")
        let ok = try gate.check(model: model, signature: fx.appendingPathComponent("sigs/dir-model.p256.sig"))
        XCTAssertTrue(ok.isLoaded, ok.detail)
        let bad = try gate.check(model: model, signature: fx.appendingPathComponent("sigs/tiny-llama.gguf.sig"))
        XCTAssertFalse(bad.isLoaded)
        XCTAssertEqual(bad.code, "integrity_mismatch")
    }

    func testSigstoreKeylessModelLoads() throws {
        let gate = try WeightGate(policyJSON: policy())
        let dir = fx.appendingPathComponent("oms-upstream/v1.1.0-sigstore")
        let v = try gate.check(model: dir, signature: dir.appendingPathComponent("model.sig"))
        XCTAssertTrue(v.isLoaded, v.detail)
        XCTAssertTrue(v.json.contains("stefanb@us.ibm.com"))
    }

    func testInvalidPolicyThrows() {
        XCTAssertThrowsError(try WeightGate(policyJSON: #"{"version":1}"#))
    }

    func testTwoStepReceiptWithCryptoKitKey() throws {
        let gate = try WeightGate(policyJSON: policy())
        let key = P256.Signing.PrivateKey()
        let pending = try gate.checkForReceipt(
            model: fx.appendingPathComponent("models/dir-model"),
            signature: fx.appendingPathComponent("sigs/dir-model.p256.sig"),
            context: ["app": "tests"])
        XCTAssertTrue(pending.verdict.isLoaded)
        let sig = try key.signature(for: pending.messageToSign())
        let receipt = try pending.finish(publicKeySPKIDER: key.publicKey.derRepresentation, signature: sig.derRepresentation)
        let body = try WeightGate.verifyReceipt(receipt, publicKeyPEM: key.publicKey.pemRepresentation)
        XCTAssertTrue(body.contains(#""outcome":"loaded""#))

        let other = P256.Signing.PrivateKey()
        let wrong = try other.signature(for: pending.messageToSign())
        XCTAssertThrowsError(try pending.finish(publicKeySPKIDER: key.publicKey.derRepresentation, signature: wrong.derRepresentation))
    }

    func testSecKeySignerWithSoftwareKey() throws {
        // A software SecKey stands in for the Secure Enclave (unavailable on CI).
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        var err: Unmanaged<CFError>?
        let sk = try XCTUnwrap(SecKeyCreateRandomKey(attrs as CFDictionary, &err))
        let signer = try SecureEnclaveReceiptSigner(privateKey: sk)
        XCTAssertEqual(signer.publicKeySPKIDER.count, 91)
        let gate = try WeightGate(policyJSON: policy())
        let (verdict, receipt) = try gate.checkAndSign(
            model: fx.appendingPathComponent("models/dir-model"),
            signature: fx.appendingPathComponent("sigs/tiny-llama.gguf.sig"),
            signer: signer)
        XCTAssertFalse(verdict.isLoaded)
        XCTAssertTrue(receipt.contains("payloadType"))
    }
}

import Foundation
import WeightgateFFI

/// Errors that are not a model refusal: an invalid policy, or a receipt that
/// could not be produced. A refused model is a `Verdict` with
/// `isLoaded == false`, not an error.
public enum WeightgateError: Error, CustomStringConvertible {
    case invalidPolicy(String)
    case invalidArgument
    case receipt(String)
    case internalError(Int32)

    public var description: String {
        switch self {
        case .invalidPolicy(let m): return "invalid policy: \(m)"
        case .invalidArgument: return "invalid argument"
        case .receipt(let m): return "receipt: \(m)"
        case .internalError(let c): return "internal error (\(c))"
        }
    }
}

/// The outcome of a check. Load the model only if `isLoaded` is true.
public struct Verdict: Sendable {
    /// True only if the model passed every check.
    public let isLoaded: Bool
    /// Stable refusal code (e.g. `integrity_mismatch`); empty if loaded.
    public let code: String
    /// Human-readable reason for a refusal; empty if loaded.
    public let detail: String
    /// The full report (signer, root digest, files, licenses) or refusal, as JSON.
    public let json: String
}

/// Signs load receipts with an ECDSA P-256 key.
public protocol ReceiptSigner {
    /// DER SubjectPublicKeyInfo of the P-256 public key.
    var publicKeySPKIDER: Data { get }
    /// ECDSA P-256 / SHA-256 signature over `message` (DER or raw r||s).
    func sign(_ message: Data) throws -> Data
}

/// A decision whose receipt still needs a signature.
public struct PendingReceipt {
    public let verdict: Verdict
    let token: String

    /// The exact bytes to sign with ECDSA P-256 / SHA-256.
    public func messageToSign() throws -> Data {
        var ptr: UnsafeMutablePointer<UInt8>? = nil
        var len = 0
        let rc = wg_receipt_message(token, &ptr, &len)
        guard rc == WG_OK, let p = ptr else { throw WeightgateError.receipt("bad pending receipt") }
        defer { wg_bytes_free(p, len) }
        return Data(bytes: p, count: len)
    }

    /// Builds the signed receipt (a DSSE envelope, JSON). The signature must
    /// verify under the key; this is checked here.
    public func finish(publicKeySPKIDER spki: Data, signature: Data) throws -> String {
        var out: UnsafeMutablePointer<CChar>? = nil
        let rc: Int32 = spki.withUnsafeBytes { k in
            signature.withUnsafeBytes { s in
                wg_receipt_finish(
                    token,
                    k.bindMemory(to: UInt8.self).baseAddress, k.count,
                    s.bindMemory(to: UInt8.self).baseAddress, s.count,
                    &out)
            }
        }
        let text = takeString(out)
        guard rc == WG_OK else { throw WeightgateError.receipt(text) }
        return text
    }
}

/// Checks an AI model before the app loads it: OpenSSF Model Signing
/// signature (pinned key or Sigstore keyless), the exact signed file set,
/// and the license policy. Thread-safe; create one per policy and reuse it.
public final class WeightGate: @unchecked Sendable {
    private let handle: OpaquePointer

    /// Library version, e.g. "0.1.0".
    public static var version: String { String(cString: wg_version()) }

    /// Builds a gate from a JSON policy.
    public init(policyJSON: String) throws {
        var err: UnsafeMutablePointer<CChar>? = nil
        guard let h = wg_gate_new(policyJSON, &err) else {
            throw WeightgateError.invalidPolicy(takeString(err))
        }
        handle = h
    }

    deinit { wg_gate_free(handle) }

    /// Verifies a model file or folder against its OMS signature.
    public func check(model: URL, signature: URL) throws -> Verdict {
        var out: UnsafeMutablePointer<CChar>? = nil
        let rc = wg_gate_check(handle, model.path, signature.path, &out)
        return try verdict(rc, takeString(out))
    }

    /// Verifies a model and prepares a receipt of the decision for a
    /// platform key to sign (receipts are produced for refusals too).
    public func checkForReceipt(model: URL, signature: URL, context: [String: String] = [:]) throws -> PendingReceipt {
        let ctx = try String(data: JSONSerialization.data(withJSONObject: context, options: [.sortedKeys]), encoding: .utf8)
        var out: UnsafeMutablePointer<CChar>? = nil
        var token: UnsafeMutablePointer<CChar>? = nil
        let rc = wg_gate_check_for_receipt(handle, model.path, signature.path, ctx, &out, &token)
        let json = takeString(out)
        let tok = takeString(token)
        if rc == WG_ERR_RECEIPT { throw WeightgateError.receipt(json) }
        return PendingReceipt(verdict: try verdict(rc, json), token: tok)
    }

    /// One-step variant of `checkForReceipt`: signs the receipt right away.
    public func checkAndSign(
        model: URL, signature: URL, context: [String: String] = [:], signer: ReceiptSigner
    ) throws -> (verdict: Verdict, receiptJSON: String) {
        let p = try checkForReceipt(model: model, signature: signature, context: context)
        let sig = try signer.sign(p.messageToSign())
        return (p.verdict, try p.finish(publicKeySPKIDER: signer.publicKeySPKIDER, signature: sig))
    }

    /// Verifies a receipt with the device's receipt public key (PEM) and
    /// returns its body as JSON. Throws if it does not verify.
    public static func verifyReceipt(_ receiptJSON: String, publicKeyPEM: String) throws -> String {
        var out: UnsafeMutablePointer<CChar>? = nil
        let rc = wg_receipt_verify(receiptJSON, publicKeyPEM, &out)
        let text = takeString(out)
        guard rc == WG_OK else { throw WeightgateError.receipt(text) }
        return text
    }

    private func verdict(_ rc: Int32, _ json: String) throws -> Verdict {
        switch rc {
        case WG_OK:
            return Verdict(isLoaded: true, code: "", detail: "", json: json)
        case WG_REFUSED:
            let obj = (try? JSONSerialization.jsonObject(with: Data(json.utf8))) as? [String: Any]
            return Verdict(
                isLoaded: false,
                code: obj?["code"] as? String ?? "",
                detail: obj?["detail"] as? String ?? "",
                json: json)
        case WG_ERR_ARG:
            throw WeightgateError.invalidArgument
        default:
            throw WeightgateError.internalError(rc)
        }
    }
}

/// Copies and frees a string returned by the C library.
func takeString(_ p: UnsafeMutablePointer<CChar>?) -> String {
    guard let p = p else { return "" }
    defer { wg_string_free(p) }
    return String(cString: p)
}

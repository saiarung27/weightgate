//! C ABI for weightgate. The header is `include/weightgate.h`.
//!
//! Rules every function follows:
//! * Strings in are NUL-terminated UTF-8; strings out are allocated here and
//!   must be released with `wg_string_free`.
//! * No panic crosses the boundary: every entry point catches unwinding and
//!   returns `WG_ERR_PANIC`.
//! * A `wg_gate` is immutable after creation and may be used from several
//!   threads at once.

#![allow(clippy::missing_safety_doc)] // documented in the C header

use std::collections::BTreeMap;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use weightgate::{verify_receipt, Gate, PendingReceipt, ReceiptSigner, TrustedKey};

#[cfg(feature = "jni")]
mod jni_api;

/// The model passed: load it.
pub const WG_OK: i32 = 0;
/// The model was refused: do not load it.
pub const WG_REFUSED: i32 = 1;
/// A required argument was NULL or not valid UTF-8 / JSON.
pub const WG_ERR_ARG: i32 = -1;
/// An internal panic was caught (a bug; please report it).
pub const WG_ERR_PANIC: i32 = -2;
/// The receipt could not be signed; nothing should be loaded.
pub const WG_ERR_RECEIPT: i32 = -3;

/// Opaque gate handle.
pub struct WgGate(Gate);

/// Signs a receipt with a platform key (Secure Enclave, Android Keystore).
///
/// `sign` must write an ECDSA P-256/SHA-256 signature of `msg` (DER or raw
/// 64-byte r||s) into `out` (capacity `out_cap`, at least 72 bytes are
/// needed for DER), set `*out_len`, and return 0; non-zero means failure.
#[repr(C)]
pub struct WgSigner {
    /// Passed back to `sign` unchanged.
    pub ctx: *mut c_void,
    /// DER SubjectPublicKeyInfo of the P-256 key.
    pub spki_der: *const u8,
    /// Length of `spki_der`.
    pub spki_der_len: usize,
    /// The signing callback.
    pub sign: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            msg: *const u8,
            msg_len: usize,
            out: *mut u8,
            out_cap: usize,
            out_len: *mut usize,
        ) -> i32,
    >,
}

struct CallbackSigner<'a>(&'a WgSigner);

impl ReceiptSigner for CallbackSigner<'_> {
    fn public_key_spki_der(&self) -> Vec<u8> {
        if self.0.spki_der.is_null() {
            return Vec::new();
        }
        // SAFETY: the caller guarantees spki_der points to spki_der_len bytes.
        unsafe { std::slice::from_raw_parts(self.0.spki_der, self.0.spki_der_len) }.to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let f = self.0.sign.ok_or("no sign callback")?;
        let mut out = vec![0u8; 256];
        let mut len = 0usize;
        // SAFETY: buffers are valid for the given lengths; ctx is the
        // caller's own pointer.
        let rc = unsafe { f(self.0.ctx, message.as_ptr(), message.len(), out.as_mut_ptr(), out.len(), &mut len) };
        if rc != 0 {
            return Err(format!("sign callback returned {rc}"));
        }
        if len == 0 || len > out.len() {
            return Err("sign callback returned an invalid length".into());
        }
        out.truncate(len);
        Ok(out)
    }
}

unsafe fn str_arg<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees a valid NUL-terminated string.
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

unsafe fn put(out: *mut *mut c_char, s: String) {
    if out.is_null() {
        return;
    }
    // Interior NULs cannot occur in serde_json output; fall back to empty.
    let c = CString::new(s).unwrap_or_default();
    // SAFETY: out is non-null and points to writable storage per the API.
    unsafe { *out = c.into_raw() };
}

fn guarded(f: impl FnOnce() -> i32) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(WG_ERR_PANIC)
}

fn outcome_json(r: &weightgate::Result<weightgate::Report>) -> (i32, String) {
    match r {
        Ok(report) => (WG_OK, serde_json::json!({ "outcome": "loaded", "report": report }).to_string()),
        Err(e) => (
            WG_REFUSED,
            serde_json::json!({ "outcome": "refused", "code": e.code(), "detail": e.to_string() }).to_string(),
        ),
    }
}

/// Library version, e.g. "0.1.0". Static; do not free.
#[no_mangle]
pub extern "C" fn wg_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Creates a gate from a JSON policy. Returns NULL on error and, if
/// `err_out` is not NULL, stores a message to free with `wg_string_free`.
#[no_mangle]
pub unsafe extern "C" fn wg_gate_new(policy_json: *const c_char, err_out: *mut *mut c_char) -> *mut WgGate {
    let mut result: *mut WgGate = ptr::null_mut();
    let rc = guarded(|| {
        // SAFETY: forwarded caller contract.
        let Some(json) = (unsafe { str_arg(policy_json) }) else {
            unsafe { put(err_out, "policy_json is NULL or not UTF-8".into()) };
            return WG_ERR_ARG;
        };
        match Gate::from_policy_json(json) {
            Ok(g) => {
                result = Box::into_raw(Box::new(WgGate(g)));
                WG_OK
            }
            Err(e) => {
                unsafe { put(err_out, e.to_string()) };
                WG_ERR_ARG
            }
        }
    });
    if rc == WG_ERR_PANIC {
        unsafe { put(err_out, "internal error".into()) };
    }
    result
}

/// Frees a gate. NULL is ignored.
#[no_mangle]
pub unsafe extern "C" fn wg_gate_free(gate: *mut WgGate) {
    if !gate.is_null() {
        // SAFETY: gate came from wg_gate_new and is freed once.
        drop(unsafe { Box::from_raw(gate) });
    }
}

/// Checks a model. Returns WG_OK (load), WG_REFUSED (do not load) or a
/// negative error. `result_json_out` (optional) receives the report or the
/// refusal as JSON.
#[no_mangle]
pub unsafe extern "C" fn wg_gate_check(
    gate: *const WgGate,
    model_path: *const c_char,
    signature_path: *const c_char,
    result_json_out: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let (Some(g), Some(m), Some(s)) =
            (unsafe { gate.as_ref() }, unsafe { str_arg(model_path) }, unsafe { str_arg(signature_path) })
        else {
            return WG_ERR_ARG;
        };
        let (rc, json) = outcome_json(&g.0.check(m, s));
        unsafe { put(result_json_out, json) };
        rc
    })
}

/// Checks a model and signs a receipt of the decision (for refusals too).
/// `context_json` is an optional JSON object of string values. On
/// WG_OK/WG_REFUSED, `receipt_json_out` receives the DSSE envelope.
#[no_mangle]
pub unsafe extern "C" fn wg_gate_check_and_sign(
    gate: *const WgGate,
    model_path: *const c_char,
    signature_path: *const c_char,
    context_json: *const c_char,
    signer: *const WgSigner,
    result_json_out: *mut *mut c_char,
    receipt_json_out: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let (Some(g), Some(m), Some(s), Some(signer)) =
            (unsafe { gate.as_ref() }, unsafe { str_arg(model_path) }, unsafe { str_arg(signature_path) }, unsafe {
                signer.as_ref()
            })
        else {
            return WG_ERR_ARG;
        };
        let ctx: BTreeMap<String, String> = if context_json.is_null() {
            BTreeMap::new()
        } else {
            match unsafe { str_arg(context_json) }.and_then(|j| serde_json::from_str(j).ok()) {
                Some(c) => c,
                None => return WG_ERR_ARG,
            }
        };
        match g.0.check_and_sign(m, s, &ctx, &CallbackSigner(signer)) {
            Ok(d) => {
                let (rc, json) = outcome_json(&d.result);
                unsafe {
                    put(result_json_out, json);
                    put(receipt_json_out, d.receipt_json);
                }
                rc
            }
            Err(e) => {
                let json = serde_json::json!({ "outcome": "refused", "code": e.code(), "detail": e.to_string() });
                unsafe { put(result_json_out, json.to_string()) };
                WG_ERR_RECEIPT
            }
        }
    })
}

/// Verifies a receipt with a PEM public key. Returns WG_OK if it verifies,
/// WG_REFUSED if not. `result_json_out` receives the receipt body or the
/// reason.
#[no_mangle]
pub unsafe extern "C" fn wg_receipt_verify(
    receipt_json: *const c_char,
    public_key_pem: *const c_char,
    result_json_out: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let (Some(r), Some(k)) = (unsafe { str_arg(receipt_json) }, unsafe { str_arg(public_key_pem) }) else {
            return WG_ERR_ARG;
        };
        let key = match TrustedKey::from_pem("receipt", k) {
            Ok(k) => k,
            Err(_) => return WG_ERR_ARG,
        };
        let (rc, json) = match verify_receipt(r.as_bytes(), &key) {
            Ok(v) => (
                WG_OK,
                serde_json::json!({ "subject": { "name": v.subject_name, "sha256": v.subject_sha256 }, "predicate": v.predicate }),
            ),
            Err(e) => (WG_REFUSED, serde_json::json!({ "error": e.to_string() })),
        };
        unsafe { put(result_json_out, json.to_string()) };
        rc
    })
}

/// Checks a model and prepares a receipt body to be signed later by a
/// platform key (two-step receipts). Returns WG_OK / WG_REFUSED like
/// `wg_gate_check`. `pending_token_out` receives an opaque token for
/// `wg_receipt_message` and `wg_receipt_finish`.
#[no_mangle]
pub unsafe extern "C" fn wg_gate_check_for_receipt(
    gate: *const WgGate,
    model_path: *const c_char,
    signature_path: *const c_char,
    context_json: *const c_char,
    result_json_out: *mut *mut c_char,
    pending_token_out: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let (Some(g), Some(m), Some(s)) =
            (unsafe { gate.as_ref() }, unsafe { str_arg(model_path) }, unsafe { str_arg(signature_path) })
        else {
            return WG_ERR_ARG;
        };
        let ctx = match unsafe { context_arg(context_json) } {
            Some(c) => c,
            None => return WG_ERR_ARG,
        };
        match g.0.check_for_receipt(m, s, &ctx) {
            Ok((result, pending)) => {
                let (rc, json) = outcome_json(&result);
                unsafe {
                    put(result_json_out, json);
                    put(pending_token_out, pending.to_token());
                }
                rc
            }
            Err(e) => {
                unsafe {
                    put(
                        result_json_out,
                        serde_json::json!({ "outcome": "refused", "code": e.code(), "detail": e.to_string() })
                            .to_string(),
                    )
                };
                WG_ERR_RECEIPT
            }
        }
    })
}

/// The exact bytes to sign for a pending receipt (ECDSA P-256 / SHA-256).
/// Free `*msg_out` with `wg_bytes_free(*msg_out, *len_out)`.
#[no_mangle]
pub unsafe extern "C" fn wg_receipt_message(
    pending_token: *const c_char,
    msg_out: *mut *mut u8,
    len_out: *mut usize,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let Some(t) = (unsafe { str_arg(pending_token) }) else { return WG_ERR_ARG };
        if msg_out.is_null() || len_out.is_null() {
            return WG_ERR_ARG;
        }
        let Ok(p) = PendingReceipt::from_token(t) else { return WG_ERR_ARG };
        let boxed: Box<[u8]> = p.message().into_boxed_slice();
        unsafe {
            *len_out = boxed.len();
            *msg_out = Box::into_raw(boxed).cast::<u8>();
        }
        WG_OK
    })
}

/// Frees bytes returned by `wg_receipt_message`. NULL is ignored.
#[no_mangle]
pub unsafe extern "C" fn wg_bytes_free(p: *mut u8, len: usize) {
    if !p.is_null() {
        // SAFETY: p/len came from a Box<[u8]> leaked by this library.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(p, len)) });
    }
}

/// Finishes a pending receipt with the platform's signature over the
/// message (DER or raw r||s) and the signing key's DER SubjectPublicKeyInfo.
/// Returns WG_OK and the DSSE envelope JSON, or WG_ERR_RECEIPT (with the
/// reason in `receipt_json_out`) if the signature does not verify.
#[no_mangle]
pub unsafe extern "C" fn wg_receipt_finish(
    pending_token: *const c_char,
    spki_der: *const u8,
    spki_der_len: usize,
    signature: *const u8,
    signature_len: usize,
    receipt_json_out: *mut *mut c_char,
) -> i32 {
    guarded(|| {
        // SAFETY: forwarded caller contract.
        let Some(t) = (unsafe { str_arg(pending_token) }) else { return WG_ERR_ARG };
        if spki_der.is_null() || signature.is_null() {
            return WG_ERR_ARG;
        }
        let (spki, sig) = unsafe {
            (std::slice::from_raw_parts(spki_der, spki_der_len), std::slice::from_raw_parts(signature, signature_len))
        };
        let Ok(p) = PendingReceipt::from_token(t) else { return WG_ERR_ARG };
        match p.finish(spki, sig) {
            Ok(env) => {
                unsafe { put(receipt_json_out, env) };
                WG_OK
            }
            Err(e) => {
                unsafe { put(receipt_json_out, serde_json::json!({ "error": e.to_string() }).to_string()) };
                WG_ERR_RECEIPT
            }
        }
    })
}

unsafe fn context_arg(context_json: *const c_char) -> Option<BTreeMap<String, String>> {
    if context_json.is_null() {
        return Some(BTreeMap::new());
    }
    // SAFETY: forwarded caller contract.
    unsafe { str_arg(context_json) }.and_then(|j| serde_json::from_str(j).ok())
}

/// Frees a string returned by this library. NULL is ignored.
#[no_mangle]
pub unsafe extern "C" fn wg_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: s came from CString::into_raw in this library.
        drop(unsafe { CString::from_raw(s) });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::{DecodePrivateKey, EncodePublicKey};
    use std::path::Path;

    fn fx(rel: &str) -> String {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(rel).to_str().unwrap().to_owned()
    }

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn take(p: *mut c_char) -> String {
        assert!(!p.is_null());
        let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_owned();
        unsafe { wg_string_free(p) };
        s
    }

    fn policy() -> CString {
        let pem = std::fs::read_to_string(fx("keys/p256.pub.pem")).unwrap();
        c(&serde_json::json!({"version": 1, "trusted_keys": [{"id": "release", "pem": pem}],
            "license": {"on_missing": "allow"}})
        .to_string())
    }

    #[test]
    fn check_ok_refused_and_bad_args() {
        let mut err = ptr::null_mut();
        let g = unsafe { wg_gate_new(policy().as_ptr(), &mut err) };
        assert!(!g.is_null() && err.is_null());
        let mut out = ptr::null_mut();
        let rc = unsafe {
            wg_gate_check(g, c(&fx("models/dir-model")).as_ptr(), c(&fx("sigs/dir-model.p256.sig")).as_ptr(), &mut out)
        };
        assert_eq!(rc, WG_OK);
        assert!(take(out).contains("\"outcome\":\"loaded\""));
        let rc = unsafe {
            wg_gate_check(g, c(&fx("models/dir-model")).as_ptr(), c(&fx("sigs/tiny-llama.gguf.sig")).as_ptr(), &mut out)
        };
        assert_eq!(rc, WG_REFUSED);
        assert!(take(out).contains("integrity_mismatch"));
        assert_eq!(unsafe { wg_gate_check(g, ptr::null(), ptr::null(), ptr::null_mut()) }, WG_ERR_ARG);
        assert_eq!(
            unsafe { wg_gate_check(ptr::null(), c("a").as_ptr(), c("b").as_ptr(), ptr::null_mut()) },
            WG_ERR_ARG
        );
        unsafe { wg_gate_free(g) };

        let g = unsafe { wg_gate_new(c("{\"version\":1}").as_ptr(), &mut err) };
        assert!(g.is_null());
        assert!(take(err).contains("no trusted keys"));
    }

    unsafe extern "C" fn sign_cb(
        ctx: *mut c_void,
        msg: *const u8,
        len: usize,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32 {
        let key = unsafe { &*(ctx as *const p256::ecdsa::SigningKey) };
        let m = unsafe { std::slice::from_raw_parts(msg, len) };
        let sig: p256::ecdsa::Signature = key.sign(m);
        let der = sig.to_der();
        let b = der.as_bytes();
        if b.len() > cap {
            return 1;
        }
        unsafe {
            ptr::copy_nonoverlapping(b.as_ptr(), out, b.len());
            *out_len = b.len();
        }
        0
    }

    #[test]
    fn check_and_sign_through_callback() {
        let g = unsafe { wg_gate_new(policy().as_ptr(), ptr::null_mut()) };
        let sk =
            p256::ecdsa::SigningKey::from_pkcs8_pem(&std::fs::read_to_string(fx("keys/other-p256.priv.pem")).unwrap())
                .unwrap();
        let spki = sk.verifying_key().to_public_key_der().unwrap();
        let signer = WgSigner {
            ctx: &sk as *const _ as *mut c_void,
            spki_der: spki.as_bytes().as_ptr(),
            spki_der_len: spki.as_bytes().len(),
            sign: Some(sign_cb),
        };
        let (mut out, mut receipt) = (ptr::null_mut(), ptr::null_mut());
        let rc = unsafe {
            wg_gate_check_and_sign(
                g,
                c(&fx("models/dir-model")).as_ptr(),
                c(&fx("sigs/dir-model.p256.sig")).as_ptr(),
                c("{\"app\":\"demo\"}").as_ptr(),
                &signer,
                &mut out,
                &mut receipt,
            )
        };
        assert_eq!(rc, WG_OK);
        let _ = take(out);
        let receipt = take(receipt);
        let pem = c(&std::fs::read_to_string(fx("keys/other-p256.pub.pem")).unwrap());
        let mut v = ptr::null_mut();
        assert_eq!(unsafe { wg_receipt_verify(c(&receipt).as_ptr(), pem.as_ptr(), &mut v) }, WG_OK);
        assert!(take(v).contains("\"app\":\"demo\""));

        // A failing callback means no decision is returned as loadable.
        unsafe extern "C" fn fail_cb(
            _: *mut c_void,
            _: *const u8,
            _: usize,
            _: *mut u8,
            _: usize,
            _: *mut usize,
        ) -> i32 {
            7
        }
        let bad = WgSigner { sign: Some(fail_cb), ..signer };
        let mut receipt_out = ptr::null_mut();
        let rc = unsafe {
            wg_gate_check_and_sign(
                g,
                c(&fx("models/dir-model")).as_ptr(),
                c(&fx("sigs/dir-model.p256.sig")).as_ptr(),
                ptr::null(),
                &bad,
                &mut out,
                &mut receipt_out,
            )
        };
        assert!(receipt_out.is_null());
        assert_eq!(rc, WG_ERR_RECEIPT);
        let _ = take(out);
        unsafe { wg_gate_free(g) };
    }

    #[test]
    fn version_is_static_c_string() {
        let v = unsafe { CStr::from_ptr(wg_version()) }.to_str().unwrap();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
    }
}

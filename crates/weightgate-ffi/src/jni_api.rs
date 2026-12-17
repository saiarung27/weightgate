//! JNI entry points for `io.github.saiarung27.weightgate.WeightGate`
//! (bindings/java). Built with `--features jni`.
//!
//! Every entry point runs inside `with_env`, which catches panics; errors
//! become a `WeightGateException` on the Java side. A refused model is not
//! an error: it is returned as a result, like in the C API.

use std::collections::BTreeMap;

use jni::errors::{Error as JniError, ThrowRuntimeExAndDefault};
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString};
use jni::strings::JNIString;
use jni::sys::{jint, jlong};
use jni::{jni_str, Env, EnvUnowned};
use weightgate::{verify_receipt, Gate, PendingReceipt, TrustedKey};

const EXCEPTION: &str = "io/github/saiarung27/weightgate/WeightGateException";

fn throw<T>(env: &mut Env<'_>, msg: impl Into<String>) -> Result<T, JniError> {
    let _ = env.throw_new(JNIString::from(EXCEPTION), JNIString::from(msg.into()));
    Err(JniError::JavaException)
}

fn string_arg(env: &mut Env<'_>, s: &JString<'_>, what: &str) -> Result<String, JniError> {
    if s.is_null() {
        return throw(env, format!("{what} is null"));
    }
    s.try_to_string(env)
}

fn opt_string_arg(env: &mut Env<'_>, s: &JString<'_>) -> Result<Option<String>, JniError> {
    if s.is_null() {
        Ok(None)
    } else {
        s.try_to_string(env).map(Some)
    }
}

fn gate_ref<'a>(env: &mut Env<'_>, handle: jlong) -> Result<&'a Gate, JniError> {
    if handle == 0 {
        return throw(env, "WeightGate is closed");
    }
    // SAFETY: handle came from Box::into_raw in nativeNew and is freed only
    // by nativeFree, which the Java class calls once under a lock.
    Ok(unsafe { &*(handle as *const Gate) })
}

/// Builds the String[] the Java side reads: outcome, code, detail, JSON,
/// pending receipt token (or null).
fn result_array<'l>(
    env: &mut Env<'l>,
    result: &weightgate::Result<weightgate::Report>,
    token: Option<String>,
) -> Result<JObjectArray<'l>, JniError> {
    let (outcome, code, detail, json) = match result {
        Ok(r) => (
            "loaded".to_owned(),
            String::new(),
            String::new(),
            serde_json::json!({ "outcome": "loaded", "report": r }).to_string(),
        ),
        Err(e) => (
            "refused".to_owned(),
            e.code().to_owned(),
            e.to_string(),
            serde_json::json!({ "outcome": "refused", "code": e.code(), "detail": e.to_string() }).to_string(),
        ),
    };
    let arr = env.new_object_array(5, jni_str!("java/lang/String"), JObject::null())?;
    for (i, v) in [Some(outcome), Some(code), Some(detail), Some(json), token].into_iter().enumerate() {
        if let Some(v) = v {
            let s = env.new_string(v)?;
            arr.set_element(env, i, &s)?;
        }
    }
    Ok(arr)
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeVersion<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
) -> JString<'l> {
    unowned
        .with_env(|env| -> Result<_, JniError> { env.new_string(env!("CARGO_PKG_VERSION")) })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeNew<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    policy_json: JString<'l>,
) -> jlong {
    unowned
        .with_env(|env| -> Result<jlong, JniError> {
            let json = string_arg(env, &policy_json, "policyJson")?;
            match Gate::from_policy_json(&json) {
                Ok(g) => Ok(Box::into_raw(Box::new(g)) as jlong),
                Err(e) => throw(env, e.to_string()),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeFree<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    handle: jlong,
) {
    unowned
        .with_env(|_env| -> Result<(), JniError> {
            if handle != 0 {
                // SAFETY: see gate_ref; called exactly once per handle.
                drop(unsafe { Box::from_raw(handle as *mut Gate) });
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeCheck<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    handle: jlong,
    model: JString<'l>,
    signature: JString<'l>,
    context_json: JString<'l>,
    want_receipt: jint,
) -> JObjectArray<'l> {
    unowned
        .with_env(|env| -> Result<JObjectArray<'l>, JniError> {
            let g = gate_ref(env, handle)?;
            let m = string_arg(env, &model, "modelPath")?;
            let s = string_arg(env, &signature, "signaturePath")?;
            if want_receipt == 0 {
                let r = g.check(&m, &s);
                return result_array(env, &r, None);
            }
            let ctx: BTreeMap<String, String> = match opt_string_arg(env, &context_json)? {
                None => BTreeMap::new(),
                Some(j) => match serde_json::from_str(&j) {
                    Ok(c) => c,
                    Err(e) => return throw(env, format!("context must be a JSON object of strings: {e}")),
                },
            };
            match g.check_for_receipt(&m, &s, &ctx) {
                Ok((r, pending)) => result_array(env, &r, Some(pending.to_token())),
                Err(e) => throw(env, e.to_string()),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeReceiptMessage<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    token: JString<'l>,
) -> JByteArray<'l> {
    unowned
        .with_env(|env| -> Result<JByteArray<'l>, JniError> {
            let t = string_arg(env, &token, "token")?;
            match PendingReceipt::from_token(&t) {
                Ok(p) => env.byte_array_from_slice(&p.message()),
                Err(e) => throw(env, e.to_string()),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeReceiptFinish<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    token: JString<'l>,
    spki_der: JByteArray<'l>,
    signature: JByteArray<'l>,
) -> JString<'l> {
    unowned
        .with_env(|env| -> Result<JString<'l>, JniError> {
            let t = string_arg(env, &token, "token")?;
            if spki_der.is_null() || signature.is_null() {
                return throw(env, "public key and signature must not be null");
            }
            let spki = env.convert_byte_array(&spki_der)?;
            let sig = env.convert_byte_array(&signature)?;
            let p = match PendingReceipt::from_token(&t) {
                Ok(p) => p,
                Err(e) => return throw(env, e.to_string()),
            };
            match p.finish(&spki, &sig) {
                Ok(envelope) => env.new_string(envelope),
                Err(e) => throw(env, e.to_string()),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[no_mangle]
pub extern "system" fn Java_io_github_saiarung27_weightgate_WeightGate_nativeVerifyReceipt<'l>(
    mut unowned: EnvUnowned<'l>,
    _class: JClass<'l>,
    receipt_json: JString<'l>,
    public_key_pem: JString<'l>,
) -> JString<'l> {
    unowned
        .with_env(|env| -> Result<JString<'l>, JniError> {
            let r = string_arg(env, &receipt_json, "receiptJson")?;
            let k = string_arg(env, &public_key_pem, "publicKeyPem")?;
            let key = match TrustedKey::from_pem("receipt", &k) {
                Ok(k) => k,
                Err(e) => return throw(env, e.to_string()),
            };
            match verify_receipt(r.as_bytes(), &key) {
                Ok(v) => env.new_string(
                    serde_json::json!({ "subject": { "name": v.subject_name, "sha256": v.subject_sha256 }, "predicate": v.predicate })
                        .to_string(),
                ),
                Err(e) => throw(env, e.to_string()),
            }
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

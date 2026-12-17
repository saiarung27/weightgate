package io.github.saiarung27.weightgate;

import java.util.Map;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Checks an AI model before the app loads it: OpenSSF Model Signing
 * signature (pinned key or Sigstore keyless), the exact signed file set, and
 * the license policy. Optionally produces a signed load receipt.
 *
 * <p>Create one per policy at app start and reuse it; it is thread-safe.
 * Only {@link Result#isLoaded()} means load the model.
 *
 * <pre>{@code
 * try (WeightGate gate = WeightGate.fromPolicyJson(policyJson)) {
 *     WeightGate.Result r = gate.check(modelPath, signaturePath);
 *     if (r.isLoaded()) { loadModel(modelPath); } else { Log.w(TAG, r.detail()); }
 * }
 * }</pre>
 *
 * <p>Requires the native library {@code libweightgate_ffi.so} built with the
 * {@code jni} feature.
 */
public final class WeightGate implements AutoCloseable {
    static {
        System.loadLibrary("weightgate_ffi");
    }

    // Checks share the read lock and run concurrently; close() takes the
    // write lock, so the native gate is never freed while in use.
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private long handle;

    private WeightGate(long handle) {
        this.handle = handle;
    }

    /**
     * Builds a gate from a JSON policy (see the project README).
     *
     * @throws WeightGateException if the policy is invalid
     */
    public static WeightGate fromPolicyJson(String policyJson) {
        return new WeightGate(nativeNew(policyJson));
    }

    /** Library version, e.g. {@code "0.1.0"}. */
    public static String version() {
        return nativeVersion();
    }

    /**
     * Verifies a model file or folder against its OMS signature. Never
     * throws for a refused model: check {@link Result#isLoaded()}.
     *
     * @throws WeightGateException if the gate is closed or a path is null
     */
    public Result check(String modelPath, String signaturePath) {
        lock.readLock().lock();
        try {
            return Result.from(nativeCheck(handle, modelPath, signaturePath, null, 0));
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * Verifies a model and prepares a receipt of the decision, to be signed
     * by a platform key (for example an Android Keystore key behind a
     * biometric prompt). Receipts are produced for refusals too.
     *
     * @param context string values recorded in the receipt (no personal data), or null
     */
    public PendingReceipt checkForReceipt(String modelPath, String signaturePath, Map<String, String> context) {
        String contextJson = context == null ? null : Json.objectOfStrings(context);
        String[] r;
        lock.readLock().lock();
        try {
            r = nativeCheck(handle, modelPath, signaturePath, contextJson, 1);
        } finally {
            lock.readLock().unlock();
        }
        return new PendingReceipt(Result.from(r), r[4]);
    }

    /**
     * One-step variant of {@link #checkForReceipt}: signs the receipt with
     * {@code signer} right away.
     *
     * @return the decision and its signed receipt (a DSSE envelope, JSON)
     * @throws WeightGateException if the receipt cannot be signed; then do not load
     */
    public SignedDecision checkAndSign(
            String modelPath, String signaturePath, Map<String, String> context, ReceiptSigner signer) {
        PendingReceipt p = checkForReceipt(modelPath, signaturePath, context);
        byte[] sig;
        try {
            sig = signer.sign(p.messageToSign());
        } catch (Exception e) {
            throw new WeightGateException("receipt signing failed: " + e.getMessage(), e);
        }
        return new SignedDecision(p.result(), p.finish(signer.publicKeySpkiDer(), sig));
    }

    /**
     * Verifies a receipt with the device's receipt public key (PEM).
     *
     * @return the receipt body as JSON
     * @throws WeightGateException if the receipt does not verify
     */
    public static String verifyReceipt(String receiptJson, String publicKeyPem) {
        return nativeVerifyReceipt(receiptJson, publicKeyPem);
    }

    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            long h = handle;
            handle = 0;
            nativeFree(h);
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** The outcome of a check. */
    public static final class Result {
        private final boolean loaded;
        private final String code;
        private final String detail;
        private final String json;

        private Result(boolean loaded, String code, String detail, String json) {
            this.loaded = loaded;
            this.code = code;
            this.detail = detail;
            this.json = json;
        }

        static Result from(String[] r) {
            return new Result("loaded".equals(r[0]), r[1], r[2], r[3]);
        }

        /** True only if the model passed every check. Load it only then. */
        public boolean isLoaded() {
            return loaded;
        }

        /** Stable refusal code, e.g. {@code "integrity_mismatch"}; empty if loaded. */
        public String code() {
            return code;
        }

        /** Human-readable reason for a refusal; empty if loaded. */
        public String detail() {
            return detail;
        }

        /** The full report (signer, root digest, files, licenses) or refusal, as JSON. */
        public String json() {
            return json;
        }

        @Override
        public String toString() {
            return loaded ? "loaded" : "refused: " + detail;
        }
    }

    /** A decision plus its signed receipt. */
    public static final class SignedDecision {
        private final Result result;
        private final String receiptJson;

        SignedDecision(Result result, String receiptJson) {
            this.result = result;
            this.receiptJson = receiptJson;
        }

        public Result result() {
            return result;
        }

        /** The DSSE envelope JSON. */
        public String receiptJson() {
            return receiptJson;
        }
    }

    /**
     * A decision whose receipt still needs a signature: sign
     * {@link #messageToSign()} with ECDSA P-256 / SHA-256 ({@code
     * "SHA256withECDSA"}), then call {@link #finish}.
     */
    public static final class PendingReceipt {
        private final Result result;
        private final String token;

        PendingReceipt(Result result, String token) {
            this.result = result;
            this.token = token;
        }

        public Result result() {
            return result;
        }

        /** The exact bytes to sign. */
        public byte[] messageToSign() {
            return nativeReceiptMessage(token);
        }

        /**
         * Builds the signed receipt. The signature must verify under the key
         * (checked here).
         *
         * @param publicKeySpkiDer the signing key, as {@code PublicKey.getEncoded()} returns it
         * @param signature DER (as {@code Signature.sign()} returns it) or raw r||s
         * @throws WeightGateException if the signature does not verify
         */
        public String finish(byte[] publicKeySpkiDer, byte[] signature) {
            return nativeReceiptFinish(token, publicKeySpkiDer, signature);
        }
    }

    private static native String nativeVersion();

    private static native long nativeNew(String policyJson);

    private static native void nativeFree(long handle);

    private static native String[] nativeCheck(
            long handle, String modelPath, String signaturePath, String contextJson, int wantReceipt);

    private static native byte[] nativeReceiptMessage(String token);

    private static native String nativeReceiptFinish(String token, byte[] spkiDer, byte[] signature);

    private static native String nativeVerifyReceipt(String receiptJson, String publicKeyPem);
}

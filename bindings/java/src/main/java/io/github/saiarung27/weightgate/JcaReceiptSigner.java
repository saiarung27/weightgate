package io.github.saiarung27.weightgate;

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/**
 * A {@link ReceiptSigner} over any JCA key pair, including Android Keystore
 * keys, which never leave secure hardware.
 *
 * <pre>{@code
 * // Android: create once with KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore")
 * // and a KeyGenParameterSpec for PURPOSE_SIGN, DIGEST_SHA256, P-256 ("secp256r1").
 * ReceiptSigner signer = JcaReceiptSigner.fromAndroidKeyStore("weightgate-receipts");
 * }</pre>
 *
 * <p>For keys that require user authentication, use
 * {@link WeightGate#checkForReceipt} and sign inside the BiometricPrompt
 * callback instead.
 */
public final class JcaReceiptSigner implements ReceiptSigner {
    private final PrivateKey privateKey;
    private final byte[] spkiDer;

    public JcaReceiptSigner(PrivateKey privateKey, PublicKey publicKey) {
        if (privateKey == null || publicKey == null) {
            throw new IllegalArgumentException("key must not be null");
        }
        this.privateKey = privateKey;
        this.spkiDer = publicKey.getEncoded();
    }

    /** Loads a P-256 key pair stored under {@code alias} in the Android Keystore. */
    public static JcaReceiptSigner fromAndroidKeyStore(String alias) throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        KeyStore.Entry e = ks.getEntry(alias, null);
        if (!(e instanceof KeyStore.PrivateKeyEntry)) {
            throw new WeightGateException("no private key entry named " + alias);
        }
        KeyStore.PrivateKeyEntry pk = (KeyStore.PrivateKeyEntry) e;
        return new JcaReceiptSigner(pk.getPrivateKey(), pk.getCertificate().getPublicKey());
    }

    @Override
    public byte[] publicKeySpkiDer() {
        return spkiDer.clone();
    }

    @Override
    public byte[] sign(byte[] message) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(privateKey);
        s.update(message);
        return s.sign();
    }
}

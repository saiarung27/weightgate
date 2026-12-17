package io.github.saiarung27.weightgate;

/** Signs load receipts with an ECDSA P-256 key. */
public interface ReceiptSigner {
    /** The public key as DER SubjectPublicKeyInfo ({@code PublicKey.getEncoded()}). */
    byte[] publicKeySpkiDer();

    /** ECDSA P-256 with SHA-256 over {@code message}; DER or raw r||s. */
    byte[] sign(byte[] message) throws Exception;
}

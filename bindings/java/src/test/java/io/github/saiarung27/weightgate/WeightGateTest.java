package io.github.saiarung27.weightgate;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.ArrayList;
import java.util.List;

/** Dependency-free test runner: {@code java ... WeightGateTest <fixtures-dir>}. */
public final class WeightGateTest {
    private static int checks;

    private static void check(boolean cond, String what) {
        checks++;
        if (!cond) {
            throw new AssertionError("FAILED: " + what);
        }
    }

    private static String policy(Path fx) throws Exception {
        String pem = new String(Files.readAllBytes(fx.resolve("keys/p256.pub.pem")), StandardCharsets.UTF_8);
        StringBuilder b = new StringBuilder("{\"version\":1,\"trusted_keys\":[{\"id\":\"release\",\"pem\":");
        Json.string(b, pem);
        b.append("}],\"license\":{\"on_missing\":\"allow\"},\"ignore_paths\":[\"ignore-me\"],")
                .append("\"sigstore\":{\"trusted_root\":\"production\",\"identities\":[{\"id\":\"upstream\",")
                .append("\"issuer\":\"https://sigstore.verify.ibm.com/oauth2\",\"identity\":\"stefanb@us.ibm.com\"}]}}");
        return b.toString();
    }

    public static void main(String[] args) throws Exception {
        Path fx = Paths.get(args[0]).toAbsolutePath();
        check(WeightGate.version().matches("\\d+\\.\\d+\\.\\d+.*"), "version");

        try (WeightGate gate = WeightGate.fromPolicyJson(policy(fx))) {
            String model = fx.resolve("models/dir-model").toString();
            WeightGate.Result ok = gate.check(model, fx.resolve("sigs/dir-model.p256.sig").toString());
            check(ok.isLoaded(), "key-signed model loads: " + ok);
            check(ok.json().contains("\"kind\":\"key\""), "report json");

            WeightGate.Result bad = gate.check(model, fx.resolve("sigs/tiny-llama.gguf.sig").toString());
            check(!bad.isLoaded(), "wrong signature refused");
            check("integrity_mismatch".equals(bad.code()), "refusal code: " + bad.code());

            Path up = fx.resolve("oms-upstream/v1.1.0-sigstore");
            WeightGate.Result kl = gate.check(up.toString(), up.resolve("model.sig").toString());
            check(kl.isLoaded(), "Sigstore keyless model loads: " + kl);
            check(kl.json().contains("stefanb@us.ibm.com"), "keyless identity in report");

            // One-step receipt with a software P-256 key through the JCA.
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            WeightGate.SignedDecision d = gate.checkAndSign(
                    model, fx.resolve("sigs/dir-model.p256.sig").toString(),
                    Collections.singletonMap("app", "com.example \"quoted\""), new JcaReceiptSigner(kp.getPrivate(), kp.getPublic()));
            check(d.result().isLoaded(), "signed decision");
            String pubPem = "-----BEGIN PUBLIC KEY-----\n"
                    + java.util.Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(kp.getPublic().getEncoded())
                    + "\n-----END PUBLIC KEY-----\n";
            String body = WeightGate.verifyReceipt(d.receiptJson(), pubPem);
            check(body.contains("\"outcome\":\"loaded\"") && body.contains("com.example \\\"quoted\\\""), "receipt verifies: " + body);

            // Two-step receipt for a refusal; a signature from the wrong key is rejected.
            WeightGate.PendingReceipt p = gate.checkForReceipt(model, fx.resolve("sigs/tiny-llama.gguf.sig").toString(), null);
            check(!p.result().isLoaded(), "pending refusal");
            byte[] msg = p.messageToSign();
            java.security.Signature s = java.security.Signature.getInstance("SHA256withECDSA");
            KeyPair other = kpg.generateKeyPair();
            s.initSign(other.getPrivate());
            s.update(msg);
            byte[] wrongSig = s.sign();
            boolean threw = false;
            try {
                p.finish(kp.getPublic().getEncoded(), wrongSig);
            } catch (WeightGateException e) {
                threw = true;
            }
            check(threw, "wrong-key receipt signature rejected");
            s.initSign(kp.getPrivate());
            s.update(msg);
            String refusedReceipt = p.finish(kp.getPublic().getEncoded(), s.sign());
            check(WeightGate.verifyReceipt(refusedReceipt, pubPem).contains("\"outcome\":\"refused\""), "refusal receipt");

            // Concurrent checks on one gate.
            ExecutorService pool = Executors.newFixedThreadPool(4);
            List<Future<Boolean>> fs = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                fs.add(pool.submit(() -> gate.check(model, fx.resolve("sigs/dir-model.p256.sig").toString()).isLoaded()));
            }
            for (Future<Boolean> f : fs) {
                check(f.get(), "concurrent check");
            }
            pool.shutdown();

            boolean npe = false;
            try {
                gate.check(null, "x");
            } catch (WeightGateException e) {
                npe = true;
            }
            check(npe, "null path is an exception, not a crash");
        }

        boolean badPolicy = false;
        try {
            WeightGate.fromPolicyJson("{\"version\":1}");
        } catch (WeightGateException e) {
            badPolicy = e.getMessage().contains("no trusted keys");
        }
        check(badPolicy, "invalid policy throws");

        WeightGate closed = WeightGate.fromPolicyJson(policy(fx));
        closed.close();
        closed.close(); // idempotent
        boolean closedThrows = false;
        try {
            closed.check("a", "b");
        } catch (WeightGateException e) {
            closedThrows = true;
        }
        check(closedThrows, "use after close throws");

        System.out.println("java api ok (" + checks + " checks)");
    }
}

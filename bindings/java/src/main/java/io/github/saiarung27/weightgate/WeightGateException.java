package io.github.saiarung27.weightgate;

/**
 * An invalid policy, a closed gate, or a receipt that could not be signed or
 * verified. A refused model is not an exception: see
 * {@link WeightGate.Result#isLoaded()}.
 */
public class WeightGateException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public WeightGateException(String message) {
        super(message);
    }

    public WeightGateException(String message, Throwable cause) {
        super(message, cause);
    }
}

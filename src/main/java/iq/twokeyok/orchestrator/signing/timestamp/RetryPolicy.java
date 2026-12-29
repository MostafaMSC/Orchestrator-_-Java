package iq.twokeyok.orchestrator.signing.timestamp;

/**
 * How many times a request to the timestamp authority or an OCSP responder is
 * tried before the signing that needs it fails. One attempt can be lost to a
 * momentary network fault, so three are made, with a short pause in between.
 */
public final class RetryPolicy {

    /** Attempts per request, counting the first. */
    public static final int ATTEMPTS = 3;

    private static final long PAUSE_MS = 500;

    private RetryPolicy() {
    }

    /**
     * Waits before the next attempt.
     *
     * @return false when the thread was interrupted; the caller then stops trying
     *         rather than sleeping through a shutdown
     */
    public static boolean pauseBeforeRetry() {
        try {
            Thread.sleep(PAUSE_MS);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}

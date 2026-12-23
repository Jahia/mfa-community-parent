package org.jahia.modules.upa.mfa.webauthn.gql;

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * A pending passkey registration, held in the HTTP session between {@code startRegistration} and
 * {@code finishRegistration}: the ceremony, the user it was started for, the mode (in the middle
 * of a login or by a signed-in user) and the time it started.
 * <p>
 * A finish uses it once, whatever its outcome, and only within {@link #TTL_MILLIS}, for the same
 * user in the same mode. The lifetime is the one of a pending TOTP enrollment. Two finishes that
 * read it at the same time cannot both use it: only the one that {@link #take}s it first does.
 */
final class WebAuthnRegistrationState implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Maximum lifetime of a pending registration: 5 minutes. */
    static final long TTL_MILLIS = 5L * 60L * 1000L;

    private final String requestJson;
    private final String userId;
    private final boolean preAuth;
    private final long createdAtMillis;
    /**
     * Set by the finish that uses the registration; serialized with it. One finish per registration
     * holds within the session of one node: two copies restored from one serialized session are
     * each taken once.
     */
    private AtomicBoolean taken = new AtomicBoolean();

    WebAuthnRegistrationState(String requestJson, String userId, boolean preAuth, long createdAtMillis) {
        this.requestJson = requestJson;
        this.userId = userId;
        this.preAuth = preAuth;
        this.createdAtMillis = createdAtMillis;
    }

    String getRequestJson() {
        return requestJson;
    }

    long getCreatedAtMillis() {
        return createdAtMillis;
    }

    /** Whether the registration was started for this user, in this mode. */
    boolean belongsTo(String candidateUserId, boolean candidatePreAuth) {
        return userId != null && userId.equals(candidateUserId) && preAuth == candidatePreAuth;
    }

    /**
     * Marks the registration as used by the caller.
     *
     * @return {@code true} for the one caller that takes it first, {@code false} for every other
     */
    boolean take() {
        return taken.compareAndSet(false, true);
    }

    /** A registration stored without the flag reads as not taken. */
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        if (taken == null) {
            taken = new AtomicBoolean();
        }
    }

    /** Whether the lifetime of the registration has passed at {@code nowMillis}. */
    boolean isExpiredAt(long nowMillis) {
        return nowMillis - createdAtMillis > TTL_MILLIS;
    }
}

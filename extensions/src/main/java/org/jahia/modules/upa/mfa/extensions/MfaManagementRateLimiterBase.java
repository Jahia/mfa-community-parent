package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.RepositoryException;
import java.util.UUID;

/**
 * Per-user attempt counter that throttles the code/ceremony checks issued by a factor's
 * management GraphQL mutations. The sliding-window arithmetic and the JCR read-modify-write
 * plumbing are shared here; subclasses supply only the factor's record tree and property names
 * and keep their distinct {@code upaTotp:} / {@code upaWebauthn:} prefix.
 * <p>
 * The count is kept in the record of the user in the factor's {@link MfaRecordTree}, a tree that
 * only system sessions of the module write. So the count is shared by the cluster, survives a
 * restart, and no session of the user can change it.
 * <p>
 * Each attempt is counted once and only once, also under concurrent requests of one user:
 * {@link #admitAttempt} reads the count, decides and writes the next count in one step.
 * <ul>
 *   <li>On one server, the step runs under a lock of the user, so the steps of one user run one
 *       after the other.</li>
 *   <li>Between the servers of a cluster, the repository orders the steps. Jackrabbit refuses a
 *       save with {@link InvalidItemStateException} only for a property that another session
 *       saved after this session set it; a value that this session read before it set the
 *       property is written back with no error. So each step first sets the token property
 *       ({@link #propAttemptToken()}) to a new random value, then reads the count, then writes the
 *       next count. A count that another server saves after the token was set changes the token
 *       too, the save fails, and the step runs again on the fresh count, up to
 *       {@link #MAX_SAVE_ATTEMPTS} times.</li>
 *   <li>A property that a session creates is saved with no check, over any value saved meanwhile.
 *       The token is therefore created in a save of its own that writes no count: two servers that
 *       create it at once only replace one random value with another, and the counts that follow
 *       are ordered by the token. The counts are created by a step that holds the token.</li>
 * </ul>
 * These guarantees rest on one condition: no session other than this limiter writes, removes or
 * creates again the token or the counts. The record tree gives it: its root grants nothing to any
 * user, and the record type declares the three properties.
 * An attempt whose count cannot be saved is refused: the limiter answers
 * {@link Admission#UNAVAILABLE} and the caller checks nothing. Nothing is stored for such an
 * attempt, so the user is not held back once the repository saves again.
 */
public abstract class MfaManagementRateLimiterBase {

    private static final Logger logger = LoggerFactory.getLogger(MfaManagementRateLimiterBase.class);

    /** Maximum failures within {@link #WINDOW_MILLIS} before the user is locked out. */
    public static final int MAX_FAILURES = 5;

    /** Sliding-window length: 10 minutes. */
    public static final long WINDOW_MILLIS = 10L * 60L * 1000L;

    /** How many times one change of the count is tried when another session saved it meanwhile. */
    static final int MAX_SAVE_ATTEMPTS = 8;

    /** Number of locks that the users of this JVM share; two users may share one, never wait long. */
    private static final int LOCK_STRIPES = 64;

    /** What {@link #admitAttempt} decided. */
    public enum Admission {
        /** The attempt is counted as a failure: check it, then settle it. */
        ADMITTED,
        /** The window holds {@link #MAX_FAILURES} failures already: check nothing. */
        LOCKED_OUT,
        /** The count could not be saved: check nothing and refuse this request. */
        UNAVAILABLE,
        /** No user has this name: nothing is counted, a warning is logged, and callers answer as for {@link #UNAVAILABLE}. */
        UNKNOWN_USER
    }

    /**
     * One attempt as {@link #admitAttempt} decided it. An admitted attempt carries the start of the
     * window that counted it, so that {@link #withdrawAttempt} gives it back to that window only.
     */
    public static final class Attempt {
        private static final Attempt LOCKED_OUT = new Attempt(Admission.LOCKED_OUT, 0L);
        private static final Attempt UNAVAILABLE = new Attempt(Admission.UNAVAILABLE, 0L);
        private static final Attempt UNKNOWN_USER = new Attempt(Admission.UNKNOWN_USER, 0L);

        private final Admission admission;
        private final long windowStart;

        private Attempt(Admission admission, long windowStart) {
            this.admission = admission;
            this.windowStart = windowStart;
        }

        /** An attempt counted in the window that starts at {@code windowStart}. */
        public static Attempt admitted(long windowStart) {
            return new Attempt(Admission.ADMITTED, windowStart);
        }

        /** An attempt that was not counted, for an answer other than {@link Admission#ADMITTED}. */
        public static Attempt of(Admission admission) {
            switch (admission) {
                case LOCKED_OUT:
                    return LOCKED_OUT;
                case UNKNOWN_USER:
                    return UNKNOWN_USER;
                case UNAVAILABLE:
                    return UNAVAILABLE;
                default:
                    throw new IllegalArgumentException("an admitted attempt has a window: use admitted()");
            }
        }

        public Admission getAdmission() {
            return admission;
        }

        public boolean isAdmitted() {
            return admission == Admission.ADMITTED;
        }

        /** The start of the window that counted the attempt; 0 when it was not counted. */
        public long getWindowStart() {
            return windowStart;
        }
    }

    private final Object[] locks = new Object[LOCK_STRIPES];

    private JahiaUserManagerService userManagerService;

    protected MfaManagementRateLimiterBase() {
        for (int i = 0; i < LOCK_STRIPES; i++) {
            locks[i] = new Object();
        }
    }

    protected void setUserManagerServiceInternal(JahiaUserManagerService userManagerService) {
        this.userManagerService = userManagerService;
    }

    /** The names and node types of the factor's record tree. */
    protected abstract MfaRecordTree.Spec recordSpec();

    /**
     * The state that release 0.4 keeps on user nodes, copied into each record created before the
     * end of the copy; {@code null} for none.
     */
    protected MfaUserNodeState userNodeState() {
        return null;
    }

    /** The record tree of the factor; tests replace it. */
    protected MfaRecordTree recordTree() {
        return new MfaRecordTree(recordSpec(), userManagerService, userNodeState());
    }

    /** The failed-attempts property name for this factor (e.g. {@code upaTotp:failedAttempts}). */
    protected abstract String propFailedAttempts();

    /** The window-start property name for this factor (e.g. {@code upaTotp:windowStart}). */
    protected abstract String propWindowStart();

    /**
     * The name of the string property that each update of the count sets to a new random value
     * before it reads the count (e.g. {@code upaTotp:attemptToken}). The record type declares it;
     * it is created before any count of the user.
     */
    protected abstract String propAttemptToken();

    /** Human-readable factor name for log messages (e.g. {@code "TOTP"}). */
    protected abstract String factorLabel();

    // --- Pure window arithmetic ---

    /** Whether the given counters represent a locked-out state at {@code now}. */
    public static boolean lockedNow(long failures, long windowStart, long now) {
        if ((now - windowStart) > WINDOW_MILLIS) {
            return false; // window elapsed
        }
        return failures >= MAX_FAILURES;
    }

    /**
     * Compute the next {failures, windowStart} after recording a failure at {@code now}.
     * Opens a fresh window when there was no prior failure or the previous window elapsed.
     */
    public static long[] afterFailure(long failures, long windowStart, long now) {
        if (failures == 0 || (now - windowStart) > WINDOW_MILLIS) {
            return new long[]{1L, now};
        }
        return new long[]{failures + 1, windowStart};
    }

    /**
     * Compute the next {failures, windowStart} when an admitted attempt turns out not to be a
     * failure, or {@code null} when there is nothing to give back: no failure, a window that ended,
     * or another window than the one that counted the attempt ({@code countedWindowStart}).
     */
    public static long[] afterWithdrawal(long failures, long windowStart, long countedWindowStart, long now) {
        if (failures <= 0 || windowStart != countedWindowStart || (now - windowStart) > WINDOW_MILLIS) {
            return null;
        }
        return new long[]{failures - 1, windowStart};
    }

    // --- The count of one user ---

    /**
     * Admits one attempt of the user and counts it as a failure, in one step. The caller checks
     * the attempt only when the answer is {@link Admission#ADMITTED}, then settles it: nothing more
     * for a wrong value (it is counted already), {@link #recordSuccess} for a right code of the
     * factor, or {@link #withdrawAttempt} for an attempt that compared no wrong value.
     *
     * @return never null; {@link Admission#UNAVAILABLE} for a null user or when the count cannot
     *         be read or saved, {@link Admission#UNKNOWN_USER} when no user has this name
     */
    public Attempt admitAttempt(String userId) {
        if (userId == null) {
            return Attempt.of(Admission.UNAVAILABLE);
        }
        try {
            Attempt attempt = updateCount(userId, (failures, windowStart, now) -> {
                if (lockedNow(failures, windowStart, now)) {
                    return CountChange.keep(Attempt.of(Admission.LOCKED_OUT));
                }
                long[] next = afterFailure(failures, windowStart, now);
                return CountChange.write(next, Attempt.admitted(next[1]));
            }, Attempt.of(Admission.UNKNOWN_USER));
            if (attempt.getAdmission() == Admission.UNKNOWN_USER) {
                logger.warn("{} attempt limit: no user {} to count an attempt for", factorLabel(), userId);
            }
            return attempt;
        } catch (RepositoryException e) {
            logger.error("{} attempt limit: the attempt of user {} could not be counted, so it is refused; "
                    + "check repository health. Cause: {}", factorLabel(), userId, e.getMessage());
            return Attempt.of(Admission.UNAVAILABLE);
        }
    }

    /**
     * Gives back the count of an admitted attempt that compared no wrong value: a right value,
     * a request refused for another reason before any value was compared, or a right value whose
     * result could not be saved. The window keeps its other failures, and a window that started
     * after the attempt keeps all of them.
     */
    public void withdrawAttempt(String userId, Attempt attempt) {
        if (userId == null || attempt == null || !attempt.isAdmitted()) {
            return;
        }
        try {
            updateCount(userId, (failures, windowStart, now) -> {
                long[] next = afterWithdrawal(failures, windowStart, attempt.getWindowStart(), now);
                return next == null ? CountChange.keep(Boolean.FALSE) : CountChange.write(next, Boolean.TRUE);
            }, Boolean.FALSE);
        } catch (RepositoryException e) {
            // The attempt stays counted: it leaves the window with the other failures.
            logger.warn("{} attempt limit: could not give back the attempt of user {}: {}",
                    factorLabel(), userId, e.getMessage());
        }
    }

    /**
     * Test whether the user is currently locked out from the management surface. A count that
     * cannot be read answers {@code true}: the request is refused, and nothing is stored.
     */
    public boolean isLockedOut(String userId) {
        if (userId == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(executeWithSystemSession(session -> {
                JCRNodeWrapper record = recordTree().find(session, userId);
                if (record == null) {
                    return false;
                }
                return lockedNow(readLong(record, propFailedAttempts()), readLong(record, propWindowStart()), now());
            }));
        } catch (RepositoryException e) {
            logger.error("{} attempt limit: the count of user {} could not be read, so the request is refused; "
                    + "check repository health. Cause: {}", factorLabel(), userId, e.getMessage());
            return true;
        }
    }

    /**
     * Record a failed attempt that was not admitted through {@link #admitAttempt}. Returns true if
     * the user is now locked out, and also when the failure could not be saved.
     */
    public boolean recordFailure(String userId) {
        if (userId == null) {
            return false;
        }
        try {
            return Boolean.TRUE.equals(updateCount(userId, (failures, windowStart, now) -> {
                long[] next = afterFailure(failures, windowStart, now);
                return CountChange.write(next, next[0] >= MAX_FAILURES);
            }, Boolean.FALSE));
        } catch (RepositoryException e) {
            logger.error("{} attempt limit: the failure of user {} could not be counted; "
                    + "check repository health. Cause: {}", factorLabel(), userId, e.getMessage());
            return true;
        }
    }

    /** Clear the failure counter on success. */
    public void recordSuccess(String userId) {
        if (userId == null) {
            return;
        }
        try {
            updateCount(userId, (failures, windowStart, now) -> failures == 0 && windowStart == 0
                    ? CountChange.keep(null)
                    : CountChange.write(new long[]{0L, 0L}, null), null);
        } catch (RepositoryException e) {
            logger.warn("Failed to clear {} lockout state for user {}: {}", factorLabel(), userId, e.getMessage());
        }
    }

    /** The current time; tests move it. */
    protected long now() {
        return System.currentTimeMillis();
    }

    /** Runs the JCR work of the limiter in a system session of its own. */
    protected <T> T executeWithSystemSession(JCRCallback<T> callback) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(callback);
    }

    // --- plumbing ---

    /** What a change of the count decides from the stored values. */
    @FunctionalInterface
    private interface CountUpdate<T> {
        CountChange<T> decide(long failures, long windowStart, long now);
    }

    /** The values to write, if any, and the answer to give. */
    /** The end of one try of {@link #updateCount}: an answer, or a request to read again. */
    private static final class Step<T> {
        private final boolean done;
        private final T answer;

        private Step(boolean done, T answer) {
            this.done = done;
            this.answer = answer;
        }

        static <T> Step<T> done(T answer) {
            return new Step<>(true, answer);
        }

        static <T> Step<T> readAgain() {
            return new Step<>(false, null);
        }

        boolean isDone() {
            return done;
        }
    }

    private static final class CountChange<T> {
        private final long[] next;
        private final T answer;

        private CountChange(long[] next, T answer) {
            this.next = next;
            this.answer = answer;
        }

        static <T> CountChange<T> keep(T answer) {
            return new CountChange<>(null, answer);
        }

        static <T> CountChange<T> write(long[] next, T answer) {
            return new CountChange<>(next, answer);
        }
    }

    /**
     * Reads the count of the user, decides, and writes the next count, as one step: under the lock
     * of the user in this JVM, and again on the fresh count when another session saved it meanwhile.
     *
     * @param noUser the answer when the user does not exist
     * @throws RepositoryException when the count cannot be read or saved, also after the retries
     */
    private <T> T updateCount(String userId, CountUpdate<T> update, T noUser) throws RepositoryException {
        synchronized (lockFor(userId)) {
            InvalidItemStateException conflict = null;
            for (int attempt = 0; attempt < MAX_SAVE_ATTEMPTS; attempt++) {
                try {
                    Step<T> step = executeWithSystemSession(session -> {
                        JCRNodeWrapper record = recordTree().getOrCreate(session, userId);
                        if (record == null) {
                            return Step.done(noUser);
                        }
                        if (!record.hasProperty(propAttemptToken())) {
                            // The token is saved alone, before any count: see the class comment.
                            record.setProperty(propAttemptToken(), UUID.randomUUID().toString());
                            session.save();
                            return Step.readAgain();
                        }
                        // A new token first, then the read: a count that another session saves
                        // after this line also changes the token, and this save then fails.
                        record.setProperty(propAttemptToken(), UUID.randomUUID().toString());
                        CountChange<T> change = update.decide(readLong(record, propFailedAttempts()),
                                readLong(record, propWindowStart()), now());
                        if (change.next != null) {
                            record.setProperty(propFailedAttempts(), change.next[0]);
                            record.setProperty(propWindowStart(), change.next[1]);
                            session.save();
                        }
                        return Step.done(change.answer);
                    });
                    if (step.isDone()) {
                        return step.answer;
                    }
                } catch (InvalidItemStateException e) {
                    // Another session saved the count after this session set the token: read again.
                    conflict = e;
                }
            }
            if (conflict == null) {
                conflict = new InvalidItemStateException("the attempt token of user " + userId + " is not kept");
            }
            throw conflict;
        }
    }

    private Object lockFor(String userId) {
        return locks[Math.floorMod(userId.hashCode(), LOCK_STRIPES)];
    }

    private static long readLong(JCRNodeWrapper record, String property) throws RepositoryException {
        return record.hasProperty(property) ? record.getProperty(property).getLong() : 0L;
    }
}

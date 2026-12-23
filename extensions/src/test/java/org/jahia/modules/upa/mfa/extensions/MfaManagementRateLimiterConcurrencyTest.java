package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUser;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.jcr.InvalidItemStateException;
import javax.jcr.RepositoryException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The attempt limiter counts each failed attempt once and only once, also when the attempts of one
 * user arrive at the same time, on one server or on two servers of a cluster.
 * <p>
 * The repository is a small in-memory stand-in for the record of one user that follows the rules measured on
 * Jackrabbit 2.22 (the repository of Jahia 8.2):
 * <ul>
 *   <li>a session reads the last saved value of a property until it sets that property;</li>
 *   <li>a save fails with {@link InvalidItemStateException} when another session saved a property
 *       after this session set it;</li>
 *   <li>a value read before the session set the property is written back with no error, even when
 *       another session saved the property in between;</li>
 *   <li>a property that did not exist when the session created it (by {@code setProperty} or as an
 *       autocreated property of an added mixin) is saved with no check, over any value that another
 *       session saved meanwhile.</li>
 * </ul>
 * Each server has its own limiter, as two cluster nodes do not share a lock of the JVM. A test can
 * run the request of another server at a chosen point of a request, once.
 * <p>
 * The stand-in is not Jackrabbit. Its reads are always live (no cluster sync delay); it has no
 * property removal, so it does not model the reset of a pending change when another session
 * removes and creates the property again; it does not merge node states when a mixin is added;
 * and {@code conflictOnEverySave} is an artificial failure.
 */
public class MfaManagementRateLimiterConcurrencyTest {

    private static final String USER = "alice";
    private static final String RIGHT_PASSWORD = "the-current-one";
    private static final int PARALLEL_REQUESTS = 12;
    /** How long a password check waits for the other requests to reach it. */
    private static final long OVERLAP_MILLIS = 500L;
    private static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordFolder",
            "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider");

    private CounterRepository repository;
    private JahiaUserManagerService userManager;
    private MfaEnrollmentProof proof;
    private JahiaUser user;
    private JCRUserNode passwordNode;
    private AtomicInteger passwordChecks;
    private CountDownLatch overlap;
    private ExecutorService pool;

    @Before
    public void setUp() {
        repository = new CounterRepository();
        userManager = mock(JahiaUserManagerService.class);

        passwordChecks = new AtomicInteger();
        overlap = new CountDownLatch(PARALLEL_REQUESTS);
        passwordNode = mock(JCRUserNode.class);
        when(passwordNode.verifyPassword(anyString())).thenAnswer(inv -> {
            passwordChecks.incrementAndGet();
            // Hold every check until all the requests have reached one, or for a short while:
            // the requests then overlap as much as the limiter lets them.
            overlap.countDown();
            overlap.await(OVERLAP_MILLIS, TimeUnit.MILLISECONDS);
            return RIGHT_PASSWORD.equals(inv.getArgument(0));
        });
        when(userManager.lookupUser(USER)).thenReturn(passwordNode);

        MfaGlobalPolicy policy = mock(MfaGlobalPolicy.class);
        when(policy.isEnrollmentPasswordRequired()).thenReturn(true);
        proof = new MfaEnrollmentProof();
        proof.setGlobalPolicy(policy);
        proof.setUserManagerService(userManager);
        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        pool = Executors.newFixedThreadPool(PARALLEL_REQUESTS);
    }

    @After
    public void tearDown() {
        pool.shutdownNow();
    }

    @Test
    public void countsEachWrongPasswordOnceUnderConcurrentRequests() throws Exception {
        TestLimiter limiter = new TestLimiter(repository, userManager);

        List<MfaEnrollmentProof.Result> results = runInParallel(limiter, limiter);

        long refusedWithoutCheck = results.stream().filter(r -> r == MfaEnrollmentProof.Result.LOCKED_OUT).count();
        long wrong = results.stream().filter(r -> r == MfaEnrollmentProof.Result.WRONG).count();
        assertEquals("at most the budget of the window is checked", MfaManagementRateLimiterBase.MAX_FAILURES, wrong);
        assertEquals("every other request is refused before its password is read",
                PARALLEL_REQUESTS - MfaManagementRateLimiterBase.MAX_FAILURES, refusedWithoutCheck);
        assertEquals("each wrong password is checked once", wrong, passwordChecks.get());
        assertEquals("each wrong password is counted once", wrong, repository.failures());
    }

    @Test
    public void countsEachWrongPasswordOnceAcrossTwoClusterNodes() throws Exception {
        // Two instances do not share a lock of the JVM: only the repository orders them.
        TestLimiter first = new TestLimiter(repository, userManager);
        TestLimiter second = new TestLimiter(repository, userManager);

        List<MfaEnrollmentProof.Result> results = runInParallel(first, second);

        long wrong = results.stream().filter(r -> r == MfaEnrollmentProof.Result.WRONG).count();
        assertTrue("at most the budget of the window is checked, got " + wrong,
                wrong <= MfaManagementRateLimiterBase.MAX_FAILURES);
        assertEquals("each checked password is counted once", wrong, repository.failures());
        assertEquals("no password is checked without being counted", wrong, passwordChecks.get());
    }

    @Test
    public void refusesTheRequestWhenTheCountCannotBeSaved() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        repository.failEverySave(true);

        assertEquals(MfaEnrollmentProof.Result.LOCKED_OUT, proof.check(user, "a-wrong-password", limiter));
        assertEquals("the password is not read when its attempt cannot be counted", 0, passwordChecks.get());
    }

    @Test
    public void acceptsTheRightPasswordOnceTheRepositorySavesAgain() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        repository.failEverySave(true);
        proof.check(user, RIGHT_PASSWORD, limiter);

        repository.failEverySave(false);

        assertEquals(MfaEnrollmentProof.Result.ACCEPTED, proof.check(user, RIGHT_PASSWORD, limiter));
        assertEquals("a right password leaves no failure behind", 0, repository.failures());
    }

    @Test
    public void refusesTheAttemptWhenEverySaveMeetsAnotherSave() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        repository.conflictOnEverySave(true);

        assertEquals(MfaManagementRateLimiterBase.Admission.UNAVAILABLE, limiter.admitAttempt(USER).getAdmission());
        assertEquals("each save was tried again on a fresh read", MfaManagementRateLimiterBase.MAX_SAVE_ATTEMPTS,
                repository.saveCalls());
    }

    @Test
    public void locksTheUserOutAfterTheBudgetAndClearsTheWindowOnSuccess() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        for (int i = 0; i < MfaManagementRateLimiterBase.MAX_FAILURES - 1; i++) {
            assertEquals(MfaManagementRateLimiterBase.Admission.ADMITTED, limiter.admitAttempt(USER).getAdmission());
        }
        assertEquals("the last failure of the budget locks the user out", true, limiter.recordFailure(USER));
        assertEquals(true, limiter.isLockedOut(USER));
        assertEquals(MfaManagementRateLimiterBase.Admission.LOCKED_OUT, limiter.admitAttempt(USER).getAdmission());
        assertEquals("a refused attempt is not counted", MfaManagementRateLimiterBase.MAX_FAILURES, repository.failures());

        limiter.recordSuccess(USER);

        assertEquals(0, repository.failures());
        assertEquals(false, limiter.isLockedOut(USER));
    }

    @Test
    public void givesBackOneAttemptAndKeepsTheOthers() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        MfaManagementRateLimiterBase.Attempt first = limiter.admitAttempt(USER);
        limiter.admitAttempt(USER);

        limiter.withdrawAttempt(USER, first);

        assertEquals(1, repository.failures());
    }

    @Test
    public void givesBackNothingToTheWindowThatFollowsTheOneThatCountedTheAttempt() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        MfaManagementRateLimiterBase.Attempt late = limiter.admitAttempt(USER);
        limiter.advanceClock(MfaManagementRateLimiterBase.WINDOW_MILLIS + 1L);
        limiter.admitAttempt(USER);

        limiter.withdrawAttempt(USER, late);

        assertEquals("the failure of the new window stays", 1, repository.failures());
    }

    @Test
    public void checksAtMostTheBudgetAroundTheEndOfAWindow() {
        TestLimiter limiter = new TestLimiter(repository, userManager);
        // Attempts admitted just before the window ends, then given back in the next window.
        List<MfaManagementRateLimiterBase.Attempt> late = new ArrayList<>();
        for (int i = 0; i < MfaManagementRateLimiterBase.MAX_FAILURES - 1; i++) {
            late.add(limiter.admitAttempt(USER));
        }
        limiter.advanceClock(MfaManagementRateLimiterBase.WINDOW_MILLIS + 1L);
        int admitted = 0;
        for (int i = 0; i < 2 * MfaManagementRateLimiterBase.MAX_FAILURES; i++) {
            if (limiter.admitAttempt(USER).isAdmitted()) {
                admitted++;
            }
            if (!late.isEmpty()) {
                limiter.withdrawAttempt(USER, late.remove(0));
            }
        }

        assertEquals(MfaManagementRateLimiterBase.MAX_FAILURES, admitted);
    }

    @Test
    public void countsNothingForAUserThatDoesNotExist() {
        TestLimiter limiter = new TestLimiter(repository, userManager);

        MfaManagementRateLimiterBase.Attempt attempt = limiter.admitAttempt("nobody");

        assertEquals(MfaManagementRateLimiterBase.Admission.UNKNOWN_USER, attempt.getAdmission());
        assertEquals(0, repository.saveCalls());
    }

    @Test
    public void countsBothAttemptsWhenAnotherServerSavesBetweenTheReadAndTheWrite() {
        TestLimiter first = new TestLimiter(repository, userManager);
        TestLimiter second = new TestLimiter(repository, userManager);
        first.admitAttempt(USER);
        repository.afterNextReadOfTheCount(() -> second.admitAttempt(USER));

        first.admitAttempt(USER);

        assertEquals(3, repository.failures());
    }

    @Test
    public void countsBothFirstAttemptsWhenAnotherServerSavesDuringTheFirstSave() {
        TestLimiter first = new TestLimiter(repository, userManager);
        TestLimiter second = new TestLimiter(repository, userManager);
        repository.beforeNextSave(() -> second.admitAttempt(USER));

        first.admitAttempt(USER);

        assertEquals(2, repository.failures());
    }

    @Test
    public void countsBothFirstAttemptsWhenAnotherServerSavesBetweenTheFirstReadAndWrite() {
        TestLimiter first = new TestLimiter(repository, userManager);
        TestLimiter second = new TestLimiter(repository, userManager);
        repository.afterNextReadOfTheCount(() -> second.admitAttempt(USER));

        first.admitAttempt(USER);

        assertEquals(2, repository.failures());
    }

    private List<MfaEnrollmentProof.Result> runInParallel(TestLimiter even, TestLimiter odd) throws Exception {
        List<Future<MfaEnrollmentProof.Result>> futures = new ArrayList<>();
        CountDownLatch start = new CountDownLatch(1);
        for (int i = 0; i < PARALLEL_REQUESTS; i++) {
            TestLimiter limiter = i % 2 == 0 ? even : odd;
            String wrongPassword = "wrong-password-" + i;
            futures.add(pool.submit(() -> {
                start.await();
                return proof.check(user, wrongPassword, limiter);
            }));
        }
        start.countDown();
        List<MfaEnrollmentProof.Result> results = new ArrayList<>();
        for (Future<MfaEnrollmentProof.Result> future : futures) {
            results.add(future.get(30, TimeUnit.SECONDS));
        }
        return results;
    }

    /** A limiter of a test namespace that works on the in-memory repository. */
    private static final class TestLimiter extends MfaManagementRateLimiterBase {
        private final CounterRepository repository;
        private long clockOffset;

        void advanceClock(long millis) {
            clockOffset += millis;
        }

        @Override
        protected long now() {
            return System.currentTimeMillis() + clockOffset;
        }

        TestLimiter(CounterRepository repository, JahiaUserManagerService userManager) {
            this.repository = repository;
            setUserManagerServiceInternal(userManager);
        }

        @Override protected MfaRecordTree.Spec recordSpec() { return SPEC; }

        @Override
        protected MfaRecordTree recordTree() {
            return new MfaRecordTree(SPEC, null) {
                @Override
                public JCRNodeWrapper find(JCRSessionWrapper session, String userId) {
                    return USER.equals(userId) ? repository.nodeOf(session) : null;
                }

                @Override
                public JCRNodeWrapper getOrCreate(JCRSessionWrapper session, String userId) {
                    return find(session, userId);
                }
            };
        }
        @Override protected String propFailedAttempts() { return CounterRepository.FAILURES; }
        @Override protected String propWindowStart() { return CounterRepository.WINDOW_START; }
        @Override protected String propAttemptToken() { return CounterRepository.TOKEN; }
        @Override protected String factorLabel() { return "TEST"; }

        @Override
        protected <T> T executeWithSystemSession(JCRCallback<T> callback) throws RepositoryException {
            return callback.doInJCR(repository.openSession());
        }
    }

    /** One user node, its saved properties with a version each, and sessions that save optimistically. */
    private static final class CounterRepository {
        static final String MIXIN = "upaTest:lockout";
        static final String FAILURES = "upaTest:failedAttempts";
        static final String WINDOW_START = "upaTest:windowStart";
        static final String TOKEN = "upaTest:attemptToken";
        private static final long NEW = -1L;

        private final Map<JCRSessionWrapper, JCRNodeWrapper> nodes = new ConcurrentHashMap<>();
        private final Map<String, Object> saved = new HashMap<>();
        private final Map<String, Long> versions = new HashMap<>();
        private boolean mixinSaved;
        private volatile boolean failSaves;
        private volatile boolean conflictSaves;
        private final AtomicInteger saveCalls = new AtomicInteger();
        private final AtomicReference<Runnable> onRead = new AtomicReference<>();
        private final AtomicReference<Runnable> onSave = new AtomicReference<>();

        synchronized long failures() {
            Object value = saved.get(FAILURES);
            return value == null ? 0L : (Long) value;
        }

        void failEverySave(boolean fail) {
            failSaves = fail;
        }

        void conflictOnEverySave(boolean conflict) {
            conflictSaves = conflict;
        }

        int saveCalls() {
            return saveCalls.get();
        }

        /** Runs {@code request} once, after a session next reads the count of failures, before it writes. */
        void afterNextReadOfTheCount(Runnable request) {
            onRead.set(request);
        }

        /** Runs {@code request} once, at the start of the next save, before it is checked. */
        void beforeNextSave(Runnable request) {
            onSave.set(request);
        }

        JCRNodeWrapper nodeOf(JCRSessionWrapper session) {
            return nodes.get(session);
        }

        JCRSessionWrapper openSession() throws RepositoryException {
            OpenSession open = new OpenSession();
            JCRSessionWrapper session = mock(JCRSessionWrapper.class);
            JCRNodeWrapper node = mock(JCRNodeWrapper.class);
            when(node.isNodeType(MIXIN)).thenAnswer(inv -> open.mixinAdded || mixinSaved());
            doAnswer(inv -> {
                open.addMixin();
                return null;
            }).when(node).addMixin(MIXIN);
            when(node.hasProperty(anyString())).thenAnswer(inv -> open.has(inv.getArgument(0)));
            when(node.getProperty(anyString())).thenAnswer(inv -> open.property(inv.getArgument(0)));
            when(node.setProperty(anyString(), anyLong())).thenAnswer(inv -> {
                open.set(inv.getArgument(0), inv.getArgument(1));
                return null;
            });
            when(node.setProperty(anyString(), anyString())).thenAnswer(inv -> {
                open.set(inv.getArgument(0), inv.getArgument(1));
                return null;
            });
            doAnswer(inv -> {
                Runnable request = onSave.getAndSet(null);
                if (request != null) {
                    request.run();
                }
                commit(open);
                return null;
            }).when(session).save();
            nodes.put(session, node);
            return session;
        }

        private synchronized boolean mixinSaved() {
            return mixinSaved;
        }

        private synchronized Object savedValue(String name) {
            return saved.get(name);
        }

        private synchronized long savedVersion(String name) {
            return saved.containsKey(name) ? versions.get(name) : NEW;
        }

        private synchronized void commit(OpenSession open) throws RepositoryException {
            saveCalls.incrementAndGet();
            if (conflictSaves) {
                throw new InvalidItemStateException("the property was saved by another session again");
            }
            if (failSaves) {
                throw new RepositoryException("the repository does not answer");
            }
            for (Map.Entry<String, Long> base : open.bases.entrySet()) {
                if (base.getValue() != NEW && !base.getValue().equals(versions.get(base.getKey()))) {
                    throw new InvalidItemStateException("property " + base.getKey()
                            + ": the property cannot be saved because it has been modified externally.");
                }
            }
            for (Map.Entry<String, Object> change : open.changes.entrySet()) {
                saved.put(change.getKey(), change.getValue());
                versions.merge(change.getKey(), 1L, Long::sum);
            }
            mixinSaved |= open.mixinAdded;
        }

        /** The transient state of one session. */
        private final class OpenSession {
            final Map<String, Object> changes = new HashMap<>();
            final Map<String, Long> bases = new HashMap<>();
            boolean mixinAdded;

            void addMixin() {
                mixinAdded = true;
                for (String autocreated : new String[]{FAILURES, WINDOW_START}) {
                    if (!has(autocreated)) {
                        set(autocreated, 0L);
                    }
                }
            }

            boolean has(String name) {
                if (WINDOW_START.equals(name)) {
                    // The limiter reads the count of failures, then the window: run the other
                    // request between these reads and the write.
                    Runnable request = onRead.getAndSet(null);
                    if (request != null) {
                        request.run();
                    }
                }
                return changes.containsKey(name) || savedValue(name) != null;
            }

            void set(String name, Object value) {
                if (!changes.containsKey(name)) {
                    bases.put(name, savedVersion(name));
                }
                changes.put(name, value);
            }

            JCRPropertyWrapper property(String name) throws RepositoryException {
                Object value = changes.containsKey(name) ? changes.get(name) : savedValue(name);
                JCRPropertyWrapper property = mock(JCRPropertyWrapper.class);
                when(property.getLong()).thenReturn(value instanceof Long ? (Long) value : 0L);
                when(property.getString()).thenReturn(String.valueOf(value));
                return property;
            }
        }
    }
}

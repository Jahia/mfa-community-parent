package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.DefaultEventListener;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.RepositoryException;
import javax.jcr.observation.Event;
import javax.jcr.observation.EventIterator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The background work on one factor's record tree, run by a component of the factor bundle on one
 * daemon thread:
 * <ul>
 *   <li>at activation, the copy of the state on user nodes ({@link MfaRecordCopy#copyAll}), tried
 *       again every hour until it ends;</li>
 *   <li>when the configuration key {@value #CONFIG_CLEAR_USER_NODES} is {@code true}, the removal
 *       of the copied state from user nodes, at most {@value #CLEAR_PER_CALL} users per save
 *       group and {@value #CLEAR_CALLS_PER_RUN} groups per run, again at the next run until it
 *       ends;</li>
 *   <li>every hour from {@value #FIRST_SWEEP_MINUTES} minutes after the start, once the copy has
 *       ended, a sweep of at most {@value #SWEEP_RECORDS} records for local users that do not exist
 *       ({@link MfaRecordCleaner#sweep}).</li>
 * </ul>
 * The listener of {@link #removalListener()} removes the record of a local user when the user node
 * is removed on this server.
 */
public final class MfaRecordMaintenance {

    private static final Logger logger = LoggerFactory.getLogger(MfaRecordMaintenance.class);

    /**
     * The configuration key (PID {@code org.jahia.modules.mfa.extensions}) that asks for the removal
     * of the copied state from user nodes. Set it once every server runs this release.
     */
    public static final String CONFIG_CLEAR_USER_NODES = "clearCopiedUserNodeState";

    /**
     * The configuration key (PID {@code org.jahia.modules.mfa.extensions}) that lets a copy run fail
     * closed every user whose state it could not copy, however many they are, and end.
     */
    public static final String CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS = "failCloseAllUncopiedUsers";

    static final int CLEAR_PER_CALL = 500;
    private static final String LIVE_WORKSPACE = "live";
    static final int CLEAR_CALLS_PER_RUN = 200;
    static final int SWEEP_RECORDS = 2000;
    private static final long PERIOD_MINUTES = 60L;
    /** The first sweep waits this long after the start, so it never runs while the repository starts. */
    private static final long FIRST_SWEEP_MINUTES = 10L;

    private final MfaRecordTree tree;
    private final String label;
    private final AtomicInteger sweepFolder = new AtomicInteger(ThreadLocalRandom.current().nextInt(MfaRecordCleaner.FOLDERS));
    private static final int NO_FOLDER = -1;
    private int sweepFailedAt = NO_FOLDER;
    private volatile boolean clearRequested;
    private volatile boolean failCloseAll;
    private ScheduledExecutorService executor;
    private final java.util.function.Supplier<ScheduledExecutorService> executors;
    private final Runs runs;

    /** One run of the work; {@code sweep} asks for the sweep too. */
    @FunctionalInterface
    interface Runs {
        void run(boolean sweep);
    }

    /** The sweep of one folder: gives the folder where the next sweep starts. */
    @FunctionalInterface
    interface SweepCall {
        int sweep(int folder) throws RepositoryException;
    }

    public MfaRecordMaintenance(MfaRecordTree tree, String label) {
        this.tree = tree;
        this.label = label;
        this.executors = () -> java.util.concurrent.Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "mfa-" + label + "-records");
            thread.setDaemon(true);
            return thread;
        });
        this.runs = this::runOnce;
    }

    MfaRecordMaintenance(MfaRecordTree tree, String label, java.util.function.Supplier<ScheduledExecutorService> executors,
                         Runs runs) {
        this.tree = tree;
        this.label = label;
        this.executors = executors;
        this.runs = runs;
    }

    int sweepFolder() {
        return sweepFolder.get();
    }

    /** Whether the configuration asks for the removal of the copied state from user nodes. */
    public static boolean clearRequested(Map<String, ?> properties) {
        return isTrue(properties, CONFIG_CLEAR_USER_NODES);
    }

    /** Whether the configuration asks the copy to fail closed every user whose state it could not copy. */
    public static boolean failCloseAllRequested(Map<String, ?> properties) {
        return isTrue(properties, CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS);
    }

    private static boolean isTrue(Map<String, ?> properties, String key) {
        Object value = properties == null ? null : properties.get(key);
        if (value == null) {
            return false;
        }
        String text = value.toString().trim();
        if (!"true".equalsIgnoreCase(text) && !"false".equalsIgnoreCase(text)) {
            logger.warn("{}={} is neither true nor false; the value used is false", key, value);
        }
        return Boolean.parseBoolean(text);
    }

    /** Starts the work with the keys of the configuration {@code properties}. */
    public void start(Map<String, ?> properties) {
        start(clearRequested(properties), failCloseAllRequested(properties));
    }

    /** Takes new values of the configuration {@code properties}. */
    public void update(Map<String, ?> properties) {
        update(clearRequested(properties), failCloseAllRequested(properties));
    }

    /**
     * Starts the work; {@code clear} is the value of {@value #CONFIG_CLEAR_USER_NODES} and
     * {@code failCloseAllUncopied} the value of {@value #CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS}.
     */
    synchronized void start(boolean clear, boolean failCloseAllUncopied) {
        clearRequested = clear;
        failCloseAll = failCloseAllUncopied;
        executor = executors.get();
        // The copy starts now; the sweep, which removes records, waits for the first periodic run.
        executor.execute(() -> runGuarded(false));
        executor.scheduleWithFixedDelay(() -> runGuarded(true), FIRST_SWEEP_MINUTES, PERIOD_MINUTES, TimeUnit.MINUTES);
    }

    /**
     * Takes new values of {@value #CONFIG_CLEAR_USER_NODES} and
     * {@value #CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS}; a new {@code true} of either starts a run of the
     * copy and the removal at once. The sweep keeps to its periodic runs.
     */
    synchronized void update(boolean clear, boolean failCloseAllUncopied) {
        boolean asked = (clear && !clearRequested) || (failCloseAllUncopied && !failCloseAll);
        clearRequested = clear;
        failCloseAll = failCloseAllUncopied;
        if (asked && executor != null) {
            executor.execute(() -> runGuarded(false));
        }
    }

    /** Stops the work; a run in progress ends at its next save. */
    public synchronized void stop() {
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    /**
     * The listener that removes the record of a local user when the user node is removed. Jahia keeps
     * one listener per listener class and workspace, so each factor passes its own class as
     * {@code listenerClass}.
     */
    public DefaultEventListener removalListener(Class<?> listenerClass) {
        MfaRecordCleaner cleaner = new MfaRecordCleaner(tree);
        return new DefaultEventListener() {
            {
                setWorkspace("default");
            }

            @Override
            public Class getListenerClass() {
                return listenerClass;
            }

            @Override
            public int getEventTypes() {
                return Event.NODE_REMOVED;
            }

            @Override
            public String getPath() {
                return "/users";
            }

            @Override
            public void onEvent(EventIterator events) {
                // One session for the whole batch: removing a subtree sends one event per node.
                List<String> identifiers = new ArrayList<>();
                while (events.hasNext()) {
                    Event event = events.nextEvent();
                    if (isExternal(event)) {
                        continue;
                    }
                    try {
                        identifiers.add(event.getIdentifier());
                    } catch (RepositoryException e) {
                        logger.warn("{}: an event with no identifier", label, e);
                    }
                }
                if (identifiers.isEmpty()) {
                    return;
                }
                try {
                    int removed = withSystemSession(session -> removeRecords(cleaner, session, identifiers, label));
                    if (removed > 0) {
                        logger.info("{}: removed the records of {} removed users", label, removed);
                    }
                } catch (RepositoryException | RuntimeException e) {
                    logger.warn("{}: the records of removed users stay until the next sweep", label, e);
                }
            }
        };
    }

    static int removeRecords(MfaRecordCleaner cleaner, JCRSessionWrapper session, List<String> identifiers, String label) {
        int removed = 0;
        for (String identifier : identifiers) {
            try {
                if (cleaner.removeIfUserRemoved(session, identifier)) {
                    removed++;
                }
            } catch (RepositoryException | RuntimeException e) {
                logger.warn("{}: the record of the removed user node {} stays until the next sweep", label, identifier, e);
            }
        }
        return removed;
    }

    /** Runs {@link #runOnce} through {@link MfaGuardedRun}. */
    private void runGuarded(boolean sweep) {
        MfaGuardedRun.run(label + " records", () -> runs.run(sweep));
    }

    /**
     * One run: the copy until it ends, the requested removal from user nodes, and a sweep when asked.
     * The sweep waits for the end of the copy.
     */
    void runOnce(boolean sweep) {
        boolean copied = false;
        try {
            copied = Boolean.TRUE.equals(withSystemSession(tree::isCopied));
            if (!copied) {
                withSystemSession(session -> {
                    MfaRecordCopy copy = new MfaRecordCopy(tree, System::currentTimeMillis);
                    copy.setFailCloseAllUncopiedUsers(failCloseAll);
                    return copy.copyAll(session);
                });
                copied = Boolean.TRUE.equals(withSystemSession(tree::isCopied));
            }
            if (clearRequested) {
                clearUserNodes();
            }
        } catch (RepositoryException | RuntimeException e) {
            logger.error("{}: the work on the record tree stopped and runs again within an hour", label, e);
        }
        if (!sweep || !copied) {
            return;
        }
        sweepOnce(folder -> withSystemSession(session -> new MfaRecordCleaner(tree).sweep(session, folder, SWEEP_RECORDS)));
    }

    /**
     * Sweeps from the folder of the cursor. A folder that fails is swept again at the next run; after
     * a second failure in a row the next run goes on at the next folder, so one folder that keeps
     * failing does not hold back the others.
     */
    void sweepOnce(SweepCall call) {
        int folder = sweepFolder.get();
        try {
            sweepFolder.set(call.sweep(folder));
            sweepFailedAt = NO_FOLDER;
        } catch (RepositoryException | RuntimeException e) {
            String name = String.format("%02x", Math.floorMod(folder, MfaRecordCleaner.FOLDERS));
            if (sweepFailedAt != folder) {
                sweepFailedAt = folder;
                logger.error("{}: the sweep of the record tree stopped at folder {}; the next run, within an hour, "
                        + "sweeps this folder again", label, name, e);
            } else {
                sweepFailedAt = NO_FOLDER;
                sweepFolder.set(folder + 1);
                logger.error("{}: the sweep of the record tree stopped at folder {} for the second run in a row; "
                        + "the next run, within an hour, goes on at the next folder", label, name, e);
            }
        }
    }

    private void clearUserNodes() throws RepositoryException {
        MfaRecordCopy copy = new MfaRecordCopy(tree, System::currentTimeMillis);
        for (int call = 0; call < CLEAR_CALLS_PER_RUN && !Thread.currentThread().isInterrupted(); call++) {
            int cleared = withSystemSession(session -> JCRTemplate.getInstance().doExecuteWithSystemSessionAsUser(
                    null, LIVE_WORKSPACE, null, live -> copy.clearUserNodes(session, live, CLEAR_PER_CALL)));
            if (cleared == 0 && copy.lastCallTook() == 0) {
                return;
            }
        }
    }

    private static <T> T withSystemSession(JCRCallback<T> callback) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(callback);
    }
}

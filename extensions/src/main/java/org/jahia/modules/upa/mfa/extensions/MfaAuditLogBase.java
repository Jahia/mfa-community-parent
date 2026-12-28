package org.jahia.modules.upa.mfa.extensions;

import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.services.content.JCRContentUtils;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRTemplate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.RepositoryException;
import javax.jcr.query.Query;
import javax.servlet.http.HttpServletRequest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The event log shared by the MFA factors. Each event is a factor-specific {@code auditEvent} node
 * in the factor's {@link MfaEventTree}, written by a system session, and read back (newest first,
 * by site) for the reporting UI through {@link #recentEvents}, whose callers check the rights of
 * the reader.
 * <p>
 * Subclasses supply only the factor's JCR namespace prefix, node types and paths (TOTP keeps its
 * distinct {@code upaTotp:} prefix, WebAuthn {@code upaWebauthn:}); the recording, reading, the
 * 500-row cap and the upkeep of the tree are implemented once here.
 * <p>
 * Upkeep: once the component starts ({@link #startMaintenance}), a background thread moves the
 * events of the log of release 0.4 into the tree and removes the events older than
 * {@code eventRetentionDays} (PID {@code org.jahia.modules.mfa.extensions}; default
 * {@value #DEFAULT_RETENTION_DAYS} days, {@code 0} keeps every event), then runs again every day.
 * <p>
 * Recording is best-effort: a failure is logged but never breaks the operation that it records.
 * Codes and secrets are never written to an event.
 */
public abstract class MfaAuditLogBase {

    private static final Logger logger = LoggerFactory.getLogger(MfaAuditLogBase.class);

    /** Hard upper bound on rows returned by {@link #recentEvents}. */
    private static final int MAX_EVENTS = 500;

    /** The configuration key of the number of days an event is kept. */
    public static final String CONFIG_RETENTION_DAYS = "eventRetentionDays";

    /** The number of days an event is kept when the configuration sets none. */
    public static final long DEFAULT_RETENTION_DAYS = 180L;

    /** The largest number of days that the configuration can set. */
    public static final long MAX_RETENTION_DAYS = 3650L;

    /** The number of events moved from the old log by one save. */
    static final int MOVE_BATCH = 200;

    /** The largest number of folders that one run of the upkeep removes. */
    static final int MAX_FOLDERS_PER_RUN = 100_000;

    private static final int RECORD_ATTEMPTS = 3;
    /** The error code of UPA for a user with too many failed checks. */
    private static final String UPA_SUSPENDED_USER = "suspended_user";
    private static final long DAY_MILLIS = TimeUnit.DAYS.toMillis(1);

    private volatile long retentionDays = DEFAULT_RETENTION_DAYS;
    private ScheduledExecutorService maintenance;
    private final AtomicReference<MfaSecurityEvents> securityEvents = new AtomicReference<>();

    /** The JCR path of the log that release 0.4 writes (e.g. {@code /settings/mfaTotpAuditLog}). */
    protected abstract String logPath();

    /** The node name (relative to {@code /settings}) of the log that release 0.4 writes. */
    protected abstract String logNodeName();

    /** The node type of the log that release 0.4 writes (e.g. {@code upaTotp:auditLog}). */
    protected abstract String logNodeType();

    /** The node name (relative to {@code /settings}) of the root of the event tree (e.g. {@code mfaTotpEvents}). */
    protected abstract String eventRootName();

    /** The node type of the root of the event tree (e.g. {@code upaTotp:eventRoot}). */
    protected abstract String eventRootType();

    /** The node type of the folders of the event tree (e.g. {@code upaTotp:eventFolder}). */
    protected abstract String eventFolderType();

    /** The root property that holds the date when the old log was first found with no event. */
    protected abstract String propMovedAt();

    /** The event node type (e.g. {@code upaTotp:auditEvent}). */
    protected abstract String eventNodeType();

    /** Property name for the event type (e.g. {@code upaTotp:eventType}). */
    protected abstract String propEventType();

    /** Property name for the outcome (e.g. {@code upaTotp:outcome}). */
    protected abstract String propOutcome();

    /** Property name for the user id (e.g. {@code upaTotp:userId}). */
    protected abstract String propUserId();

    /** Property name for the site key (e.g. {@code upaTotp:siteKey}). */
    protected abstract String propSiteKey();

    /** Property name for the timestamp (e.g. {@code upaTotp:timestamp}). */
    protected abstract String propTimestamp();

    /** Property name for the detail (e.g. {@code upaTotp:detail}). */
    protected abstract String propDetail();

    /** Human-readable factor name for log messages (e.g. {@code "TOTP"}). */
    protected abstract String factorLabel();

    /** The current time; tests replace it. */
    protected long now() {
        return System.currentTimeMillis();
    }

    /** The event tree of the factor. */
    protected MfaEventTree eventTree() {
        return new MfaEventTree(new MfaEventTree.Spec(eventRootName(), eventRootType(), eventFolderType(),
                eventNodeType(), propTimestamp(), propMovedAt(), logPath()), this::now);
    }

    /** Sets the service that posts the events for a security log. */
    protected void setSecurityEvents(MfaSecurityEvents securityEvents) {
        this.securityEvents.set(securityEvents);
    }

    /** Forgets this service only: the container can set a new one before it takes the old one away. */
    protected void clearSecurityEvents(MfaSecurityEvents removed) {
        securityEvents.compareAndSet(removed, null);
    }

    /**
     * Posts an event for a security log, then records it in the event log of the factor. The two are
     * independent: the event is posted even if it cannot be recorded. Never throws into the caller's flow.
     *
     * @param request the request that caused the event, or null when it is not known
     */
    public void reportEvent(String eventType, String outcome, String userId, String siteKey, String detail,
                            HttpServletRequest request) {
        MfaSecurityEvents events = securityEvents.get();
        if (events != null) {
            events.post(factorName(), eventType, outcome, userId, siteKey, detail, addressOf(request));
        }
        recordEvent(eventType, outcome, userId, siteKey, detail);
    }

    /**
     * Posts for a security log that a code was not checked, because the user made too many attempts.
     * The event log of the factor does not hold it.
     */
    public void reportRefusedCheck(String userId, HttpServletRequest request) {
        MfaSecurityEvents events = securityEvents.get();
        if (events != null) {
            events.postRefusedCheck(factorName(), userId, addressOf(request));
        }
    }

    /**
     * Posts a refused check when UPA suspended the user of the session. UPA then answers without a call
     * to the factor, so the factor itself never sees these tries.
     */
    public void reportIfSuspended(MfaSession session, HttpServletRequest request) {
        if (session != null && session.getError() != null && session.getContext() != null
                && UPA_SUSPENDED_USER.equals(session.getError().getCode())) {
            reportRefusedCheck(session.getContext().getUserId(), request);
        }
    }

    private String factorName() {
        return factorLabel().toLowerCase(Locale.ROOT);
    }

    private static String addressOf(HttpServletRequest request) {
        return request == null ? null : request.getRemoteAddr();
    }

    /**
     * Records an event in the event log of the factor only: {@link #reportEvent} also posts it for a
     * security log. Best-effort: never throws into the caller's flow.
     */
    public void recordEvent(String eventType, String outcome, String userId, String siteKey, String detail) {
        MfaEventTree tree = eventTree();
        for (int attempt = 1; attempt <= RECORD_ATTEMPTS; attempt++) {
            try {
                JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
                    JCRNodeWrapper event = tree.addEvent(session);
                    event.setProperty(propEventType(), safe(eventType));
                    event.setProperty(propOutcome(), safe(outcome));
                    event.setProperty(propUserId(), safe(userId));
                    event.setProperty(propSiteKey(), safe(siteKey));
                    if (detail != null) {
                        event.setProperty(propDetail(), detail);
                    }
                    session.save();
                    return null;
                });
                return;
            } catch (InvalidItemStateException e) {
                // A folder of the event changed meanwhile: record it again.
                if (attempt == RECORD_ATTEMPTS) {
                    warnNotRecorded(eventType, outcome, userId, e);
                }
            } catch (RepositoryException | RuntimeException e) {
                warnNotRecorded(eventType, outcome, userId, e);
                return;
            }
        }
    }

    private void warnNotRecorded(String eventType, String outcome, String userId, Exception e) {
        logger.warn("Failed to record {} event {}/{} for user {}", factorLabel(), eventType, outcome, userId, e);
    }

    /**
     * Return the most recent events for a site, newest first, capped at {@code limit} (max 500). The
     * events come from the tree and from the log of release 0.4 while it exists.
     */
    public List<MfaAuditEvent> recentEvents(String siteKey, int limit) throws RepositoryException {
        int cap = Math.max(1, Math.min(limit, MAX_EVENTS));
        MfaEventTree tree = eventTree();
        return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            List<MfaAuditEvent> out = new ArrayList<>();
            // An escaped literal, not bindValue: Jahia also runs the query on every mounted external
            // provider (LDAP users, VFS...), and those reject bind variables with an
            // UnsupportedRepositoryOperationException, which fails the whole query.
            String site = "'" + JCRContentUtils.sqlEncode(siteKey == null ? "" : siteKey) + "'";
            for (String scope : tree.scopes(session)) {
                String sql = "SELECT * FROM [" + eventNodeType() + "] AS e WHERE e.[" + propSiteKey() + "] = " + site
                        + " AND ISDESCENDANTNODE(e, [" + scope + "]) ORDER BY e.[" + propTimestamp() + "] DESC";
                Query q = session.getWorkspace().getQueryManager().createQuery(sql, Query.JCR_SQL2);
                q.setLimit(cap);
                NodeIterator it = q.execute().getNodes();
                while (it.hasNext()) {
                    out.add(toEvent(it.nextNode()));
                }
            }
            return newestFirst(out, cap);
        });
    }

    /** The {@code cap} newest of {@code events}, newest first. */
    static List<MfaAuditEvent> newestFirst(List<MfaAuditEvent> events, int cap) {
        List<MfaAuditEvent> sorted = new ArrayList<>(events);
        sorted.sort(Comparator.comparingLong(MfaAuditEvent::getTimestamp).reversed());
        return new ArrayList<>(sorted.subList(0, Math.min(cap, sorted.size())));
    }

    private MfaAuditEvent toEvent(Node n) throws RepositoryException {
        return MfaAuditEvent.builder()
                .eventType(strProp(n, propEventType()))
                .outcome(strProp(n, propOutcome()))
                .userId(strProp(n, propUserId()))
                .siteKey(strProp(n, propSiteKey()))
                .timestamp(n.hasProperty(propTimestamp()) ? n.getProperty(propTimestamp()).getLong() : 0L)
                .detail(strProp(n, propDetail()))
                .build();
    }

    /**
     * The number of days an event is kept, from the module configuration: {@value #DEFAULT_RETENTION_DAYS}
     * when the key is missing or not a whole number of 0 or more, {@code 0} to keep every event, at
     * most {@value #MAX_RETENTION_DAYS}.
     */
    static long retentionDays(Map<String, ?> properties) {
        Object value = properties == null ? null : properties.get(CONFIG_RETENTION_DAYS);
        if (value == null) {
            return DEFAULT_RETENTION_DAYS;
        }
        try {
            long days = Long.parseLong(value.toString().trim());
            if (days < 0 || days > MAX_RETENTION_DAYS) {
                long used = days < 0 ? DEFAULT_RETENTION_DAYS : MAX_RETENTION_DAYS;
                logger.warn("{}={} is outside 0 to {}; events are kept {} days",
                        CONFIG_RETENTION_DAYS, value, MAX_RETENTION_DAYS, used);
                return used;
            }
            return days;
        } catch (NumberFormatException e) {
            logger.warn("{}={} is not a number of days; events are kept {} days",
                    CONFIG_RETENTION_DAYS, value, DEFAULT_RETENTION_DAYS);
            return DEFAULT_RETENTION_DAYS;
        }
    }

    long getRetentionDays() {
        return retentionDays;
    }

    /** Reads the number of days an event is kept from the configuration. */
    protected void configureRetention(Map<String, ?> properties) {
        retentionDays = retentionDays(properties);
    }

    /**
     * Reads the configuration, and starts the upkeep on first call: a run now, in the background,
     * then one run a day. Call it from the component's activate and modified methods.
     */
    protected synchronized void startMaintenance(Map<String, ?> properties) {
        configureRetention(properties);
        if (maintenance == null) {
            maintenance = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "mfa-" + factorLabel().toLowerCase() + "-events");
                t.setDaemon(true);
                return t;
            });
            maintenance.scheduleWithFixedDelay(this::maintainGuarded, 0L, 1L, TimeUnit.DAYS);
        }
    }

    /** Stops the upkeep: no run starts after this call. Call it from the component's deactivate method. */
    protected synchronized void stopMaintenance() {
        if (maintenance != null) {
            maintenance.shutdownNow();
            maintenance = null;
        }
    }

    /** Runs {@link #maintain} through {@link MfaGuardedRun}. */
    private void maintainGuarded() {
        MfaGuardedRun.run(factorLabel() + " events upkeep", this::maintain);
    }

    /**
     * One run of the upkeep: the move of the old log, then the clean-up, each in its own try, so
     * that a move that fails does not hold the clean-up back. Never throws an exception.
     */
    void maintain() {
        long days = retentionDays;
        long cutoff = days == 0 ? 0L : now() - days * DAY_MILLIS;
        MfaEventTree tree = eventTree();
        int moved = 0;
        int removed = 0;
        try {
            moved = JCRTemplate.getInstance().doExecuteWithSystemSession(session -> tree.moveOldLog(session, cutoff, MOVE_BATCH));
        } catch (RepositoryException | RuntimeException e) {
            logger.error("{} events: the move of {} stopped and runs again tomorrow or at the next start",
                    factorLabel(), logPath(), e);
        }
        if (days > 0) {
            try {
                removed = JCRTemplate.getInstance().doExecuteWithSystemSession(
                        session -> tree.removeOlderThan(session, cutoff, MAX_FOLDERS_PER_RUN));
            } catch (RepositoryException | RuntimeException e) {
                logger.error("{} events: the removal of events older than {} days stopped and runs again tomorrow "
                        + "or at the next start", factorLabel(), days, e);
            }
        }
        if (moved > 0 || removed > 0) {
            logger.info("{} events: {} taken from {}, {} folders older than {} days removed",
                    factorLabel(), moved, logPath(), removed, days);
        }
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String strProp(Node n, String name) throws RepositoryException {
        return n.hasProperty(name) ? n.getProperty(name).getString() : null;
    }
}

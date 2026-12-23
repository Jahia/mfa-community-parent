package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.BackupCodes;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaGroupManagerService;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.RepositoryException;
import javax.jcr.Value;
import javax.jcr.query.Query;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Reads and writes the TOTP record of each user in the factor's record tree
 * ({@code /settings/mfaTotpUsers}, see {@link TotpRecords}) via a JCR system session.
 * <p>
 * Centralizes all JCR access for the TOTP factor — providers and mutations never touch JCR
 * directly. All writes go through a system session so {@code protected} properties can be
 * modified by the module itself.
 */
@Component(service = TotpUserStore.class, immediate = true)
public class TotpUserStore {

    private static final Logger logger = LoggerFactory.getLogger(TotpUserStore.class);

    /** The mixin that carries the state on user nodes in release 0.4; see {@link TotpUserNodeState}. */
    public static final String MIXIN_USER_SETTINGS = "upaTotp:userSettings";
    public static final String PROP_SECRET = "upaTotp:secret";
    public static final String PROP_ENROLLED = "upaTotp:enrolled";
    public static final String PROP_LAST_USED_COUNTER = "upaTotp:lastUsedCounter";
    public static final String PROP_BACKUP_CODES = "upaTotp:backupCodes";
    public static final String PROP_ENROLLED_AT = "upaTotp:enrolledAt";

    /** The mixin that carries the grace start on user nodes in release 0.4. */
    /** Set on a record that the copy from release 0.4 failed closed; an administrator reset removes it. */
    public static final String PROP_COPY_FAILED = "upaTotp:copyFailed";
    public static final String MIXIN_GRACE_TRACKING = "upaTotp:graceTracking";
    public static final String PROP_GRACE_STARTED_AT = "upaTotp:graceStartedAt";

    private JahiaUserManagerService userManagerService;
    private JahiaGroupManagerService groupManagerService;
    private TotpSecretCipher secretCipher;

    @Reference
    public void setUserManagerService(JahiaUserManagerService userManagerService) {
        this.userManagerService = userManagerService;
    }

    /** The record tree of the factor. */
    MfaRecordTree records() {
        return TotpRecords.tree(userManagerService);
    }

    @Reference
    public void setGroupManagerService(JahiaGroupManagerService groupManagerService) {
        this.groupManagerService = groupManagerService;
    }

    @Reference
    public void setSecretCipher(TotpSecretCipher secretCipher) {
        this.secretCipher = secretCipher;
    }

    /**
     * Whether the user belongs to at least one of the given group names (matched on the last
     * path segment of their group membership). An empty/null {@code groupNames} means
     * "no group restriction" and returns {@code true}.
     */
    public boolean isMemberOfAnyGroup(String userId, java.util.Collection<String> groupNames) throws RepositoryException {
        if (groupNames == null || groupNames.isEmpty()) {
            return true;
        }
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRUserNode user = userManagerService.lookupUser(userId, session);
            if (user == null) {
                return false;
            }
            List<String> membership = groupManagerService.getMembershipByPath(user.getPath());
            if (membership == null) {
                return false;
            }
            for (String groupPath : membership) {
                String name = org.apache.commons.lang3.StringUtils.substringAfterLast(groupPath, "/");
                if (groupNames.contains(name)) {
                    return true;
                }
            }
            return false;
        }));
    }

    /**
     * Snapshot of the stored TOTP user settings.
     */
    public static class TotpUserSettings {
        private final boolean enrolled;
        private final String secretBase32;
        private final long lastUsedCounter;
        private final List<String> backupCodeHashes;

        public TotpUserSettings(boolean enrolled, String secretBase32, long lastUsedCounter,
                                List<String> backupCodeHashes) {
            this.enrolled = enrolled;
            this.secretBase32 = secretBase32;
            this.lastUsedCounter = lastUsedCounter;
            this.backupCodeHashes = backupCodeHashes == null
                    ? Collections.emptyList() : Collections.unmodifiableList(new ArrayList<>(backupCodeHashes));
        }

        public boolean isEnrolled() { return enrolled; }
        public String getSecretBase32() { return secretBase32; }
        public long getLastUsedCounter() { return lastUsedCounter; }
        public List<String> getBackupCodeHashes() { return backupCodeHashes; }
    }

    /**
     * Lightweight check that the user is enrolled in TOTP. Reads only the enrolled flag and
     * never loads the secret into the heap.
     */
    public boolean isEnrolled(String userId) throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return false;
            }
            return isFailedClosed(record) || (record.hasProperty(PROP_ENROLLED) && record.getProperty(PROP_ENROLLED).getBoolean());
        }));
    }

    /**
     * Load the user's TOTP settings or return an empty (not-enrolled) snapshot.
     */
    public TotpUserSettings load(String userId) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return new TotpUserSettings(false, null, 0L, Collections.emptyList());
            }
            if (isFailedClosed(record)) {
                return new TotpUserSettings(true, null, 0L, Collections.emptyList());
            }
            boolean enrolled = record.hasProperty(PROP_ENROLLED) && record.getProperty(PROP_ENROLLED).getBoolean();
            String secret = record.hasProperty(PROP_SECRET)
                    ? secretCipher.decrypt(record.getProperty(PROP_SECRET).getString()) : null;
            long counter = record.hasProperty(PROP_LAST_USED_COUNTER) ? record.getProperty(PROP_LAST_USED_COUNTER).getLong() : 0L;
            List<String> hashes = new ArrayList<>();
            if (record.hasProperty(PROP_BACKUP_CODES)) {
                Value[] values = record.getProperty(PROP_BACKUP_CODES).getValues();
                for (Value v : values) {
                    hashes.add(v.getString());
                }
            }
            return new TotpUserSettings(enrolled, secret, counter, hashes);
        });
    }

    /**
     * When the factor of the user was enrolled, for a step-up caller that refuses a recent factor.
     *
     * @return empty when the user is not enrolled; otherwise the epoch-millis of the enrollment,
     *         and 0 (the oldest) for a factor enrolled before the date was recorded
     */
    public OptionalLong getEnrolledAt(String userId) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return OptionalLong.empty();
            }
            boolean enrolled = record.hasProperty(PROP_ENROLLED) && record.getProperty(PROP_ENROLLED).getBoolean();
            return enrolled ? OptionalLong.of(enrolledAt(record)) : OptionalLong.empty();
        });
    }

    private static long enrolledAt(JCRNodeWrapper record) throws RepositoryException {
        return record.hasProperty(PROP_ENROLLED_AT) ? record.getProperty(PROP_ENROLLED_AT).getLong() : 0L;
    }

    /**
     * Persist a freshly-confirmed enrollment in a SINGLE JCR transaction: applies the mixin
     * if missing, sets secret, marks enrolled, stores backup-code hashes, AND sets
     * {@code lastUsedCounter} to the matched counter so the very code used to confirm
     * enrollment cannot be replayed at login. It also records the date of the enrollment: this is
     * the only place that writes a secret, so every factor enrolled from now on has its date.
     */
    public void saveEnrollment(String userId, String secretBase32, List<String> backupCodeHashes,
                               long matchedCounter) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().getOrCreate(systemSession, userId);
            if (record == null) {
                throw new RepositoryException("User not found: " + userId);
            }
            refuseIfFailedClosed(record);
            record.setProperty(PROP_SECRET, secretCipher.encrypt(secretBase32));
            record.setProperty(PROP_ENROLLED, true);
            record.setProperty(PROP_LAST_USED_COUNTER, matchedCounter);
            record.setProperty(PROP_BACKUP_CODES, backupCodeHashes.toArray(new String[0]));
            record.setProperty(PROP_ENROLLED_AT, System.currentTimeMillis());
            systemSession.save();
            logger.info("TOTP enrollment persisted for user {}", userNameOf(record));
            return null;
        });
    }

    /**
     * Atomically verify a submitted TOTP code AND consume the matched counter in a SINGLE
     * JCR transaction. This is the chokepoint used by both the login-time verify path
     * ({@link TotpFactorProvider}) and the management mutations ({@code TotpFactorMutation}).
     * <p>
     * Reads {@code lastUsedCounter} and the secret from the (system) session, runs the
     * code through {@link TotpService#verifyCode}, and on success persists the matched
     * counter in the same transaction — guaranteeing that the same code cannot be replayed
     * by a concurrent / subsequent call.
     *
     * @return the matched counter on success, empty on rejection (no match, replay,
     *         or not enrolled)
     */
    public Optional<Long> verifyAndConsumeTotp(String userId, TotpService totpService,
                                               String submittedCode, long nowSeconds,
                                               int driftWindows) throws RepositoryException {
        return verifyAndConsumeTotp(userId, totpService, submittedCode, nowSeconds, driftWindows, Long.MAX_VALUE);
    }

    /**
     * The chokepoint itself, with one more condition for a step-up caller: the factor must have
     * been enrolled before {@code enrolledBeforeMillis}. The date is read here, with the secret
     * that the code is checked against, so the condition holds for that very secret: a factor
     * that is replaced between an earlier read and this one cannot pass.
     *
     * @param enrolledBeforeMillis epoch-millis; a factor enrolled at or after this instant is
     *                             refused and its code is not consumed. A factor with no recorded
     *                             date counts as the oldest. {@link Long#MAX_VALUE} accepts any age.
     * @return the matched counter on success, empty on rejection (no match, replay, not enrolled,
     *         or enrolled too recently)
     */
    public Optional<Long> verifyAndConsumeTotp(String userId, TotpService totpService,
                                               String submittedCode, long nowSeconds,
                                               int driftWindows, long enrolledBeforeMillis)
            throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return Optional.<Long>empty();
            }
            boolean enrolled = record.hasProperty(PROP_ENROLLED) && record.getProperty(PROP_ENROLLED).getBoolean();
            if (!enrolled || isFailedClosed(record) || !record.hasProperty(PROP_SECRET)) {
                return Optional.<Long>empty();
            }
            if (enrolledAt(record) >= enrolledBeforeMillis) {
                return Optional.<Long>empty();
            }
            String storedSecret = record.getProperty(PROP_SECRET).getString();
            String secretBase32 = secretCipher.decrypt(storedSecret);
            long lastUsed = record.hasProperty(PROP_LAST_USED_COUNTER)
                    ? record.getProperty(PROP_LAST_USED_COUNTER).getLong() : 0L;
            byte[] secret = totpService.fromBase32(secretBase32);
            Optional<Long> matched = totpService.verifyCode(secret, submittedCode, nowSeconds,
                    lastUsed, driftWindows);
            if (!matched.isPresent()) {
                return Optional.<Long>empty();
            }
            // Persist the consumed counter atomically before returning success.
            long matchedCounter = matched.orElseThrow(() ->
                    new IllegalStateException("matched counter vanished after presence check"));
            record.setProperty(PROP_LAST_USED_COUNTER, matchedCounter);
            // Lazy migration: re-encrypt a legacy plaintext secret on a successful verify.
            if (!secretCipher.isEncrypted(storedSecret)) {
                record.setProperty(PROP_SECRET, secretCipher.encrypt(secretBase32));
            }
            systemSession.save();
            return matched;
        });
    }

    /**
     * Return the epoch-millis at which the enrollment grace window started for this user,
     * initializing it to {@code nowMillis} on first call (when an enforcing site first
     * prompts a not-yet-enrolled user). Used by {@link TotpFactorProvider} to decide whether
     * a grace period is still running.
     */
    public long getOrStartGraceMillis(String userId, long nowMillis) throws RepositoryException {
        Long result = JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().getOrCreate(systemSession, userId);
            if (record == null) {
                return nowMillis;
            }
            if (record.hasProperty(PROP_GRACE_STARTED_AT) && record.getProperty(PROP_GRACE_STARTED_AT).getLong() > 0L) {
                return record.getProperty(PROP_GRACE_STARTED_AT).getLong();
            }
            record.setProperty(PROP_GRACE_STARTED_AT, nowMillis);
            systemSession.save();
            return nowMillis;
        });
        return result == null ? nowMillis : result;
    }

    /** Aggregate enrollment report for the admin "who hasn't enrolled?" view. */
    public static final class EnrollmentReport {
        private final long totalUsers;
        private final long enrolledUsers;
        private final List<String> notEnrolled;
        private final boolean truncated;

        public EnrollmentReport(long totalUsers, long enrolledUsers, List<String> notEnrolled, boolean truncated) {
            this.totalUsers = totalUsers;
            this.enrolledUsers = enrolledUsers;
            this.notEnrolled = Collections.unmodifiableList(new ArrayList<>(notEnrolled));
            this.truncated = truncated;
        }

        public long getTotalUsers()    { return totalUsers; }
        public long getEnrolledUsers() { return enrolledUsers; }
        public List<String> getNotEnrolled() { return notEnrolled; }
        public boolean isTruncated()   { return truncated; }
    }

    /** Maximum jnt:user nodes scanned when building the enrollment report. */
    private static final int REPORT_SCAN_CAP = 5000;

    /**
     * Build the enrollment report: total users scanned, how many are enrolled in TOTP, and a
     * capped list of users who are not. Enrollment is global (one secret per user), so the
     * report is global; it is gated by a site-admin permission check in the GraphQL layer.
     */
    public EnrollmentReport buildEnrollmentReport(int listLimit) throws RepositoryException {
        int listCap = Math.max(1, Math.min(listLimit, 1000));
        return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            Set<String> enrolled = enrolledUserNames(session);

            // Scan users, classify, collect a capped list of the not-enrolled.
            Query usersQuery = session.getWorkspace().getQueryManager().createQuery(
                    "SELECT * FROM [jnt:user]", Query.JCR_SQL2);
            usersQuery.setLimit(REPORT_SCAN_CAP);
            NodeIterator usersIt = usersQuery.execute().getNodes();
            long total = 0;
            List<String> notEnrolled = new ArrayList<>();
            boolean truncated = false;
            while (usersIt.hasNext()) {
                Node u = usersIt.nextNode();
                String name = u.getName();
                if ("guest".equals(name)) {
                    continue; // never an MFA subject
                }
                total++;
                if (!enrolled.contains(name)) {
                    if (notEnrolled.size() < listCap) {
                        notEnrolled.add(name);
                    } else {
                        truncated = true;
                    }
                }
            }
            return new EnrollmentReport(total, enrolled.size(), notEnrolled, truncated);
        });
    }

    /**
     * The names of the users whose record says enrolled. Before the end of the copy from user nodes,
     * the users that release 0.4 marks enrolled on their user node count too.
     */
    private Set<String> enrolledUserNames(JCRSessionWrapper session) throws RepositoryException {
        Set<String> enrolled = new HashSet<>();
        MfaRecordTree tree = records();
        Query recordQuery = session.getWorkspace().getQueryManager().createQuery(
                "SELECT * FROM [" + TotpRecords.NT_RECORD + "] WHERE [" + PROP_ENROLLED + "] = true"
                        + " AND ISDESCENDANTNODE([" + tree.rootPath() + "])", Query.JCR_SQL2);
        NodeIterator records = recordQuery.execute().getNodes();
        while (records.hasNext()) {
            Node record = records.nextNode();
            if (record.hasProperty(TotpRecords.PROP_USER_NAME)) {
                enrolled.add(userNameOf(record));
            }
        }
        if (!tree.isCopied(session)) {
            Query userQuery = session.getWorkspace().getQueryManager().createQuery(
                    "SELECT * FROM [" + MIXIN_USER_SETTINGS + "] WHERE [" + PROP_ENROLLED + "] = true", Query.JCR_SQL2);
            NodeIterator users = userQuery.execute().getNodes();
            MfaUserNodeCheck check = userNodeCheck();
            while (users.hasNext()) {
                Node user = users.nextNode();
                // Only a node at the place of its user counts: a user writes no node there.
                if (check.isAtUserPlace(user)) {
                    enrolled.add(user.getName());
                }
            }
        }
        return enrolled;
    }

    /** Clear any grace-period tracking for the user (called once they enroll or are reset). */
    public void clearGrace(String userId) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record != null && record.hasProperty(PROP_GRACE_STARTED_AT)) {
                record.setProperty(PROP_GRACE_STARTED_AT, 0L);
                systemSession.save();
            }
            return null;
        });
    }

    /**
     * Update the last-used counter (replay protection).
     */
    public void updateLastUsedCounter(String userId, long counter) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return null;
            }
            record.setProperty(PROP_LAST_USED_COUNTER, counter);
            systemSession.save();
            return null;
        });
    }

    /**
     * Atomically verify a submitted backup code AND remove the matched hash (single-use
     * consumption) in a SINGLE JCR transaction — the backup-code analogue of
     * {@link #verifyAndConsumeTotp}.
     * <p>
     * The hash list is re-read from JCR inside the same transaction that persists the
     * shrunken list. Verifying against a pre-loaded snapshot and then removing "by index"
     * in a second transaction would let two parallel requests submitting the same code both
     * succeed (double-spend) — and the second removal would delete whichever <i>innocent</i>
     * code had shifted into that index.
     *
     * @return {@code true} if a code matched and its hash was consumed
     */
    public boolean verifyAndConsumeBackupCode(String userId, BackupCodes backupCodes, String submitted)
            throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null || isFailedClosed(record) || !record.hasProperty(PROP_BACKUP_CODES)) {
                return false;
            }
            Value[] values = record.getProperty(PROP_BACKUP_CODES).getValues();
            List<String> hashes = new ArrayList<>(values.length);
            for (Value v : values) {
                hashes.add(v.getString());
            }
            Optional<Integer> matched = backupCodes.verifyAndIndex(hashes, submitted);
            if (!matched.isPresent()) {
                return false;
            }
            int matchedIndex = matched.orElseThrow(() ->
                    new IllegalStateException("matched index vanished after presence check"));
            hashes.remove(matchedIndex);
            record.setProperty(PROP_BACKUP_CODES, hashes.toArray(new String[0]));
            systemSession.save();
            logger.info("Backup code consumed for user {} (remaining: {})", userNameOf(record), hashes.size());
            return true;
        }));
    }

    /**
     * Replace the entire backup-code list (used on regeneration).
     */
    public void replaceBackupCodes(String userId, List<String> newHashes) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().getOrCreate(systemSession, userId);
            if (record == null) {
                throw new RepositoryException("User not found: " + userId);
            }
            refuseIfFailedClosed(record);
            record.setProperty(PROP_BACKUP_CODES, newHashes.toArray(new String[0]));
            systemSession.save();
            return null;
        });
    }

    /**
     * Disable TOTP for the user: removes the secret, clears backup codes, marks not enrolled.
     */
    public void disable(String userId) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(systemSession -> {
            JCRNodeWrapper record = records().find(systemSession, userId);
            if (record == null) {
                return null;
            }
            if (record.hasProperty(PROP_SECRET)) {
                record.getProperty(PROP_SECRET).remove();
            }
            if (record.hasProperty(PROP_BACKUP_CODES)) {
                record.getProperty(PROP_BACKUP_CODES).remove();
            }
            if (record.hasProperty(PROP_COPY_FAILED)) {
                record.getProperty(PROP_COPY_FAILED).remove();
            }
            record.setProperty(PROP_ENROLLED, false);
            record.setProperty(PROP_LAST_USED_COUNTER, 0L);
            systemSession.save();
            logger.info("TOTP disabled for user {}", userNameOf(record));
            return null;
        });
    }

    /** Which nodes stand at the place of a user; a test gives its own. */
    MfaUserNodeCheck userNodeCheck() {
        return MfaUserNodeCheck.standard();
    }

    /** Whether the copy from release 0.4 failed the record closed: enrolled, with no proof accepted. */
    static boolean isFailedClosed(Node record) throws RepositoryException {
        return record.hasProperty(PROP_COPY_FAILED) && record.getProperty(PROP_COPY_FAILED).getBoolean();
    }

    private static void refuseIfFailedClosed(Node record) throws RepositoryException {
        if (isFailedClosed(record)) {
            throw new RepositoryException("the TOTP record of user " + userNameOf(record)
                    + " waits for a reset by an administrator");
        }
    }

    private static String userNameOf(Node record) throws RepositoryException {
        return record.hasProperty(TotpRecords.PROP_USER_NAME)
                ? record.getProperty(TotpRecords.PROP_USER_NAME).getString() : record.getName();
    }
}

package org.jahia.modules.upa.mfa.webauthn;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.AuthenticatorTransport;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.exception.Base64UrlException;
import org.apache.commons.lang3.StringUtils;
import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRContentUtils;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.ItemNotFoundException;
import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.RepositoryException;
import javax.jcr.Value;
import javax.jcr.query.Query;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Stores WebAuthn credentials in the record of the user (a {@code upaWebauthn:credential} child per
 * authenticator, below {@code /settings/mfaWebauthnUsers}, see {@link WebAuthnRecords}) via a JCR
 * system session,
 * and adapts that storage to the yubico {@link CredentialRepository} SPI used by the relying
 * party during the assertion/registration ceremonies.
 * <p>
 * The WebAuthn <i>user handle</i> is the user node's JCR identifier (UTF-8 bytes) — stable per
 * user and reversible without extra storage. All reads/writes use the system session so the
 * {@code protected} properties can be set by the module itself; the sign counter is updated
 * atomically on each successful assertion (authenticator clone detection).
 */
@Component(service = WebAuthnCredentialStore.class, immediate = true)
public class WebAuthnCredentialStore implements CredentialRepository {

    private static final Logger logger = LoggerFactory.getLogger(WebAuthnCredentialStore.class);

    /** Set on a record that the copy from release 0.4 failed closed; an administrator reset removes it. */
    public static final String PROP_COPY_FAILED = "upaWebauthn:copyFailed";
    public static final String MIXIN_USER_SETTINGS = "upaWebauthn:userSettings";
    public static final String NT_CREDENTIAL = "upaWebauthn:credential";
    public static final String PROP_CREDENTIAL_ID = "upaWebauthn:credentialId";
    public static final String PROP_PUBLIC_KEY_COSE = "upaWebauthn:publicKeyCose";
    public static final String PROP_SIGN_COUNT = "upaWebauthn:signCount";
    public static final String PROP_USER_HANDLE = "upaWebauthn:userHandle";
    public static final String PROP_TRANSPORTS = "upaWebauthn:transports";
    public static final String PROP_AAGUID = "upaWebauthn:aaguid";
    public static final String PROP_NICKNAME = "upaWebauthn:nickname";
    public static final String PROP_LAST_USED_AT = "upaWebauthn:lastUsedAt";
    public static final String PROP_GRACE_STARTED_AT = "upaWebauthn:graceStartedAt";
    /** The creation date of a credential copied from a user node of release 0.4. */
    public static final String PROP_CREATED_AT = "upaWebauthn:createdAt";

    private JahiaUserManagerService userManagerService;

    @Reference
    public void setUserManagerService(JahiaUserManagerService userManagerService) {
        this.userManagerService = userManagerService;
    }

    /** The record tree of the factor. */
    private java.util.function.BiConsumer<String, Throwable> warnLines = logger::warn;
    private java.util.function.Consumer<String> debugLines = logger::debug;

    /** Where the lines about a failed read of a record go; the log by default. */
    void setReadLines(java.util.function.BiConsumer<String, Throwable> warn, java.util.function.Consumer<String> debug) {
        this.warnLines = warn;
        this.debugLines = debug;
    }

    /**
     * Writes a failed read of the record of a user. A first read that saves nothing for now gets a
     * DEBUG line with no stack trace: a passkey sign-in reaches it with no sign-in, and the tree
     * writes its ERROR line once per user node. Any other cause gets a WARN line with its stack trace.
     */
    private void readFailed(String message, RepositoryException e) {
        if (MfaRecordTree.isNoRecordForNow(e)) {
            debugLines.accept(message + ": " + e.getMessage());
        } else {
            warnLines.accept(message, e);
        }
    }

    MfaRecordTree records() {
        return WebAuthnRecords.tree(userManagerService);
    }

    /** Immutable view of a stored credential for the dashboard listing. Built via {@link Builder} (Sonar S107). */
    public static final class StoredCredential {
        private final String credentialId;
        private final String nickname;
        private final long signCount;
        private final long createdAt;
        private final long lastUsedAt;
        private final List<String> transports;
        private final String aaguid;

        private StoredCredential(Builder b) {
            this.credentialId = b.credentialId;
            this.nickname = b.nickname;
            this.signCount = b.signCount;
            this.createdAt = b.createdAt;
            this.lastUsedAt = b.lastUsedAt;
            this.transports = b.transports == null ? Collections.emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(b.transports));
            this.aaguid = b.aaguid;
        }

        public String getCredentialId() { return credentialId; }
        public String getNickname()     { return nickname; }
        public long getSignCount()      { return signCount; }
        public long getCreatedAt()      { return createdAt; }
        public long getLastUsedAt()     { return lastUsedAt; }
        public List<String> getTransports() { return transports; }
        public String getAaguid()       { return aaguid; }

        public static Builder builder() {
            return new Builder();
        }

        /** Fluent builder for {@link StoredCredential}. */
        public static final class Builder {
            private String credentialId;
            private String nickname;
            private long signCount;
            private long createdAt;
            private long lastUsedAt;
            private List<String> transports;
            private String aaguid;

            private Builder() {
                // use StoredCredential.builder()
            }

            public Builder credentialId(String v) { this.credentialId = v; return this; }
            public Builder nickname(String v)      { this.nickname = v; return this; }
            public Builder signCount(long v)       { this.signCount = v; return this; }
            public Builder createdAt(long v)       { this.createdAt = v; return this; }
            public Builder lastUsedAt(long v)      { this.lastUsedAt = v; return this; }
            public Builder transports(List<String> v) { this.transports = v; return this; }
            public Builder aaguid(String v)        { this.aaguid = v; return this; }

            public StoredCredential build() {
                return new StoredCredential(this);
            }
        }
    }

    /** Whether the user has at least one registered credential. */
    public boolean hasCredentials(String userId) throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().find(session, userId);
            if (record == null) {
                return false;
            }
            if (isFailedClosed(record)) {
                return true;
            }
            // Only count credential nodes: a record outlives a deleteAll() reset, because it still
            // holds the grace start and the attempt counts.
            NodeIterator it = record.getNodes();
            while (it.hasNext()) {
                if (it.nextNode().isNodeType(NT_CREDENTIAL)) {
                    return true;
                }
            }
            return false;
        }));
    }

    /** List the user's registered credentials (newest first by creation). */
    public List<StoredCredential> listCredentials(String userId) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            List<StoredCredential> out = new ArrayList<>();
            JCRNodeWrapper record = records().find(session, userId);
            if (record == null) {
                return out;
            }
            NodeIterator it = record.getNodes();
            while (it.hasNext()) {
                Node n = it.nextNode();
                if (!n.isNodeType(NT_CREDENTIAL)) {
                    continue;
                }
                out.add(StoredCredential.builder()
                        .credentialId(strProp(n, PROP_CREDENTIAL_ID))
                        .nickname(strProp(n, PROP_NICKNAME))
                        .signCount(longProp(n, PROP_SIGN_COUNT))
                        .createdAt(createdAt(n))
                        .lastUsedAt(longProp(n, PROP_LAST_USED_AT))
                        .transports(multiProp(n, PROP_TRANSPORTS))
                        .aaguid(strProp(n, PROP_AAGUID))
                        .build());
            }
            out.sort((a, b) -> Long.compare(b.getCreatedAt(), a.getCreatedAt()));
            return out;
        });
    }

    /** Data for a freshly-registered credential to persist. Built via {@link Builder} (Sonar S107). */
    public static final class NewCredential {
        private final String credentialIdB64;
        private final String publicKeyCoseB64;
        private final long signCount;
        private final String userHandleB64;
        private final List<String> transports;
        private final String aaguid;
        private final String nickname;

        private NewCredential(Builder b) {
            this.credentialIdB64 = b.credentialIdB64;
            this.publicKeyCoseB64 = b.publicKeyCoseB64;
            this.signCount = b.signCount;
            this.userHandleB64 = b.userHandleB64;
            this.transports = b.transports;
            this.aaguid = b.aaguid;
            this.nickname = b.nickname;
        }

        public String getCredentialIdB64()  { return credentialIdB64; }
        public String getPublicKeyCoseB64() { return publicKeyCoseB64; }
        public long getSignCount()          { return signCount; }
        public String getUserHandleB64()    { return userHandleB64; }
        public List<String> getTransports() { return transports; }
        public String getAaguid()           { return aaguid; }
        public String getNickname()         { return nickname; }

        public static Builder builder() {
            return new Builder();
        }

        /** Fluent builder for {@link NewCredential}. */
        public static final class Builder {
            private String credentialIdB64;
            private String publicKeyCoseB64;
            private long signCount;
            private String userHandleB64;
            private List<String> transports;
            private String aaguid;
            private String nickname;

            private Builder() {
                // use NewCredential.builder()
            }

            public Builder credentialIdB64(String v)  { this.credentialIdB64 = v; return this; }
            public Builder publicKeyCoseB64(String v) { this.publicKeyCoseB64 = v; return this; }
            public Builder signCount(long v)          { this.signCount = v; return this; }
            public Builder userHandleB64(String v)    { this.userHandleB64 = v; return this; }
            public Builder transports(List<String> v) { this.transports = v; return this; }
            public Builder aaguid(String v)           { this.aaguid = v; return this; }
            public Builder nickname(String v)         { this.nickname = v; return this; }

            public NewCredential build() {
                return new NewCredential(this);
            }
        }
    }

    /** Whether the record of the user is failed closed: it takes no new passkey until a reset by an administrator. */
    public boolean waitsForReset(String userId) throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().find(session, userId);
            return record != null && isFailedClosed(record);
        }));
    }

    /** Persist a freshly-registered credential under the user node. */
    public void addCredential(String userId, NewCredential c) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().getOrCreate(session, userId);
            if (record == null) {
                throw new RepositoryException("User not found: " + userId);
            }
            if (isFailedClosed(record)) {
                throw new RepositoryException("the WebAuthn record of user " + userNameOf(record)
                        + " waits for a reset by an administrator");
            }
            Node cred = record.addNode("c-" + java.util.UUID.randomUUID(), NT_CREDENTIAL);
            cred.setProperty(PROP_CREDENTIAL_ID, c.getCredentialIdB64());
            cred.setProperty(PROP_PUBLIC_KEY_COSE, c.getPublicKeyCoseB64());
            cred.setProperty(PROP_SIGN_COUNT, c.getSignCount());
            if (c.getUserHandleB64() != null) {
                cred.setProperty(PROP_USER_HANDLE, c.getUserHandleB64());
            }
            if (c.getTransports() != null && !c.getTransports().isEmpty()) {
                cred.setProperty(PROP_TRANSPORTS, c.getTransports().toArray(new String[0]));
            }
            if (c.getAaguid() != null) {
                cred.setProperty(PROP_AAGUID, c.getAaguid());
            }
            cred.setProperty(PROP_NICKNAME, StringUtils.defaultIfBlank(c.getNickname(), "Passkey"));
            cred.setProperty(PROP_LAST_USED_AT, 0L);
            session.save();
            logger.info("WebAuthn credential registered for user {}", userNameOf(record));
            return null;
        });
    }

    /**
     * Update the sign counter (+ last-used) for a credential after a successful assertion.
     * <p>
     * The counter is read and written in the SAME system-session transaction and only ever
     * advanced — never regressed. {@code newSignCount == 0} means the authenticator does not
     * keep a counter (clone detection is not possible for it); we still record last-used.
     * This guards the single-node read-modify-write; a JCR {@code save()} conflict between two
     * concurrent assertions on a cluster makes the loser's transaction retry/fail rather than
     * silently roll the counter back.
     */
    public void updateOnAssertion(String userId, String credentialIdB64, long newSignCount)
            throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            Node cred = findCredentialNode(records().find(session, userId), credentialIdB64);
            if (cred != null) {
                long current = cred.hasProperty(PROP_SIGN_COUNT) ? cred.getProperty(PROP_SIGN_COUNT).getLong() : 0L;
                long next = nextSignCount(current, newSignCount);
                if (next != current) {
                    cred.setProperty(PROP_SIGN_COUNT, next);
                }
                cred.setProperty(PROP_LAST_USED_AT, System.currentTimeMillis());
                session.save();
            }
            return null;
        });
    }

    /**
     * Pure decision for the persisted sign counter: keep {@code current} when the authenticator's
     * {@code observed} value does not advance past it (a regress would mean a cloned authenticator;
     * {@code observed == 0} means the authenticator keeps no counter), otherwise adopt
     * {@code observed}. Extracted so the monotonic-advance rule is unit-testable.
     */
    static long nextSignCount(long current, long observed) {
        return observed > current ? observed : current;
    }

    /**
     * Whether the user owns a credential with the given (base64url) id. Used by the login provider
     * as a defense-in-depth post-condition after an assertion, so user binding does not rest solely
     * on the yubico library.
     */
    public boolean isCredentialOwnedBy(String userId, String credentialIdB64) throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session ->
                findCredentialNode(records().find(session, userId), credentialIdB64) != null));
    }

    /** Rename a credential (user-facing label). Returns true if it existed. */
    public boolean renameCredential(String userId, String credentialIdB64, String nickname)
            throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            Node cred = findCredentialNode(records().find(session, userId), credentialIdB64);
            if (cred == null) {
                return false;
            }
            cred.setProperty(PROP_NICKNAME, StringUtils.defaultIfBlank(nickname, "Passkey"));
            session.save();
            return true;
        }));
    }

    /** Delete a single credential. Returns true if it existed. */
    public boolean deleteCredential(String userId, String credentialIdB64) throws RepositoryException {
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            Node cred = findCredentialNode(records().find(session, userId), credentialIdB64);
            if (cred == null) {
                return false;
            }
            cred.remove();
            session.save();
            return true;
        }));
    }

    /** Admin recovery: remove ALL of a user's WebAuthn credentials. */
    public void deleteAll(String userId) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().find(session, userId);
            if (record == null) {
                return null;
            }
            List<Node> toRemove = new ArrayList<>();
            NodeIterator it = record.getNodes();
            while (it.hasNext()) {
                Node n = it.nextNode();
                if (n.isNodeType(NT_CREDENTIAL)) {
                    toRemove.add(n);
                }
            }
            for (Node n : toRemove) {
                n.remove();
            }
            if (record.hasProperty(PROP_COPY_FAILED)) {
                record.getProperty(PROP_COPY_FAILED).remove();
            }
            session.save();
            logger.info("All WebAuthn credentials reset for user {}", userNameOf(record));
            return null;
        });
    }

    /**
     * Return the epoch-millis at which the enrollment grace window started for this user,
     * initializing it to {@code nowMillis} on first call. Mirrors {@code TotpUserStore}.
     */
    public long getOrStartGraceMillis(String userId, long nowMillis) throws RepositoryException {
        Long result = JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().getOrCreate(session, userId);
            if (record == null) {
                return nowMillis;
            }
            if (record.hasProperty(PROP_GRACE_STARTED_AT) && record.getProperty(PROP_GRACE_STARTED_AT).getLong() > 0L) {
                return record.getProperty(PROP_GRACE_STARTED_AT).getLong();
            }
            record.setProperty(PROP_GRACE_STARTED_AT, nowMillis);
            session.save();
            return nowMillis;
        });
        return result == null ? nowMillis : result;
    }

    /** Clear grace tracking (once the user registers a credential or is reset). */
    public void clearGrace(String userId) throws RepositoryException {
        JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRNodeWrapper record = records().find(session, userId);
            if (record != null && record.hasProperty(PROP_GRACE_STARTED_AT)) {
                record.setProperty(PROP_GRACE_STARTED_AT, 0L);
                session.save();
            }
            return null;
        });
    }

    /** Whether the user belongs to at least one of the given groups (empty = no restriction). */
    public boolean isMemberOfAnyGroup(String userId, java.util.Collection<String> groupNames,
                                      org.jahia.services.usermanager.JahiaGroupManagerService groupManager)
            throws RepositoryException {
        if (groupNames == null || groupNames.isEmpty()) {
            return true;
        }
        return Boolean.TRUE.equals(JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRUserNode user = userManagerService.lookupUser(userId, session);
            if (user == null) {
                return false;
            }
            List<String> membership = groupManager.getMembershipByPath(user.getPath());
            if (membership == null) {
                return false;
            }
            for (String groupPath : membership) {
                String name = StringUtils.substringAfterLast(groupPath, "/");
                if (groupNames.contains(name)) {
                    return true;
                }
            }
            return false;
        }));
    }

    /** Aggregate registration report for the admin "who hasn't registered a passkey?" view. */
    public static final class RegistrationReport {
        private final long totalUsers;
        private final long registeredUsers;
        private final List<String> notRegistered;
        private final boolean truncated;

        public RegistrationReport(long totalUsers, long registeredUsers, List<String> notRegistered, boolean truncated) {
            this.totalUsers = totalUsers;
            this.registeredUsers = registeredUsers;
            this.notRegistered = Collections.unmodifiableList(new ArrayList<>(notRegistered));
            this.truncated = truncated;
        }

        public long getTotalUsers()      { return totalUsers; }
        public long getRegisteredUsers() { return registeredUsers; }
        public List<String> getNotRegistered() { return notRegistered; }
        public boolean isTruncated()     { return truncated; }
    }

    private static final int REPORT_SCAN_CAP = 5000;

    /**
     * Build the registration report: total users scanned, how many have ≥1 WebAuthn credential,
     * and a capped list of those who do not. Registration is global (per user); the report is
     * gated by a site-admin check in the GraphQL layer.
     */
    public RegistrationReport buildRegistrationReport(int listLimit) throws RepositoryException {
        int listCap = Math.max(1, Math.min(listLimit, 1000));
        return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            Set<String> registered = new LinkedHashSet<>();
            NodeIterator credIt = credentials(session, "SELECT * FROM [" + NT_CREDENTIAL + "]");
            MfaUserNodeCheck check = records().isCopied(session) ? null : userNodeCheck();
            while (credIt.hasNext()) {
                Node owner = credIt.nextNode().getParent();
                // A record of the tree counts; before the end of the copy, a user node at the place of its user too.
                if (isRecordInTree(owner) || (check != null && check.isAtUserPlace(owner))) {
                    registered.add(userNameOf(owner));
                }
            }

            Query usersQuery = session.getWorkspace().getQueryManager().createQuery(
                    "SELECT * FROM [jnt:user]", Query.JCR_SQL2);
            usersQuery.setLimit(REPORT_SCAN_CAP);
            NodeIterator usersIt = usersQuery.execute().getNodes();
            long total = 0;
            List<String> notRegistered = new ArrayList<>();
            boolean truncated = false;
            while (usersIt.hasNext()) {
                String name = usersIt.nextNode().getName();
                if ("guest".equals(name)) {
                    continue;
                }
                total++;
                if (!registered.contains(name)) {
                    if (notRegistered.size() < listCap) {
                        notRegistered.add(name);
                    } else {
                        truncated = true;
                    }
                }
            }
            return new RegistrationReport(total, registered.size(), notRegistered, truncated);
        });
    }

    /** The stable per-user WebAuthn handle = the user node identifier's UTF-8 bytes. */
    public Optional<ByteArray> userHandleFor(String userId) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
            JCRUserNode user = userManagerService.lookupUser(userId, session);
            if (user == null) {
                return Optional.<ByteArray>empty();
            }
            return Optional.of(new ByteArray(user.getIdentifier().getBytes(StandardCharsets.UTF_8)));
        });
    }

    // --- CredentialRepository (yubico) ---------------------------------------------------

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        try {
            return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
                Set<PublicKeyCredentialDescriptor> out = new LinkedHashSet<>();
                JCRNodeWrapper record = records().find(session, username);
                if (record == null) {
                    return out;
                }
                NodeIterator it = record.getNodes();
                while (it.hasNext()) {
                    toDescriptor(it.nextNode()).ifPresent(out::add);
                }
                return out;
            });
        } catch (RepositoryException e) {
            logger.warn("Failed to list WebAuthn credential ids for {}: {}", username, e.getMessage());
            return Collections.emptySet();
        }
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        try {
            return userHandleFor(username);
        } catch (RepositoryException e) {
            readFailed("WebAuthn: the handle of user " + username + " cannot be read; the ceremony goes on with no handle", e);
            return Optional.empty();
        }
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        try {
            return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
                String identifier = new String(userHandle.getBytes(), StandardCharsets.UTF_8);
                try {
                    // A user with no record has no passkey to sign in with.
                    Node record = recordForHandle(session, identifier);
                    return record != null ? Optional.of(userNameOf(record)) : Optional.<String>empty();
                } catch (ItemNotFoundException | IllegalArgumentException e) {
                    // A handle of no user, or not a node identifier.
                    return Optional.<String>empty();
                } catch (RepositoryException e) {
                    readFailed("WebAuthn: the user of a handle cannot be read; the sign-in is refused", e);
                    return Optional.<String>empty();
                }
            });
        } catch (RepositoryException e) {
            logger.warn("WebAuthn: the system session to read the user of a handle cannot open; the sign-in is refused", e);
            return Optional.empty();
        }
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        try {
            return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
                String identifier = new String(userHandle.getBytes(), StandardCharsets.UTF_8);
                Node record;
                try {
                    record = recordForHandle(session, identifier);
                } catch (ItemNotFoundException | IllegalArgumentException e) {
                    // A handle of no user, or not a node identifier.
                    return Optional.<RegisteredCredential>empty();
                } catch (RepositoryException e) {
                    readFailed("WebAuthn: the record of a handle cannot be read; the sign-in is refused", e);
                    return Optional.<RegisteredCredential>empty();
                }
                Node cred = findCredentialNode(record, credentialId.getBase64Url());
                if (cred == null) {
                    return Optional.<RegisteredCredential>empty();
                }
                return buildRegisteredCredential(cred, credentialId, userHandle);
            });
        } catch (RepositoryException e) {
            logger.warn("WebAuthn credential lookup failed: {}", e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        try {
            return JCRTemplate.getInstance().doExecuteWithSystemSession(session -> {
                Set<RegisteredCredential> out = new LinkedHashSet<>();
                // A literal, not bindValue: mounted external providers (LDAP users, VFS...) reject bind
                // variables, which fails the whole query. Base64url has no quote; it is escaped anyway.
                NodeIterator it = credentials(session,
                        "SELECT * FROM [" + NT_CREDENTIAL + "] WHERE [" + PROP_CREDENTIAL_ID + "] = '"
                                + JCRContentUtils.sqlEncode(credentialId.getBase64Url()) + "'");
                MfaUserNodeCheck check = records().isCopied(session) ? null : userNodeCheck();
                while (it.hasNext()) {
                    Node cred = it.nextNode();
                    Node owner = cred.getParent();
                    if (!isRecordInTree(owner) && (check == null || !check.isAtUserPlace(owner))) {
                        continue;
                    }
                    String handleB64 = strProp(cred, PROP_USER_HANDLE);
                    ByteArray userHandle = parseB64(handleB64);
                    if (userHandle == null) {
                        continue;
                    }
                    buildRegisteredCredential(cred, credentialId, userHandle).ifPresent(out::add);
                }
                return out;
            });
        } catch (RepositoryException e) {
            logger.warn("WebAuthn lookupAll failed: {}", e.getMessage());
            return Collections.emptySet();
        }
    }

    // --- helpers -------------------------------------------------------------------------

    /** Map a credential node to a {@link PublicKeyCredentialDescriptor} (empty for non-credential/invalid nodes). */
    private Optional<PublicKeyCredentialDescriptor> toDescriptor(Node n) throws RepositoryException {
        ByteArray id = n.isNodeType(NT_CREDENTIAL) ? parseB64(strProp(n, PROP_CREDENTIAL_ID)) : null;
        if (id == null) {
            return Optional.empty();
        }
        PublicKeyCredentialDescriptor.PublicKeyCredentialDescriptorBuilder b =
                PublicKeyCredentialDescriptor.builder().id(id);
        Set<AuthenticatorTransport> transports = parseTransports(multiProp(n, PROP_TRANSPORTS));
        if (!transports.isEmpty()) {
            b.transports(transports);
        }
        return Optional.of(b.build());
    }

    private Optional<RegisteredCredential> buildRegisteredCredential(Node cred, ByteArray credentialId,
                                                                     ByteArray userHandle) throws RepositoryException {
        ByteArray cose = parseB64(strProp(cred, PROP_PUBLIC_KEY_COSE));
        if (cose == null) {
            return Optional.empty();
        }
        return Optional.of(RegisteredCredential.builder()
                .credentialId(credentialId)
                .userHandle(userHandle)
                .publicKeyCose(cose)
                .signatureCount(longProp(cred, PROP_SIGN_COUNT))
                .build());
    }

    /**
     * The credential nodes that {@code sql} selects in the record tree. Before the end of the copy
     * from user nodes, the credentials that release 0.4 keeps on user nodes are selected too. The query
     * takes no bind variable: Jahia runs it on every mounted provider, and external providers refuse them.
     */
    private NodeIterator credentials(JCRSessionWrapper session, String sql) throws RepositoryException {
        MfaRecordTree tree = records();
        String scoped = tree.isCopied(session)
                ? sql + (sql.contains(" WHERE ") ? " AND " : " WHERE ") + "ISDESCENDANTNODE([" + tree.rootPath() + "])"
                : sql;
        return session.getWorkspace().getQueryManager().createQuery(scoped, Query.JCR_SQL2).execute().getNodes();
    }

    /**
     * The record of the user whose handle (the identifier of the user node) is {@code identifier}.
     * Before the end of the copy, a user with passkeys on the user node gets the record here.
     */
    private Node recordForHandle(JCRSessionWrapper session, String identifier) throws RepositoryException {
        MfaRecordTree tree = records();
        Node record = tree.findByKey(session, identifier);
        if (record != null || tree.isCopied(session)) {
            return record;
        }
        Node user = session.getNodeByIdentifier(identifier);
        return user instanceof JCRUserNode ? tree.find(session, ((JCRUserNode) user).getUsername()) : null;
    }

    /** Whether {@code node} is a record of the tree: of the record type, and below the root of the tree. */
    private boolean isRecordInTree(Node node) throws RepositoryException {
        String path = node.getPath();
        return node.isNodeType(WebAuthnRecords.NT_RECORD) && path != null && path.startsWith(records().rootPath() + "/");
    }

    /** Which nodes stand at the place of a user; a test gives its own. */
    MfaUserNodeCheck userNodeCheck() {
        return MfaUserNodeCheck.standard();
    }

    /** Whether the copy from release 0.4 failed the record closed: registered, with no passkey accepted. */
    static boolean isFailedClosed(Node record) throws RepositoryException {
        return record.hasProperty(PROP_COPY_FAILED) && record.getProperty(PROP_COPY_FAILED).getBoolean();
    }

    /** The name of the user of {@code node}: a record holds it, a user node of release 0.4 is named after it. */
    private static String userNameOf(Node node) throws RepositoryException {
        return node.hasProperty(WebAuthnRecords.PROP_USER_NAME)
                ? node.getProperty(WebAuthnRecords.PROP_USER_NAME).getString() : node.getName();
    }

    private Node findCredentialNode(Node user, String credentialIdB64) throws RepositoryException {
        if (user == null || credentialIdB64 == null) {
            return null;
        }
        NodeIterator it = user.getNodes();
        while (it.hasNext()) {
            Node n = it.nextNode();
            if (n.isNodeType(NT_CREDENTIAL) && credentialIdB64.equals(strProp(n, PROP_CREDENTIAL_ID))) {
                return n;
            }
        }
        return null;
    }

    private static Set<AuthenticatorTransport> parseTransports(List<String> ids) {
        Set<AuthenticatorTransport> out = new TreeSet<>();
        if (ids == null) {
            return out;
        }
        for (String id : ids) {
            if (StringUtils.isNotBlank(id)) {
                out.add(AuthenticatorTransport.of(id.trim()));
            }
        }
        return out;
    }

    private static ByteArray parseB64(String b64) {
        if (StringUtils.isBlank(b64)) {
            return null;
        }
        try {
            return ByteArray.fromBase64Url(b64);
        } catch (Base64UrlException e) {
            return null;
        }
    }

    private static String strProp(Node n, String name) throws RepositoryException {
        return n.hasProperty(name) ? n.getProperty(name).getString() : null;
    }

    private static long longProp(Node n, String name) throws RepositoryException {
        return n.hasProperty(name) ? n.getProperty(name).getLong() : 0L;
    }

    private static long createdAt(Node n) throws RepositoryException {
        if (n.hasProperty(PROP_CREATED_AT)) {
            return n.getProperty(PROP_CREATED_AT).getLong();
        }
        if (n.hasProperty("jcr:created")) {
            return n.getProperty("jcr:created").getDate().getTimeInMillis();
        }
        return 0L;
    }

    private static List<String> multiProp(Node n, String name) throws RepositoryException {
        List<String> out = new ArrayList<>();
        if (n.hasProperty(name)) {
            for (Value v : n.getProperty(name).getValues()) {
                out.add(v.getString());
            }
        }
        return out;
    }
}

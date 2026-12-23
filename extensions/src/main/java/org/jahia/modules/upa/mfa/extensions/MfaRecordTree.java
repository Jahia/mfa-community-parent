package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemExistsException;
import javax.jcr.RepositoryException;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * The tree where a factor keeps the state of its users: one record per user, written by system
 * sessions of the module only.
 * <p>
 * Layout: {@code /settings/<root>/<2 hex>/<2 hex>/<key>}. The key is the identifier of the user
 * node; the two folders are the last four characters of the key, in lower case. So the root and
 * each first-level folder hold at most 256 folders, and a leaf holds about one record in 65,536:
 * about 15 records for 1,000,000 users. A record keeps its child nodes (for example the passkeys
 * of the user) below itself.
 * <p>
 * The root breaks the ACL inheritance of {@code /settings} and grants nothing, so that only system
 * sessions and {@code root} can see the tree. It is created with the break in one save.
 * <p>
 * The key of an external user (LDAP and other providers) is the identifier that Jahia maps from the
 * provider and the user name, the identity that Jahia also uses for roles and ACLs: an account
 * created again in the directory with the same name finds the same record.
 * <p>
 * Records are created only when missing: two sessions that create the same record or folder at
 * once both reach the save, and the second save fails with {@link InvalidItemStateException}; the
 * methods here then read the node that the other session saved.
 * <p>
 * Copy of the state that release 0.4 keeps on user nodes ({@link MfaUserNodeState}): until the root
 * carries the copy date ({@link Spec#getPropCopiedAt()}), each record is created with the state of
 * its user node, and a user with state on the user node and no record yet gets the record at the
 * first read. So every record holds the state of its user, whichever of the first read and the
 * bulk copy ({@link MfaRecordCopy}) creates it. When the check of the user node does not give the
 * node to this user at the first read, nothing is saved and the read fails, so the next read or the
 * bulk copy decides again; such a node gets one ERROR line, at the first of these reads. Once the root carries the date, this class reads no state from user
 * nodes.
 */
public class MfaRecordTree {

    /**
     * The most user nodes that the first reads of this module remember as announced. Once full, the
     * set starts again empty, so each node gets one more line.
     */
    static final int ANNOUNCED_LIMIT = 10_000;

    /** The user nodes, by tree, whose first read wrote its ERROR line: each gets one line per set. */
    private static final java.util.Set<String> ANNOUNCED = java.util.concurrent.ConcurrentHashMap.newKeySet();

    private java.util.function.Consumer<String> errorLines = logger::error;

    /** A first read saves nothing for now: the check does not give the user node to this user at this moment. */
    public static final class NoRecordForNowException extends RepositoryException {
        private static final long serialVersionUID = 1L;

        public NoRecordForNowException(String message) {
            super(message);
        }
    }

    /**
     * Whether {@code e}, or one of its causes, says that a first read saved nothing for now. The tree
     * writes one ERROR line per user node for it, at the first such read.
     */
    public static boolean isNoRecordForNow(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof NoRecordForNowException || t instanceof MfaUserNodeCheck.UnresolvedUserException) {
                return true;
            }
        }
        return false;
    }

    static void forgetAnnouncedNodes() {
        ANNOUNCED.clear();
    }

    /** Where the ERROR lines of a first read go; the log by default. */
    void setErrorLines(java.util.function.Consumer<String> lines) {
        this.errorLines = lines;
    }

    /**
     * Writes {@code line} at the first read that saves nothing for this user node, and nothing at the
     * next reads of the same node: any request can lead to such a read, with or without a sign-in.
     */
    private void announceOnce(JCRNodeWrapper user, String line) throws RepositoryException {
        if (ANNOUNCED.size() >= ANNOUNCED_LIMIT) {
            ANNOUNCED.clear();
        }
        if (ANNOUNCED.add(rootPath() + " " + user.getIdentifier())) {
            errorLines.accept(line);
        }
    }

    /** The parent of every tree. */
    public static final String SETTINGS_PATH = "/settings";

    /**
     * A node identifier: hex digits and dashes, ending with four hex digits. The folders come from
     * the end of the key, because every user of an external provider has an identifier that starts
     * with the same characters ({@code ffffffNN-}).
     */
    private static final Pattern KEY = Pattern.compile("[0-9a-fA-F-]{0,60}[0-9a-fA-F]{4}");

    /** Whether {@code key} has the shape of a node identifier, the only shape a record key takes. */
    public static boolean isKey(String key) {
        return key != null && KEY.matcher(key).matches();
    }
    private static final int CREATE_ATTEMPTS = 4;

    /** The provider value of a local user. */
    public static final String DEFAULT_PROVIDER = "default";

    /** The names and node types of one tree. */
    public static final class Spec {
        private final String rootName;
        private final String rootType;
        private final String folderType;
        private final String recordType;
        private final String propUserName;
        private final String propUserProvider;
        private final String propCopiedAt;
        private final String propUserNodesClearedAt;

        public Spec(String rootName, String rootType, String folderType, String recordType,
                    String propUserName, String propUserProvider) {
            this(rootName, rootType, folderType, recordType, propUserName, propUserProvider, null, null);
        }

        public Spec(String rootName, String rootType, String folderType, String recordType,
                    String propUserName, String propUserProvider, String propCopiedAt, String propUserNodesClearedAt) {
            this.rootName = rootName;
            this.rootType = rootType;
            this.folderType = folderType;
            this.recordType = recordType;
            this.propUserName = propUserName;
            this.propUserProvider = propUserProvider;
            this.propCopiedAt = propCopiedAt;
            this.propUserNodesClearedAt = propUserNodesClearedAt;
        }

        public String getRootName() { return rootName; }
        public String getRootType() { return rootType; }
        public String getFolderType() { return folderType; }
        public String getRecordType() { return recordType; }
        public String getPropUserName() { return propUserName; }
        public String getPropUserProvider() { return propUserProvider; }
        /** The root property that holds the date of the end of the copy from user nodes. */
        public String getPropCopiedAt() { return propCopiedAt; }
        /** The root property that holds the date of the end of the removal of the copied state from user nodes. */
        public String getPropUserNodesClearedAt() { return propUserNodesClearedAt; }
    }

    private static final Logger logger = LoggerFactory.getLogger(MfaRecordTree.class);

    private final Spec spec;
    private final JahiaUserManagerService users;
    private final MfaUserNodeState userNodeState;
    private final Supplier<MfaUserNodeCheck> checks;

    public MfaRecordTree(Spec spec, JahiaUserManagerService users) {
        this(spec, users, null);
    }

    /**
     * @param userNodeState the state that release 0.4 keeps on user nodes, copied into each record
     *                      created before the end of the copy; {@code null} for none
     */
    public MfaRecordTree(Spec spec, JahiaUserManagerService users, MfaUserNodeState userNodeState) {
        this(spec, users, userNodeState, MfaUserNodeCheck::standard);
    }

    /**
     * @param checks gives the check that decides, as in the copy, whether the state on a user node
     *               is copied into the record created before the end of the copy
     */
    public MfaRecordTree(Spec spec, JahiaUserManagerService users, MfaUserNodeState userNodeState,
                         Supplier<MfaUserNodeCheck> checks) {
        this.spec = spec;
        this.users = users;
        this.userNodeState = userNodeState;
        this.checks = checks;
    }

    public MfaUserNodeState getUserNodeState() {
        return userNodeState;
    }

    public Spec getSpec() {
        return spec;
    }

    public String rootPath() {
        return SETTINGS_PATH + "/" + spec.getRootName();
    }

    /**
     * The path of the record of {@code key} below {@code rootPath}.
     *
     * @throws IllegalArgumentException when the key is not a node identifier
     */
    public static String recordPath(String rootPath, String key) {
        String[] folders = folders(key);
        return rootPath + "/" + folders[0] + "/" + folders[1] + "/" + key;
    }

    private static String[] folders(String key) {
        if (!isKey(key)) {
            throw new IllegalArgumentException("not a node identifier: " + key);
        }
        String lower = key.toLowerCase(Locale.ROOT);
        int end = lower.length();
        return new String[]{lower.substring(end - 4, end - 2), lower.substring(end - 2)};
    }

    /**
     * The provider of the user stored at {@code userPath}: the mount name below
     * {@code /users/providers/} for an external user, {@code default} for a local user.
     */
    public static String providerOf(String userPath) {
        String prefix = "/users/providers/";
        if (userPath == null || !userPath.startsWith(prefix)) {
            return DEFAULT_PROVIDER;
        }
        String rest = userPath.substring(prefix.length());
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    /** The key of the record of a user: the identifier of the user node. */
    public static String keyOf(JCRUserNode user) throws RepositoryException {
        return user.getIdentifier();
    }

    /**
     * The record of the user, or {@code null} when the user or the record does not exist. Before
     * the end of the copy, a user with state on the user node gets the record here, saved at once:
     * call it before any other change of the session.
     */
    public JCRNodeWrapper find(JCRSessionWrapper session, String userId) throws RepositoryException {
        JCRUserNode user = lookup(session, userId);
        if (user == null) {
            return null;
        }
        JCRNodeWrapper record = findByKey(session, keyOf(user));
        if (record != null || !hasStateToCopy(session, user)) {
            return record;
        }
        return create(session, user);
    }

    /** Whether the copy from user nodes has ended: then no state is read from user nodes. */
    public boolean isCopied(JCRSessionWrapper session) throws RepositoryException {
        if (spec.getPropCopiedAt() == null || !session.nodeExists(rootPath())) {
            return false;
        }
        return session.getNode(rootPath()).hasProperty(spec.getPropCopiedAt());
    }

    private boolean hasStateToCopy(JCRSessionWrapper session, JCRNodeWrapper user) throws RepositoryException {
        return userNodeState != null && !isCopied(session) && userNodeState.isPresentOn(user);
    }

    /** The record of {@code key}, or {@code null}. */
    public JCRNodeWrapper findByKey(JCRSessionWrapper session, String key) throws RepositoryException {
        String path = recordPath(rootPath(), key);
        return session.nodeExists(path) ? session.getNode(path) : null;
    }

    /**
     * The record of the user, created when missing. A creation is saved before this method
     * returns, so call it before any other change of the session.
     *
     * @return {@code null} when the user does not exist
     */
    public JCRNodeWrapper getOrCreate(JCRSessionWrapper session, String userId) throws RepositoryException {
        JCRUserNode user = lookup(session, userId);
        if (user == null) {
            return null;
        }
        JCRNodeWrapper existing = findByKey(session, keyOf(user));
        return existing != null ? existing : create(session, user);
    }

    private JCRNodeWrapper create(JCRSessionWrapper session, JCRUserNode user) throws RepositoryException {
        String key = keyOf(user);
        // The same decision as the copy of all users (MfaRecordCopy), so both give one answer.
        MfaUserNodeCheck.Verdict verdict = hasStateToCopy(session, user) ? verdictOn(user) : null;
        if (verdict != null && !(verdict.isOfAUser() && key.equals(verdict.getKey()))) {
            // The answer of this moment does not give the node to this user: save nothing, so that the
            // bulk copy or a later read decides with the answer of its own moment.
            announceOnce(user, rootPath() + ": no record is created for user " + user.getName() + " for now: the state on "
                    + user.getPath() + " is not given to this user ("
                    + (verdict.getReason() != null ? verdict.getReason() : "another key") + ")");
            throw new NoRecordForNowException("the state on " + user.getPath() + " is not given to user " + user.getName());
        }
        RepositoryException conflict = null;
        for (int attempt = 0; attempt < CREATE_ATTEMPTS; attempt++) {
            try {
                JCRNodeWrapper record = newRecord(ensureLeaf(session, key), key, user.getName(), providerOf(user.getPath()));
                if (verdict != null) {
                    takeState(user, record, verdict);
                }
                session.save();
                if (verdict != null && verdict.getReason() != null) {
                    logger.warn("{}: the state of user {} is copied under the identifier of the mapping: {}",
                            rootPath(), user.getName(), verdict.getReason());
                }
                return record;
            } catch (InvalidItemStateException | ItemExistsException e) {
                // Another session created the record meanwhile: read it.
                conflict = e;
                session.refresh(false);
                JCRNodeWrapper created = findByKey(session, key);
                if (created != null) {
                    return created;
                }
            }
        }
        throw conflict;
    }

    private MfaUserNodeCheck.Verdict verdictOn(JCRUserNode user) throws RepositoryException {
        try {
            return checks.get().check(user);
        } catch (MfaUserNodeCheck.UnresolvedUserException e) {
            // A moment of the platform: save nothing, so that a later read decides again.
            announceOnce(user, rootPath() + ": no record is created for user " + user.getName() + " for now: " + e.getMessage());
            throw e;
        }
    }

    /** Puts the state of the user node into the record of this user, whom {@code verdict} names. */
    private void takeState(JCRUserNode user, JCRNodeWrapper record, MfaUserNodeCheck.Verdict verdict)
            throws RepositoryException {
        userNodeState.copy(user, record, System.currentTimeMillis());
    }

    /**
     * Adds the record of {@code key} below its leaf, with the name and provider of its user. The
     * caller sets its values and saves; the save fails with {@link InvalidItemStateException} when
     * another session saved the same record meanwhile.
     */
    public JCRNodeWrapper newRecord(JCRNodeWrapper leaf, String key, String userName, String provider)
            throws RepositoryException {
        JCRNodeWrapper record = leaf.addNode(key, spec.getRecordType());
        record.setProperty(spec.getPropUserName(), userName);
        record.setProperty(spec.getPropUserProvider(), provider);
        return record;
    }

    /** The leaf folder of {@code key}, with the root and the folders created (and saved) when missing. */
    public JCRNodeWrapper ensureLeaf(JCRSessionWrapper session, String key) throws RepositoryException {
        String[] folders = folders(key);
        String leafPath = rootPath() + "/" + folders[0] + "/" + folders[1];
        RepositoryException conflict = null;
        for (int attempt = 0; attempt < CREATE_ATTEMPTS; attempt++) {
            if (session.nodeExists(leafPath)) {
                return session.getNode(leafPath);
            }
            try {
                JCRNodeWrapper node = ensureRoot(session);
                for (String folder : folders) {
                    node = node.hasNode(folder) ? node.getNode(folder) : node.addNode(folder, spec.getFolderType());
                }
                session.save();
                return node;
            } catch (InvalidItemStateException | ItemExistsException e) {
                conflict = e;
                session.refresh(false);
            }
        }
        throw conflict;
    }

    /**
     * The leaf folder of {@code key} below an existing root, with the missing folders added and not
     * saved: they are saved with the caller's next save.
     */
    public JCRNodeWrapper addLeaf(JCRSessionWrapper session, String key) throws RepositoryException {
        JCRNodeWrapper node = session.getNode(rootPath());
        for (String folder : folders(key)) {
            node = node.hasNode(folder) ? node.getNode(folder) : node.addNode(folder, spec.getFolderType());
        }
        return node;
    }

    /** The root of the tree, created (and saved) when missing, with the ACL inheritance broken. */
    public JCRNodeWrapper ensureRoot(JCRSessionWrapper session) throws RepositoryException {
        String path = rootPath();
        RepositoryException conflict = null;
        for (int attempt = 0; attempt < CREATE_ATTEMPTS; attempt++) {
            try {
                JCRNodeWrapper root;
                if (session.nodeExists(path)) {
                    root = session.getNode(path);
                    if (root.getAclInheritanceBreak()) {
                        return root;
                    }
                } else {
                    root = session.getNode(SETTINGS_PATH).addNode(spec.getRootName(), spec.getRootType());
                }
                breakInheritance(root);
                session.save();
                return root;
            } catch (InvalidItemStateException | ItemExistsException e) {
                conflict = e;
                session.refresh(false);
            }
        }
        throw conflict;
    }

    /** Removes the record of {@code key}, if any, and saves. */
    public boolean removeByKey(JCRSessionWrapper session, String key) throws RepositoryException {
        JCRNodeWrapper record = findByKey(session, key);
        if (record == null) {
            return false;
        }
        record.remove();
        session.save();
        return true;
    }

    /** Breaks the ACL inheritance of {@code node}; the core answers {@code false} when it cannot. */
    public static void breakInheritance(JCRNodeWrapper node) throws RepositoryException {
        if (!node.setAclInheritanceBreak(true)) {
            throw new RepositoryException("cannot break the ACL inheritance of " + node.getPath());
        }
    }

    private JCRUserNode lookup(JCRSessionWrapper session, String userId) {
        return userId == null ? null : users.lookupUser(userId, session);
    }
}

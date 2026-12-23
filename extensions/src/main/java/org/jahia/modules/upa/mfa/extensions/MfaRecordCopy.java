package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRStoreProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemExistsException;
import javax.jcr.ItemNotFoundException;
import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.RepositoryException;
import javax.jcr.Session;
import javax.jcr.query.Query;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

/**
 * The one-time move of a factor's state from user nodes (release 0.4) to the factor's record tree.
 * <ol>
 *   <li>{@link #copyAll} creates the record of every user node that carries the state, in saves of
 *       {@link #BATCH} records, and then sets the copy date on the root. Only a node that
 *       {@link MfaUserNodeCheck} places at a user is copied, under the key that the check gives;
 *       any other node is refused with a notice, so no result depends on the order of the query. It creates only missing
 *       records and never changes a record that exists: a record created first by a request holds
 *       the state of its user too (see {@link MfaRecordTree}). Two servers that copy at once both
 *       reach the end: a save that meets a record of the other server is replayed one record at a
 *       time, and each record that the other server saved is skipped. A copy that stops before the
 *       end leaves the root with no date, and the next start copies the remaining users. The state
 *       is read from the default repository with no call to a user provider: the extension node
 *       that Jahia keeps for an external user is found and copied while its provider is not
 *       mounted or not reachable. Its key comes from the identifier mapping of the
 *       external-provider module: while that module does not answer, the run stops and the next
 *       run goes on.</li>
 *   <li>{@link #clearUserNodes} removes the copied state from the user nodes of the default and
 *       the live workspace, at most {@code maxUsers} nodes of each per call, in saves of
 *       {@link #BATCH} nodes. It runs only once the
 *       copy date is set, and it only removes: it never creates or changes a record. State on the
 *       node of a user who has no record is discarded, with a notice that names the user. It sets
 *       its own date on the root when no node carries the state. A call that stops before the end
 *       leaves the root with no date, and the next call goes on.</li>
 * </ol>
 * A save of several users that fails is replayed one user at a time. A user whose copy fails at
 * each attempt of a save of its own is kept until the end of the run. Then, just before the copy
 * date, each such user who still has no record gets a record that is failed closed
 * ({@link MfaUserNodeState#failClosed}), with an ERROR notice that holds the cause, so the data of
 * single users never holds the copy date back and a user is never read as having no factor. Two
 * answers stop the run with no date instead: more than {@link #FAILED_USERS_LIMIT} failed users who
 * are also more than half of the keyed users of the run (a cause common to all users, so nobody is
 * failed closed), and a write of a failed-closed record that fails too (the repository takes no
 * writes). The next run copies the remaining users, and until then the state of users who have no
 * record is read from their user nodes. One run writes at most {@link #NOTICES_PER_RUN} lines about
 * single nodes, then one line with the count of the rest.
 */
public final class MfaRecordCopy {

    private static final Logger logger = LoggerFactory.getLogger(MfaRecordCopy.class);

    /** The number of records or user nodes changed by one save. */
    public static final int BATCH = 50;


    /** Opens the session of the default repository that stores the state. */
    @FunctionalInterface
    public interface SourceSessions {
        Session open(JCRSessionWrapper session) throws RepositoryException;
    }

    /**
     * The session of the default store provider, which the system session holds and closes. It
     * refuses to open while the provider is not initialized, so no decision rests on its answers.
     */
    public static final SourceSessions DEFAULT_PROVIDER = session -> {
        JCRStoreProvider provider = JCRSessionFactory.getInstance().getDefaultProvider();
        if (provider == null || !provider.isInitialized()) {
            throw new RepositoryException("the default store provider is not initialized");
        }
        return session.getProviderSession(provider);
    };
    private static final int ALONE_ATTEMPTS = 4;
    /** The most lines that one run writes about single nodes; one more line counts the rest. */
    static final int NOTICES_PER_RUN = 100;
    /** The most refused or unknown nodes that one run remembers, so that it announces each once. */
    private static final int REMEMBERED_PER_RUN = 10_000;
    /**
     * The most users whose copy fails at each attempt that one run keeps until its end. A run that
     * meets more stops with no date: such a number comes from a cause common to all users.
     */
    static final int FAILED_REMEMBERED_PER_RUN = 10_000;
    /**
     * A run whose failed users are more than this number and more than half of its keyed users fails
     * nobody closed and stops with no date: so many failures come from the platform (for example
     * the node types of the module), not from the data of single users.
     */
    static final int FAILED_USERS_LIMIT = 20;

    /** The most failed users that the notice of a stopped run names. */
    static final int FAILED_USERS_NAMED = 50;

    /** What the copy reports to an administrator. No method receives a value of the state. */
    public interface Notices {
        /** The state on the node of {@code who} (a user name, or the path of a refused node) is removed and was in no record. */
        void discarded(String rootPath, String who);

        /** The node at {@code nodePath} stands at no place of a user, so its state is never copied. */
        void refused(String rootPath, String nodePath, String reason);

        /**
         * The record of {@code userName} is failed closed. With {@code setUp}, the factor counts as set
         * up and accepts no proof; without it, the node carried no enrolment, so no factor is set up.
         */
        void failedClosed(String rootPath, String userName, String reason, Exception cause, boolean setUp);

        /** The copy date is set, and this run failed {@code count} users closed. */
        void failedClosedInAll(String rootPath, int count);

        /** The copy run stops before its end, so the copy date stays unset. */
        void copyNotEnded(String rootPath, Exception cause);

        /**
         * The node at {@code nodePath} stands at the place of external user {@code userName}, but the
         * mapping of its provider knows no identifier for it: its state is not copied, and the user
         * reads as having no factor set up.
         */
        void unkeyed(String rootPath, String nodePath, String userName);

        /**
         * The identifier stored on the node at {@code nodePath} differs from the mapping of its
         * provider: the state is copied under the identifier of the mapping, for {@code userName}.
         */
        void storedIdentifierDiffers(String rootPath, String nodePath, String userName);

        /**
         * The removal step cannot decide on the node at {@code nodePath}, since the check of the node
         * fails with {@code cause}: the node keeps its state, and the removal date waits for it.
         */
        void notDecided(String rootPath, String nodePath, Exception cause);

        /** {@code count} more nodes of this run are refused, discarded or unknown to their provider, with no line of their own. */
        void notShown(String rootPath, int count);
    }

    /** Writes the notices to the log. */
    public static final Notices LOG = new Notices() {
        @Override
        public void discarded(String rootPath, String who) {
            logger.warn("{}: removed the state of {} from the user node; it has no record in this tree, "
                    + "so this state is discarded", rootPath, who);
        }

        @Override
        public void refused(String rootPath, String nodePath, String reason) {
            logger.warn("{}: the state on {} is not copied: {}; the removal step removes it", rootPath, nodePath, reason);
        }

        @Override
        public void failedClosed(String rootPath, String userName, String reason, Exception cause, boolean setUp) {
            if (setUp) {
                logger.error("{}: the state of user {} is not copied ({}); the factor counts as set up and accepts no proof "
                        + "until an administrator resets it", rootPath, userName, reason, cause);
            } else {
                logger.error("{}: the state of user {} is not copied ({}); the node carried no enrolment, so the factor "
                        + "is not set up; a lockout on the node holds for one window from now and a grace on the node "
                        + "has ended", rootPath, userName, reason, cause);
            }
        }

        @Override
        public void failedClosedInAll(String rootPath, int count) {
            logger.error("{}: this run of the copy failed {} users closed; each one needs a reset by an administrator",
                    rootPath, count);
        }

        @Override
        public void storedIdentifierDiffers(String rootPath, String nodePath, String userName) {
            logger.warn("{}: the identifier stored on {} differs from the mapping of its provider; the state is "
                    + "copied under the identifier of the mapping, for user {}", rootPath, nodePath, userName);
        }

        @Override
        public void notDecided(String rootPath, String nodePath, Exception cause) {
            logger.warn("{}: the state on {} stays in place for now: its check fails ({}: {}); the removal step "
                    + "tries it again at its next run, and sets its date only once it is cleared",
                    rootPath, nodePath, cause.getClass().getSimpleName(), cause.getMessage());
        }

        @Override
        public void notShown(String rootPath, int count) {
            logger.warn("{}: {} more nodes of this run are refused, discarded or unknown to their provider; "
                    + "the summary line counts them", rootPath, count);
        }

        @Override
        public void unkeyed(String rootPath, String nodePath, String userName) {
            logger.error("{}: the state on {} is not copied: the provider knows no identifier for user {}, "
                    + "who reads as having no factor set up; the removal step removes it", rootPath, nodePath, userName);
        }

        @Override
        public void copyNotEnded(String rootPath, Exception cause) {
            logger.error("{}: the copy from user nodes has not ended, so the state of users who have no record "
                    + "is still read from their user nodes; the next run goes on ({}: {})",
                    rootPath, cause.getClass().getSimpleName(), cause.getMessage());
        }
    };

    private final MfaRecordTree tree;
    private final MfaUserNodeState state;
    private final LongSupplier clock;
    private final SourceSessions sources;
    private final MfaUserNodeCheck check;
    private final Notices notices;
    private int failedClosed;
    private boolean failCloseAll;
    /**
     * The nodes that a call of {@link #clearUserNodes} on this object could not clear, by workspace
     * and identifier: the next calls move past them, so they do not hold back the other nodes.
     */
    private final Set<String> notCleared = new HashSet<>();
    private int lastCallTook;
    /** The users of this run whose copy failed at each attempt, with the last failure. */
    private final Map<String, Failure> failures = new LinkedHashMap<>();
    private int shown;
    private int notShown;

    public MfaRecordCopy(MfaRecordTree tree, LongSupplier clock) {
        this(tree, clock, DEFAULT_PROVIDER, MfaUserNodeCheck.standard(), LOG);
    }

    public MfaRecordCopy(MfaRecordTree tree, LongSupplier clock, SourceSessions sources, MfaUserNodeCheck check,
                         Notices notices) {
        if (tree.getUserNodeState() == null || tree.getSpec().getPropCopiedAt() == null) {
            throw new IllegalArgumentException("the tree has no user node state to copy");
        }
        this.tree = tree;
        this.state = tree.getUserNodeState();
        this.clock = clock;
        this.sources = sources;
        this.check = check;
        this.notices = notices;
    }

    /**
     * With {@code true}, the end of a run fails each listed user closed whatever their number, and
     * the run sets its date ({@value MfaRecordMaintenance#CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS}).
     */
    public void setFailCloseAllUncopiedUsers(boolean value) {
        failCloseAll = value;
    }

    /**
     * Copies the state of every user node into the tree, then sets the copy date.
     *
     * @return the number of records that this call created
     */
    public int copyAll(JCRSessionWrapper session) throws RepositoryException {
        tree.ensureRoot(session);
        if (tree.isCopied(session)) {
            return 0;
        }
        try {
            return copyUntilTheEnd(session);
        } catch (RepositoryException | RuntimeException e) {
            notices.copyNotEnded(tree.rootPath(), e);
            throw e;
        }
    }

    private int copyUntilTheEnd(JCRSessionWrapper session) throws RepositoryException {
        Session source = sources.open(session);
        failedClosed = 0;
        failures.clear();
        startNotices();
        int rows = 0;
        int keyed = 0;
        Set<String> refused = new HashSet<>();
        Set<String> unkeyed = new HashSet<>();
        int refusedCount = 0;
        int unkeyedCount = 0;
        int created = 0;
        // One query per mixin, read as it goes: a user found by two queries is skipped the second time.
        List<String> earlier = new ArrayList<>();
        for (String mixin : state.mixins()) {
            NodeIterator it = nodesWith(source, mixin, -1);
            List<Source> batch = new ArrayList<>(BATCH);
            while (it.hasNext()) {
                rows++;
                Node node = it.nextNode();
                String id = node.getIdentifier();
                if (failures.containsKey(id)) {
                    continue;
                }
                boolean known = refused.contains(id) || unkeyed.contains(id);
                Source user = checked(node, !known);
                // A node with a mixin of an earlier query was counted and announced there.
                boolean first = !carriesAny(node, earlier);
                keyed += user.key != null && first ? 1 : 0;
                if (user.remark != null && first && mayShow()) {
                    notices.storedIdentifierDiffers(tree.rootPath(), node.getPath(), user.userName);
                }
                if (user.key == null && !known) {
                    refusedCount += user.unkeyed ? 0 : 1;
                    unkeyedCount += user.unkeyed ? 1 : 0;
                    if (refused.size() + unkeyed.size() < REMEMBERED_PER_RUN) {
                        (user.unkeyed ? unkeyed : refused).add(id);
                    }
                } else if (user.key != null) {
                    batch.add(user);
                }
                if (batch.size() == BATCH || (!it.hasNext() && !batch.isEmpty())) {
                    created += copyBatch(session, source, batch);
                    batch.clear();
                }
            }
            if (!batch.isEmpty()) {
                created += copyBatch(session, source, batch);
            }
            earlier.add(mixin);
        }
        created += failClosedTheFailures(session, source, keyed);
        endNotices();
        setDate(session, tree.getSpec().getPropCopiedAt());
        logger.info("{}: the copy read {} query rows (one per node and state mixin), refused {} nodes, "
                + "found {} external users that their provider does not know, created {} records here, "
                + "{} of them failed closed in this run",
                tree.rootPath(), rows, refusedCount, unkeyedCount, created, failedClosed);
        if (failedClosed > 0) {
            notices.failedClosedInAll(tree.rootPath(), failedClosed);
        }
        return created;
    }

    /**
     * The node as a source of the copy; a refused node has no key. The copy announces a refused node
     * once; the removal step announces only what it discards.
     */
    private Source checked(Node node, boolean announce) throws RepositoryException {
        MfaUserNodeCheck.Verdict verdict = check.check(node);
        if (verdict.getKind() == MfaUserNodeCheck.Verdict.Kind.REFUSED) {
            if (announce && mayShow()) {
                notices.refused(tree.rootPath(), node.getPath(), verdict.getReason());
            }
            return new Source(node.getIdentifier(), null, node.getPath(), null, null);
        }
        if (verdict.getKind() == MfaUserNodeCheck.Verdict.Kind.UNKEYED) {
            if (announce && mayShow()) {
                notices.unkeyed(tree.rootPath(), node.getPath(), verdict.getUserName());
            }
            return new Source(node.getIdentifier(), null, verdict.getUserName(), verdict.getProvider(), null, true);
        }
        return new Source(node.getIdentifier(), verdict.getKey(), verdict.getUserName(), verdict.getProvider(),
                verdict.getReason());
    }

    private void startNotices() {
        shown = 0;
        notShown = 0;
    }

    /** Whether one more line about a single node fits the cap of the run; counts the line otherwise. */
    private boolean mayShow() {
        if (shown < NOTICES_PER_RUN) {
            shown++;
            return true;
        }
        notShown++;
        return false;
    }

    private void endNotices() {
        if (notShown > 0) {
            notices.notShown(tree.rootPath(), notShown);
        }
    }

    /**
     * Removes the copied state from at most {@code maxUsers} user nodes of the default workspace and
     * as many of the live workspace ({@code live}); sets the removal date once
     * no user node carries the state. The later calls on this object move past the nodes that an
     * earlier call could not clear, which wait for the next run.
     *
     * @return the number of user nodes changed by this call
     * @throws IllegalStateException when the copy has not ended
     */
    public int clearUserNodes(JCRSessionWrapper session, JCRSessionWrapper live, int maxUsers) throws RepositoryException {
        lastCallTook = 0;
        if (!tree.isCopied(session)) {
            throw new IllegalStateException("the copy into " + tree.rootPath() + " has not ended");
        }
        String clearedAt = tree.getSpec().getPropUserNodesClearedAt();
        if (session.getNode(tree.rootPath()).hasProperty(clearedAt)) {
            return 0;
        }
        Session source = sources.open(session);
        startNotices();
        List<Source> nodes = nodesWithState(source, maxUsers, DEFAULT_WORKSPACE);
        Set<String> recorded = new HashSet<>();
        int cleared = 0;
        for (int from = 0; from < nodes.size(); from += BATCH) {
            List<Source> batch = nodes.subList(from, Math.min(nodes.size(), from + BATCH));
            List<Source> decided = new ArrayList<>();
            for (Source node : batch) {
                if (node.undecided == null) {
                    decided.add(node);
                } else if (mayShow()) {
                    notices.notDecided(tree.rootPath(), node.userName, node.undecided);
                }
            }
            List<Source> done = clearBatch(source, withRecordsOfTheEnrolled(session, source, decided, recorded));
            rememberNotCleared(DEFAULT_WORKSPACE, batch, done);
            for (Source node : done) {
                cleared++;
                boolean discarded = node.key == null
                        || (!recorded.contains(node.nodeId) && tree.findByKey(session, node.key) == null);
                if (discarded && mayShow()) {
                    notices.discarded(tree.rootPath(), node.userName);
                }
            }
        }
        // The live workspace holds a published copy of each local user node, with the same state.
        Session liveSource = sources.open(live);
        List<Source> liveNodes = liveNodesWithState(liveSource, maxUsers, LIVE_WORKSPACE);
        lastCallTook = nodes.size() + liveNodes.size();
        for (int from = 0; from < liveNodes.size(); from += BATCH) {
            List<Source> batch = liveNodes.subList(from, Math.min(liveNodes.size(), from + BATCH));
            List<Source> done = clearBatch(liveSource, batch);
            rememberNotCleared(LIVE_WORKSPACE, batch, done);
            cleared += done.size();
        }
        endNotices();
        if (nodesWithState(source, 1, null).isEmpty() && liveNodesWithState(liveSource, 1, null).isEmpty()) {
            setDate(session, clearedAt);
            logger.info("{}: no user node of the default or the live workspace carries the copied state any more",
                    tree.rootPath());
        } else if (cleared == 0 && (!nodes.isEmpty() || !liveNodes.isEmpty())) {
            List<String> names = new ArrayList<>();
            for (Source node : nodes.subList(0, Math.min(nodes.size(), 20))) {
                names.add(node.userName);
            }
            for (Source node : liveNodes.subList(0, Math.min(liveNodes.size(), 20))) {
                names.add("live:" + node.userName);
            }
            logger.warn("{}: no node was cleared by this pass, and {} or more still carry the state, such as {}",
                    tree.rootPath(), nodes.size() + liveNodes.size(), names);
        }
        return cleared;
    }

    /**
     * The number of nodes that the last call of {@link #clearUserNodes} tried to clear, cleared or
     * not: {@code 0} when no node is left but those that this object moves past.
     */
    public int lastCallTook() {
        return lastCallTook;
    }

    private static final String DEFAULT_WORKSPACE = "default:";
    private static final String LIVE_WORKSPACE = "live:";

    /** Remembers the nodes of {@code batch} that are not in {@code done}, up to the bound of a run. */
    private void rememberNotCleared(String workspace, List<Source> batch, List<Source> done) {
        for (Source node : batch) {
            if (!done.contains(node) && notCleared.size() < REMEMBERED_PER_RUN) {
                notCleared.add(workspace + node.nodeId);
            }
        }
    }

    /** Whether a call of this run could not clear the node {@code id} of {@code workspace}; never for a {@code null} workspace. */
    private boolean passedBy(String workspace, String id) {
        return workspace != null && notCleared.contains(workspace + id);
    }

    /** The query limit that also covers the nodes that this run moves past. */
    private int limitPast(int limit, String workspace) {
        return workspace == null ? limit : (int) Math.min(Integer.MAX_VALUE, (long) limit + notCleared.size());
    }

    /**
     * At most {@code limit} nodes below {@code /users} of the live workspace that carry the state,
     * named by path, past the nodes of {@code workspace} that this run could not clear.
     */
    private List<Source> liveNodesWithState(Session live, int limit, String workspace) throws RepositoryException {
        Map<String, Source> out = new LinkedHashMap<>();
        for (String mixin : state.mixins()) {
            NodeIterator it = nodesWith(live, mixin, limitPast(limit, workspace));
            while (it.hasNext() && out.size() < limit) {
                Node node = it.nextNode();
                if (!passedBy(workspace, node.getIdentifier())) {
                    out.putIfAbsent(node.getIdentifier(), new Source(node.getIdentifier(), null, node.getPath(), null, null));
                }
            }
        }
        return new ArrayList<>(out.values());
    }

    /**
     * A node that carries the state: the node of a user, with the key that {@link MfaUserNodeCheck}
     * gives, or (with no key) a refused node, which is cleared and never copied. A node of a user can
     * carry the remark of the check, which the copy writes as a warning.
     */
    static final class Source {
        final String nodeId;
        final String key;
        final String userName;
        final String provider;
        final String remark;
        /** An external user whom the mapping of the provider does not know: it has no key either. */
        final boolean unkeyed;
        /** Why the removal step cannot decide on the node, which then keeps its state; {@code null} otherwise. */
        final Exception undecided;

        Source(String nodeId, String key, String userName, String provider, String remark) {
            this(nodeId, key, userName, provider, remark, false);
        }

        Source(String nodeId, String key, String userName, String provider, String remark, boolean unkeyed) {
            this(nodeId, key, userName, provider, remark, unkeyed, null);
        }

        private Source(String nodeId, String key, String userName, String provider, String remark, boolean unkeyed,
                       Exception undecided) {
            this.nodeId = nodeId;
            this.key = key;
            this.userName = userName;
            this.provider = provider;
            this.remark = remark;
            this.unkeyed = unkeyed;
            this.undecided = undecided;
        }

        /** A node, named by its path, on which the removal step cannot decide because of {@code cause}. */
        static Source undecided(String nodeId, String path, Exception cause) {
            return new Source(nodeId, null, path, null, null, false, cause);
        }
    }

    /**
     * At most {@code limit} nodes below {@code /users} of the default repository that carry the
     * state, past the nodes of {@code workspace} that this run could not clear. The query runs on the
     * session of the default repository, so it also finds the extension nodes of external users while
     * their provider is not mounted or not reachable.
     */
    private List<Source> nodesWithState(Session source, int limit, String workspace) throws RepositoryException {
        Map<String, Source> out = new LinkedHashMap<>();
        for (String mixin : state.mixins()) {
            NodeIterator it = nodesWith(source, mixin, limitPast(limit, workspace));
            while (it.hasNext() && out.size() < limit) {
                Node node = it.nextNode();
                if (!out.containsKey(node.getIdentifier()) && !passedBy(workspace, node.getIdentifier())) {
                    out.put(node.getIdentifier(), forRemoval(node));
                }
            }
        }
        return new ArrayList<>(out.values());
    }

    /**
     * The node as a source of the removal step. A local user node that the user manager does not
     * resolve at this moment stands in a chain of users folders (the check verifies the chain first):
     * its key is its own identifier, so a record of that key belongs to that node alone. On any
     * other failure of the check (the mapping of a provider does not answer), no key can be known:
     * the node is undecided and keeps its state.
     */
    private Source forRemoval(Node node) throws RepositoryException {
        try {
            return checked(node, false);
        } catch (MfaUserNodeCheck.UnresolvedUserException e) {
            String key = node.getIdentifier();
            return MfaRecordTree.isKey(key)
                    ? new Source(key, key, node.getName(), MfaRecordTree.DEFAULT_PROVIDER, null)
                    : Source.undecided(key, node.getPath(), e);
        } catch (RepositoryException | RuntimeException e) {
            return Source.undecided(node.getIdentifier(), node.getPath(), e);
        }
    }

    private static NodeIterator nodesWith(Session source, String mixin, int limit) throws RepositoryException {
        Query query = source.getWorkspace().getQueryManager().createQuery(
                "SELECT * FROM [" + mixin + "] WHERE ISDESCENDANTNODE([" + MfaUserNodeCheck.USERS + "])", Query.JCR_SQL2);
        if (limit >= 0) {
            query.setLimit(limit);
        }
        return query.execute().getNodes();
    }

    private int copyBatch(JCRSessionWrapper session, Session source, List<Source> users) throws RepositoryException {
        if (users.isEmpty()) {
            return 0;
        }
        try {
            int created = 0;
            for (Source user : users) {
                created += copyOne(session, source, user) ? 1 : 0;
            }
            session.save();
            return created;
        } catch (RepositoryException | RuntimeException e) {
            // Another server saved one of these records first, or the state of one user does not fit
            // a record: replay one record at a time.
            session.refresh(false);
            return copyEachAlone(session, source, users);
        }
    }

    /**
     * Copies each user in a save of its own. A user whose copy fails at every attempt is kept for the
     * end of the run ({@link #failClosedTheFailures}).
     */
    private int copyEachAlone(JCRSessionWrapper session, Session source, List<Source> users) throws RepositoryException {
        int created = 0;
        for (Source user : users) {
            try {
                created += copyAlone(session, source, user) ? 1 : 0;
            } catch (RepositoryException | RuntimeException e) {
                if (failures.size() >= FAILED_REMEMBERED_PER_RUN) {
                    throw new RepositoryException("more than " + FAILED_REMEMBERED_PER_RUN
                            + " users of this run failed every attempt to copy their state", e);
                }
                failures.put(user.nodeId, new Failure(user, e));
            }
        }
        return created;
    }

    /**
     * Tries the copy of each user whose copy failed in this run once more, then gives each user whose
     * copy still fails a failed-closed record, just before the copy date. When the failed users are
     * more than {@link #FAILED_USERS_LIMIT} and more than half of the keyed users of the run, nobody
     * is failed closed and the run stops with a notice that names them: the cause is common to all
     * users. With {@link #setFailCloseAllUncopiedUsers} set, they are failed closed whatever their
     * number. Each write shows that the repository takes writes: when one fails, the run stops.
     */
    private int failClosedTheFailures(JCRSessionWrapper session, Session source, int keyed) throws RepositoryException {
        int created = copyTheFailuresOnceMore(session, source);
        if (!failCloseAll && failures.size() > FAILED_USERS_LIMIT && failures.size() * 2 > keyed) {
            Exception first = failures.values().iterator().next().cause;
            throw new RepositoryException(failures.size() + " of the " + keyed + " keyed users of this run failed every "
                    + "attempt to copy their state, more than " + FAILED_USERS_LIMIT + " and more than half: the cause is "
                    + "common to all users, so nobody is failed closed; when these users are not the regular users of "
                    + "the platform, " + MfaRecordMaintenance.CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS + "=true fails them "
                    + "closed at the next run. Users: " + listedFailures(), first);
        }
        for (Failure failure : failures.values()) {
            created += failClosedAlone(session, source, failure.user, failure.cause) ? 1 : 0;
        }
        return created;
    }

    /** Copies each failed user once more in a save of its own; a user whose copy works leaves the list. */
    private int copyTheFailuresOnceMore(JCRSessionWrapper session, Session source) throws RepositoryException {
        int created = 0;
        Iterator<Map.Entry<String, Failure>> it = failures.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Failure> failure = it.next();
            try {
                created += copyOne(session, source, failure.getValue().user) ? 1 : 0;
                session.save();
                it.remove();
            } catch (RepositoryException | RuntimeException e) {
                session.refresh(false);
                failure.setValue(new Failure(failure.getValue().user, e));
            }
        }
        return created;
    }

    /** The first {@link #FAILED_USERS_NAMED} failed users with the class of their cause, then the count of the rest. */
    private String listedFailures() {
        StringBuilder out = new StringBuilder();
        int named = 0;
        for (Failure failure : failures.values()) {
            if (named == FAILED_USERS_NAMED) {
                break;
            }
            out.append(named == 0 ? "" : ", ").append(failure.user.userName)
                    .append(" (").append(failure.cause.getClass().getSimpleName()).append(')');
            named++;
        }
        if (failures.size() > named) {
            out.append(", and ").append(failures.size() - named).append(" more");
        }
        return out.toString();
    }

    /** A user whose copy failed at each attempt, with the last failure. */
    private static final class Failure {
        final Source user;
        final Exception cause;

        Failure(Source user, Exception cause) {
            this.user = user;
            this.cause = cause;
        }
    }

    /** Whether {@code node} carries one of {@code mixins}: the query of such a mixin found it first. */
    private static boolean carriesAny(Node node, List<String> mixins) throws RepositoryException {
        for (String mixin : mixins) {
            if (node.isNodeType(mixin)) {
                return true;
            }
        }
        return false;
    }

    private static RepositoryException rethrown(Exception e) {
        if (e instanceof RuntimeException) {
            throw (RuntimeException) e;
        }
        return (RepositoryException) e;
    }

    /**
     * Copies one user in a save of its own. A failure is read again: the record that another server
     * saved ends the work; a folder that another server saved is used at the next attempt. The last
     * failure is thrown when no attempt saves.
     */
    private boolean copyAlone(JCRSessionWrapper session, Session source, Source user) throws RepositoryException {
        Exception last = null;
        for (int attempt = 0; attempt < ALONE_ATTEMPTS; attempt++) {
            try {
                boolean created = copyOne(session, source, user);
                session.save();
                return created;
            } catch (RepositoryException | RuntimeException e) {
                last = e;
                session.refresh(false);
            }
        }
        throw rethrown(last);
    }

    /** Saves a failed-closed record for {@code user}, whose state could not be copied, unless the record exists. */
    private boolean failClosedAlone(JCRSessionWrapper session, Session source, Source user, Exception cause)
            throws RepositoryException {
        if (tree.findByKey(session, user.key) != null) {
            return false;
        }
        MfaUserNodeState.Carried carried;
        try {
            carried = state.carried(source.getNodeByIdentifier(user.nodeId));
        } catch (ItemNotFoundException e) {
            // The user node is gone, and so is the user.
            return false;
        } catch (RepositoryException | RuntimeException e) {
            // The node cannot be read: take it as carrying everything.
            carried = MfaUserNodeState.Carried.EVERYTHING;
        }
        if (!writeFailedClosed(session, user, carried)) {
            return false;
        }
        announceFailedClosed(user.userName, "its state could not be copied into a record", cause, carried.hasEnrolment());
        return true;
    }

    /**
     * Saves the failed-closed record of {@code user} from what its node {@code carried}, unless the
     * record exists; returns whether this call saved it. A save that meets the record of another
     * server is read again: the record that the other server saved ends the work; the last conflict
     * is thrown when no attempt saves.
     */
    private boolean writeFailedClosed(JCRSessionWrapper session, Source user, MfaUserNodeState.Carried carried)
            throws RepositoryException {
        RepositoryException conflict = null;
        for (int attempt = 0; attempt < ALONE_ATTEMPTS; attempt++) {
            try {
                if (tree.findByKey(session, user.key) != null) {
                    return false;
                }
                state.failClosed(tree.newRecord(tree.addLeaf(session, user.key), user.key, user.userName, user.provider),
                        carried, clock.getAsLong());
                session.save();
                return true;
            } catch (InvalidItemStateException | ItemExistsException e) {
                conflict = e;
                session.refresh(false);
            }
        }
        throw conflict;
    }

    /**
     * The nodes of {@code batch} to clear. Before its node is cleared, a user of the check who has no
     * record and whose node carried an enrolment of the factor gets a failed-closed record, with the
     * factor set up: the queries of the copy did not return this node. A node whose record does not
     * save stays as it is for the next run. Only node types are read, never a value. The nodes whose
     * user gets a record here are added to {@code recorded}.
     */
    private List<Source> withRecordsOfTheEnrolled(JCRSessionWrapper session, Session source, List<Source> batch,
                                                  Set<String> recorded) throws RepositoryException {
        List<Source> out = new ArrayList<>();
        for (Source user : batch) {
            if (user.key == null || failClosedIfEnrolled(session, source, user, recorded)) {
                out.add(user);
            }
        }
        return out;
    }

    /** Whether the node of {@code user} may be cleared, after the failed-closed record that it needs. */
    private boolean failClosedIfEnrolled(JCRSessionWrapper session, Session source, Source user, Set<String> recorded)
            throws RepositoryException {
        try {
            if (tree.findByKey(session, user.key) != null) {
                return true;
            }
            MfaUserNodeState.Carried carried = state.carried(source.getNodeByIdentifier(user.nodeId));
            if (carried.hasEnrolment() && writeFailedClosed(session, user, carried)) {
                recorded.add(user.nodeId);
                notices.failedClosed(tree.rootPath(), user.userName,
                        "the copy did not reach the user node, which carried an enrolment", null, true);
            }
            return true;
        } catch (ItemNotFoundException e) {
            // Removed meanwhile: the removal skips it.
            return true;
        } catch (RepositoryException | RuntimeException e) {
            session.refresh(false);
            logger.warn("{}: the user node of {} keeps its state for the next run: its failed-closed record does not "
                    + "save ({}: {})", tree.rootPath(), user.userName, e.getClass().getSimpleName(), e.getMessage());
            return false;
        }
    }

    private void announceFailedClosed(String userName, String reason, Exception cause, boolean setUp) {
        failedClosed++;
        notices.failedClosed(tree.rootPath(), userName, reason, cause, setUp);
    }

    /** Adds the record of {@code user} with the state of its node, unless the record exists; returns whether it did. */
    private boolean copyOne(JCRSessionWrapper session, Session source, Source user) throws RepositoryException {
        if (tree.findByKey(session, user.key) != null) {
            return false;
        }
        Node node;
        try {
            node = source.getNodeByIdentifier(user.nodeId);
        } catch (ItemNotFoundException e) {
            return false;
        }
        JCRNodeWrapper record = tree.newRecord(tree.addLeaf(session, user.key), user.key, user.userName, user.provider);
        state.copy(node, record, clock.getAsLong());
        return true;
    }

    /** Clears each node of {@code users}; returns those that this call cleared. */
    private List<Source> clearBatch(Session source, List<Source> users) throws RepositoryException {
        List<Source> cleared = new ArrayList<>();
        try {
            for (Source user : users) {
                try {
                    state.clear(source.getNodeByIdentifier(user.nodeId));
                    cleared.add(user);
                } catch (ItemNotFoundException e) {
                    // removed meanwhile
                }
            }
            source.save();
            return cleared;
        } catch (RepositoryException | RuntimeException e) {
            // A user node changed meanwhile, for example through the other factor, or the write of one
            // node fails: clear one user at a time.
            source.refresh(false);
        }
        cleared.clear();
        for (Source user : users) {
            if (clearAlone(source, user)) {
                cleared.add(user);
            }
        }
        return cleared;
    }

    /** Clears one user in its own save; false when the node keeps changing, so a later call takes it. */
    private boolean clearAlone(Session source, Source user) throws RepositoryException {
        InvalidItemStateException last = null;
        for (int attempt = 0; attempt < ALONE_ATTEMPTS; attempt++) {
            try {
                state.clear(source.getNodeByIdentifier(user.nodeId));
                source.save();
                return true;
            } catch (ItemNotFoundException e) {
                source.refresh(false);
                return false;
            } catch (InvalidItemStateException e) {
                last = e;
                source.refresh(false);
            } catch (RepositoryException | RuntimeException e) {
                source.refresh(false);
                if (mayShow()) {
                    logger.warn("{}: the state on the node of {} cannot be removed; the next run tries again",
                            tree.rootPath(), user.userName, e);
                }
                return false;
            }
        }
        if (mayShow()) {
            logger.warn("{}: the node of {} changed during each attempt; a later run clears it", tree.rootPath(), user.userName, last);
        }
        return false;
    }

    private void setDate(JCRSessionWrapper session, String property) throws RepositoryException {
        JCRNodeWrapper root = session.getNode(tree.rootPath());
        if (root.hasProperty(property)) {
            return;
        }
        root.setProperty(property, clock.getAsLong());
        try {
            session.save();
        } catch (InvalidItemStateException e) {
            // The other server may have set the date first; any other conflict stops the run.
            session.refresh(false);
            if (!session.getNode(tree.rootPath()).hasProperty(property)) {
                throw e;
            }
        }
    }
}

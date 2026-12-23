package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemExistsException;
import javax.jcr.RepositoryException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.LongSupplier;

/**
 * The tree where a factor keeps its events, written by system sessions of the module only.
 * <p>
 * Layout: {@code /settings/<root>/<yyyy>/<MM>/<dd>/<HH>/<2 hex>/e-<uuid>}, by the date of the event
 * in UTC; the last folder is the first two characters of the event identifier. So a year folder
 * holds at most 12 folders, a month 31, a day 24 and an hour 256, and a bucket holds about one in
 * 256 of the events of its hour. The root breaks the ACL inheritance of {@code /settings} and grants
 * nothing; it is created with the break in one save (see {@link MfaRecordTree#ensureRoot}).
 * <p>
 * {@link #removeOlderThan} removes the folders of the hours that end before a date, at most a given
 * number of folders per call, in saves of {@link #SAVE_BATCH} folders. {@link #moveOldLog} moves the
 * events of the log that release 0.4 writes ({@link Spec#getOldLogPath()}) into the tree. Both can
 * run on two servers at once: a save that meets the work of the other server is dropped, the
 * session is refreshed, and the walk goes on from what is left.
 */
public final class MfaEventTree {

    private static final Logger logger = LoggerFactory.getLogger(MfaEventTree.class);

    /** The number of folders removed, or events moved, by one save. */
    public static final int SAVE_BATCH = 50;

    private static final String EVENT_PREFIX = "e-";
    private static final int ATTEMPTS = 4;
    private static final int MAX_CONFLICTS_PER_CALL = 20;
    /** The most events that one call of {@link #moveOldLog} moves or removes; the next run goes on. */
    public static final int MAX_MOVED_PER_CALL = 100_000;
    private static final int LEVEL_YEAR = 0;
    private static final int LEVEL_BUCKET = 4;

    /** The names and node types of one event tree. */
    public static final class Spec {
        private final String rootName;
        private final String rootType;
        private final String folderType;
        private final String eventType;
        private final String propTimestamp;
        private final String propMovedAt;
        private final String oldLogPath;

        public Spec(String rootName, String rootType, String folderType, String eventType, String propTimestamp,
                    String propMovedAt, String oldLogPath) {
            this.rootName = rootName;
            this.rootType = rootType;
            this.folderType = folderType;
            this.eventType = eventType;
            this.propTimestamp = propTimestamp;
            this.propMovedAt = propMovedAt;
            this.oldLogPath = oldLogPath;
        }

        public String getRootName() { return rootName; }
        public String getRootType() { return rootType; }
        public String getFolderType() { return folderType; }
        public String getEventType() { return eventType; }
        public String getPropTimestamp() { return propTimestamp; }
        /** The root property that holds the date when the old log was first found with no event. */
        public String getPropMovedAt() { return propMovedAt; }
        /** The path of the log that release 0.4 writes, a node with one child per event. */
        public String getOldLogPath() { return oldLogPath; }
    }

    private final Spec spec;
    private final LongSupplier clock;
    private final MfaRecordTree rootMaker;

    public MfaEventTree(Spec spec, LongSupplier clock) {
        this.spec = spec;
        this.clock = clock;
        this.rootMaker = new MfaRecordTree(new MfaRecordTree.Spec(spec.getRootName(), spec.getRootType(),
                spec.getFolderType(), null, null, null), null);
    }

    public Spec getSpec() {
        return spec;
    }

    public String rootPath() {
        return rootMaker.rootPath();
    }

    /** The path of the event {@code name} recorded at {@code timestamp}, below {@code rootPath}. */
    public static String eventPath(String rootPath, long timestamp, String name) {
        return rootPath + "/" + String.join("/", folders(timestamp, name)) + "/" + name;
    }

    /** The bucket of an event: the first two characters of its identifier, or a hash of its name. */
    public static String bucketOf(String name) {
        String id = name.startsWith(EVENT_PREFIX) ? name.substring(EVENT_PREFIX.length()) : name;
        if (id.length() >= 2 && isHex(id.charAt(0)) && isHex(id.charAt(1))) {
            return id.substring(0, 2).toLowerCase(Locale.ROOT);
        }
        return String.format("%02x", name.hashCode() & 0xff);
    }

    private static boolean isHex(char c) {
        return Character.digit(c, 16) >= 0;
    }

    private static String[] folders(long timestamp, String name) {
        ZonedDateTime t = Instant.ofEpochMilli(timestamp).atZone(ZoneOffset.UTC);
        return new String[]{String.format("%04d", t.getYear()), String.format("%02d", t.getMonthValue()),
                String.format("%02d", t.getDayOfMonth()), String.format("%02d", t.getHour()), bucketOf(name)};
    }

    /** The root, created (and saved) when missing, with the ACL inheritance broken. */
    public JCRNodeWrapper ensureRoot(JCRSessionWrapper session) throws RepositoryException {
        return rootMaker.ensureRoot(session);
    }

    /** The paths that hold events: the root and the old log, those that exist. */
    public List<String> scopes(JCRSessionWrapper session) throws RepositoryException {
        List<String> out = new ArrayList<>();
        for (String path : new String[]{rootPath(), spec.getOldLogPath()}) {
            if (session.nodeExists(path)) {
                out.add(path);
            }
        }
        return out;
    }

    /**
     * Adds a new event, with its date, below its bucket. The folders are saved here; the event is
     * saved with the caller's next save.
     */
    public JCRNodeWrapper addEvent(JCRSessionWrapper session) throws RepositoryException {
        String name = EVENT_PREFIX + UUID.randomUUID();
        long now = clock.getAsLong();
        JCRNodeWrapper event = ensureBucket(session, now, name).addNode(name, spec.getEventType());
        event.setProperty(spec.getPropTimestamp(), now);
        return event;
    }

    /** The bucket of an event, with the root and the folders created and saved when missing. */
    private JCRNodeWrapper ensureBucket(JCRSessionWrapper session, long timestamp, String name)
            throws RepositoryException {
        String[] folders = folders(timestamp, name);
        String path = rootPath() + "/" + String.join("/", folders);
        RepositoryException conflict = null;
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            if (session.nodeExists(path)) {
                return session.getNode(path);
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
     * Removes the folders of the hours that end at or before {@code cutoff}, and the folders that this
     * leaves empty, at most {@code maxFolders} folders.
     *
     * @return the number of folders removed by the saves of this call
     */
    public int removeOlderThan(JCRSessionWrapper session, long cutoff, int maxFolders) throws RepositoryException {
        if (!session.nodeExists(rootPath())) {
            return 0;
        }
        int removed = 0;
        int conflicts = 0;
        while (removed < maxFolders) {
            Removal removal = new Removal(session, cutoff, maxFolders - removed);
            try {
                removal.walk(session.getNode(rootPath()), LEVEL_YEAR, null);
                removal.flush();
                removed += removal.saved;
                return removed;
            } catch (InvalidItemStateException e) {
                // Another server removed some of these folders first: read the tree again.
                removed += removal.saved;
                session.refresh(false);
                if (++conflicts > MAX_CONFLICTS_PER_CALL) {
                    throw e;
                }
            }
        }
        return removed;
    }

    /** One walk of the tree, from the oldest folder, that stops at the first folder still in use. */
    private final class Removal {
        private final JCRSessionWrapper session;
        private final long cutoff;
        private final int budget;
        private int pending;
        private int saved;

        Removal(JCRSessionWrapper session, long cutoff, int budget) {
            this.session = session;
            this.cutoff = cutoff;
            this.budget = budget;
        }

        private boolean full() {
            return saved + pending >= budget;
        }

        /** Walks the dated children of {@code folder}; {@code start} is the date of the folder. */
        void walk(JCRNodeWrapper folder, int level, ZonedDateTime start) throws RepositoryException {
            for (Map.Entry<Integer, JCRNodeWrapper> child : datedChildren(folder).entrySet()) {
                ZonedDateTime childStart = startOf(start, level, child.getKey());
                if (childStart == null) {
                    logger.warn("{}: {} is not a dated folder and stays", rootPath(), child.getValue().getPath());
                    continue;
                }
                long childEnd = endOf(childStart, level).toInstant().toEpochMilli();
                if (childEnd <= cutoff) {
                    removeAll(child.getValue(), level);
                } else if (childStart.toInstant().toEpochMilli() < cutoff && level < LEVEL_BUCKET - 1) {
                    walk(child.getValue(), level + 1, childStart);
                    removeIfEmpty(child.getValue());
                    return;
                } else {
                    return;
                }
                if (full()) {
                    return;
                }
            }
        }

        /** Removes {@code folder}, bucket by bucket, while the budget lasts. */
        private void removeAll(JCRNodeWrapper folder, int level) throws RepositoryException {
            if (level < LEVEL_BUCKET) {
                for (JCRNodeWrapper child : folder.getNodes()) {
                    if (full()) {
                        return;
                    }
                    if (child.isNodeType(spec.getFolderType())) {
                        removeAll(child, level + 1);
                    }
                }
            }
            removeIfEmpty(folder, level == LEVEL_BUCKET);
        }

        private void removeIfEmpty(JCRNodeWrapper folder) throws RepositoryException {
            removeIfEmpty(folder, false);
        }

        private void removeIfEmpty(JCRNodeWrapper folder, boolean bucket) throws RepositoryException {
            if (full() || (!bucket && hasFolders(folder))) {
                return;
            }
            folder.remove();
            if (++pending >= SAVE_BATCH) {
                flush();
            }
        }

        void flush() throws RepositoryException {
            if (pending > 0) {
                session.save();
                saved += pending;
                pending = 0;
            }
        }
    }

    private boolean hasFolders(JCRNodeWrapper folder) throws RepositoryException {
        for (JCRNodeWrapper child : folder.getNodes()) {
            if (child.isNodeType(spec.getFolderType())) {
                return true;
            }
        }
        return false;
    }

    /** The children of {@code folder} whose name is a number, in the order of the numbers. */
    private Map<Integer, JCRNodeWrapper> datedChildren(JCRNodeWrapper folder) throws RepositoryException {
        Map<Integer, JCRNodeWrapper> out = new TreeMap<>();
        for (JCRNodeWrapper child : folder.getNodes()) {
            String name = child.getName();
            if (!child.isNodeType(spec.getFolderType())) {
                continue;
            }
            if (name.matches("\\d{1,4}")) {
                out.put(Integer.parseInt(name), child);
            } else {
                logger.warn("{}: {} is not a dated folder and stays", rootPath(), child.getPath());
            }
        }
        return out;
    }

    /** The start of the child {@code value} of a folder at {@code level}, or {@code null} for a bad name. */
    private static ZonedDateTime startOf(ZonedDateTime parent, int level, int value) {
        try {
            switch (level) {
                case 0: return ZonedDateTime.of(value, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC);
                case 1: return parent.withMonth(value);
                case 2: return parent.withDayOfMonth(value);
                default: return parent.withHour(value);
            }
        } catch (java.time.DateTimeException e) {
            return null;
        }
    }

    private static ZonedDateTime endOf(ZonedDateTime start, int level) {
        switch (level) {
            case 0: return start.plusYears(1);
            case 1: return start.plusMonths(1);
            case 2: return start.plusDays(1);
            default: return start.plusHours(1);
        }
    }

    /**
     * Moves the events of the old log into the tree, in saves of {@code batch} events, and removes
     * those recorded before {@code cutoff}. The first change is a save of its own that breaks the
     * ACL inheritance of the old log, so its events are only visible to system sessions while they
     * wait. The old log node stays: a server that still runs release 0.4 may add events to it while
     * the cluster is deployed, and the next run moves them. The first run that leaves the old log with
     * no event sets the move date on the root.
     *
     * @return the number of events moved or removed by this call
     */
    public int moveOldLog(JCRSessionWrapper session, long cutoff, int batch) throws RepositoryException {
        return moveOldLog(session, cutoff, batch, MAX_MOVED_PER_CALL);
    }

    /** As {@link #moveOldLog(JCRSessionWrapper, long, int)}, with at most {@code maxEvents} events per call. */
    public int moveOldLog(JCRSessionWrapper session, long cutoff, int batch, int maxEvents) throws RepositoryException {
        if (spec.getOldLogPath() == null || !session.nodeExists(spec.getOldLogPath())) {
            return 0;
        }
        closeOldLog(session);
        ensureRoot(session);
        int moved = 0;
        int conflicts = 0;
        while (true) {
            if (moved >= maxEvents) {
                // The next run moves the rest; the move date waits for an empty old log.
                return moved;
            }
            List<JCRNodeWrapper> events = oldEvents(session, Math.min(batch, maxEvents - moved));
            if (events.isEmpty()) {
                break;
            }
            try {
                moveBatch(session, events, cutoff);
                session.save();
                moved += events.size();
            } catch (InvalidItemStateException | ItemExistsException e) {
                // Another server moved some of these events first: read the old log again.
                session.refresh(false);
                if (++conflicts > MAX_CONFLICTS_PER_CALL) {
                    throw e;
                }
            }
        }
        setMovedAt(session);
        return moved;
    }

    private void closeOldLog(JCRSessionWrapper session) throws RepositoryException {
        for (int attempt = 0; attempt < ATTEMPTS; attempt++) {
            JCRNodeWrapper oldLog = session.getNode(spec.getOldLogPath());
            if (oldLog.getAclInheritanceBreak()) {
                return;
            }
            MfaRecordTree.breakInheritance(oldLog);
            try {
                session.save();
                return;
            } catch (InvalidItemStateException e) {
                session.refresh(false);
            }
        }
        throw new InvalidItemStateException("the ACL of " + spec.getOldLogPath() + " is not kept");
    }

    private List<JCRNodeWrapper> oldEvents(JCRSessionWrapper session, int batch) throws RepositoryException {
        List<JCRNodeWrapper> out = new ArrayList<>();
        for (JCRNodeWrapper child : session.getNode(spec.getOldLogPath()).getNodes()) {
            if (out.size() >= batch) {
                break;
            }
            if (child.isNodeType(spec.getEventType())) {
                out.add(child);
            }
        }
        return out;
    }

    private void moveBatch(JCRSessionWrapper session, List<JCRNodeWrapper> events, long cutoff)
            throws RepositoryException {
        // The buckets first, each in a save of its own, then the moves in one save.
        Map<JCRNodeWrapper, String> targets = new LinkedHashMap<>();
        for (JCRNodeWrapper event : events) {
            long timestamp = timestampOf(event);
            targets.put(event, timestamp < cutoff ? null
                    : ensureBucket(session, timestamp, event.getName()).getPath() + "/" + event.getName());
        }
        for (Map.Entry<JCRNodeWrapper, String> target : targets.entrySet()) {
            if (target.getValue() == null) {
                target.getKey().remove();
            } else {
                session.move(target.getKey().getPath(), target.getValue());
            }
        }
    }

    private long timestampOf(JCRNodeWrapper event) throws RepositoryException {
        if (event.hasProperty(spec.getPropTimestamp())) {
            return event.getProperty(spec.getPropTimestamp()).getLong();
        }
        if (event.hasProperty("jcr:created")) {
            return event.getProperty("jcr:created").getDate().getTimeInMillis();
        }
        return clock.getAsLong();
    }

    private void setMovedAt(JCRSessionWrapper session) throws RepositoryException {
        JCRNodeWrapper root = session.getNode(rootPath());
        if (root.hasProperty(spec.getPropMovedAt())) {
            return;
        }
        root.setProperty(spec.getPropMovedAt(), clock.getAsLong());
        try {
            session.save();
        } catch (InvalidItemStateException e) {
            // The other server may have set the date first; any other conflict stops the run.
            session.refresh(false);
            if (!session.getNode(rootPath()).hasProperty(spec.getPropMovedAt())) {
                throw e;
            }
        }
    }
}

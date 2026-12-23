package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemNotFoundException;
import javax.jcr.NodeIterator;
import javax.jcr.RepositoryException;

/**
 * Removes the records of local users whose node does not exist: at once when a user node is removed
 * ({@link #removeIfUserRemoved}), and in a bounded sweep for the removals that no listener saw
 * ({@link #sweep}).
 * <p>
 * Only records of local users ({@link MfaRecordTree#DEFAULT_PROVIDER}) are removed. The record of an
 * external user stays: its user node is missing while its provider is not mounted or not reachable,
 * and a user created again in the directory with the same name finds the same record.
 */
public final class MfaRecordCleaner {

    private static final Logger logger = LoggerFactory.getLogger(MfaRecordCleaner.class);

    /** The number of first-level folders of a tree. */
    public static final int FOLDERS = 256;

    private final MfaRecordTree tree;
    private final MfaRecordCopy.SourceSessions sources;

    public MfaRecordCleaner(MfaRecordTree tree) {
        this(tree, MfaRecordCopy.DEFAULT_PROVIDER);
    }

    public MfaRecordCleaner(MfaRecordTree tree, MfaRecordCopy.SourceSessions sources) {
        this.tree = tree;
        this.sources = sources;
    }

    /**
     * Removes the record of {@code identifier} when it is the record of a local user whose node no
     * longer exists. A user node that moved keeps its identifier, so its record stays.
     *
     * @return whether a record was removed
     */
    public boolean removeIfUserRemoved(JCRSessionWrapper session, String identifier) throws RepositoryException {
        JCRNodeWrapper record;
        try {
            record = tree.findByKey(session, identifier);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (record == null || !isOfRemovedLocalUser(session, record, identifier)) {
            return false;
        }
        record.remove();
        try {
            session.save();
            return true;
        } catch (InvalidItemStateException e) {
            // Removed or changed by another server meanwhile; the sweep looks at it again.
            logger.info("{}: the record {} changed meanwhile and is left to the sweep", tree.rootPath(), identifier, e);
            session.refresh(false);
            return false;
        }
    }

    /**
     * Checks the records of up to {@code maxRecords} users, one first-level folder after the other
     * from {@code folder}, and removes those of local users whose node does not exist, one save
     * per leaf folder.
     *
     * @return the first-level folder where the next sweep starts
     */
    public int sweep(JCRSessionWrapper session, int folder, int maxRecords) throws RepositoryException {
        if (!session.nodeExists(tree.rootPath())) {
            return folder;
        }
        JCRNodeWrapper root = session.getNode(tree.rootPath());
        int checked = 0;
        int next = Math.floorMod(folder, FOLDERS);
        for (int visited = 0; visited < FOLDERS && checked < maxRecords; visited++) {
            String name = String.format("%02x", next);
            next = (next + 1) % FOLDERS;
            if (root.hasNode(name)) {
                checked += sweepFolder(session, root.getNode(name));
            }
        }
        return next;
    }

    private int sweepFolder(JCRSessionWrapper session, JCRNodeWrapper folder) throws RepositoryException {
        int checked = 0;
        NodeIterator leaves = folder.getNodes();
        while (leaves.hasNext()) {
            JCRNodeWrapper leaf = (JCRNodeWrapper) leaves.nextNode();
            boolean removed = false;
            NodeIterator records = leaf.getNodes();
            while (records.hasNext()) {
                JCRNodeWrapper record = (JCRNodeWrapper) records.nextNode();
                checked++;
                if (record.isNodeType(tree.getSpec().getRecordType())
                        && isOfRemovedLocalUser(session, record, record.getName())) {
                    record.remove();
                    removed = true;
                }
            }
            if (removed) {
                try {
                    session.save();
                } catch (InvalidItemStateException e) {
                    logger.info("{}: the folder {} changed meanwhile and is left to the next sweep", tree.rootPath(), leaf.getPath(), e);
                    session.refresh(false);
                }
            }
        }
        return checked;
    }

    private boolean isOfRemovedLocalUser(JCRSessionWrapper session, JCRNodeWrapper record, String key)
            throws RepositoryException {
        String providerProperty = tree.getSpec().getPropUserProvider();
        String provider = record.hasProperty(providerProperty) ? record.getProperty(providerProperty).getString() : null;
        if (!MfaRecordTree.DEFAULT_PROVIDER.equals(provider)) {
            return false;
        }
        // The session of the repository answers "not found" only for a node that does not exist; the
        // Jahia session also reports a provider that fails or is not ready as a missing node. Any
        // other error goes to the caller, and the record stays.
        try {
            sources.open(session).getNodeByIdentifier(key);
            return false;
        } catch (ItemNotFoundException e) {
            return true;
        }
    }
}

package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;

import javax.jcr.Node;
import javax.jcr.Property;
import javax.jcr.PropertyType;
import javax.jcr.RepositoryException;
import javax.jcr.ValueFormatException;
import java.util.List;

/**
 * The state of a factor that release 0.4 keeps on user nodes, in mixins. {@link MfaRecordTree}
 * copies it into the record of the user, and {@link MfaRecordCopy} copies it for every user and
 * then removes it from the user nodes.
 * <p>
 * The node given here is either the user node of a Jahia session or the node of the default
 * repository that stores the state: the user node of a local user, or the extension node that
 * Jahia keeps for an external user (LDAP and other providers).
 */
public interface MfaUserNodeState {

    /** The longest value, in characters or bytes, that the copy reads from a user node. */
    int MAX_VALUE_LENGTH = 16_384;

    /** The most values of one property that the copy reads from a user node. */
    int MAX_VALUES = 64;

    /**
     * Fails with {@link ValueFormatException} when {@code property} is binary, holds more than
     * {@link #MAX_VALUES} values or a value longer than {@link #MAX_VALUE_LENGTH}; reads no value.
     * The copy of the user then fails, as for any other data that does not fit a record.
     */
    static Property copyable(Property property) throws RepositoryException {
        if (property.getType() == PropertyType.BINARY) {
            throw new ValueFormatException("a binary value is not copied: " + property.getName());
        }
        long[] lengths = property.isMultiple() ? property.getLengths() : new long[]{property.getLength()};
        if (lengths.length > MAX_VALUES) {
            throw new ValueFormatException("more than " + MAX_VALUES + " values are not copied: " + property.getName());
        }
        for (long length : lengths) {
            if (length > MAX_VALUE_LENGTH) {
                throw new ValueFormatException("a value longer than " + MAX_VALUE_LENGTH + " is not copied: "
                        + property.getName());
            }
        }
        return property;
    }

    /** The value of a copied time that a later decision compares with the clock: at {@code now} at most. */
    static long timeAtMost(Property property, long now) throws RepositoryException {
        return Math.min(property.getLong(), now);
    }

    /** The value of a copied attempt count: between 0 and {@link MfaManagementRateLimiterBase#MAX_FAILURES}. */
    static long attemptCount(Property property) throws RepositoryException {
        return Math.max(0L, Math.min(property.getLong(), MfaManagementRateLimiterBase.MAX_FAILURES));
    }

    /** The mixins of the user node that carry the state. */
    List<String> mixins();

    /** Whether the user node carries any of {@link #mixins()}. */
    default boolean isPresentOn(Node user) throws RepositoryException {
        for (String mixin : mixins()) {
            if (user.isNodeType(mixin)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Copies the state of {@code user} into the new {@code record}; the caller saves. A time that a
     * later decision compares with the clock is taken at {@code now} at most, and an attempt count
     * between 0 and {@link MfaManagementRateLimiterBase#MAX_FAILURES}.
     */
    void copy(Node user, JCRNodeWrapper record, long now) throws RepositoryException;

    /** What a user node carries, read from its mixins and the node types of its children only. */
    final class Carried {
        /** Everything: the answer when the node cannot be read. */
        public static final Carried EVERYTHING = new Carried(true, true, true);

        private final boolean enrolment;
        private final boolean lockout;
        private final boolean grace;

        public Carried(boolean enrolment, boolean lockout, boolean grace) {
            this.enrolment = enrolment;
            this.lockout = lockout;
            this.grace = grace;
        }

        /** An enrolment of the factor: the factor counts as set up. */
        public boolean hasEnrolment() { return enrolment; }
        /** Attempt counts of the factor. */
        public boolean hasLockout() { return lockout; }
        /** The start of the grace of the factor. */
        public boolean hasGrace() { return grace; }
    }

    /** What {@code user} carries, read without loading any value of the state. */
    Carried carried(Node user) throws RepositoryException;

    /**
     * Marks the new {@code record} of a user whose state cannot be copied, from what the node
     * {@code carried}; the caller saves.
     * <ul>
     *   <li>An enrolment: the factor counts as set up and accepts no proof until an administrator
     *       resets it.</li>
     *   <li>No enrolment: the factor is not set up, and the user may set it up.</li>
     *   <li>Attempt counts: the user is locked out for one window from {@code now}, which covers any
     *       lockout that the node held, since a lockout lasts one window from its start.</li>
     *   <li>A grace start: the grace has ended, since the start cannot be read and a new start would
     *       give more grace than the user had; the sign-in then asks the user to set up a factor.</li>
     * </ul>
     */
    void failClosed(JCRNodeWrapper record, Carried carried, long now) throws RepositoryException;

    /**
     * Removes the state from {@code user}: its properties, child nodes and mixins; the caller saves.
     * A state with many child nodes may save parts of the removal on the way, through the session of
     * {@code user}; it removes the mixins last, so a removal that stops leaves the node to the next run.
     */
    void clear(Node user) throws RepositoryException;
}

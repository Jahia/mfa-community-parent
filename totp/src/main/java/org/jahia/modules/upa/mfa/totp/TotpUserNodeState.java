package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeState;
import org.jahia.services.content.JCRNodeWrapper;

import javax.jcr.Node;
import javax.jcr.Property;
import javax.jcr.RepositoryException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The TOTP state that release 0.4 keeps on user nodes: the enrollment ({@code upaTotp:userSettings}),
 * the attempt counts ({@code upaTotp:lockout}) and the grace start ({@code upaTotp:graceTracking}).
 * The properties keep their names in the record; the secret is copied as stored.
 */
public final class TotpUserNodeState implements MfaUserNodeState {

    public static final TotpUserNodeState INSTANCE = new TotpUserNodeState();

    static final String MIXIN_LOCKOUT = "upaTotp:lockout";

    /** A grace start so old that every grace length has passed. */
    static final long GRACE_ENDED = 1L;

    private static final List<String> MIXINS = Collections.unmodifiableList(Arrays.asList(
            TotpUserStore.MIXIN_USER_SETTINGS, MIXIN_LOCKOUT, TotpUserStore.MIXIN_GRACE_TRACKING));

    private static final List<String> PROPERTIES = Collections.unmodifiableList(Arrays.asList(
            TotpUserStore.PROP_SECRET, TotpUserStore.PROP_ENROLLED, TotpUserStore.PROP_LAST_USED_COUNTER,
            TotpUserStore.PROP_BACKUP_CODES, TotpUserStore.PROP_ENROLLED_AT, TotpUserStore.PROP_GRACE_STARTED_AT,
            TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, TotpManagementRateLimiter.PROP_WINDOW_START));

    /** The times that a later decision compares with the clock: the copy takes each at the time of the copy at most. */
    private static final List<String> TIMES = Collections.unmodifiableList(Arrays.asList(
            TotpUserStore.PROP_ENROLLED_AT, TotpUserStore.PROP_GRACE_STARTED_AT,
            TotpManagementRateLimiter.PROP_WINDOW_START));

    private TotpUserNodeState() {
    }

    @Override
    public List<String> mixins() {
        return MIXINS;
    }

    @Override
    public void copy(Node user, JCRNodeWrapper record, long now) throws RepositoryException {
        for (String name : PROPERTIES) {
            if (!user.hasProperty(name)) {
                continue;
            }
            Property property = MfaUserNodeState.copyable(user.getProperty(name));
            if (TIMES.contains(name)) {
                record.setProperty(name, MfaUserNodeState.timeAtMost(property, now));
            } else if (TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS.equals(name)) {
                record.setProperty(name, MfaUserNodeState.attemptCount(property));
            } else if (property.isMultiple()) {
                record.setProperty(name, property.getValues());
            } else {
                record.setProperty(name, property.getValue());
            }
        }
    }

    @Override
    public Carried carried(Node user) throws RepositoryException {
        return new Carried(user.isNodeType(TotpUserStore.MIXIN_USER_SETTINGS), user.isNodeType(MIXIN_LOCKOUT),
                user.isNodeType(TotpUserStore.MIXIN_GRACE_TRACKING));
    }

    @Override
    public void failClosed(JCRNodeWrapper record, Carried carried, long now) throws RepositoryException {
        if (carried.hasEnrolment()) {
            record.setProperty(TotpUserStore.PROP_ENROLLED, true);
            record.setProperty(TotpUserStore.PROP_COPY_FAILED, true);
        }
        if (carried.hasLockout()) {
            record.setProperty(TotpManagementRateLimiter.PROP_FAILED_ATTEMPTS, (long) MfaManagementRateLimiterBase.MAX_FAILURES);
            record.setProperty(TotpManagementRateLimiter.PROP_WINDOW_START, now);
        }
        if (carried.hasGrace()) {
            record.setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, GRACE_ENDED);
        }
    }

    @Override
    public void clear(Node user) throws RepositoryException {
        for (String name : PROPERTIES) {
            if (user.hasProperty(name)) {
                user.getProperty(name).remove();
            }
        }
        for (String mixin : MIXINS) {
            if (user.isNodeType(mixin)) {
                user.removeMixin(mixin);
            }
        }
    }
}

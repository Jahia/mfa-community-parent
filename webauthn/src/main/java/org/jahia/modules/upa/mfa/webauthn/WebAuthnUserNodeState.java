package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.jahia.modules.upa.mfa.extensions.MfaUserNodeState;
import org.jahia.services.content.JCRNodeWrapper;

import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.Property;
import javax.jcr.PropertyIterator;
import javax.jcr.RepositoryException;
import javax.jcr.ValueFormatException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * The WebAuthn state that release 0.4 keeps on user nodes: the passkeys and the grace start
 * ({@code upaWebauthn:userSettings}) and the attempt counts ({@code upaWebauthn:lockout}). Each
 * passkey is copied below the record with its name, its properties and its creation date.
 */
public final class WebAuthnUserNodeState implements MfaUserNodeState {

    public static final WebAuthnUserNodeState INSTANCE = new WebAuthnUserNodeState();

    static final String MIXIN_LOCKOUT = "upaWebauthn:lockout";

    /** The most passkey children that the removal step removes in one save. */
    static final int PASSKEYS_PER_SAVE = 200;

    /** The most passkeys that the copy reads from one user node. */
    static final int MAX_PASSKEYS = 100;

    private static final List<String> MIXINS = Collections.unmodifiableList(Arrays.asList(
            WebAuthnCredentialStore.MIXIN_USER_SETTINGS, MIXIN_LOCKOUT));

    /** An attempt count and two times that a later decision compares with the clock. */
    private static final List<String> PROPERTIES = Collections.unmodifiableList(Arrays.asList(
            WebAuthnCredentialStore.PROP_GRACE_STARTED_AT,
            WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, WebAuthnManagementRateLimiter.PROP_WINDOW_START));

    private static final String PREFIX = "upaWebauthn:*";
    private static final String JCR_CREATED = "jcr:created";

    private WebAuthnUserNodeState() {
    }

    @Override
    public List<String> mixins() {
        return MIXINS;
    }

    @Override
    public void copy(Node user, JCRNodeWrapper record, long now) throws RepositoryException {
        List<Node> passkeys = credentials(user, MAX_PASSKEYS + 1);
        if (passkeys.size() > MAX_PASSKEYS) {
            throw new ValueFormatException("more than " + MAX_PASSKEYS + " passkeys are not copied");
        }
        for (String name : PROPERTIES) {
            if (user.hasProperty(name)) {
                Property property = MfaUserNodeState.copyable(user.getProperty(name));
                record.setProperty(name, WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS.equals(name)
                        ? MfaUserNodeState.attemptCount(property) : MfaUserNodeState.timeAtMost(property, now));
            }
        }
        for (Node credential : passkeys) {
            copyCredential(credential, record.addNode(credential.getName(), WebAuthnCredentialStore.NT_CREDENTIAL));
        }
    }

    private static void copyCredential(Node from, Node to) throws RepositoryException {
        PropertyIterator it = from.getProperties(PREFIX);
        while (it.hasNext()) {
            Property property = MfaUserNodeState.copyable(it.nextProperty());
            if (property.isMultiple()) {
                to.setProperty(property.getName(), property.getValues());
            } else {
                to.setProperty(property.getName(), property.getValue());
            }
        }
        if (!from.hasProperty(WebAuthnCredentialStore.PROP_CREATED_AT) && from.hasProperty(JCR_CREATED)) {
            to.setProperty(WebAuthnCredentialStore.PROP_CREATED_AT,
                    from.getProperty(JCR_CREATED).getDate().getTimeInMillis());
        }
    }

    @Override
    public Carried carried(Node user) throws RepositoryException {
        boolean passkeys = user.isNodeType(WebAuthnCredentialStore.MIXIN_USER_SETTINGS);
        NodeIterator it = user.getNodes();
        while (!passkeys && it.hasNext()) {
            passkeys = it.nextNode().isNodeType(WebAuthnCredentialStore.NT_CREDENTIAL);
        }
        return new Carried(passkeys, user.isNodeType(MIXIN_LOCKOUT), false);
    }

    @Override
    public void failClosed(JCRNodeWrapper record, Carried carried, long now) throws RepositoryException {
        if (carried.hasEnrolment()) {
            record.setProperty(WebAuthnCredentialStore.PROP_COPY_FAILED, true);
        }
        if (carried.hasLockout()) {
            record.setProperty(WebAuthnManagementRateLimiter.PROP_FAILED_ATTEMPTS, (long) MfaManagementRateLimiterBase.MAX_FAILURES);
            record.setProperty(WebAuthnManagementRateLimiter.PROP_WINDOW_START, now);
        }
    }

    @Override
    public void clear(Node user) throws RepositoryException {
        removePasskeys(user);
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

    /**
     * Removes every passkey child of {@code user}, and saves after each {@link #PASSKEYS_PER_SAVE}
     * removals, so a node with many children never holds them all in one save. It reads the children
     * again after each save, until none is left; the caller saves the last part. The mixins go after
     * the passkeys, so a pass that stops on the way leaves the node to the next pass.
     */
    private static void removePasskeys(Node user) throws RepositoryException {
        boolean full = true;
        while (full) {
            int removed = 0;
            NodeIterator children = user.getNodes();
            while (children.hasNext() && removed < PASSKEYS_PER_SAVE) {
                Node child = children.nextNode();
                if (child.isNodeType(WebAuthnCredentialStore.NT_CREDENTIAL)) {
                    child.remove();
                    removed++;
                }
            }
            full = removed == PASSKEYS_PER_SAVE;
            if (full) {
                user.getSession().save();
            }
        }
    }

    /** The passkey children of {@code user}, at most {@code limit}: the read stops there. */
    private static List<Node> credentials(Node user, int limit) throws RepositoryException {
        List<Node> out = new ArrayList<>();
        NodeIterator it = user.getNodes();
        while (it.hasNext() && out.size() < limit) {
            Node child = it.nextNode();
            if (child.isNodeType(WebAuthnCredentialStore.NT_CREDENTIAL)) {
                out.add(child);
            }
        }
        return out;
    }
}

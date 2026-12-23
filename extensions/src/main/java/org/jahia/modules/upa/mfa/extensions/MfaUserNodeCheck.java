package org.jahia.modules.upa.mfa.extensions;

import org.jahia.osgi.BundleUtils;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUserManagerService;

import javax.jcr.Node;
import javax.jcr.RepositoryException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * Tells which user a node that carries the state of release 0.4 belongs to. The copy, the read of
 * a user's state before the end of the copy, and the reports before that end all take this one
 * answer. It rests on primary types, paths, the answer of the user manager, and, for an external
 * user, the identifier mapping of the external provider.
 * <ul>
 *   <li>A local user: a node of primary type {@code jnt:user} below {@code /users} whose ancestors
 *       up to {@code /users} are all of primary type {@code jnt:usersFolder}. The user manager must
 *       answer this very node for the node name, as it does when the user signs in. Its key is its
 *       own identifier. When the user manager answers another node, this node is refused; when it
 *       finds no user of that name, the check decides nothing ({@link UnresolvedUserException}).</li>
 *   <li>An external user: a node of primary type {@code jnt:externalProviderExtension} (in the
 *       default repository) or {@code jnt:externalUser} (seen through the provider) at
 *       {@code /users/providers/<key>/<external path>}, where the external path is the node's own
 *       path below the mount point and has the depth of a user path (the folders of the splitting
 *       rule, then the name). Its key is the identifier that the mapping of the provider gives for
 *       that external path; the mapping is kept in the database, so it answers while the directory
 *       is offline. When the identifier stored on the node differs, the state is copied under the
 *       mapped key, with a remark that the copy writes as a warning. When the mapping knows no user at that path, the node cannot be keyed.</li>
 * </ul>
 * Any other node is refused. A node that a user creates lies below their own user node: below a
 * {@code jnt:user}, or one level deeper than a user path below a mount point. Even below a node
 * whose primary type was changed to {@code jnt:usersFolder}, a local user node passes only when the
 * user manager answers that very node for its name, and a name that the user manager does not know
 * gets no decision.
 */
public final class MfaUserNodeCheck {

    static final String NT_USER = "jnt:user";
    static final String NT_USERS_FOLDER = "jnt:usersFolder";
    /**
     * The primary type of the node that stores, in the default repository, the properties added to
     * an external node (core {@code 02-jahia-nodetypes.cnd}). The external-provider module creates it
     * at the mount point path plus the external path, with the mixin
     * {@code jmix:externalProviderExtension} of its own {@code definitions.cnd}.
     */
    static final String NT_EXTERNAL_EXTENSION = "jnt:externalProviderExtension";
    /** The primary type of an external user as the provider shows it. */
    static final String NT_EXTERNAL_USER = "jnt:externalUser";
    /** Set by the external-provider module on each extension node: the identifier of the external node. */
    static final String PROP_EXTERNAL_IDENTIFIER = "j:externalNodeIdentifier";
    static final String USERS = "/users";
    static final String PROVIDERS = "/users/providers/";
    /**
     * The users of the provider {@code <key>} are mounted at {@code /users/providers/<key>} by a store
     * provider of key {@code <key>.users} (external-provider-users-groups,
     * {@code ExternalUserGroupServiceImpl}); the mapping rows carry that store key.
     */
    static final String USERS_STORE_SUFFIX = ".users";
    /** The OSGi service, and public interface, of the external-provider module that holds the mapping. */
    static final String MAPPING_SERVICE = "org.jahia.modules.external.ExternalProviderInitializerService";

    /** The identifier mapping of the external providers. */
    @FunctionalInterface
    public interface ExternalIds {
        /** The internal identifier of {@code externalId} in the provider {@code providerKey}, or {@code null}. */
        String internalId(String providerKey, String externalId) throws RepositoryException;
    }

    /** The user manager, as the runtime asks it for a user. */
    @FunctionalInterface
    public interface UserLookup {
        /** The identifier of the node that the user manager answers for {@code userName}, or {@code null}. */
        String identifierOf(String userName) throws RepositoryException;
    }

    /**
     * The user manager finds no user of the name of a local user node. Only administrators and the
     * core create nodes in a chain of users folders, so this answer comes from the platform: a search
     * index that lags, a path that the user manager keeps in its cache, or a read that fails. The
     * check decides nothing for such a node.
     */
    public static final class UnresolvedUserException extends RepositoryException {
        private static final long serialVersionUID = 1L;

        public UnresolvedUserException(String nodePath, String userName) {
            super("the user manager finds no user named " + userName + " for the user node " + nodePath);
        }
    }

    /** What the check says about one node. */
    public static final class Verdict {
        /**
         * {@code USER}: copy under the key. {@code UNKEYED}: an external user that the mapping does not know, so no record can be made.
         * {@code REFUSED}: not the node of a user.
         */
        public enum Kind { USER, UNKEYED, REFUSED }

        private final Kind kind;
        private final String key;
        private final String userName;
        private final String provider;
        private final String reason;

        private Verdict(Kind kind, String key, String userName, String provider, String reason) {
            this.kind = kind;
            this.key = key;
            this.userName = userName;
            this.provider = provider;
            this.reason = reason;
        }

        static Verdict user(String key, String userName, String provider) {
            return new Verdict(Kind.USER, key, userName, provider, null);
        }

        /** A user whose state is copied under the key, with a {@code remark} that the copy writes as a warning. */
        static Verdict user(String key, String userName, String provider, String remark) {
            return new Verdict(Kind.USER, key, userName, provider, remark);
        }

        static Verdict unkeyed(String userName, String provider, String reason) {
            return new Verdict(Kind.UNKEYED, null, userName, provider, reason);
        }

        static Verdict refused(String reason) {
            return new Verdict(Kind.REFUSED, null, null, null, reason);
        }

        public Kind getKind() { return kind; }
        public String getKey() { return key; }
        public String getUserName() { return userName; }
        public String getProvider() { return provider; }
        public String getReason() { return reason; }

        /** Whether the node holds the state of a user that has, or gets, a record. */
        public boolean isOfAUser() {
            return kind == Kind.USER;
        }
    }

    private final UserLookup users;
    private final ExternalIds externalIds;
    private final int userDepth;

    /**
     * @param users       the user manager
     * @param externalIds the mapping of the external providers
     * @param userDepth   the number of segments of the path of a user below a users root: the folders
     *                    of the splitting rule and the name
     */
    public MfaUserNodeCheck(UserLookup users, ExternalIds externalIds, int userDepth) {
        this.users = users;
        this.externalIds = externalIds;
        this.userDepth = userDepth;
    }

    /** The check with the user manager of the core and the mapping of the external-provider module. */
    public static MfaUserNodeCheck standard() {
        JahiaUserManagerService manager = JahiaUserManagerService.getInstance();
        return new MfaUserNodeCheck(name -> {
            JCRUserNode user = manager.lookupUser(name);
            return user == null ? null : user.getIdentifier();
        }, MfaUserNodeCheck::mappedIdentifier, manager.getUserSplittingRule().getNumberOfSegments() + 1);
    }

    public Verdict check(Node node) throws RepositoryException {
        String type = node.getPrimaryNodeType().getName();
        String path = node.getPath();
        if (NT_USER.equals(type)) {
            return local(node, path);
        }
        if ((NT_EXTERNAL_EXTENSION.equals(type) || NT_EXTERNAL_USER.equals(type)) && path.startsWith(PROVIDERS)) {
            return external(node, path);
        }
        return Verdict.refused("not a user node");
    }

    /**
     * Whether {@code node} holds the state of a user: a user who has, or gets, a record, or a local user node that the user manager does not resolve at this
     * moment. A node that a user creates below their own node never does.
     */
    public boolean isAtUserPlace(Node node) throws RepositoryException {
        try {
            return check(node).isOfAUser();
        } catch (UnresolvedUserException e) {
            // A user node in a chain of users folders: it stands at the place of a user.
            return true;
        }
    }

    private Verdict local(Node node, String path) throws RepositoryException {
        if (!path.startsWith(USERS + "/")) {
            return Verdict.refused("a user node outside " + USERS);
        }
        Node parent = node.getParent();
        while (!USERS.equals(parent.getPath())) {
            if (!NT_USERS_FOLDER.equals(parent.getPrimaryNodeType().getName())) {
                return Verdict.refused("a user node below a node that is not a users folder");
            }
            parent = parent.getParent();
        }
        // The runtime knows a user by the local name of the node, as the user manager reads it.
        String userName = node.getName();
        String found = users.identifierOf(userName);
        if (found == null) {
            throw new UnresolvedUserException(path, userName);
        }
        if (!found.equals(node.getIdentifier())) {
            return Verdict.refused("the user manager answers another node for this name");
        }
        return keyed(found, userName, MfaRecordTree.DEFAULT_PROVIDER, null);
    }

    private Verdict external(Node node, String path) throws RepositoryException {
        String rest = path.substring(PROVIDERS.length());
        int slash = rest.indexOf('/');
        if (slash <= 0) {
            return Verdict.refused("the mount point of a provider");
        }
        String provider = rest.substring(0, slash);
        // The external identifier of a user is its path below the mount point.
        String externalId = rest.substring(slash);
        if (depth(externalId) != userDepth) {
            return Verdict.refused("not at the depth of a user below the mount point");
        }
        String userName = externalId.substring(externalId.lastIndexOf('/') + 1);
        String mapped = externalIds.internalId(provider + USERS_STORE_SUFFIX, externalId);
        if (mapped == null) {
            return Verdict.unkeyed(userName, provider, "the mapping of the provider knows no user at this path");
        }
        String stored;
        if (node.hasProperty(PROP_EXTERNAL_IDENTIFIER)) {
            stored = storedIdentifier(node.getProperty(PROP_EXTERNAL_IDENTIFIER));
        } else {
            // Seen through the provider, the node carries the mapped identifier itself.
            stored = NT_EXTERNAL_USER.equals(node.getPrimaryNodeType().getName()) ? node.getIdentifier() : null;
        }
        return keyed(mapped, userName, provider,
                mapped.equals(stored) ? null : "the identifier stored on the node differs from the mapping");
    }

    /** The one short value of {@code property}, or {@code null} for any other value, which then differs from the mapping. */
    private static String storedIdentifier(javax.jcr.Property property) throws RepositoryException {
        try {
            return MfaUserNodeState.copyable(property).isMultiple() ? null : property.getString();
        } catch (javax.jcr.ValueFormatException e) {
            return null;
        }
    }

    private static int depth(String relativePath) {
        int depth = 0;
        for (int i = 0; i < relativePath.length(); i++) {
            if (relativePath.charAt(i) == '/') {
                depth++;
            }
        }
        return relativePath.endsWith("/") ? -1 : depth;
    }

    private static Verdict keyed(String key, String userName, String provider, String remark) {
        if (!MfaRecordTree.isKey(key)) {
            return Verdict.refused("a key that is not an identifier");
        }
        return Verdict.user(key, userName, provider, remark);
    }

    /**
     * Reads the mapping of the external-provider module through its service, without a package
     * import, so the factors also run where that module is not installed.
     *
     * @throws RepositoryException when the service is missing or fails: the caller then decides nothing
     */
    static String mappedIdentifier(String providerKey, String externalId) throws RepositoryException {
        Object service = BundleUtils.getOsgiService(MAPPING_SERVICE, null);
        if (service == null) {
            throw new RepositoryException("the identifier mapping of the external providers is not available");
        }
        return mappedIdentifier(service, providerKey, externalId);
    }

    /**
     * Calls {@code getInternalIdentifier(externalId, providerKey)} through the public interface that
     * the service is registered under, so the class of the implementation never matters.
     */
    static String mappedIdentifier(Object service, String providerKey, String externalId) throws RepositoryException {
        try {
            Class<?> api = publicInterface(service.getClass());
            if (api == null) {
                throw new RepositoryException("the service of the identifier mapping does not implement " + MAPPING_SERVICE);
            }
            Method method = api.getMethod("getInternalIdentifier", String.class, String.class);
            return (String) method.invoke(service, externalId, providerKey);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            throw cause instanceof RepositoryException ? (RepositoryException) cause
                    : new RepositoryException("the identifier mapping of the external providers failed", cause);
        } catch (ReflectiveOperationException | ClassCastException e) {
            throw new RepositoryException("the identifier mapping of the external providers cannot be read", e);
        }
    }

    private static Class<?> publicInterface(Class<?> type) {
        for (Class<?> c = type; c != null; c = c.getSuperclass()) {
            for (Class<?> api : c.getInterfaces()) {
                if (MAPPING_SERVICE.equals(api.getName())) {
                    return api;
                }
            }
        }
        return null;
    }
}

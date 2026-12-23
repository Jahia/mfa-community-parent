package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRContentUtils;
import org.jahia.services.usermanager.DefaultJahiaUserSplittingRuleImpl;
import org.junit.Before;
import org.junit.Test;

import javax.jcr.ItemNotFoundException;
import javax.jcr.Node;
import javax.jcr.Property;
import javax.jcr.RepositoryException;
import javax.jcr.nodetype.NodeType;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Which user a node with state belongs to, with the splitting rule and the name escaping of the
 * core: a local user by the types of its ancestors and the answer of the user manager, an external
 * user by its own path below the mount point and the mapping of its provider.
 */
public class MfaUserNodeCheckTest {

    private static final String ALICE = "aa000000-0000-0000-0000-000000000001";
    private static final String ADMIN = "aa000000-0000-0000-0000-000000000002";
    private static final String ZOE = "aa000000-0000-0000-0000-000000000003";
    private static final String ODD = "aa000000-0000-0000-0000-000000000004";
    private static final String VICTOR = "cc000000-0000-0000-0000-000000000003";
    private static final String CAROL = "fffffff3-f9fd-4818-8a49-b60c25c9eb47";

    static final DefaultJahiaUserSplittingRuleImpl RULE = new DefaultJahiaUserSplittingRuleImpl();

    static {
        RULE.setUsersRootNode("/users");
        RULE.setNonSplittedUsers(Arrays.asList("root", "guest"));
    }

    private final Map<String, String> userManager = new HashMap<>();
    private final List<String> userLookups = new ArrayList<>();
    private final Map<String, String> mapping = new HashMap<>();
    private final List<String> mappingLookups = new ArrayList<>();
    private Nodes nodes;
    private MfaUserNodeCheck check;

    @Before
    public void setUp() {
        nodes = new Nodes();
        nodes.add("/users", "jnt:usersFolder", "00000000-0000-0000-0000-0000000000aa");
        check = new MfaUserNodeCheck(name -> {
            userLookups.add(name);
            return userManager.get(name);
        }, (store, externalId) -> {
            mappingLookups.add(store + " " + externalId);
            return mapping.get(store + " " + externalId);
        }, RULE.getNumberOfSegments() + 1);
    }

    /** The node that the user manager of the core creates for {@code name}, with its folders. */
    private Node createdUser(String name, String id) {
        String path = RULE.getPathForUsername(name);
        // The user manager adds the node under the raw name, below the folders of the rule.
        Node node = nodes.addWithFolders(path.substring(0, path.lastIndexOf('/')) + "/" + name, "jnt:user", id);
        userManager.put(name, id);
        return node;
    }

    @Test
    public void keysALocalUserCreatedByTheUserManagerByItsOwnIdentifier() throws Exception {
        MfaUserNodeCheck.Verdict verdict = check.check(createdUser("alice", ALICE));

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(ALICE, verdict.getKey());
        assertEquals("alice", verdict.getUserName());
        assertEquals("default", verdict.getProvider());
    }

    @Test
    public void keysARootAccountNamedOtherwiseDirectlyBelowUsers() throws Exception {
        Node admin = nodes.add("/users/admin", "jnt:user", ADMIN);
        userManager.put("admin", ADMIN);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, check.check(admin).getKind());
    }

    @Test
    public void keysAUserBelowFoldersMadeByAnAdministrator() throws Exception {
        Node zoe = nodes.addWithFolders("/users/staff/team/zoe", "jnt:user", ZOE);
        userManager.put("zoe", ZOE);

        MfaUserNodeCheck.Verdict verdict = check.check(zoe);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(ZOE, verdict.getKey());
    }

    @Test
    public void keysAUserWhoseNameHoldsAnEscapeSequenceUnderTheRawName() throws Exception {
        String name = "o%41b";
        assertEquals("the escaping of the core does not give the name back", "oAb", JCRContentUtils.unescapeLocalNodeName(name));

        MfaUserNodeCheck.Verdict verdict = check.check(createdUser(name, ODD));

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(name, verdict.getUserName());
        assertEquals(Collections.singletonList(name), userLookups);
    }

    @Test
    public void refusesAUserNodeBelowAnotherUserWithoutAskingTheUserManager() throws Exception {
        createdUser("alice", ALICE);
        String alicePath = RULE.getPathForUsername("alice");
        Node nested = nodes.add(alicePath + "/victor", "jnt:user", VICTOR);
        userManager.put("victor", VICTOR);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(nested).getKind());
        assertEquals(Collections.emptyList(), userLookups);
    }

    @Test
    public void refusesAUserNodeBelowAUsersFolderBelowAnotherUser() throws Exception {
        createdUser("alice", ALICE);
        String alicePath = RULE.getPathForUsername("alice");
        nodes.add(alicePath + "/uf", "jnt:usersFolder", "dd000000-0000-0000-0000-000000000001");
        Node nested = nodes.add(alicePath + "/uf/victor", "jnt:user", VICTOR);
        userManager.put("victor", VICTOR);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(nested).getKind());
    }

    @Test
    public void refusesAUserNodeWhenTheUserManagerAnswersAnotherNodeForItsName() throws Exception {
        Node other = nodes.addWithFolders("/users/staff/alice", "jnt:user", VICTOR);
        createdUser("alice", ALICE);

        MfaUserNodeCheck.Verdict verdict = check.check(other);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, verdict.getKind());
        assertNull(verdict.getKey());
    }

    @Test
    public void decidesNothingAndNamesTheNodeWhenTheUserManagerFindsNoUserOfItsName() throws Exception {
        Node zoe = nodes.addWithFolders("/users/staff/zoe", "jnt:user", ZOE);

        try {
            check.check(zoe);
            fail("decided for a user that the user manager does not find");
        } catch (MfaUserNodeCheck.UnresolvedUserException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("/users/staff/zoe"));
        }
    }

    @Test
    public void refusesAnExtensionNodeBelowALocalUser() throws Exception {
        createdUser("alice", ALICE);
        Node nested = nodes.add(RULE.getPathForUsername("alice") + "/victor", "jnt:externalProviderExtension",
                "dd000000-0000-0000-0000-000000000004");
        nodes.stored(nested, VICTOR);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(nested).getKind());
        assertEquals(Collections.emptyList(), mappingLookups);
    }

    @Test
    public void refusesAnUnstructuredNodeWithTheStateMixins() throws Exception {
        createdUser("alice", ALICE);
        Node nested = nodes.add(RULE.getPathForUsername("alice") + "/victor", "nt:unstructured", "dd000000-0000-0000-0000-000000000004");

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(nested).getKind());
    }

    private Node externalUser(String provider, String name, String stored) {
        String externalId = RULE.getRelativePathForUsername(name);
        Node node = nodes.addWithFolders("/users/providers/" + provider + externalId, "jnt:externalProviderExtension",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bb");
        nodes.stored(node, stored);
        return node;
    }

    @Test
    public void keysAnExternalUserByTheIdentifierThatTheMappingGivesForItsOwnPath() throws Exception {
        String externalId = RULE.getRelativePathForUsername("carol");
        mapping.put("ldap.lab.users " + externalId, CAROL);

        MfaUserNodeCheck.Verdict verdict = check.check(externalUser("ldap.lab", "carol", CAROL));

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(CAROL, verdict.getKey());
        assertEquals("carol", verdict.getUserName());
        assertEquals("ldap.lab", verdict.getProvider());
        assertEquals(Collections.singletonList("ldap.lab.users " + externalId), mappingLookups);
    }

    @Test
    public void asksTheMappingWithTheRawPathOfAnExternalUserWithAnEscapeSequence() throws Exception {
        String externalPath = "/ih/eg/gg/o%41b";
        Node node = nodes.addWithFolders("/users/providers/ldap.lab" + externalPath, "jnt:externalProviderExtension",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bb");
        nodes.stored(node, CAROL);
        mapping.put("ldap.lab.users " + externalPath, CAROL);

        MfaUserNodeCheck.Verdict verdict = check.check(node);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals("o%41b", verdict.getUserName());
    }

    @Test
    public void keysAnExternalUserSeenThroughItsProvider() throws Exception {
        String externalId = RULE.getRelativePathForUsername("carol");
        mapping.put("ldap.lab.users " + externalId, CAROL);
        Node node = nodes.addWithFolders("/users/providers/ldap.lab" + externalId, "jnt:externalUser", CAROL);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, check.check(node).getKind());
    }

    @Test
    public void keysByTheMappingAnExternalUserWhoseStoredIdentifierIsNotOneShortValue() throws Exception {
        mapping.put("ldap.lab.users " + RULE.getRelativePathForUsername("carol"), CAROL);
        Node carol = externalUser("ldap.lab", "carol", CAROL);
        javax.jcr.Property stored = carol.getProperty("j:externalNodeIdentifier");
        when(stored.isMultiple()).thenReturn(true);
        when(stored.getLengths()).thenReturn(new long[]{36, 36});
        when(stored.getString()).thenThrow(new javax.jcr.ValueFormatException("multiple values"));

        MfaUserNodeCheck.Verdict verdict = check.check(carol);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(CAROL, verdict.getKey());
        assertNotNull(verdict.getReason());
    }

    @Test
    public void keysByTheMappingAnExternalUserWhoseNodeNamesAnotherIdentifier() throws Exception {
        mapping.put("ldap.lab.users " + RULE.getRelativePathForUsername("carol"), CAROL);

        MfaUserNodeCheck.Verdict verdict = check.check(externalUser("ldap.lab", "carol", VICTOR));

        assertEquals(MfaUserNodeCheck.Verdict.Kind.USER, verdict.getKind());
        assertEquals(CAROL, verdict.getKey());
        assertNotNull(verdict.getReason());
    }

    @Test
    public void cannotKeyAnExternalUserThatTheMappingDoesNotKnow() throws Exception {
        MfaUserNodeCheck.Verdict verdict = check.check(externalUser("ldap.lab", "dave", VICTOR));

        assertEquals(MfaUserNodeCheck.Verdict.Kind.UNKEYED, verdict.getKind());
        assertNull(verdict.getKey());
        assertEquals("dave", verdict.getUserName());
        assertFalse(verdict.isOfAUser());
    }

    @Test
    public void refusesAnExtensionNodeBelowAnExternalUserWithoutAskingTheMapping() throws Exception {
        String carol = RULE.getRelativePathForUsername("carol");
        mapping.put("ldap.lab.users " + carol, CAROL);
        // Even when the mapping knew the deeper path, the depth refuses it first.
        mapping.put("ldap.lab.users " + carol + "/victor", VICTOR);
        externalUser("ldap.lab", "carol", CAROL);
        Node nested = nodes.add("/users/providers/ldap.lab" + carol + "/victor", "jnt:externalProviderExtension",
                "dd000000-0000-0000-0000-000000000005");
        nodes.stored(nested, VICTOR);

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(nested).getKind());
        assertEquals(Collections.emptyList(), mappingLookups);
    }

    @Test
    public void refusesAFolderOfAProvider() throws Exception {
        Node folder = nodes.addWithFolders("/users/providers/ldap.lab/ab/cd", "jnt:externalProviderExtension",
                "dd000000-0000-0000-0000-000000000006");

        assertEquals(MfaUserNodeCheck.Verdict.Kind.REFUSED, check.check(folder).getKind());
    }

    @Test
    public void decidesNothingWhenTheMappingFails() throws Exception {
        MfaUserNodeCheck failing = new MfaUserNodeCheck(name -> null, (store, externalId) -> {
            throw new RepositoryException("database down");
        }, 4);
        try {
            failing.check(externalUser("ldap.lab", "carol", CAROL));
            fail("decided without the mapping");
        } catch (RepositoryException expected) {
            assertEquals("database down", expected.getMessage());
        }
    }

    @Test
    public void decidesNothingWhenTheUserManagerFails() throws Exception {
        MfaUserNodeCheck failing = new MfaUserNodeCheck(name -> {
            throw new RepositoryException("index down");
        }, (store, externalId) -> null, 4);
        try {
            failing.check(createdUser("alice", ALICE));
            fail("decided without the user manager");
        } catch (RepositoryException expected) {
            assertEquals("index down", expected.getMessage());
        }
    }

    @Test
    public void countsOnlyTheNodesOfUsersAsAtTheirPlace() throws Exception {
        mapping.put("ldap.lab.users " + RULE.getRelativePathForUsername("carol"), CAROL);
        Node alice = createdUser("alice", ALICE);
        Node orphan = nodes.addWithFolders("/users/staff/zoe", "jnt:user", ZOE);
        Node nested = nodes.add(RULE.getPathForUsername("alice") + "/victor", "jnt:user", VICTOR);

        assertTrue(check.isAtUserPlace(alice));
        assertTrue("a node in a chain of users folders counts while unresolved", check.isAtUserPlace(orphan));
        assertTrue(check.isAtUserPlace(externalUser("ldap.lab", "carol", CAROL)));
        assertFalse(check.isAtUserPlace(nested));
        assertFalse(check.isAtUserPlace(externalUser("ldap.lab", "dave", null)));
    }

    /** Mocked nodes that know their parent and primary type. */
    static final class Nodes {
        private final Map<String, Node> byPath = new HashMap<>();

        boolean has(String path) {
            return byPath.containsKey(path);
        }

        Node add(String path, String type, String id) {
            try {
                Node node = node(type, path, id, null);
                String parent = path.substring(0, Math.max(1, path.lastIndexOf('/')));
                if (byPath.containsKey(parent)) {
                    when(node.getParent()).thenReturn(byPath.get(parent));
                } else {
                    when(node.getParent()).thenThrow(new ItemNotFoundException(parent));
                }
                byPath.put(path, node);
                return node;
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        /** Adds the node and, as {@code jnt:usersFolder} or extension folders, the ancestors that are missing. */
        Node addWithFolders(String path, String type, String id) {
            String folderType = path.startsWith("/users/providers/") ? "jnt:externalProviderExtension" : "jnt:usersFolder";
            StringBuilder at = new StringBuilder();
            String[] segments = path.substring(1).split("/");
            for (int i = 0; i < segments.length - 1; i++) {
                at.append('/').append(segments[i]);
                if (!byPath.containsKey(at.toString())) {
                    add(at.toString(), "/users/providers".contentEquals(at) ? "jnt:usersFolder" : folderType,
                            "ff000000-0000-0000-0000-" + String.format("%012d", byPath.size()));
                }
            }
            return add(path, type, id);
        }

        void stored(Node node, String externalIdentifier) {
            if (externalIdentifier == null) {
                return;
            }
            try {
                Property property = mock(Property.class);
                when(property.getString()).thenReturn(externalIdentifier);
                when(node.isNodeType("jmix:externalProviderExtension")).thenReturn(true);
                when(node.hasProperty("j:externalNodeIdentifier")).thenReturn(true);
                when(node.getProperty("j:externalNodeIdentifier")).thenReturn(property);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }

    static Node node(String type, String path, String identifier, String externalIdentifier) throws Exception {
        Node node = mock(Node.class);
        NodeType nodeType = mock(NodeType.class);
        when(nodeType.getName()).thenReturn(type);
        when(node.getPrimaryNodeType()).thenReturn(nodeType);
        when(node.isNodeType(type)).thenReturn(true);
        when(node.getPath()).thenReturn(path);
        when(node.getName()).thenReturn(path.substring(path.lastIndexOf('/') + 1));
        when(node.getIdentifier()).thenReturn(identifier);
        if (externalIdentifier != null) {
            // The mixin and the property that a user can add to a node of their own.
            when(node.isNodeType("jmix:externalProviderExtension")).thenReturn(true);
            Property property = mock(Property.class);
            when(property.getString()).thenReturn(externalIdentifier);
            when(node.hasProperty("j:externalNodeIdentifier")).thenReturn(true);
            when(node.getProperty("j:externalNodeIdentifier")).thenReturn(property);
        }
        return node;
    }
}

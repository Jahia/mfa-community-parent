package org.jahia.modules.upa.mfa.webauthn;

import org.jahia.modules.upa.mfa.extensions.MfaUserNodeCheck;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeIteratorWrapper;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.JCRWorkspaceWrapper;
import org.jahia.services.content.QueryManagerWrapper;
import org.jahia.services.query.QueryResultWrapper;
import org.jahia.services.query.QueryWrapper;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.Node;
import javax.jcr.NodeIterator;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * U14 (webauthn half): the registration report is scan-capped at {@code REPORT_SCAN_CAP=5000}, its
 * not-registered list is capped at {@code min(limit, 1000)} with a {@code truncated} flag, and the
 * {@code guest} account is never counted. This is a DoS / user-enumeration limit worth locking.
 * <p>
 * The store hardcodes {@code JCRTemplate.getInstance()} and drives a JCR query, so the static is
 * mocked (mockito-inline) and the JCR query pipeline is faked with {@code javax.jcr} interface
 * proxies (no real repository).
 */
public class WebAuthnRegistrationReportTest {

    private final AtomicLong lastUsersScanLimit = new AtomicLong(-1);

    @Test
    public void report_capsListAtLimit_marksTruncated_andExcludesGuest() throws Exception {
        // 5000 users, none registered, plus guest → total excludes guest; list capped at limit=10.
        WebAuthnCredentialStore.RegistrationReport report = runReport(10, users(5000), noCredentials());

        assertEquals("guest must be excluded from the scanned total", 5000L, report.getTotalUsers());
        assertEquals(0L, report.getRegisteredUsers());
        assertEquals("not-registered list capped at the requested limit", 10, report.getNotRegistered().size());
        assertTrue("more unregistered users than the list cap → truncated", report.isTruncated());
        assertFalse(report.getNotRegistered().contains("guest"));
        assertEquals("the jnt:user scan must be capped at REPORT_SCAN_CAP", 5000L, lastUsersScanLimit.get());
    }

    @Test
    public void report_notRegisteredListHardCapIsOneThousand() throws Exception {
        // limit above 1000 must still cap the returned list at 1000.
        WebAuthnCredentialStore.RegistrationReport report = runReport(5000, users(5000), noCredentials());
        assertEquals("the not-registered list is hard-capped at 1000", 1000, report.getNotRegistered().size());
        assertTrue(report.isTruncated());
    }

    @Test
    public void report_countsRegisteredUsersAndOmitsThemFromNotRegistered() throws Exception {
        // 3 users, 2 of them own a credential → only 1 not-registered, not truncated.
        WebAuthnCredentialStore.RegistrationReport report =
                runReport(50, users(3), credentialsOwnedBy("user1", "user2"));
        assertEquals(3L, report.getTotalUsers());
        assertEquals(2L, report.getRegisteredUsers());
        assertEquals(1, report.getNotRegistered().size());
        assertTrue(report.getNotRegistered().contains("user3"));
        assertFalse(report.isTruncated());
    }

    @Test
    public void report_readsOnlyTheRecordTreeOnceTheCopyHasEnded() throws Exception {
        nestedCredentials.add(credentialBelow(recordOf("user1")));
        nestedCredentials.add(credentialBelow(recordOf("user2")));

        WebAuthnCredentialStore.RegistrationReport report = runReport(50, users(3), noCredentials(), true);

        assertEquals(2L, report.getRegisteredUsers());
        assertTrue("the credential query is scoped to the record tree",
                lastCredentialSql.get().contains("ISDESCENDANTNODE([/settings/" + WebAuthnRecords.ROOT_NAME + "])"));
    }

    @Test
    public void report_countsNoCredentialBelowANodeOfTheRecordTypeOutsideTheTree() throws Exception {
        nestedCredentials.add(credentialBelow(recordAt("user3", "/users/ab/cd/ef/user1/r")));

        WebAuthnCredentialStore.RegistrationReport report = runReport(50, users(3), credentialsOwnedBy("user1"));

        assertEquals(1L, report.getRegisteredUsers());
        assertTrue(report.getNotRegistered().contains("user3"));
    }

    @Test
    public void report_countsNoCredentialBelowANodeAwayFromItsUserBeforeTheCopyEnds() throws Exception {
        nestedCredentials.add(credentialBelow(nodeAt("user3", "/users/ab/cd/ef/user1/user3")));

        WebAuthnCredentialStore.RegistrationReport report = runReport(50, users(3), credentialsOwnedBy("user1"));

        assertEquals(1L, report.getRegisteredUsers());
        assertTrue(report.getNotRegistered().contains("user3"));
    }

    // --- harness --------------------------------------------------------------------------------

    private final List<Node> nestedCredentials = new ArrayList<>();

    private final AtomicReference<String> lastCredentialSql = new AtomicReference<>();

    private WebAuthnCredentialStore.RegistrationReport runReport(int limit, List<String> userNames,
                                                                 List<String> credentialOwners) throws Exception {
        return runReport(limit, userNames, credentialOwners, false);
    }

    private WebAuthnCredentialStore.RegistrationReport runReport(int limit, List<String> userNames,
                                                                 List<String> credentialOwners, boolean copied) throws Exception {
        WebAuthnCredentialStore store = new WebAuthnCredentialStore() {
            @Override
            MfaUserNodeCheck userNodeCheck() {
                return userPlaces();
            }
        };
        JCRWorkspaceWrapper workspace = workspace(userNames, credentialOwners); // build before stubbing (no nested when())
        JCRSessionWrapper session = mock(JCRSessionWrapper.class);
        when(session.getWorkspace()).thenReturn(workspace);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists("/settings/" + WebAuthnRecords.ROOT_NAME)).thenReturn(true);
        when(session.getNode("/settings/" + WebAuthnRecords.ROOT_NAME)).thenReturn(root);
        when(root.hasProperty(WebAuthnRecords.PROP_COPIED_AT)).thenReturn(copied);

        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv ->
                inv.getArgument(0, JCRCallback.class).doInJCR(session));

        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            return store.buildRegistrationReport(limit);
        }
    }

    private JCRWorkspaceWrapper workspace(List<String> userNames, List<String> credentialOwners) throws Exception {
        List<Node> credentials = new ArrayList<>(credentialNodes(credentialOwners));
        credentials.addAll(nestedCredentials);
        QueryWrapper credQuery = query(credentials, null);
        QueryWrapper userQuery = query(userNodes(userNames), lastUsersScanLimit);

        QueryManagerWrapper qm = mock(QueryManagerWrapper.class);
        when(qm.createQuery(argThat(sql -> sql != null && sql.contains(WebAuthnCredentialStore.NT_CREDENTIAL)), any()))
                .thenAnswer(inv -> {
                    lastCredentialSql.set(inv.getArgument(0));
                    return credQuery;
                });
        when(qm.createQuery(argThat(sql -> sql != null && sql.contains("jnt:user")), any()))
                .thenReturn(userQuery);

        JCRWorkspaceWrapper ws = mock(JCRWorkspaceWrapper.class);
        when(ws.getQueryManager()).thenReturn(qm);
        return ws;
    }

    private static QueryWrapper query(List<Node> nodes, AtomicLong limitSink) throws Exception {
        QueryResultWrapper result = mock(QueryResultWrapper.class);
        when(result.getNodes()).thenReturn(nodeIterator(nodes));
        QueryWrapper query = mock(QueryWrapper.class);
        when(query.execute()).thenReturn(result);
        if (limitSink != null) {
            doAnswer(inv -> {
                limitSink.set(inv.getArgument(0));
                return null;
            }).when(query).setLimit(anyLong());
        }
        return query;
    }

    private static JCRNodeIteratorWrapper nodeIterator(List<Node> nodes) {
        int[] cursor = {0};
        return (JCRNodeIteratorWrapper) Proxy.newProxyInstance(WebAuthnRegistrationReportTest.class.getClassLoader(),
                new Class<?>[]{JCRNodeIteratorWrapper.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "hasNext":
                            return cursor[0] < nodes.size();
                        case "nextNode":
                        case "next":
                            return nodes.get(cursor[0]++);
                        case "getSize":
                            return (long) nodes.size();
                        default:
                            return null;
                    }
                });
    }

    /** A user node at the place of the user {@code name}. */
    private static Node userNode(String name) {
        return nodeAt(name, "/users/ab/cd/ef/" + name);
    }

    private static Node nodeAt(String name, String path) {
        return (Node) Proxy.newProxyInstance(WebAuthnRegistrationReportTest.class.getClassLoader(),
                new Class<?>[]{Node.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getName":
                            return name;
                        case "getPath":
                            return path;
                        case "isNodeType":
                            return false;
                        case "hasProperty":
                            return false;
                        default:
                            return null;
                    }
                });
    }

    /** The record of {@code name} in the tree. */
    private static Node recordOf(String name) {
        return recordAt(name, "/settings/" + WebAuthnRecords.ROOT_NAME + "/ab/cd/" + name);
    }

    /** A node of the record type at {@code path}, named after the user {@code name}. */
    private static Node recordAt(String name, String path) {
        return (Node) Proxy.newProxyInstance(WebAuthnRegistrationReportTest.class.getClassLoader(),
                new Class<?>[]{Node.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "getName":
                            return name;
                        case "getPath":
                            return path;
                        case "isNodeType":
                            return WebAuthnRecords.NT_RECORD.equals(args[0]);
                        case "hasProperty":
                            return false;
                        default:
                            return null;
                    }
                });
    }

    /** A credential node whose {@code getParent().getName()} is the owning user's name. */
    private static Node credentialNode(String ownerName) {
        return credentialBelow(userNode(ownerName));
    }

    private static Node credentialBelow(Node parent) {
        return (Node) Proxy.newProxyInstance(WebAuthnRegistrationReportTest.class.getClassLoader(),
                new Class<?>[]{Node.class}, (proxy, method, args) ->
                        "getParent".equals(method.getName()) ? parent : null);
    }

    private static List<Node> userNodes(List<String> names) {
        List<Node> nodes = new ArrayList<>();
        for (String n : names) {
            nodes.add(userNode(n));
        }
        return nodes;
    }

    private static List<Node> credentialNodes(List<String> owners) {
        List<Node> nodes = new ArrayList<>();
        for (String o : owners) {
            nodes.add(credentialNode(o));
        }
        return nodes;
    }

    private static List<String> users(int count) {
        List<String> names = new ArrayList<>();
        for (int i = 1; i <= count; i++) {
            names.add("user" + i);
        }
        names.add("guest"); // must be excluded
        return names;
    }

    private static List<String> noCredentials() {
        return new ArrayList<>();
    }

    private static List<String> credentialsOwnedBy(String... owners) {
        return List.of(owners);
    }

    /** A check that places a user only at a node three folders below /users, named after the user. */
    static MfaUserNodeCheck userPlaces() {
        MfaUserNodeCheck check = org.mockito.Mockito.mock(MfaUserNodeCheck.class);
        try {
            when(check.isAtUserPlace(any())).thenAnswer(inv -> {
                String path = ((javax.jcr.Node) inv.getArgument(0)).getPath();
                return path != null && path.matches("/users/[^/]+/[^/]+/[^/]+/[^/]+");
            });
        } catch (javax.jcr.RepositoryException e) {
            throw new IllegalStateException(e);
        }
        return check;
    }
}

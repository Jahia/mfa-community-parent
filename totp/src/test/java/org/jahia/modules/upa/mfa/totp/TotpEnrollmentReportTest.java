package org.jahia.modules.upa.mfa.totp;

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
import javax.jcr.Property;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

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
 * U14 (totp half): the enrollment report is scan-capped at {@code REPORT_SCAN_CAP=5000}, its
 * not-enrolled list is capped at {@code min(limit,1000)} with a {@code truncated} flag, and the
 * {@code guest} account is never counted. DoS / user-enumeration limit worth locking.
 * <p>
 * {@code TotpUserStore} hardcodes {@code JCRTemplate.getInstance()} and drives a JCR query, so the
 * static is mocked (mockito-inline) and the JCR query pipeline is faked with the Jahia wrapper
 * types (no real repository).
 */
public class TotpEnrollmentReportTest {

    private final AtomicLong lastUsersScanLimit = new AtomicLong(-1);

    @Test
    public void report_capsListAtLimit_marksTruncated_andExcludesGuest() throws Exception {
        TotpUserStore.EnrollmentReport report = runReport(10, users(5000), enrolled());

        assertEquals("guest must be excluded from the scanned total", 5000L, report.getTotalUsers());
        assertEquals(0L, report.getEnrolledUsers());
        assertEquals("not-enrolled list capped at the requested limit", 10, report.getNotEnrolled().size());
        assertTrue("more unenrolled users than the list cap → truncated", report.isTruncated());
        assertFalse(report.getNotEnrolled().contains("guest"));
        assertEquals("the jnt:user scan must be capped at REPORT_SCAN_CAP", 5000L, lastUsersScanLimit.get());
    }

    @Test
    public void report_notEnrolledListHardCapIsOneThousand() throws Exception {
        TotpUserStore.EnrollmentReport report = runReport(5000, users(5000), enrolled());
        assertEquals("the not-enrolled list is hard-capped at 1000", 1000, report.getNotEnrolled().size());
        assertTrue(report.isTruncated());
    }

    @Test
    public void report_countsEnrolledUsersAndOmitsThemFromNotEnrolled() throws Exception {
        TotpUserStore.EnrollmentReport report = runReport(50, users(3), enrolled("user1", "user2"));
        assertEquals(3L, report.getTotalUsers());
        assertEquals(2L, report.getEnrolledUsers());
        assertEquals(1, report.getNotEnrolled().size());
        assertTrue(report.getNotEnrolled().contains("user3"));
        assertFalse(report.isTruncated());
    }

    @Test
    public void report_countsTheUsersEnrolledOnTheirUserNodeUntilTheCopyEnds() throws Exception {
        TotpUserStore.EnrollmentReport before = runReport(50, users(3), enrolled("user1"), enrolled("user2"), false);
        assertEquals(2L, before.getEnrolledUsers());
        assertEquals(Collections.singletonList("user3"), before.getNotEnrolled());

        TotpUserStore.EnrollmentReport after = runReport(50, users(3), enrolled("user1"), enrolled("user2"), true);
        assertEquals("once the copy has ended, only records count", 1L, after.getEnrolledUsers());
    }

    @Test
    public void report_countsNoNodeBelowAnotherUserBeforeTheCopyEnds() throws Exception {
        nestedUserNodes.add(nodeAt("user3", "/users/ab/cd/ef/user1/user3"));

        TotpUserStore.EnrollmentReport report = runReport(50, users(3), enrolled(), enrolled("user1"), false);

        assertEquals(1L, report.getEnrolledUsers());
        assertTrue(report.getNotEnrolled().contains("user3"));
    }

    // --- harness --------------------------------------------------------------------------------

    private final List<Node> nestedUserNodes = new ArrayList<>();

    private TotpUserStore.EnrollmentReport runReport(int limit, List<String> userNames,
                                                     List<String> enrolledNames) throws Exception {
        return runReport(limit, userNames, enrolledNames, Collections.emptyList(), true);
    }

    private TotpUserStore.EnrollmentReport runReport(int limit, List<String> userNames, List<String> enrolledRecords,
                                                     List<String> enrolledUserNodes, boolean copied) throws Exception {
        TotpUserStore store = new TotpUserStore() {
            @Override
            MfaUserNodeCheck userNodeCheck() {
                return userPlaces();
            }
        };
        JCRWorkspaceWrapper workspace = workspace(userNames, enrolledRecords, enrolledUserNodes);
        JCRSessionWrapper session = mock(JCRSessionWrapper.class);
        when(session.getWorkspace()).thenReturn(workspace);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists("/settings/" + TotpRecords.ROOT_NAME)).thenReturn(true);
        when(session.getNode("/settings/" + TotpRecords.ROOT_NAME)).thenReturn(root);
        when(root.hasProperty(TotpRecords.PROP_COPIED_AT)).thenReturn(copied);

        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv ->
                inv.getArgument(0, JCRCallback.class).doInJCR(session));

        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            return store.buildEnrollmentReport(limit);
        }
    }

    private JCRWorkspaceWrapper workspace(List<String> userNames, List<String> enrolledRecords,
                                          List<String> enrolledUserNodes) throws Exception {
        QueryWrapper recordQuery = query(records(enrolledRecords), null);
        List<Node> userNodes = new ArrayList<>(named(enrolledUserNodes));
        userNodes.addAll(nestedUserNodes);
        QueryWrapper userNodeQuery = query(userNodes, null);
        QueryWrapper usersQuery = query(named(userNames), lastUsersScanLimit);

        QueryManagerWrapper qm = mock(QueryManagerWrapper.class);
        when(qm.createQuery(argThat(sql -> sql != null && sql.contains(TotpRecords.NT_RECORD)
                && sql.contains("ISDESCENDANTNODE([/settings/" + TotpRecords.ROOT_NAME + "])")), any()))
                .thenReturn(recordQuery);
        when(qm.createQuery(argThat(sql -> sql != null && sql.contains(TotpUserStore.MIXIN_USER_SETTINGS)), any()))
                .thenReturn(userNodeQuery);
        when(qm.createQuery(argThat(sql -> sql != null && sql.contains("jnt:user")), any()))
                .thenReturn(usersQuery);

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
        return (JCRNodeIteratorWrapper) Proxy.newProxyInstance(TotpEnrollmentReportTest.class.getClassLoader(),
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

    /** A node at the place of the user {@code name} (both the enrolled-settings and user nodes). */
    private static Node namedNode(String name) {
        return nodeAt(name, "/users/ab/cd/ef/" + name);
    }

    private static Node nodeAt(String name, String path) {
        return (Node) Proxy.newProxyInstance(TotpEnrollmentReportTest.class.getClassLoader(),
                new Class<?>[]{Node.class}, (proxy, method, args) ->
                        "getName".equals(method.getName()) ? name : "getPath".equals(method.getName()) ? path : null);
    }

    /** Records of enrolled users, which hold the user name in a property. */
    private static List<Node> records(List<String> names) {
        List<Node> nodes = new ArrayList<>();
        for (String n : names) {
            Property userName = (Property) Proxy.newProxyInstance(TotpEnrollmentReportTest.class.getClassLoader(),
                    new Class<?>[]{Property.class}, (proxy, method, args) ->
                            "getString".equals(method.getName()) ? n : null);
            nodes.add((Node) Proxy.newProxyInstance(TotpEnrollmentReportTest.class.getClassLoader(),
                    new Class<?>[]{Node.class}, (proxy, method, args) -> {
                        boolean named = args != null && TotpRecords.PROP_USER_NAME.equals(args[0]);
                        switch (method.getName()) {
                            case "hasProperty":
                                return named;
                            case "getProperty":
                                return named ? userName : null;
                            default:
                                return null;
                        }
                    }));
        }
        return nodes;
    }

    private static List<Node> named(List<String> names) {
        List<Node> nodes = new ArrayList<>();
        for (String n : names) {
            nodes.add(namedNode(n));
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

    private static List<String> enrolled(String... names) {
        return new ArrayList<>(List.of(names));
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

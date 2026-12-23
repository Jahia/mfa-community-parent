package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.MfaRecordTree;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRPropertyWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Once the copy date is set, state written on a user node changes nothing: the user is not
 * enrolled, the grace period starts from the record, and the attempt count comes from the record.
 */
public class TotpUserNodeAfterCopyTest {

    private static final String KEY = "3f2a9c41-7b1e-4d0a-9e55-0c1d2e3f4a5b";
    private static final String ROOT = "/settings/" + TotpRecords.ROOT_NAME;
    private static final long NOW = 1_800_000_000_000L;

    private JCRSessionWrapper session;
    private JahiaUserManagerService users;
    private JCRUserNode user;
    private JCRNodeWrapper record;
    private MfaRecordTree tree;

    @Before
    public void setUp() throws Exception {
        session = mock(JCRSessionWrapper.class);
        users = mock(JahiaUserManagerService.class);
        user = mock(JCRUserNode.class);
        when(user.getIdentifier()).thenReturn(KEY);
        when(user.getName()).thenReturn("alice");
        when(user.getPath()).thenReturn("/users/ab/cd/ef/alice");
        // Every mixin and property of release 0.4, as written by the user on their own node.
        when(user.isNodeType(anyString())).thenReturn(true);
        when(user.hasProperty(anyString())).thenReturn(true);
        when(users.lookupUser("alice", session)).thenReturn(user);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        when(root.hasProperty(TotpRecords.PROP_COPIED_AT)).thenReturn(true);
        JCRNodeWrapper leaf = mock(JCRNodeWrapper.class);
        String leafPath = ROOT + "/4a/5b";
        when(session.nodeExists(leafPath)).thenReturn(true);
        when(session.getNode(leafPath)).thenReturn(leaf);
        record = mock(JCRNodeWrapper.class);
        when(leaf.addNode(KEY, TotpRecords.NT_RECORD)).thenReturn(record);
        tree = new MfaRecordTree(TotpRecords.SPEC, users, TotpUserNodeState.INSTANCE);
    }

    @Test
    public void aUserWhoWroteTheStateOnTheirNodeIsNotEnrolled() throws Exception {
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertFalse(store().isEnrolled("alice"));
            assertFalse(store().load("alice").isEnrolled());
        }
        verify(user, never()).getProperty(anyString());
    }

    @Test
    public void theGracePeriodStartsFromTheRecordAndNotFromTheUserNode() throws Exception {
        long start;
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            start = store().getOrStartGraceMillis("alice", NOW);
        }
        assertEquals(NOW, start);
        verify(record).setProperty(TotpUserStore.PROP_GRACE_STARTED_AT, NOW);
        verify(user, never()).getProperty(anyString());
    }

    @Test
    public void theAttemptCountComesFromTheRecordAndNotFromTheUserNode() throws Exception {
        TotpManagementRateLimiter limiter = new TotpManagementRateLimiter() {
            @Override
            protected MfaRecordTree recordTree() {
                return tree;
            }
        };
        try (MockedStatic<JCRTemplate> ignored = systemSessions()) {
            assertFalse(limiter.isLockedOut("alice"));
        }
        verify(user, never()).getProperty(anyString());
    }

    private TotpUserStore store() {
        TotpUserStore store = new TotpUserStore() {
            @Override
            MfaRecordTree records() {
                return tree;
            }
        };
        store.setUserManagerService(users);
        return store;
    }

    private MockedStatic<JCRTemplate> systemSessions() throws Exception {
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any())).thenAnswer(inv -> inv.getArgument(0, JCRCallback.class).doInJCR(session));
        MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class);
        statics.when(JCRTemplate::getInstance).thenReturn(template);
        return statics;
    }
}

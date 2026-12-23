package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.mockito.InOrder;

import javax.jcr.InvalidItemStateException;
import java.util.Collections;
import java.util.List;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The record of a user sits at {@code <root>/<2 hex>/<2 hex>/<key>}, where the key is the identifier
 * of the user node: each folder holds at most 256 folders, and a leaf holds about one record in
 * 65,536 of the tree.
 */
public class MfaRecordTreeTest {

    private static final String ROOT = "/settings/mfaTestUsers";
    private static final String KEY = "3f2a9c41-7b1e-4d0a-9e55-0c1d2e3f4a5b";
    private static final String LEAF = ROOT + "/4a/5b";
    private static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordFolder",
            "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider",
            "upaTest:copiedAt", "upaTest:userNodesClearedAt");

    private JahiaUserManagerService users;
    private JCRSessionWrapper session;
    private MfaRecordTree tree;

    @Before
    public void setUp() {
        users = mock(JahiaUserManagerService.class);
        session = mock(JCRSessionWrapper.class);
        tree = new MfaRecordTree(SPEC, users);
    }

    @Test
    public void placesARecordTwoFoldersBelowTheRootByTheLastCharactersOfItsKey() {
        assertEquals(ROOT, tree.rootPath());
        assertEquals(ROOT + "/4a/5b/" + KEY, MfaRecordTree.recordPath(ROOT, KEY));
        assertEquals("the folders use lower case", ROOT + "/ab/cd/00000000-0000-0000-0000-00000000ABCD",
                MfaRecordTree.recordPath(ROOT, "00000000-0000-0000-0000-00000000ABCD"));
    }

    @Test
    public void spreadsExternalUsersWhoseIdentifiersShareTheProviderPrefix() {
        // Jahia gives every user of an external provider an identifier that starts with ffffffNN.
        assertEquals(ROOT + "/bf/70/fffffff3-68d8-4bb5-a8c0-4cfb5523bf70",
                MfaRecordTree.recordPath(ROOT, "fffffff3-68d8-4bb5-a8c0-4cfb5523bf70"));
        assertEquals(ROOT + "/73/0d/fffffff3-a7dd-4896-814c-e7925e8e730d",
                MfaRecordTree.recordPath(ROOT, "fffffff3-a7dd-4896-814c-e7925e8e730d"));
    }

    @Test
    public void namesTheProviderOfAUserByItsPath() {
        assertEquals("default", MfaRecordTree.providerOf("/users/ab/cd/ef/alice"));
        assertEquals("default", MfaRecordTree.providerOf("/sites/digitall/users/ab/cd/ef/alice"));
        assertEquals("ldap.lab", MfaRecordTree.providerOf("/users/providers/ldap.lab/ea/da/ja/alice"));
    }

    @Test
    public void refusesAKeyThatIsNotAnIdentifier() {
        for (String key : new String[]{null, "", "3f2", "../../users/x", "3f2a/x", "3f2a 9c", "3f2a9czz", "3f2a-9c4"}) {
            try {
                MfaRecordTree.recordPath(ROOT, key);
                fail("accepted " + key);
            } catch (IllegalArgumentException expected) {
                // the key is refused
            }
        }
    }

    @Test
    public void findsNoRecordForAnUnknownUserAndCreatesNothing() throws Exception {
        assertNull(tree.find(session, "nobody"));
        assertNull(tree.getOrCreate(session, "nobody"));

        verify(session, never()).save();
    }

    @Test
    public void findsTheRecordOfAUserByTheIdentifierOfTheUserNode() throws Exception {
        JCRUserNode user = mock(JCRUserNode.class);
        when(user.getIdentifier()).thenReturn(KEY);
        when(users.lookupUser("alice", session)).thenReturn(user);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(session.nodeExists(LEAF + "/" + KEY)).thenReturn(true);
        when(session.getNode(LEAF + "/" + KEY)).thenReturn(record);

        assertSame(record, tree.find(session, "alice"));
        assertSame(record, tree.getOrCreate(session, "alice"));
        verify(session, never()).save();
    }

    @Test
    public void findsNoRecordWhereNoneWasCreated() throws Exception {
        JCRUserNode user = mock(JCRUserNode.class);
        when(user.getIdentifier()).thenReturn(KEY);
        when(users.lookupUser("alice", session)).thenReturn(user);
        when(session.nodeExists(anyString())).thenReturn(false);

        assertNull(tree.find(session, "alice"));
        assertNull(tree.findByKey(session, KEY));
    }

    @Test
    public void givesAUserWithStateOnTheUserNodeARecordWithThatStateAtTheFirstRead() throws Exception {
        StubState state = new StubState(true);
        tree = new MfaRecordTree(SPEC, users, state);
        JCRUserNode user = knownUser();
        JCRNodeWrapper record = leafAccepting();
        tree = new MfaRecordTree(SPEC, users, state, () -> acceptingEveryUser());

        assertSame(record, tree.find(session, "alice"));

        InOrder order = inOrder(record, session);
        order.verify(record).setProperty("upaTest:userName", "alice");
        order.verify(record).setProperty("upaTest:userProvider", "default");
        order.verify(session).save();
        assertSame(user, state.copiedFrom);
        assertSame(record, state.copiedTo);
    }

    @Test
    public void copiesAtTheFirstReadAUserWhoseStoredIdentifierDiffersFromTheMapping() throws Exception {
        StubState state = new StubState(true);
        tree = new MfaRecordTree(SPEC, users, state);
        knownUser();
        JCRNodeWrapper record = leafAccepting();
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        when(check.check(org.mockito.ArgumentMatchers.any())).thenReturn(
                MfaUserNodeCheck.Verdict.user(KEY, "alice", "ldap.lab", "the identifier stored on the node differs from the mapping"));

        try (org.mockito.MockedStatic<MfaUserNodeCheck> checks = org.mockito.Mockito.mockStatic(MfaUserNodeCheck.class)) {
            checks.when(MfaUserNodeCheck::standard).thenReturn(check);
            assertSame(record, tree.find(session, "alice"));
        }

        assertSame(record, state.copiedTo);
        assertEquals(null, state.failedClosed);
    }

    @Test
    public void savesNothingAtTheFirstReadFromANodeThatTheCopyRefuses() throws Exception {
        assertSavesNothingAtTheFirstReadFor(MfaUserNodeCheck.Verdict.refused("not a user node"));
    }

    @Test
    public void savesNothingAtTheFirstReadFromANodeThatTheCopyCannotKey() throws Exception {
        assertSavesNothingAtTheFirstReadFor(MfaUserNodeCheck.Verdict.unkeyed("alice", "ldap.lab", "no mapping"));
    }

    @Test
    public void savesNothingAtTheFirstReadFromANodeThatTheCopyKeysForAnotherUser() throws Exception {
        assertSavesNothingAtTheFirstReadFor(MfaUserNodeCheck.Verdict.user("0b1c2d3e-0000-0000-0000-00000000abcd", "alice", "default"));
    }

    @Test
    public void writesOneErrorLinePerNodeThatTheFirstReadDoesNotGiveToTheUser() throws Exception {
        assertOneLineForThreeReads(MfaUserNodeCheck.Verdict.refused("not a user node"), null);
    }

    @Test
    public void writesOneErrorLinePerNodeWhoseUserTheUserManagerDoesNotFind() throws Exception {
        assertOneLineForThreeReads(null, new MfaUserNodeCheck.UnresolvedUserException("/users/ab/cd/ef/alice", "alice"));
    }

    private void assertOneLineForThreeReads(MfaUserNodeCheck.Verdict verdict, javax.jcr.RepositoryException thrown)
            throws Exception {
        MfaRecordTree.forgetAnnouncedNodes();
        knownUser();
        leafAccepting();
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        if (thrown != null) {
            when(check.check(org.mockito.ArgumentMatchers.any())).thenThrow(thrown);
        } else {
            when(check.check(org.mockito.ArgumentMatchers.any())).thenReturn(verdict);
        }
        tree = new MfaRecordTree(SPEC, users, new StubState(true), () -> check);
        java.util.List<String> lines = new java.util.ArrayList<>();
        tree.setErrorLines(lines::add);

        for (int read = 0; read < 3; read++) {
            try {
                tree.find(session, "alice");
                fail("a record was saved");
            } catch (javax.jcr.RepositoryException expected) {
                // nothing is saved
            }
        }

        assertEquals(lines.toString(), 1, lines.size());
        verify(session, never()).save();
    }

    private void assertSavesNothingAtTheFirstReadFor(MfaUserNodeCheck.Verdict verdict) throws Exception {
        StubState state = new StubState(true);
        knownUser();
        leafAccepting();
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        when(check.check(org.mockito.ArgumentMatchers.any())).thenReturn(verdict);
        tree = new MfaRecordTree(SPEC, users, state, () -> check);

        try {
            tree.find(session, "alice");
            fail("a record was saved for a node that the copy does not give to this user");
        } catch (javax.jcr.RepositoryException expected) {
            verify(session, never()).save();
            assertNull(state.failedClosed);
            assertEquals(0, state.copiedAt);
        }
    }

    @Test
    public void savesNothingAtTheFirstReadWhenTheUserManagerFindsNoUserOfTheNodeName() throws Exception {
        StubState state = new StubState(true);
        knownUser();
        leafAccepting();
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        when(check.check(org.mockito.ArgumentMatchers.any())).thenThrow(
                new MfaUserNodeCheck.UnresolvedUserException("/users/ab/cd/ef/alice", "alice"));
        tree = new MfaRecordTree(SPEC, users, state, () -> check);

        try {
            tree.find(session, "alice");
            fail("a record was given for a node that the user manager does not resolve");
        } catch (MfaUserNodeCheck.UnresolvedUserException expected) {
            verify(session, never()).save();
            assertNull(state.failedClosed);
            assertEquals(0, state.copiedAt);
        }
    }

    @Test
    public void createsNoRecordAtAReadForAUserWithNoStateOnTheUserNode() throws Exception {
        tree = new MfaRecordTree(SPEC, users, new StubState(false));
        knownUser();

        assertNull(tree.find(session, "alice"));
        verify(session, never()).save();
    }

    @Test
    public void readsNoStateFromUserNodesOnceTheCopyHasEnded() throws Exception {
        StubState state = new StubState(true);
        tree = new MfaRecordTree(SPEC, users, state);
        knownUser();
        copyEnded();
        JCRNodeWrapper record = leafAccepting();

        assertNull(tree.find(session, "alice"));
        assertSame(record, tree.getOrCreate(session, "alice"));

        assertEquals(0, state.presenceChecks);
        assertNull(state.copiedFrom);
    }

    @Test
    public void readsTheRecordThatAnotherSessionSavedFirst() throws Exception {
        knownUser();
        JCRNodeWrapper mine = leafAccepting();
        JCRNodeWrapper theirs = mock(JCRNodeWrapper.class);
        doThrow(new InvalidItemStateException("stale")).when(session).save();
        when(session.nodeExists(LEAF + "/" + KEY)).thenReturn(false, true);
        when(session.getNode(LEAF + "/" + KEY)).thenReturn(theirs);

        assertSame(theirs, tree.getOrCreate(session, "alice"));
        verify(session).refresh(false);
        verify(mine, never()).remove();
    }

    @Test
    public void breaksTheAclInheritanceOfTheRootInTheSaveThatCreatesIt() throws Exception {
        JCRNodeWrapper settings = mock(JCRNodeWrapper.class);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.getNode(MfaRecordTree.SETTINGS_PATH)).thenReturn(settings);
        when(settings.addNode("mfaTestUsers", "upaTest:recordFolder")).thenReturn(root);
        when(root.setAclInheritanceBreak(true)).thenReturn(true);

        assertSame(root, tree.ensureRoot(session));

        InOrder order = inOrder(root, session);
        order.verify(root).setAclInheritanceBreak(true);
        order.verify(session).save();
    }

    @Test
    public void refusesARootWhoseAclInheritanceCannotBeBroken() throws Exception {
        JCRNodeWrapper settings = mock(JCRNodeWrapper.class);
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.getNode(MfaRecordTree.SETTINGS_PATH)).thenReturn(settings);
        when(settings.addNode("mfaTestUsers", "upaTest:recordFolder")).thenReturn(root);
        when(root.setAclInheritanceBreak(true)).thenReturn(false);

        try {
            tree.ensureRoot(session);
            fail("the root was kept");
        } catch (javax.jcr.RepositoryException expected) {
            verify(session, never()).save();
        }
    }

    private static MfaUserNodeCheck acceptingEveryUser() {
        MfaUserNodeCheck check = mock(MfaUserNodeCheck.class);
        try {
            when(check.check(org.mockito.ArgumentMatchers.any())).thenReturn(MfaUserNodeCheck.Verdict.user(KEY, "alice", "default"));
        } catch (javax.jcr.RepositoryException e) {
            throw new IllegalStateException(e);
        }
        return check;
    }

    private JCRUserNode knownUser() throws Exception {
        JCRUserNode user = mock(JCRUserNode.class);
        when(user.getIdentifier()).thenReturn(KEY);
        when(user.getName()).thenReturn("alice");
        when(user.getPath()).thenReturn("/users/ab/cd/ef/alice");
        when(users.lookupUser("alice", session)).thenReturn(user);
        return user;
    }

    private JCRNodeWrapper leafAccepting() throws Exception {
        JCRNodeWrapper leaf = mock(JCRNodeWrapper.class);
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(session.nodeExists(LEAF)).thenReturn(true);
        when(session.getNode(LEAF)).thenReturn(leaf);
        when(leaf.addNode(KEY, "upaTest:userRecord")).thenReturn(record);
        return record;
    }

    private void copyEnded() throws Exception {
        JCRNodeWrapper root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        when(root.hasProperty("upaTest:copiedAt")).thenReturn(true);
    }

    private static final class StubState implements MfaUserNodeState {
        private JCRNodeWrapper failedClosed;
        private int copiedAt;
        private final boolean present;
        private int presenceChecks;
        private javax.jcr.Node copiedFrom;
        private JCRNodeWrapper copiedTo;

        StubState(boolean present) {
            this.present = present;
        }

        @Override
        public List<String> mixins() {
            return Collections.singletonList("upaTest:userSettings");
        }

        @Override
        public boolean isPresentOn(javax.jcr.Node user) {
            presenceChecks++;
            return present;
        }

        @Override
        public void copy(javax.jcr.Node user, JCRNodeWrapper record, long now) {
            copiedFrom = user;
            copiedAt++;
            copiedTo = record;
        }

        @Override
        public Carried carried(javax.jcr.Node user) {
            return Carried.EVERYTHING;
        }

        @Override
        public void failClosed(JCRNodeWrapper record, Carried carried, long now) {
            failedClosed = record;
        }

        @Override
        public void clear(javax.jcr.Node user) {
            // not used here
        }
    }
}

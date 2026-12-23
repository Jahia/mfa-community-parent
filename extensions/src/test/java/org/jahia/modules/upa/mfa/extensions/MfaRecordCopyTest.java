package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.jahia.services.content.JCRSessionWrapper;
import org.junit.Before;
import org.junit.Test;
import org.mockito.InOrder;

import javax.jcr.InvalidItemStateException;
import javax.jcr.ItemExistsException;
import javax.jcr.Node;
import javax.jcr.NodeIterator;
import javax.jcr.Session;
import javax.jcr.Workspace;
import javax.jcr.query.Query;
import javax.jcr.query.QueryManager;
import javax.jcr.query.QueryResult;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Set;
import java.util.HashSet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The one-time copy of the state on user nodes into the record tree: it creates the missing records
 * only, sets the copy date after the last record, and is safe when two servers run it at once.
 */
public class MfaRecordCopyTest {

    private static final String ROOT = "/settings/mfaTestUsers";
    private static final String COPIED_AT = "upaTest:copiedAt";
    private static final String CLEARED_AT = "upaTest:userNodesClearedAt";
    private static final MfaRecordTree.Spec SPEC = new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordRoot",
            "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider",
            COPIED_AT, CLEARED_AT);
    private static final String ALICE = "aa000000-0000-0000-0000-000000000001";
    private static final String BOB = "bb000000-0000-0000-0000-000000000002";
    private static final String VICTOR = "cc000000-0000-0000-0000-000000000003";
    private static final String CAROL = "fffffff3-f9fd-4818-8a49-b60c25c9eb47";
    private final java.util.Map<String, String> userManager = new java.util.HashMap<>();
    private final MfaUserNodeCheckTest.Nodes nodes = new MfaUserNodeCheckTest.Nodes();
    private final MfaUserNodeCheck check = new MfaUserNodeCheck(userManager::get,
            (store, externalId) -> "ldap.lab.users".equals(store) && "/ab/cd/ef/carol".equals(externalId) ? CAROL : null, 4);

    private JCRSessionWrapper session;
    private JCRSessionWrapper live;
    private Session source;
    private Session liveSource;
    private QueryManager liveQueries;
    private JCRNodeWrapper root;
    private JCRNodeWrapper leaf;
    private QueryManager queries;
    private RecordingState state;
    private RecordingNotices notices;
    private MfaRecordCopy copy;
    private final List<String> created = new ArrayList<>();
    private final List<JCRNodeWrapper> providers = new ArrayList<>();

    @Before
    public void setUp() throws Exception {
        session = mock(JCRSessionWrapper.class);
        root = mock(JCRNodeWrapper.class);
        when(session.nodeExists(ROOT)).thenReturn(true);
        when(session.getNode(ROOT)).thenReturn(root);
        when(root.getAclInheritanceBreak()).thenReturn(true);
        JCRNodeWrapper folder = mock(JCRNodeWrapper.class);
        leaf = mock(JCRNodeWrapper.class);
        when(root.hasNode(anyString())).thenReturn(true);
        when(root.getNode(anyString())).thenReturn(folder);
        when(folder.hasNode(anyString())).thenReturn(true);
        when(folder.getNode(anyString())).thenReturn(leaf);
        when(leaf.addNode(anyString(), anyString())).thenAnswer(inv -> {
            created.add(inv.getArgument(0));
            JCRNodeWrapper record = mock(JCRNodeWrapper.class);
            when(record.getName()).thenReturn(inv.getArgument(0));
            providers.add(record);
            return record;
        });
        source = mock(Session.class);
        Workspace workspace = mock(Workspace.class);
        queries = mock(QueryManager.class);
        when(source.getWorkspace()).thenReturn(workspace);
        when(workspace.getQueryManager()).thenReturn(queries);
        live = mock(JCRSessionWrapper.class);
        liveSource = mock(Session.class);
        Workspace liveWorkspace = mock(Workspace.class);
        liveQueries = mock(QueryManager.class);
        when(liveSource.getWorkspace()).thenReturn(liveWorkspace);
        when(liveWorkspace.getQueryManager()).thenReturn(liveQueries);
        Query noLiveState = query();
        when(liveQueries.createQuery(anyString(), anyString())).thenReturn(noLiveState);
        state = new RecordingState();
        notices = new RecordingNotices();
        copy = new MfaRecordCopy(new MfaRecordTree(SPEC, null, state), () -> 1234L, s -> s == live ? liveSource : source,
                check, notices);
    }

    @Test
    public void copiesEachUserWithStateThenSetsTheCopyDate() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));

        assertEquals(2, copy.copyAll(session));

        assertEquals(Arrays.asList(ALICE, BOB), created);
        assertEquals(Arrays.asList("alice", "bob"), state.copied);
        InOrder order = inOrder(session, root);
        order.verify(session).save();
        order.verify(root).setProperty(COPIED_AT, 1234L);
        order.verify(session).save();
    }

    @Test
    public void keysTheExtensionNodeOfAnExternalUserByTheMappingOfItsProvider() throws Exception {
        Node extension = sourceNode("jnt:externalProviderExtension", "/users/providers/ldap.lab/ab/cd/ef/carol",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bb", CAROL);
        usersWithState(extension);

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList(CAROL), created);
        assertEquals(Collections.singletonList("/users/providers/ldap.lab/ab/cd/ef/carol"), state.copiedPaths);
        verify(providers.get(0)).setProperty("upaTest:userProvider", "ldap.lab");
    }

    @Test
    public void copiesTheStateOfAUserOnlyFromTheirOwnNodeWhenANodeBelowAnotherUserNamesThem() throws Exception {
        Node nested = sourceNode("jnt:externalProviderExtension", "/users/ab/cd/ef/alice/victor",
                "dd000000-0000-0000-0000-000000000004", VICTOR);
        usersWithState(nested, user(VICTOR, "victor"));

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList(VICTOR), created);
        assertEquals(Collections.singletonList("/users/ab/cd/ef/victor"), state.copiedPaths);
        assertEquals(Collections.singletonList("refused /users/ab/cd/ef/alice/victor"), notices.lines);
    }

    @Test
    public void announcesANodeThatIsNotCopiedOnceWhenTheQueriesReturnItTwice() throws Exception {
        Node nested = sourceNode("jnt:externalProviderExtension", "/users/ab/cd/ef/alice/victor",
                "dd000000-0000-0000-0000-000000000004", VICTOR);
        usersWithState(nested, nested, user(VICTOR, "victor"));

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList("refused /users/ab/cd/ef/alice/victor"), notices.lines);
    }

    @Test
    public void copiesTheSameWhenTheQueryReturnsTheUserFirst() throws Exception {
        Node nested = sourceNode("jnt:externalProviderExtension", "/users/ab/cd/ef/alice/victor",
                "dd000000-0000-0000-0000-000000000004", VICTOR);
        usersWithState(user(VICTOR, "victor"), nested);

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList(VICTOR), created);
        assertEquals(Collections.singletonList("/users/ab/cd/ef/victor"), state.copiedPaths);
        assertEquals(Collections.singletonList("refused /users/ab/cd/ef/alice/victor"), notices.lines);
    }

    @Test
    public void copiesNothingFromAUserNodeBelowAnotherUser() throws Exception {
        user(ALICE, "alice");
        usersWithState(sourceNode("jnt:user", "/users/ab/cd/ef/alice/root", VICTOR, null));

        assertEquals(0, copy.copyAll(session));

        assertEquals(Collections.emptyList(), created);
        assertEquals(Collections.singletonList("refused /users/ab/cd/ef/alice/root"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void copiesUnderTheMappedKeyAnExternalUserWhoseNodeNamesAnotherIdentifier() throws Exception {
        usersWithState(sourceNode("jnt:externalProviderExtension", "/users/providers/ldap.lab/ab/cd/ef/carol",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bb", VICTOR));

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList(CAROL), created);
        assertEquals(Collections.singletonList("/users/providers/ldap.lab/ab/cd/ef/carol"), state.copiedPaths);
        assertEquals(Collections.emptyList(), state.failedClosed);
        assertEquals(Collections.singletonList("stored identifier differs carol"), notices.lines);
    }

    @Test
    public void leavesARecordThatExistsAsItIs() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(true);
        when(session.getNode(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(mock(JCRNodeWrapper.class));

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.singletonList(BOB), created);
        assertEquals(Collections.singletonList("bob"), state.copied);
    }

    @Test
    public void replaysOneRecordAtATimeWhenAnotherServerSavedOneFirst() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        String alicePath = MfaRecordTree.recordPath(ROOT, ALICE);
        when(session.getNode(alicePath)).thenReturn(mock(JCRNodeWrapper.class));
        // The batch save meets the record of alice saved by the other server; after the refresh it is visible.
        doThrow(new InvalidItemStateException("stale")).doNothing().when(session).save();
        doAnswer(inv -> {
            when(session.nodeExists(alicePath)).thenReturn(true);
            return null;
        }).when(session).refresh(false);

        assertEquals(1, copy.copyAll(session));

        assertEquals(Arrays.asList(ALICE, BOB, BOB), created);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void setsNoCopyDateWhenARecordCannotBeSaved() throws Exception {
        usersWithState(user(ALICE, "alice"));
        doThrow(new InvalidItemStateException("stale")).when(session).save();

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (InvalidItemStateException expected) {
            verify(root, never()).setProperty(anyString(), anyLong());
        }
    }

    @Test
    public void readsNoUserNodeOnceTheCopyDateIsSet() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);

        assertEquals(0, copy.copyAll(session));

        verify(source, never()).getWorkspace();
        verify(session, never()).save();
    }

    @Test
    public void clearsNoUserNodeBeforeTheCopyDateIsSet() throws Exception {
        try {
            copy.clearUserNodes(session, live, 10);
            fail("cleared before the copy ended");
        } catch (IllegalStateException expected) {
            verify(source, never()).getWorkspace();
        }
    }

    @Test
    public void clearsAtMostTheGivenNumberOfUsersAndSetsTheDateOnceNoneIsLeft() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Node bob = user(BOB, "bob");
        Query first = query(alice, bob);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);

        assertEquals(2, copy.clearUserNodes(session, live, 2));

        verify(first).setLimit(2);
        assertEquals(Arrays.asList("alice", "bob"), state.cleared);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void clearsOneUserAtATimeWhenAUserNodeChangedMeanwhile() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Node bob = user(BOB, "bob");
        Query first = query(alice, bob);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);
        // The other factor saves the same user node first: the batch save fails, the saves of one user pass.
        doThrow(new InvalidItemStateException("stale")).doNothing().when(source).save();

        assertEquals(2, copy.clearUserNodes(session, live, 10));

        assertEquals(Arrays.asList("alice", "bob", "alice", "bob"), state.cleared);
        verify(source, times(3)).save();
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void countsNoUserWhoseNodeKeepsChanging() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Query first = query(alice);
        Query again = query(alice);
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, again);
        doThrow(new InvalidItemStateException("stale")).when(source).save();

        assertEquals(0, copy.clearUserNodes(session, live, 10));

        verify(root, never()).setProperty(anyString(), anyLong());
    }

    @Test
    public void discardsTheStateOfAUserWithNoRecordAndNoEnrolmentOnceTheCopyEnded() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        // Grace or attempt counts only.
        state.noEnrolment.add("alice");
        Query first = query(alice);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.emptyList(), created);
        assertEquals(Collections.singletonList("clear alice"), state.steps);
        assertEquals(Collections.singletonList("discarded alice"), notices.lines);
        verify(session, never()).getNodeByIdentifier(anyString());
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void clearsTheNodeOfAUserWithARecordAndLeavesTheRecordAsItIs() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(true);
        when(session.getNode(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(record);
        Query first = query(alice);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear alice"), state.steps);
        assertEquals(Collections.emptyList(), notices.lines);
        verifyNoInteractions(record);
    }

    @Test
    public void failsClosedAUserWhoseStateDoesNotFitARecordAndStillSetsTheCopyDate() throws Exception {
        usersWithState(user(ALICE, "broken"), user(BOB, "bob"));
        state.failOn = "broken";

        assertEquals(2, copy.copyAll(session));

        assertEquals(Collections.singletonList("bob"), state.copied);
        assertEquals(Collections.singletonList(ALICE), state.failedClosed);
        assertEquals(Arrays.asList("failed closed broken", "failed closed in all: 1"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void failsClosedAUserWhoseCopyKeepsMeetingAnItemOfTheSameNameAndGoesOn() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        // Two children of the same name on the user node give the same name twice in the record.
        state.failsFor.put("alice", () -> new ItemExistsException("This node already exists: c-1"));

        assertEquals(2, copy.copyAll(session));

        assertEquals(Collections.singletonList("bob"), state.copied);
        assertEquals(Collections.singletonList(ALICE), state.failedClosed);
        assertEquals(Arrays.asList("failed closed alice", "failed closed in all: 1"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void failsClosedAUserWhoseStateThrowsAnUncheckedErrorAndGoesOn() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new IllegalArgumentException("Base64 input is not valid"));

        assertEquals(2, copy.copyAll(session));

        assertEquals(Collections.singletonList("bob"), state.copied);
        assertEquals(Collections.singletonList(ALICE), state.failedClosed);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void stopsWithoutTheDateWhenTheFailedClosedRecordDoesNotSaveEither() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new IllegalArgumentException("Base64 input is not valid"));
        // The batch save, then the save of bob alone, then the save of the failed-closed record of alice.
        doThrow(new javax.jcr.RepositoryException("batch")).doNothing()
                .doThrow(new javax.jcr.RepositoryException("the store refuses writes")).when(session).save();

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (javax.jcr.RepositoryException expected) {
            assertEquals("the store refuses writes", expected.getMessage());
            verify(root, never()).setProperty(anyString(), anyLong());
            assertEquals(Collections.singletonList("not ended: RepositoryException"), notices.lines);
        }
    }

    @Test
    public void stopsWithoutTheDateWhenTheRepositoryRefusesEverySave() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        doThrow(new javax.jcr.RepositoryException("the store refuses writes")).when(session).save();

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (javax.jcr.RepositoryException expected) {
            verify(root, never()).setProperty(anyString(), anyLong());
            assertEquals(Collections.singletonList("not ended: RepositoryException"), notices.lines);
        }
    }

    @Test
    public void failsClosedTwoUsersWhoseDataFailsAloneInTheLastBatchAndSetsTheDate() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new ItemExistsException("This node already exists: c-1"));
        state.failsFor.put("bob", () -> new javax.jcr.ValueFormatException("not a long"));

        assertEquals(2, copy.copyAll(session));

        assertEquals(Arrays.asList(ALICE, BOB), state.failedClosed);
        assertEquals(Arrays.asList("failed closed alice", "failed closed bob", "failed closed in all: 2"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void givesAUserWhoseNodeCarriedNoEnrolmentARecordWithNoFactorSetUp() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new javax.jcr.ValueFormatException("not a long"));
        state.noEnrolment.add("alice");

        copy.copyAll(session);

        assertEquals(Collections.singletonList("alice set up=false lockout=true at 1234"), state.failedClosedWith);
        assertEquals(Arrays.asList("failed closed alice, no factor set up", "failed closed in all: 1"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void countsAUserFoundByTwoQueriesOnceAmongTheUsersOfTheRun() throws Exception {
        state.twoMixins = true;
        Node[] users = new Node[41];
        for (int i = 0; i < users.length; i++) {
            users[i] = user(String.format("ee000000-0000-0000-0000-%012d", i), "u" + i);
            when(users[i].isNodeType("upaTest:userSettings")).thenReturn(true);
            if (i < 21) {
                state.failsFor.put("u" + i, () -> new IllegalStateException("a service is gone"));
            }
        }
        usersWithState(users);

        try {
            copy.copyAll(session);
            fail("the copy ended: 21 failed users of 41 are more than half");
        } catch (javax.jcr.RepositoryException expected) {
            assertEquals(expected.getMessage(), true, expected.getMessage().contains("21 of the 41"));
            assertEquals(Collections.emptyList(), state.failedClosed);
        }
    }

    @Test
    public void failsClosedAUserFoundByTwoQueriesOnce() throws Exception {
        state.twoMixins = true;
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new ItemExistsException("This node already exists: c-1"));

        copy.copyAll(session);

        assertEquals(Collections.singletonList(ALICE), state.failedClosed);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void failsNobodyClosedAndSetsNoDateWhenMostUsersOfTheRunFail() throws Exception {
        Node[] users = new Node[40];
        for (int i = 0; i < users.length; i++) {
            users[i] = user(String.format("ee000000-0000-0000-0000-%012d", i), "u" + i);
            if (i < 30) {
                state.failsFor.put("u" + i, () -> new IllegalStateException("a service is gone"));
            }
        }
        usersWithState(users);

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (javax.jcr.RepositoryException expected) {
            assertEquals(expected.getMessage(), true, expected.getMessage().contains("30 of the 40"));
            verify(root, never()).setProperty(anyString(), anyLong());
            assertEquals(Collections.emptyList(), state.failedClosed);
            assertEquals(Collections.singletonList("not ended: RepositoryException"), notices.lines);
        }
    }

    @Test
    public void reportsAnExternalUserThatTheMappingDoesNotKnowAndCopiesNothing() throws Exception {
        Node extension = sourceNode("jnt:externalProviderExtension", "/users/providers/ldap.lab/ab/cd/ef/dave",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bc", "fffffff3-0000-4818-8a49-b60c25c9eb47");
        usersWithState(extension, extension);

        assertEquals(0, copy.copyAll(session));

        assertEquals(Collections.emptyList(), created);
        assertEquals(Collections.singletonList("unkeyed dave"), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void stopsWithoutTheDateAndNamesTheNodeWhenTheUserManagerFindsNoUserOfItsName() throws Exception {
        Node zoe = sourceNode("jnt:user", "/users/ab/cd/ef/zoe", "dd000000-0000-0000-0000-000000000004", null);
        usersWithState(user(ALICE, "alice"), zoe, user(BOB, "bob"));

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (MfaUserNodeCheck.UnresolvedUserException expected) {
            assertEquals(true, expected.getMessage().contains("/users/ab/cd/ef/zoe"));
            verify(root, never()).setProperty(anyString(), anyLong());
            assertEquals(Collections.emptyList(), state.failedClosed);
            assertEquals(Collections.singletonList("not ended: UnresolvedUserException"), notices.lines);
        }
    }

    @Test
    public void reportsACopyThatEndsWithoutItsDate() throws Exception {
        usersWithState(user(ALICE, "alice"));
        doThrow(new InvalidItemStateException("stale")).when(session).save();

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (InvalidItemStateException expected) {
            assertEquals(Collections.singletonList("not ended: InvalidItemStateException"), notices.lines);
        }
    }

    @Test
    public void clearsANodeThatStoresNoUserAndCopiesNothingFromIt() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node other = sourceNode("nt:unstructured", "/users/ab/cd/ef/alice/other", "0b1c2d3e-0000-0000-0000-00000000abcd", null);
        Query first = query(other);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);

        assertEquals(1, copy.clearUserNodes(session, live, 1));

        assertEquals(Collections.singletonList("clear other"), state.steps);
        assertEquals(Collections.singletonList("discarded /users/ab/cd/ef/alice/other"), notices.lines);
        assertEquals(Collections.emptyList(), created);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void stopsWhenTheCopyDateDoesNotSave() throws Exception {
        usersWithState();
        doThrow(new InvalidItemStateException("stale")).when(session).save();

        try {
            copy.copyAll(session);
            fail("the copy reported an end with no date");
        } catch (InvalidItemStateException expected) {
            verify(session).refresh(false);
        }
    }

    @Test
    public void clearsTheStateFromTheLiveWorkspaceTooThenSetsTheDate() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        state.noEnrolment.add("alice");
        Query first = query(alice);
        Query emptyAfter = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, emptyAfter);
        Node aliceLive = MfaUserNodeCheckTest.node("jnt:user", "/users/ab/cd/ef/alice", ALICE, null);
        when(liveSource.getNodeByIdentifier(ALICE)).thenReturn(aliceLive);
        Query liveFirst = query(aliceLive);
        Query liveEmptyAfter = query();
        when(liveQueries.createQuery(anyString(), anyString())).thenReturn(liveFirst, liveEmptyAfter);

        assertEquals(2, copy.clearUserNodes(session, live, 10));

        assertEquals(Arrays.asList("alice", "alice"), state.cleared);
        verify(liveSource).save();
        verify(root).setProperty(CLEARED_AT, 1234L);
        assertEquals(Collections.singletonList("discarded alice"), notices.lines);
    }

    @Test
    public void setsNoRemovalDateWhileALiveNodeCarriesTheState() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Query none = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(none);
        Node aliceLive = MfaUserNodeCheckTest.node("jnt:user", "/users/ab/cd/ef/alice", ALICE, null);
        when(liveSource.getNodeByIdentifier(ALICE)).thenReturn(aliceLive);
        Query liveFirst = query(aliceLive);
        Query liveAgain = query(aliceLive);
        when(liveQueries.createQuery(anyString(), anyString())).thenReturn(liveFirst, liveAgain);
        state.clearFailsFor.add("alice");

        assertEquals(0, copy.clearUserNodes(session, live, 10));

        verify(root, never()).setProperty(anyString(), anyLong());
    }

    @Test
    public void clearsTheOtherNodesWhenTheWriteOfOneNodeFails() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Node bob = user(BOB, "bob");
        Query first = query(alice, bob);
        Query again = query(alice);
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, again);
        state.clearFailsFor.add("alice");

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("bob"), state.cleared);
        verify(root, never()).setProperty(anyString(), anyLong());
    }

    @Test
    public void movesPastANodeThatCannotBeClearedAtTheNextCallOfTheRun() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.clearFailsFor.add("alice");

        assertEquals(0, copy.clearUserNodes(session, live, 1));
        assertEquals("a call that clears nothing still took a node", 1, copy.lastCallTook());
        assertEquals(1, copy.clearUserNodes(session, live, 1));

        assertEquals(Collections.singletonList("bob"), state.cleared);
        verify(root, never()).setProperty(anyString(), anyLong());
    }

    @Test
    public void takesNoNodeOnceEveryNodeLeftWasPassedBy() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.clearFailsFor.add("alice");
        state.clearFailsFor.add("bob");

        copy.clearUserNodes(session, live, 1);
        copy.clearUserNodes(session, live, 1);
        assertEquals(1, copy.lastCallTook());
        assertEquals(0, copy.clearUserNodes(session, live, 1));

        assertEquals(0, copy.lastCallTook());
    }

    @Test
    public void movesPastALiveNodeThatCannotBeClearedAtTheNextCallOfTheRun() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        usersWithState();
        Node aliceLive = MfaUserNodeCheckTest.node("jnt:user", "/users/ab/cd/ef/alice", ALICE, null);
        Node bobLive = MfaUserNodeCheckTest.node("jnt:user", "/users/ab/cd/ef/bob", BOB, null);
        when(liveSource.getNodeByIdentifier(ALICE)).thenReturn(aliceLive);
        when(liveSource.getNodeByIdentifier(BOB)).thenReturn(bobLive);
        Query both = query(aliceLive, bobLive);
        when(liveQueries.createQuery(anyString(), anyString())).thenReturn(both);
        state.clearFailsFor.add("alice");

        assertEquals(0, copy.clearUserNodes(session, live, 1));
        assertEquals(1, copy.clearUserNodes(session, live, 1));

        assertEquals(Collections.singletonList("bob"), state.cleared);
    }

    @Test
    public void writesAtMostTheCapOfNoticeLinesInARunThenTheirCount() throws Exception {
        user(ALICE, "alice");
        Node[] nested = new Node[MfaRecordCopy.NOTICES_PER_RUN + 7];
        for (int i = 0; i < nested.length; i++) {
            nested[i] = sourceNode("nt:unstructured", "/users/ab/cd/ef/alice/n" + i,
                    String.format("0b1c2d3e-0000-0000-0000-%012d", i), null);
        }
        usersWithState(nested);

        copy.copyAll(session);

        assertEquals(MfaRecordCopy.NOTICES_PER_RUN + 1, notices.lines.size());
        assertEquals("not shown: 7", notices.lines.get(MfaRecordCopy.NOTICES_PER_RUN));
    }

    @Test
    public void setsNoRemovalDateWhileAUserNodeCarriesTheState() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Node bob = user(BOB, "bob");
        Query first = query(alice);
        Query second = query(bob);
        when(queries.createQuery(anyString(), anyString())).thenReturn(first, second);

        assertEquals(1, copy.clearUserNodes(session, live, 1));

        verify(root, never()).setProperty(anyString(), anyLong());
    }

    private void usersWithState(Node... users) throws Exception {
        Query query = query(users);
        when(queries.createQuery(anyString(), anyString())).thenReturn(query);
    }

    private Query query(Node... nodes) throws Exception {
        Query query = mock(Query.class);
        doNothing().when(query).setLimit(anyLong());
        when(query.execute()).thenAnswer(inv -> {
            QueryResult result = mock(QueryResult.class);
            Iterator<Node> it = Arrays.asList(nodes).iterator();
            NodeIterator nodeIt = mock(NodeIterator.class);
            when(nodeIt.hasNext()).thenAnswer(i -> it.hasNext());
            when(nodeIt.nextNode()).thenAnswer(i -> it.next());
            when(result.getNodes()).thenReturn(nodeIt);
            return result;
        });
        return query;
    }

    private Node user(String identifier, String name) throws Exception {
        userManager.put(name, identifier);
        return sourceNode("jnt:user", "/users/ab/cd/ef/" + name, identifier, null);
    }

    private Node sourceNode(String type, String path, String identifier, String externalIdentifier) throws Exception {
        if (!nodes.has("/users")) {
            nodes.add("/users", "jnt:usersFolder", "00000000-0000-0000-0000-0000000000aa");
        }
        Node node = nodes.addWithFolders(path, type, identifier);
        nodes.stored(node, externalIdentifier);
        when(source.getNodeByIdentifier(identifier)).thenReturn(node);
        return node;
    }

    /** {@code count} users u0, u1, ..., of whom the first {@code failing} fail at every attempt. */
    private void usersOfWhomFail(int count, int failing) throws Exception {
        Node[] users = new Node[count];
        for (int i = 0; i < users.length; i++) {
            users[i] = user(String.format("ee000000-0000-0000-0000-%012d", i), "u" + i);
            if (i < failing) {
                state.failsFor.put("u" + i, () -> new IllegalStateException("a service is gone"));
            }
        }
        usersWithState(users);
    }

    @Test
    public void namesTheFailedUsersWithTheirCauseWhenItStops() throws Exception {
        usersOfWhomFail(30, 25);

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (javax.jcr.RepositoryException expected) {
            String notice = notices.notEndedMessages.get(0);
            assertTrue(notice, notice.contains("u0 (IllegalStateException)"));
            assertTrue(notice, notice.contains("u24 (IllegalStateException)"));
            assertTrue(notice, !notice.contains("u25 "));
            assertEquals(Collections.emptyList(), state.failedClosed);
            verify(root, never()).setProperty(anyString(), anyLong());
        }
    }

    @Test
    public void namesTheFirstFiftyFailedUsersThenTheCountOfTheRest() throws Exception {
        usersOfWhomFail(70, 60);

        try {
            copy.copyAll(session);
            fail("the copy ended");
        } catch (javax.jcr.RepositoryException expected) {
            String notice = notices.notEndedMessages.get(0);
            assertTrue(notice, notice.contains("u49 (IllegalStateException)"));
            assertTrue(notice, !notice.contains("u50 (IllegalStateException)"));
            assertTrue(notice, notice.contains("and 10 more"));
        }
    }

    @Test
    public void failsEveryListedUserClosedAndSetsTheDateWhenTheSettingAsksForIt() throws Exception {
        usersOfWhomFail(30, 25);
        copy.setFailCloseAllUncopiedUsers(true);

        assertEquals(30, copy.copyAll(session));

        assertEquals(25, state.failedClosed.size());
        assertEquals(5, state.copied.size());
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void copiesAtTheEndAUserWhoseCopyFailedAtEveryAttemptOfTheRunThenWorks() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        int[] attempts = {0};
        // The save of the batch, then each attempt alone, fail; the last try at the end works.
        state.failsFor.put("alice", () -> ++attempts[0] <= 5 ? new IllegalStateException("a service is gone") : null);

        assertEquals(2, copy.copyAll(session));

        assertEquals(6, attempts[0]);
        assertEquals(Arrays.asList("bob", "alice"), state.copied);
        assertEquals(Collections.emptyList(), state.failedClosed);
        assertEquals(Collections.emptyList(), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void goesOnWhenAnotherServerSavedTheFailedClosedRecordFirst() throws Exception {
        usersWithState(user(ALICE, "alice"), user(BOB, "bob"));
        state.failsFor.put("alice", () -> new IllegalStateException("a service is gone"));
        boolean[] saved = {false};
        int[] saves = {0};
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, ALICE))).thenAnswer(inv -> saved[0]);
        doAnswer(inv -> {
            // The save of bob alone, then the save of the failed-closed record of alice meets the record of another server.
            if (++saves[0] == 2) {
                saved[0] = true;
                throw new javax.jcr.InvalidItemStateException("the record was saved by another session");
            }
            return null;
        }).when(session).save();
        when(session.getNode(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(mock(JCRNodeWrapper.class));

        assertEquals(1, copy.copyAll(session));

        assertEquals(Collections.emptyList(), notices.lines);
        verify(root).setProperty(COPIED_AT, 1234L);
    }

    @Test
    public void failsClosedAnEnrolledUserWithNoRecordBeforeItClearsTheNode() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Query firstQuery = query(alice);
        Query secondQuery = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList(ALICE), created);
        assertEquals(Collections.singletonList("alice set up=true lockout=true at 1234"), state.failedClosedWith);
        assertEquals(Collections.singletonList("failed closed alice"), notices.lines);
        InOrder order = inOrder(session, source);
        order.verify(session).save();
        order.verify(source).save();
        assertEquals(Collections.singletonList("clear alice"), state.steps);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void keepsTheNodeOfAnEnrolledUserWhoseFailedClosedRecordDoesNotSaveAndGoesOn() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Node bob = user(BOB, "bob");
        Query firstQuery = query(alice, bob);
        Query secondQuery = query(alice);
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);
        doThrow(new javax.jcr.RepositoryException("the store refuses this write")).doNothing().when(session).save();

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear bob"), state.steps);
        assertEquals(Collections.singletonList("failed closed bob"), notices.lines.subList(notices.lines.size() - 1, notices.lines.size()));
        verify(root, never()).setProperty(anyString(), anyLong());
    }

    @Test
    public void clearsTheNodeWhenAnotherServerSavedTheFailedClosedRecordFirst() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node alice = user(ALICE, "alice");
        Query firstQuery = query(alice);
        Query secondQuery = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);
        boolean[] saved = {false};
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, ALICE))).thenAnswer(inv -> saved[0]);
        when(session.getNode(MfaRecordTree.recordPath(ROOT, ALICE))).thenReturn(mock(JCRNodeWrapper.class));
        doAnswer(inv -> {
            if (!saved[0]) {
                saved[0] = true;
                throw new javax.jcr.InvalidItemStateException("the record was saved by another session");
            }
            return null;
        }).when(session).save();

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear alice"), state.steps);
        assertEquals(Collections.emptyList(), notices.lines);
    }

    private static final String ZOE = "dd000000-0000-0000-0000-000000000004";

    /** A local user node that the user manager does not resolve: no user named zoe. */
    private Node unresolvedZoe() throws Exception {
        return sourceNode("jnt:user", "/users/ab/cd/ef/zoe", ZOE, null);
    }

    @Test
    public void clearsAnUnresolvedLocalNodeWhoseOwnIdentifierHasARecord() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node zoe = unresolvedZoe();
        JCRNodeWrapper record = mock(JCRNodeWrapper.class);
        when(session.nodeExists(MfaRecordTree.recordPath(ROOT, ZOE))).thenReturn(true);
        when(session.getNode(MfaRecordTree.recordPath(ROOT, ZOE))).thenReturn(record);
        Query firstQuery = query(zoe);
        Query secondQuery = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear zoe"), state.steps);
        assertEquals(Collections.emptyList(), notices.lines);
        assertEquals(Collections.emptyList(), created);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void failsClosedUnderItsOwnIdentifierAnUnresolvedEnrolledLocalNodeWithNoRecord() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node zoe = unresolvedZoe();
        Query firstQuery = query(zoe);
        Query secondQuery = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList(ZOE), created);
        assertEquals(Collections.singletonList(ZOE), state.failedClosed);
        assertEquals(Collections.singletonList("failed closed zoe"), notices.lines);
        assertEquals(Collections.singletonList("clear zoe"), state.steps);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void discardsTheStateOfAnUnresolvedLocalNodeWithNoEnrolmentAndNoRecord() throws Exception {
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node zoe = unresolvedZoe();
        state.noEnrolment.add("zoe");
        Query firstQuery = query(zoe);
        Query secondQuery = query();
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear zoe"), state.steps);
        assertEquals(Collections.singletonList("discarded zoe"), notices.lines);
        assertEquals(Collections.emptyList(), created);
        verify(root).setProperty(CLEARED_AT, 1234L);
    }

    @Test
    public void keepsANodeWhoseMappingFailsGoesOnAndSetsNoRemovalDate() throws Exception {
        MfaUserNodeCheck failingMapping = new MfaUserNodeCheck(userManager::get, (store, externalId) -> {
            throw new javax.jcr.RepositoryException("the mapping service is not available");
        }, 4);
        copy = new MfaRecordCopy(new MfaRecordTree(SPEC, null, state), () -> 1234L, s -> s == live ? liveSource : source,
                failingMapping, notices);
        when(root.hasProperty(COPIED_AT)).thenReturn(true);
        Node carol = sourceNode("jnt:externalProviderExtension", "/users/providers/ldap.lab/ab/cd/ef/carol",
                "d33e4c03-b1ab-47b6-bff2-07d2bd5e77bb", CAROL);
        Node bob = user(BOB, "bob");
        state.noEnrolment.add("bob");
        Query firstQuery = query(carol, bob);
        Query secondQuery = query(carol);
        when(queries.createQuery(anyString(), anyString())).thenReturn(firstQuery, secondQuery);

        assertEquals(1, copy.clearUserNodes(session, live, 10));

        assertEquals(Collections.singletonList("clear bob"), state.steps);
        assertEquals(Arrays.asList("not decided /users/providers/ldap.lab/ab/cd/ef/carol", "discarded bob"), notices.lines);
        assertEquals(Collections.emptyList(), created);
        verify(root, never()).setProperty(anyString(), anyLong());
    }

    private static final class RecordingState implements MfaUserNodeState {
        private final List<String> copied = new ArrayList<>();
        private final List<String> cleared = new ArrayList<>();
        private final List<String> steps = new ArrayList<>();
        private final List<String> copiedPaths = new ArrayList<>();
        private final List<String> failedClosed = new ArrayList<>();
        private String failOn;
        private RuntimeException failWith;
        private final java.util.Map<String, java.util.function.Supplier<Exception>> failsFor = new java.util.HashMap<>();

        private boolean twoMixins;

        @Override
        public List<String> mixins() {
            return twoMixins ? Arrays.asList("upaTest:userSettings", "upaTest:lockout")
                    : Collections.singletonList("upaTest:userSettings");
        }

        @Override
        public void copy(Node user, JCRNodeWrapper record, long now) throws javax.jcr.RepositoryException {
            if (user.getName().equals(failOn)) {
                throw new javax.jcr.ValueFormatException("not a long");
            }
            if (failWith != null) {
                throw failWith;
            }
            if (failsFor.containsKey(user.getName())) {
                Exception e = failsFor.get(user.getName()).get();
                if (e == null) {
                    // this attempt succeeds
                } else if (e instanceof javax.jcr.RepositoryException) {
                    throw (javax.jcr.RepositoryException) e;
                }
                else {
                    throw (RuntimeException) e;
                }
            }
            copied.add(user.getName());
            copiedPaths.add(user.getPath());
            steps.add("copy " + user.getName());
        }

        private final Set<String> noEnrolment = new HashSet<>();
        private final List<String> failedClosedWith = new ArrayList<>();

        @Override
        public Carried carried(Node user) throws javax.jcr.RepositoryException {
            return new Carried(!noEnrolment.contains(user.getName()), true, false);
        }

        @Override
        public void failClosed(JCRNodeWrapper record, Carried carried, long now) throws javax.jcr.RepositoryException {
            failedClosed.add(record.getName());
            String user = record.getName().equals(ALICE) ? "alice" : record.getName();
            failedClosedWith.add(user + " set up=" + carried.hasEnrolment() + " lockout=" + carried.hasLockout() + " at " + now);
        }

        private final Set<String> clearFailsFor = new HashSet<>();

        @Override
        public void clear(Node user) throws javax.jcr.RepositoryException {
            if (clearFailsFor.contains(user.getName())) {
                throw new javax.jcr.nodetype.ConstraintViolationException("a mandatory property is missing");
            }
            cleared.add(user.getName());
            steps.add("clear " + user.getName());
        }
    }

    private static final class RecordingNotices implements MfaRecordCopy.Notices {
        private final List<String> lines = new ArrayList<>();

        @Override
        public void discarded(String rootPath, String who) {
            lines.add("discarded " + who);
        }

        @Override
        public void refused(String rootPath, String nodePath, String reason) {
            lines.add("refused " + nodePath);
        }

        @Override
        public void failedClosed(String rootPath, String userName, String reason, Exception cause, boolean setUp) {
            lines.add("failed closed " + userName + (setUp ? "" : ", no factor set up"));
        }

        @Override
        public void failedClosedInAll(String rootPath, int count) {
            lines.add("failed closed in all: " + count);
        }

        private final List<String> notEndedMessages = new ArrayList<>();

        @Override
        public void copyNotEnded(String rootPath, Exception cause) {
            lines.add("not ended: " + cause.getClass().getSimpleName());
            notEndedMessages.add(cause.getMessage());
        }

        @Override
        public void unkeyed(String rootPath, String nodePath, String userName) {
            lines.add("unkeyed " + userName);
        }

        @Override
        public void notShown(String rootPath, int count) {
            lines.add("not shown: " + count);
        }

        @Override
        public void storedIdentifierDiffers(String rootPath, String nodePath, String userName) {
            lines.add("stored identifier differs " + userName);
        }

        @Override
        public void notDecided(String rootPath, String nodePath, Exception cause) {
            lines.add("not decided " + nodePath);
        }
    }
}

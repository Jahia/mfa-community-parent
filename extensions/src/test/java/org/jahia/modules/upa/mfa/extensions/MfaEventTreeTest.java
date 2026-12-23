package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRNodeWrapper;
import org.junit.Before;
import org.junit.Test;
import org.mockito.InOrder;

import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.inOrder;

/**
 * Events sit at {@code <root>/<yyyy>/<MM>/<dd>/<HH>/<2 hex>/e-<uuid>} (UTC): each folder holds at most
 * 12, 31, 24 or 256 folders. The clean-up removes the folders of the hours that end before the
 * retention date, a bounded number at a time; the move takes the events of the log of release 0.4
 * into the tree.
 */
public class MfaEventTreeTest {

    private static final String ROOT = "/settings/mfaTestEvents";
    private static final String OLD_LOG = "/settings/mfaTestLog";
    private static final String EVENT = "upaTest:event";
    private static final String TIMESTAMP = "upaTest:timestamp";
    private static final String MOVED_AT = "upaTest:movedAt";
    private static final MfaEventTree.Spec SPEC = new MfaEventTree.Spec("mfaTestEvents", "upaTest:eventRoot",
            "upaTest:eventFolder", EVENT, TIMESTAMP, MOVED_AT, OLD_LOG);

    private static final long DEC_22_14H05 = Instant.parse("2026-12-22T14:05:00Z").toEpochMilli();
    private static final String E1 = "e-3fab0000-0000-0000-0000-000000000001";
    private static final String E2 = "e-a1000000-0000-0000-0000-000000000002";

    private FakeJcr jcr;
    private MfaEventTree tree;

    @Before
    public void setUp() throws Exception {
        jcr = new FakeJcr();
        jcr.create("/settings", "jnt:globalSettings");
        tree = new MfaEventTree(SPEC, () -> DEC_22_14H05);
    }

    @Test
    public void placesAnEventByItsHourInUtcAndTheFirstCharactersOfItsName() {
        assertEquals(ROOT + "/2026/12/22/14/3f/" + E1, MfaEventTree.eventPath(ROOT, DEC_22_14H05, E1));
        assertEquals("a name with no hex prefix still gets one of the 256 folders", 2,
                MfaEventTree.bucketOf("e-zz").length());
        assertEquals(ROOT + "/1999/01/02/03/a1/" + E2,
                MfaEventTree.eventPath(ROOT, Instant.parse("1999-01-02T03:59:59Z").toEpochMilli(), E2));
    }

    @Test
    public void addsAnEventBelowARootThatGrantsNothing() throws Exception {
        JCRNodeWrapper event = tree.addEvent(jcr.session);

        assertTrue(jcr.aclBroken(ROOT));
        String path = event.getPath();
        assertTrue(path, path.startsWith(ROOT + "/2026/12/22/14/"));
        assertTrue(path, event.getName().matches("e-[0-9a-f-]{36}"));
        assertEquals(path.substring(0, path.lastIndexOf('/')),
                ROOT + "/2026/12/22/14/" + event.getName().substring(2, 4));
        assertTrue(event.isNodeType(EVENT));
    }

    @Test
    public void createsTheFoldersOfAnHourAgainWhenAnotherServerSavedThemFirst() throws Exception {
        tree.ensureRoot(jcr.session);
        jcr.failingSaves = 1;

        JCRNodeWrapper event = tree.addEvent(jcr.session);

        assertTrue(jcr.exists(event.getPath()));
        assertEquals(1, jcr.refreshes);
    }

    @Test
    public void removesTheHoursThatEndBeforeTheRetentionDateAndTheFoldersLeftEmpty() throws Exception {
        // Created newest first: the order of the folders on the node is not the order of time.
        event("2026/12/22/14/3f");
        event("2026/12/22/13/00");
        event("2026/12/22/13/01");
        event("2026/12/21/23/ff");
        event("2025/06/01/00/aa");

        int removed = tree.removeOlderThan(jcr.session, DEC_22_14H05, 100);

        assertEquals(Collections.singletonList("2026"), jcr.childNames(ROOT));
        assertEquals(Collections.singletonList("22"), jcr.childNames(ROOT + "/2026/12"));
        assertEquals(Collections.singletonList("14"), jcr.childNames(ROOT + "/2026/12/22"));
        assertTrue(jcr.exists(ROOT + "/2026/12/22/14/3f/e-1"));
        assertEquals("4 buckets, 3 hours, 2 days, 1 month, 1 year", 11, removed);
    }

    @Test
    public void removesAtMostTheGivenNumberOfFoldersPerCallAndGoesOnAtTheNext() throws Exception {
        event("2026/12/22/10/00");
        event("2026/12/22/10/01");
        event("2026/12/22/10/02");

        assertEquals(2, tree.removeOlderThan(jcr.session, DEC_22_14H05, 2));
        assertEquals(1, jcr.childNames(ROOT + "/2026/12/22/10").size());

        assertEquals(2, tree.removeOlderThan(jcr.session, DEC_22_14H05, 2));
        assertFalse(jcr.exists(ROOT + "/2026/12/22/10"));
    }

    @Test
    public void goesOnWhenAnotherServerRemovedFoldersFirst() throws Exception {
        event("2026/12/22/10/00");
        event("2026/12/22/11/00");
        jcr.failingSaves = 1;

        tree.removeOlderThan(jcr.session, DEC_22_14H05, 100);

        assertEquals(1, jcr.refreshes);
        assertFalse(jcr.exists(ROOT + "/2026"));
    }

    @Test
    public void movesTheEventsOfTheOldLogByTheirDateAndKeepsTheOldLogNode() throws Exception {
        oldEvent(E1, DEC_22_14H05 - 3_600_000L);
        oldEvent(E2, DEC_22_14H05);

        assertEquals(2, tree.moveOldLog(jcr.session, 0L, 1));

        assertTrue(jcr.exists(ROOT + "/2026/12/22/13/3f/" + E1));
        assertTrue(jcr.exists(ROOT + "/2026/12/22/14/a1/" + E2));
        assertEquals(Long.valueOf(DEC_22_14H05 - 3_600_000L),
                jcr.longProperty(ROOT + "/2026/12/22/13/3f/" + E1, TIMESTAMP));
        assertTrue(jcr.exists(OLD_LOG));
        assertTrue(jcr.aclBroken(OLD_LOG));
        assertEquals(Long.valueOf(DEC_22_14H05), jcr.longProperty(ROOT, MOVED_AT));
    }

    @Test
    public void movesAtMostTheGivenNumberOfEventsPerCallAndSetsNoDateBeforeTheEnd() throws Exception {
        oldEvent(E1, DEC_22_14H05 - 3_600_000L);
        oldEvent(E2, DEC_22_14H05);

        assertEquals(1, tree.moveOldLog(jcr.session, 0L, 1, 1));

        assertNull(jcr.longProperty(ROOT, MOVED_AT));
        assertEquals(1, tree.moveOldLog(jcr.session, 0L, 1, 1));
        assertNull(jcr.longProperty(ROOT, MOVED_AT));
        assertEquals(0, tree.moveOldLog(jcr.session, 0L, 1, 1));
        assertEquals(Long.valueOf(DEC_22_14H05), jcr.longProperty(ROOT, MOVED_AT));
    }

    @Test
    public void closesTheOldLogInASaveOfItsOwnBeforeTheFirstMove() throws Exception {
        oldEvent(E1, DEC_22_14H05);
        JCRNodeWrapper oldLog = jcr.session.getNode(OLD_LOG);

        tree.moveOldLog(jcr.session, 0L, 10);

        InOrder order = inOrder(oldLog, jcr.session);
        order.verify(oldLog).setAclInheritanceBreak(true);
        order.verify(jcr.session).save();
        order.verify(jcr.session).move(anyString(), anyString());
    }

    @Test
    public void removesInsteadOfMovingTheOldEventsThatAreOlderThanTheRetentionDate() throws Exception {
        oldEvent(E1, DEC_22_14H05 - 10_000L);
        oldEvent(E2, DEC_22_14H05);

        assertEquals(2, tree.moveOldLog(jcr.session, DEC_22_14H05 - 5_000L, 10));

        assertFalse(jcr.exists(ROOT + "/2026/12/22/14/3f/" + E1));
        assertTrue(jcr.exists(ROOT + "/2026/12/22/14/a1/" + E2));
        assertTrue(jcr.childNames(OLD_LOG).isEmpty());
    }

    @Test
    public void movesInSavesOfTheGivenSize() throws Exception {
        for (int i = 0; i < 5; i++) {
            oldEvent(String.format("e-%02x000000-0000-0000-0000-00000000000%d", i, i), DEC_22_14H05);
        }
        tree.ensureRoot(jcr.session);
        int before = jcr.saves;

        assertEquals(5, tree.moveOldLog(jcr.session, 0L, 2));

        assertTrue(jcr.childNames(OLD_LOG).isEmpty());
        assertTrue("3 saves of events, the bucket folders and the date: " + (jcr.saves - before),
                jcr.saves - before >= 3);
    }

    @Test
    public void changesNothingWithoutAnOldLog() throws Exception {
        assertEquals(0, tree.moveOldLog(jcr.session, 0L, 10));
        assertFalse(jcr.exists(ROOT));
    }

    @Test
    public void readsEventsFromTheTreeAndFromTheOldLogUntilItIsGone() throws Exception {
        assertEquals(Collections.emptyList(), tree.scopes(jcr.session));
        oldEvent(E1, DEC_22_14H05);
        assertEquals(Collections.singletonList(OLD_LOG), tree.scopes(jcr.session));
        tree.ensureRoot(jcr.session);
        assertEquals(Arrays.asList(ROOT, OLD_LOG), tree.scopes(jcr.session));
    }

    private void event(String bucket) throws Exception {
        if (!jcr.exists(ROOT)) {
            tree.ensureRoot(jcr.session);
        }
        jcr.create(ROOT + "/" + bucket + "/e-1", EVENT, "upaTest:eventFolder");
    }

    private void oldEvent(String name, long timestamp) throws Exception {
        if (!jcr.exists(OLD_LOG)) {
            jcr.create(OLD_LOG, "upaTest:log");
        }
        jcr.create(OLD_LOG + "/" + name, EVENT).setProperty(TIMESTAMP, timestamp);
    }
}

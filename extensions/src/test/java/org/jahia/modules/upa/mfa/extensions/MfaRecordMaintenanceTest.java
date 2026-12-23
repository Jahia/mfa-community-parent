package org.jahia.modules.upa.mfa.extensions;

import org.junit.Test;

import javax.jcr.RepositoryException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.junit.Assert.fail;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** The removal of the copied state from user nodes runs only when the configuration asks for it. */
public class MfaRecordMaintenanceTest {

    private static final MfaRecordTree TREE = new MfaRecordTree(new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordRoot",
            "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider"), null);

    private final List<String> runs = new ArrayList<>();
    private final List<Runnable> submitted = new ArrayList<>();

    private MfaRecordMaintenance maintenance() {
        ScheduledExecutorService executor = mock(ScheduledExecutorService.class);
        doAnswer(inv -> submitted.add(inv.getArgument(0))).when(executor).execute(any());
        doAnswer(inv -> {
            runs.add("scheduled after " + inv.getArgument(1) + " minutes");
            return null;
        }).when(executor).scheduleWithFixedDelay(any(), anyLong(), anyLong(), eq(TimeUnit.MINUTES));
        return new MfaRecordMaintenance(TREE, "test", () -> executor, sweep -> runs.add(sweep ? "with sweep" : "no sweep"));
    }

    @Test
    public void runsTheCopyAtOnceAndTheFirstSweepOnlyAtTheFirstPeriodicRun() {
        MfaRecordMaintenance maintenance = maintenance();

        maintenance.start(false, false);
        submitted.forEach(Runnable::run);

        assertEquals(java.util.Arrays.asList("scheduled after 10 minutes", "no sweep"), runs);
    }

    @Test
    public void runsTheRemovalAtOnceWithNoSweepWhenTheConfigurationAsksForIt() {
        MfaRecordMaintenance maintenance = maintenance();
        maintenance.start(false, false);
        submitted.clear();
        runs.clear();

        maintenance.update(true, false);
        submitted.forEach(Runnable::run);

        assertEquals(Collections.singletonList("no sweep"), runs);
    }

    @Test
    public void sweepsTheSameFolderAgainAfterAFailureThenGoesOnAfterASecondOne() {
        MfaRecordMaintenance maintenance = new MfaRecordMaintenance(TREE, "test");
        int first = maintenance.sweepFolder();

        maintenance.sweepOnce(folder -> {
            throw new RepositoryException("index down");
        });
        assertEquals(first, maintenance.sweepFolder());

        maintenance.sweepOnce(folder -> {
            throw new RepositoryException("index down");
        });
        assertEquals(first + 1, maintenance.sweepFolder());

        maintenance.sweepOnce(folder -> folder + 5);
        assertEquals(first + 6, maintenance.sweepFolder());
    }

    @Test
    public void keepsTheRunsGoingAfterALinkageError() {
        MfaGuardedRun.run("test", () -> {
            throw new NoClassDefFoundError("org/example/Gone");
        });
        MfaGuardedRun.run("test", () -> {
            throw new IllegalStateException("a service is gone");
        });
    }

    @Test
    public void stopsTheRunsOnAnErrorThatTheJvmCannotSurvive() {
        try {
            MfaGuardedRun.run("test", () -> {
                throw new OutOfMemoryError("Java heap space");
            });
            fail("the error was kept");
        } catch (OutOfMemoryError expected) {
            // the executor stops the later runs
        }
    }

    @Test
    public void namesEachRemovalListenerAfterItsOwnerSoThatJahiaKeepsBoth() {
        // Jahia keeps one listener per listener class and workspace: the two factors need two classes.
        MfaRecordTree tree = new MfaRecordTree(new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordRoot",
                "upaTest:recordFolder", "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider"), null);
        MfaRecordMaintenance maintenance = new MfaRecordMaintenance(tree, "test");

        assertEquals(String.class, maintenance.removalListener(String.class).getListenerClass());
        assertEquals(Integer.class, maintenance.removalListener(Integer.class).getListenerClass());
    }

    @Test
    public void readsTheRemovalKeyAsFalseUnlessItIsTrue() {
        assertFalse(MfaRecordMaintenance.clearRequested(null));
        assertFalse(MfaRecordMaintenance.clearRequested(Collections.emptyMap()));
        assertFalse(MfaRecordMaintenance.clearRequested(
                Collections.singletonMap(MfaRecordMaintenance.CONFIG_CLEAR_USER_NODES, "no")));
        assertTrue(MfaRecordMaintenance.clearRequested(
                Collections.singletonMap(MfaRecordMaintenance.CONFIG_CLEAR_USER_NODES, " true ")));
        assertTrue(MfaRecordMaintenance.clearRequested(
                Collections.singletonMap(MfaRecordMaintenance.CONFIG_CLEAR_USER_NODES, Boolean.TRUE)));
    }

    @Test
    public void readsTheKeyThatFailsClosedAllUncopiedUsersAsFalseUnlessItIsTrue() {
        assertFalse(MfaRecordMaintenance.failCloseAllRequested(null));
        assertFalse(MfaRecordMaintenance.failCloseAllRequested(
                Collections.singletonMap(MfaRecordMaintenance.CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS, "yes")));
        assertTrue(MfaRecordMaintenance.failCloseAllRequested(
                Collections.singletonMap(MfaRecordMaintenance.CONFIG_FAIL_CLOSE_ALL_UNCOPIED_USERS, "true")));
    }

    @Test
    public void runsTheCopyAtOnceWhenTheKeyThatFailsClosedAllUncopiedUsersTurnsTrue() {
        MfaRecordMaintenance maintenance = maintenance();
        maintenance.start(false, false);
        submitted.clear();
        runs.clear();

        maintenance.update(false, true);
        submitted.forEach(Runnable::run);

        assertEquals(Collections.singletonList("no sweep"), runs);
    }
}

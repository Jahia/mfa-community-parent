package org.jahia.modules.upa.mfa.extensions;

import org.jahia.modules.upa.mfa.MfaSessionContext;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.MfaError;
import java.util.Locale;
import org.jahia.services.content.JCRCallback;
import org.jahia.services.content.JCRTemplate;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;
import javax.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.verifyNoInteractions;

/** The event log of a factor writes into its dated tree, keeps events for the configured days and moves the old log. */
public class MfaEventLogTest {

    private static final String ROOT = "/settings/mfaTestEvents";
    private static final String OLD_LOG = "/settings/mfaTestLog";
    private static final long NOW = Instant.parse("2026-12-22T14:05:00Z").toEpochMilli();
    private static final long DAY = 86_400_000L;

    private FakeJcr jcr;
    private JCRTemplate template;
    private TestLog log;

    @Before
    public void setUp() throws Exception {
        jcr = new FakeJcr();
        jcr.create("/settings", "jnt:globalSettings");
        template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any(JCRCallback.class)))
                .thenAnswer(inv -> inv.<JCRCallback<?>>getArgument(0).doInJCR(jcr.session));
        log = new TestLog();
    }

    @Test
    public void recordsAnEventInTheBucketOfItsHour() {
        withTemplate(() -> log.recordEvent("verify", "success", "alice", "site1", null));

        List<String> events = eventPaths();
        assertEquals(1, events.size());
        assertTrue(events.get(0), events.get(0).startsWith(ROOT + "/2026/12/22/14/"));
        assertEquals(Long.valueOf(NOW), jcr.longProperty(events.get(0), "upaTest:timestamp"));
        assertTrue(jcr.aclBroken(ROOT));
    }

    @Test
    public void reportsAnEventForTheSecurityLogAndRecordsIt() {
        MfaSecurityEvents events = mock(MfaSecurityEvents.class);
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRemoteAddr()).thenReturn("203.0.113.42");
        log.setSecurityEvents(events);

        withTemplate(() -> log.reportEvent("verify", "failure", "alice", "site1", "totp", request));

        verify(events).post("test", "verify", "failure", "alice", "site1", "totp", "203.0.113.42");
        assertEquals(1, eventPaths().size());
    }

    @Test
    public void reportsAnEventForTheSecurityLogEvenIfItCannotBeRecorded() throws Exception {
        MfaSecurityEvents events = mock(MfaSecurityEvents.class);
        log.setSecurityEvents(events);
        when(template.doExecuteWithSystemSession(any(JCRCallback.class))).thenThrow(new RepositoryException("down"));

        withTemplate(() -> log.reportEvent("reset", "success", "alice", "site1", null, null));

        verify(events).post("test", "reset", "success", "alice", "site1", null, null);
    }

    @Test
    public void recordsAnEventWithNoSecurityLog() {
        withTemplate(() -> log.reportEvent("verify", "success", "alice", "site1", null, null));
        log.reportRefusedCheck("alice", null);

        assertEquals(1, eventPaths().size());
    }

    @Test
    public void reportsARefusedCheckForTheSecurityLogOnly() {
        MfaSecurityEvents events = mock(MfaSecurityEvents.class);
        log.setSecurityEvents(events);

        log.reportRefusedCheck("alice", null);

        verify(events).postRefusedCheck("test", "alice", null);
        assertTrue(eventPaths().isEmpty());
    }

    @Test
    public void keepsEventsOneHundredEightyDaysUnlessTheConfigurationSetsAnotherNumber() {
        assertEquals(180L, MfaAuditLogBase.retentionDays(null));
        assertEquals(180L, MfaAuditLogBase.retentionDays(Collections.emptyMap()));
        assertEquals(30L, MfaAuditLogBase.retentionDays(Collections.singletonMap("eventRetentionDays", " 30 ")));
        assertEquals(0L, MfaAuditLogBase.retentionDays(Collections.singletonMap("eventRetentionDays", 0)));
        assertEquals(3650L, MfaAuditLogBase.retentionDays(Collections.singletonMap("eventRetentionDays", "99999")));
        assertEquals(180L, MfaAuditLogBase.retentionDays(Collections.singletonMap("eventRetentionDays", "-1")));
        assertEquals(180L, MfaAuditLogBase.retentionDays(Collections.singletonMap("eventRetentionDays", "ten")));
    }

    @Test
    public void listsTheNewestEventsOfAllPlacesFirstUpToTheCap() {
        List<MfaAuditEvent> events = Arrays.asList(at(1L), at(5L), at(3L), at(4L));

        List<MfaAuditEvent> newest = MfaAuditLogBase.newestFirst(events, 3);

        assertEquals(Arrays.asList(5L, 4L, 3L),
                newest.stream().map(MfaAuditEvent::getTimestamp).collect(Collectors.toList()));
    }

    @Test
    public void movesTheOldLogAndRemovesTheEventsOlderThanTheRetention() throws Exception {
        jcr.create(OLD_LOG, "upaTest:log");
        jcr.create(OLD_LOG + "/e-aa000000-0000-0000-0000-000000000001", "upaTest:event")
                .setProperty("upaTest:timestamp", NOW - 200 * DAY);
        jcr.create(OLD_LOG + "/e-bb000000-0000-0000-0000-000000000002", "upaTest:event")
                .setProperty("upaTest:timestamp", NOW - 2 * DAY);
        log.startRetention(Collections.singletonMap("eventRetentionDays", "180"));

        withTemplate(log::maintain);

        assertTrue(jcr.childNames(OLD_LOG).isEmpty());
        assertEquals(1, eventPaths().size());
        assertTrue(eventPaths().get(0).startsWith(ROOT + "/2026/12/20/14/bb/"));
        assertEquals(Long.valueOf(NOW), jcr.longProperty(ROOT, "upaTest:movedAt"));
    }

    @Test
    public void keepsEveryEventWhenTheRetentionIsZero() throws Exception {
        jcr.create(OLD_LOG, "upaTest:log");
        jcr.create(OLD_LOG + "/e-aa000000-0000-0000-0000-000000000001", "upaTest:event")
                .setProperty("upaTest:timestamp", NOW - 2000 * DAY);
        log.startRetention(Collections.singletonMap("eventRetentionDays", "0"));

        withTemplate(log::maintain);

        assertEquals(1, eventPaths().size());
        assertFalse(jcr.exists(OLD_LOG + "/e-aa000000-0000-0000-0000-000000000001"));
    }

    @Test
    public void removesTheEventsOlderThanTheRetentionWhenTheMoveOfTheOldLogFails() throws Exception {
        jcr.create(ROOT, "upaTest:eventRoot");
        String bucket = ROOT + "/2025/1/1/0/aa";
        for (String folder : new String[]{ROOT + "/2025", ROOT + "/2025/1", ROOT + "/2025/1/1", ROOT + "/2025/1/1/0", bucket}) {
            jcr.create(folder, "upaTest:eventFolder");
        }
        jcr.create(bucket + "/e-aa000000-0000-0000-0000-000000000001", "upaTest:event")
                .setProperty("upaTest:timestamp", NOW - 700 * DAY);
        log.startRetention(Collections.singletonMap("eventRetentionDays", "180"));
        when(template.doExecuteWithSystemSession(any(JCRCallback.class)))
                .thenThrow(new javax.jcr.RepositoryException("the old log cannot be read"))
                .thenAnswer(inv -> inv.<JCRCallback<?>>getArgument(0).doInJCR(jcr.session));

        withTemplate(log::maintain);

        assertTrue(eventPaths().isEmpty());
    }

    @Test
    public void reportsTheUserThatUpaSuspended() {
        MfaSecurityEvents events = mock(MfaSecurityEvents.class);
        log.setSecurityEvents(events);

        log.reportIfSuspended(sessionWithError("suspended_user"), null);

        verify(events).postRefusedCheck("test", "alice", null);
    }

    @Test
    public void reportsNoRefusalForAnotherErrorOrNoError() {
        MfaSecurityEvents events = mock(MfaSecurityEvents.class);
        log.setSecurityEvents(events);

        log.reportIfSuspended(sessionWithError("no_active_session"), null);
        log.reportIfSuspended(mock(MfaSession.class), null);
        log.reportIfSuspended(null, null);

        verifyNoInteractions(events);
    }

    @Test
    public void aServiceThatGoesAwayDoesNotRemoveItsReplacement() {
        MfaSecurityEvents old = mock(MfaSecurityEvents.class);
        MfaSecurityEvents replacement = mock(MfaSecurityEvents.class);
        log.setSecurityEvents(old);
        log.setSecurityEvents(replacement);

        log.clearSecurityEvents(old);
        log.reportRefusedCheck("alice", null);
        log.clearSecurityEvents(replacement);
        log.reportRefusedCheck("alice", null);

        verify(replacement).postRefusedCheck("test", "alice", null);
        verifyNoInteractions(old);
    }

    private static MfaSession sessionWithError(String code) {
        MfaSessionContext context = new MfaSessionContext("alice", Locale.ENGLISH, "site1", false,
                Collections.singletonList("test"));
        MfaSession session = new MfaSession(context);
        session.setError(new MfaError(code));
        return session;
    }

    private List<String> eventPaths() {
        return jcr.paths().stream().filter(p -> p.startsWith(ROOT + "/") && p.contains("/e-"))
                .collect(Collectors.toList());
    }

    private void withTemplate(Runnable action) {
        try (MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class)) {
            statics.when(JCRTemplate::getInstance).thenReturn(template);
            action.run();
        }
    }

    private static MfaAuditEvent at(long timestamp) {
        return MfaAuditEvent.builder().timestamp(timestamp).build();
    }

    private static final class TestLog extends MfaAuditLogBase {
        /** Sets the retention as the component's activate method does, with no background thread. */
        void startRetention(java.util.Map<String, ?> properties) {
            configureRetention(properties);
        }

        @Override protected long now() { return NOW; }
        @Override protected String logPath() { return OLD_LOG; }
        @Override protected String logNodeName() { return "mfaTestLog"; }
        @Override protected String logNodeType() { return "upaTest:log"; }
        @Override protected String eventRootName() { return "mfaTestEvents"; }
        @Override protected String eventRootType() { return "upaTest:eventRoot"; }
        @Override protected String eventFolderType() { return "upaTest:eventFolder"; }
        @Override protected String propMovedAt() { return "upaTest:movedAt"; }
        @Override protected String eventNodeType() { return "upaTest:event"; }
        @Override protected String propEventType() { return "upaTest:eventType"; }
        @Override protected String propOutcome() { return "upaTest:outcome"; }
        @Override protected String propUserId() { return "upaTest:userId"; }
        @Override protected String propSiteKey() { return "upaTest:siteKey"; }
        @Override protected String propTimestamp() { return "upaTest:timestamp"; }
        @Override protected String propDetail() { return "upaTest:detail"; }
        @Override protected String factorLabel() { return "Test"; }
    }
}

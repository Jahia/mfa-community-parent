package org.jahia.modules.upa.mfa.extensions;

import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventAdmin;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/** The security events of the factors: their topic, their fields and their behaviour on a failure. */
public class MfaSecurityEventsTest {

    private static final String TOPIC = "org/jahia/community/security/audit/";
    private static final String IP = "203.0.113.42";

    private EventAdmin eventAdmin;
    private AtomicLong clock;
    private MfaSecurityEvents events;

    @Before
    public void setUp() {
        eventAdmin = mock(EventAdmin.class);
        clock = new AtomicLong(1_000_000L);
        events = new MfaSecurityEvents(eventAdmin, () -> "root", clock::get);
    }

    private Event posted() {
        List<Event> all = posted(1);
        return all.get(0);
    }

    private List<Event> posted(int count) {
        ArgumentCaptor<Event> event = ArgumentCaptor.forClass(Event.class);
        verify(eventAdmin, times(count)).postEvent(event.capture());
        return event.getAllValues();
    }

    @Test
    public void rightCodeOfALogin() {
        events.post("totp", "verify", "success", "alice", "site1", "backupCode", IP);

        Event event = posted();
        assertEquals(TOPIC + "MFA_CHECK_SUCCESS", event.getTopic());
        assertEquals("mfa", event.getProperty("category"));
        assertEquals("success", event.getProperty("outcome"));
        assertEquals("alice", event.getProperty("actor"));
        assertEquals("site1", event.getProperty("site"));
        assertEquals(IP, event.getProperty("sourceIp"));
        assertEquals("totp", event.getProperty("factor"));
        assertEquals("backupCode", event.getProperty("method"));
    }

    @Test
    public void wrongCodeOfALogin() {
        events.post("webauthn", "verify", "failure", "alice", "", null, null);

        Event event = posted();
        assertEquals(TOPIC + "MFA_CHECK_FAILURE", event.getTopic());
        assertEquals("failure", event.getProperty("outcome"));
        assertFalse(event.containsProperty("site"));
        assertFalse(event.containsProperty("sourceIp"));
        assertFalse(event.containsProperty("method"));
    }

    @Test
    public void bothFactorsEnrolUnderTheSameType() {
        events.post("totp", "confirmEnroll", "success", "alice", null, null, IP);
        events.post("webauthn", "register", "success", "alice", null, "inlineLogin", IP);

        List<Event> all = posted(2);
        assertEquals(TOPIC + "MFA_FACTOR_ENROLLED", all.get(0).getTopic());
        assertEquals("alice", all.get(0).getProperty("target"));
        assertEquals(false, all.get(0).getProperty("duringLogin"));
        assertEquals(TOPIC + "MFA_FACTOR_ENROLLED", all.get(1).getTopic());
        assertEquals(true, all.get(1).getProperty("duringLogin"));
    }

    @Test
    public void bothFactorsAreRemovedUnderTheSameType() {
        events.post("totp", "disable", "success", "alice", null, null, IP);
        events.post("webauthn", "deregister", "success", "alice", null, null, IP);

        List<Event> all = posted(2);
        assertEquals(TOPIC + "MFA_FACTOR_REMOVED", all.get(0).getTopic());
        assertEquals(TOPIC + "MFA_FACTOR_REMOVED", all.get(1).getTopic());
        assertEquals("alice", all.get(1).getProperty("actor"));
    }

    @Test
    public void resetNamesTheAdministratorAndTheUser() {
        events.post("totp", "reset", "success", "alice", "site1", "by=root, path=/users/alice", null);

        Event event = posted();
        assertEquals(TOPIC + "MFA_FACTOR_RESET", event.getTopic());
        assertEquals("root", event.getProperty("actor"));
        assertEquals("alice", event.getProperty("target"));
    }

    @Test
    public void newBackupCodes() {
        events.post("totp", "regenerateBackupCodes", "success", "alice", null, null, IP);

        assertEquals(TOPIC + "MFA_BACKUP_CODES_CHANGED", posted().getTopic());
    }

    @Test
    public void loginRefusedBecauseTheUserHasNoFactor() {
        events.post("totp", "enrollmentRequired", "denied", "alice", "site1", "graceExpired", null);

        Event event = posted();
        assertEquals(TOPIC + "MFA_ENROLLMENT_REQUIRED", event.getTopic());
        assertEquals("denied", event.getProperty("outcome"));
        assertEquals("graceExpired", event.getProperty("reason"));
    }

    @Test
    public void siteSettingsNameTheAdministratorAndTheSite() {
        events.post("webauthn", "setSiteSettings", "success", "bob", "site1", "enabled=true", null);

        Event event = posted();
        assertEquals(TOPIC + "MFA_SITE_SETTINGS_CHANGED", event.getTopic());
        assertEquals("bob", event.getProperty("actor"));
        assertEquals("site1", event.getProperty("site"));
        assertEquals("enabled=true", event.getProperty("settings"));
        assertFalse(event.containsProperty("target"));
    }

    @Test
    public void unknownActionPostsNothing() {
        events.post("totp", "dance", "success", "alice", null, null, null);

        verify(eventAdmin, never()).postEvent(any());
    }

    @Test
    public void refusedCheckIsPostedOncePerUserFactorAndMinute() {
        events.postRefusedCheck("totp", "alice", IP);
        events.postRefusedCheck("totp", "alice", IP);
        events.postRefusedCheck("totp", "bob", IP);
        events.postRefusedCheck("webauthn", "alice", IP);
        clock.addAndGet(60_000L);
        events.postRefusedCheck("totp", "alice", IP);

        List<Event> all = posted(4);
        assertEquals(TOPIC + "MFA_CHECK_REFUSED", all.get(0).getTopic());
        assertEquals("denied", all.get(0).getProperty("outcome"));
        assertEquals("tooManyAttempts", all.get(0).getProperty("reason"));
        assertEquals("alice", all.get(0).getProperty("actor"));
    }

    @Test
    public void controlCharactersNeverReachTheEvent() {
        events.post("totp", "verify", "failure", "al\r\nice", null, null, null);

        assertEquals("al  ice", posted().getProperty("actor"));
    }

    @Test
    public void failureOfTheEventBusNeverReachesTheCaller() {
        doThrow(new IllegalStateException("stopped")).when(eventAdmin).postEvent(any());

        events.post("totp", "verify", "success", "alice", null, null, null);

        verify(eventAdmin).postEvent(any());
    }

    @Test
    public void failureToReadTheAdministratorKeepsTheEvent() {
        events = new MfaSecurityEvents(eventAdmin, () -> {
            throw new IllegalStateException("no session factory");
        }, clock::get);

        events.post("totp", "reset", "success", "alice", null, null, null);

        assertFalse(posted().containsProperty("actor"));
    }

    @Test
    public void nothingIsPostedWithoutAnEventBus() {
        new MfaSecurityEvents(null, () -> "root", clock::get).post("totp", "verify", "success", "alice", null, null, null);

        verify(eventAdmin, never()).postEvent(any());
    }

    @Test
    public void requiredEnrollmentIsPostedOncePerUserFactorAndMinute() {
        events.post("totp", "enrollmentRequired", "denied", "alice", "site1", "noGrace", IP);
        events.post("totp", "enrollmentRequired", "denied", "alice", "site1", "noGrace", IP);
        events.postRefusedCheck("totp", "alice", IP);
        clock.addAndGet(60_000L);
        events.post("totp", "enrollmentRequired", "denied", "alice", "site1", "noGrace", IP);

        List<Event> all = posted(3);
        assertEquals(TOPIC + "MFA_ENROLLMENT_REQUIRED", all.get(0).getTopic());
        assertEquals(IP, all.get(0).getProperty("sourceIp"));
        assertEquals(TOPIC + "MFA_CHECK_REFUSED", all.get(1).getTopic());
        assertEquals(TOPIC + "MFA_ENROLLMENT_REQUIRED", all.get(2).getTopic());
    }
}

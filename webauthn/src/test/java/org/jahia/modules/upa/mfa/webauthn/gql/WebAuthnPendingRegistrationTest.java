package org.jahia.modules.upa.mfa.webauthn.gql;

import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.exception.RegistrationFailedException;
import graphql.schema.DataFetchingEnvironment;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnAuditLog;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnManagementRateLimiter;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnService;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.Collections;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A pending passkey registration is valid for 5 minutes, as a pending TOTP enrollment is, for the
 * user and the mode (signed-in or in the middle of a login) that started it, and for one finish
 * only, whatever its outcome, also when two finishes arrive at the same time.
 */
public class WebAuthnPendingRegistrationTest {

    private static final String USER = "alice";
    private static final String OTHER_USER = "bob";
    private static final String REQUEST_JSON = "{\"challenge\":\"abc\"}";
    private static final String RESPONSE_JSON = "{\"id\":\"xyz\"}";

    private WebAuthnCredentialStore credentialStore;
    private WebAuthnService webAuthnService;
    private WebAuthnFactorMutation mutation;
    private JahiaUser user;
    private HttpServletRequest request;
    private HttpSession httpSession;
    private DataFetchingEnvironment environment;
    private MockedStatic<MfaGraphqlAuth> auth;
    private MockedStatic<ContextUtil> context;

    @Before
    public void setUp() throws Exception {
        credentialStore = mock(WebAuthnCredentialStore.class);
        ByteArray userHandle = new ByteArray(new byte[] {1});
        when(credentialStore.userHandleFor(USER)).thenReturn(Optional.of(userHandle));
        when(credentialStore.listCredentials(USER)).thenReturn(Collections.emptyList());
        webAuthnService = mock(WebAuthnService.class);
        WebAuthnService.RegistrationCeremony ceremony = mock(WebAuthnService.RegistrationCeremony.class);
        when(ceremony.getClientOptionsJson()).thenReturn("{}");
        when(ceremony.getRequestJson()).thenReturn(REQUEST_JSON);
        when(webAuthnService.startRegistration(USER, USER, userHandle)).thenReturn(ceremony);
        WebAuthnService.RegistrationOutcome outcome = mock(WebAuthnService.RegistrationOutcome.class);
        when(outcome.getCredentialIdB64()).thenReturn("Y3JlZA");
        when(outcome.getPublicKeyCoseB64()).thenReturn("a2V5");
        when(webAuthnService.finishRegistration(REQUEST_JSON, RESPONSE_JSON)).thenReturn(outcome);

        mutation = new WebAuthnFactorMutation();
        mutation.setCredentialStore(credentialStore);
        mutation.setWebAuthnService(webAuthnService);
        mutation.setRateLimiter(mock(WebAuthnManagementRateLimiter.class));
        mutation.setEnrollmentProof(mock(MfaEnrollmentProof.class));
        mutation.setAuditLog(mock(WebAuthnAuditLog.class));

        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        httpSession = mock(HttpSession.class);
        request = mock(HttpServletRequest.class);
        when(request.getSession(true)).thenReturn(httpSession);
        when(request.getSession(false)).thenReturn(httpSession);
        environment = mock(DataFetchingEnvironment.class);

        auth = mockStatic(MfaGraphqlAuth.class);
        auth.when(MfaGraphqlAuth::currentNonGuestUser).thenReturn(user);
        context = mockStatic(ContextUtil.class);
        context.when(() -> ContextUtil.getHttpServletRequest(any())).thenReturn(request);
    }

    @After
    public void tearDown() {
        auth.close();
        context.close();
    }

    @Test
    public void startStoresTheUserTheModeAndTheTimeOfTheRegistration() {
        long before = System.currentTimeMillis();

        mutation.startRegistration("typed", environment);

        WebAuthnRegistrationState state = storedState();
        assertEquals(REQUEST_JSON, state.getRequestJson());
        assertTrue(state.belongsTo(USER, false));
        assertFalse("another user", state.belongsTo(OTHER_USER, false));
        assertFalse("the other mode", state.belongsTo(USER, true));
        assertTrue(state.getCreatedAtMillis() >= before);
    }

    @Test
    public void finishAddsThePasskeyOfAFreshRegistrationAndRemovesTheState() throws Exception {
        pending(new WebAuthnRegistrationState(REQUEST_JSON, USER, false, System.currentTimeMillis()));

        mutation.finishRegistration(RESPONSE_JSON, "laptop", environment);

        verify(credentialStore).addCredential(eq(USER), any());
        verify(httpSession).removeAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR);
    }

    @Test
    public void finishRefusesARegistrationOlderThanItsLifetime() throws Exception {
        long started = System.currentTimeMillis() - WebAuthnRegistrationState.TTL_MILLIS - 1_000L;
        pending(new WebAuthnRegistrationState(REQUEST_JSON, USER, false, started));

        assertEquals("factor.webauthn.no_registration_state", errorOfFinish());

        verify(webAuthnService, never()).finishRegistration(anyString(), anyString());
        verify(credentialStore, never()).addCredential(anyString(), any());
        verify(httpSession).removeAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR);
    }

    @Test
    public void finishRefusesARegistrationStartedByAnotherUser() throws Exception {
        pending(new WebAuthnRegistrationState(REQUEST_JSON, OTHER_USER, false, System.currentTimeMillis()));

        assertEquals("factor.webauthn.no_registration_state", errorOfFinish());

        verify(credentialStore, never()).addCredential(anyString(), any());
    }

    @Test
    public void finishRefusesARegistrationStartedInTheOtherMode() throws Exception {
        // Started in the middle of a login, finished by a signed-in user.
        pending(new WebAuthnRegistrationState(REQUEST_JSON, USER, true, System.currentTimeMillis()));

        assertEquals("factor.webauthn.no_registration_state", errorOfFinish());

        verify(credentialStore, never()).addCredential(anyString(), any());
    }

    @Test
    public void finishRefusesAStateThatCarriesTheCeremonyAlone() throws Exception {
        when(httpSession.getAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR)).thenReturn(REQUEST_JSON);

        assertEquals("factor.webauthn.no_registration_state", errorOfFinish());

        verify(credentialStore, never()).addCredential(anyString(), any());
    }

    @Test
    public void aFailedFinishRemovesThePendingRegistration() throws Exception {
        pending(new WebAuthnRegistrationState(REQUEST_JSON, USER, false, System.currentTimeMillis()));
        when(webAuthnService.finishRegistration(REQUEST_JSON, RESPONSE_JSON))
                .thenThrow(new RegistrationFailedException(new IllegalArgumentException("bad attestation")));

        assertEquals("factor.webauthn.registration_failed", errorOfFinish());

        verify(httpSession).removeAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR);
    }

    @Test
    public void twoFinishesAtTheSameTimeAddOnePasskey() throws Exception {
        WebAuthnRegistrationState state = new WebAuthnRegistrationState(REQUEST_JSON, USER, false,
                System.currentTimeMillis());
        // Both finishes read the pending registration before either removes it.
        CountDownLatch bothRead = new CountDownLatch(2);
        when(httpSession.getAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR)).thenAnswer(inv -> {
            bothRead.countDown();
            bothRead.await(5, TimeUnit.SECONDS);
            return state;
        });
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            List<Future<String>> finishes = new ArrayList<>();
            for (int i = 0; i < 2; i++) {
                finishes.add(pool.submit(this::finishOnThisThread));
            }
            List<String> outcomes = new ArrayList<>();
            for (Future<String> finish : finishes) {
                outcomes.add(finish.get(30, TimeUnit.SECONDS));
            }

            assertTrue(outcomes.toString(), outcomes.contains("added"));
            assertTrue(outcomes.toString(), outcomes.contains("factor.webauthn.no_registration_state"));
            verify(credentialStore, times(1)).addCredential(eq(USER), any());
            verify(webAuthnService, times(1)).finishRegistration(REQUEST_JSON, RESPONSE_JSON);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    public void aPendingRegistrationServesOneFinishAfterASerializationRoundTrip() throws Exception {
        WebAuthnRegistrationState fresh = roundTrip(new WebAuthnRegistrationState(REQUEST_JSON, USER, false, 1_000L));

        assertEquals(REQUEST_JSON, fresh.getRequestJson());
        assertEquals(1_000L, fresh.getCreatedAtMillis());
        assertTrue(fresh.belongsTo(USER, false));
        assertTrue("the first finish takes it", fresh.take());
        assertFalse("a second finish does not", fresh.take());
        assertFalse("a used registration stays used once restored", roundTrip(fresh).take());
    }

    @Test
    public void twoCopiesOfOneSerializedRegistrationAreEachTakenOnce() throws Exception {
        // Two nodes that each restore the session from one replicated snapshot hold two copies:
        // the single finish holds within the session of one node.
        byte[] snapshot = writeOut(new WebAuthnRegistrationState(REQUEST_JSON, USER, false, 1_000L));
        WebAuthnRegistrationState onFirstNode = readBack(snapshot);
        WebAuthnRegistrationState onSecondNode = readBack(snapshot);

        assertTrue(onFirstNode.take());
        assertTrue("each copy is taken on its own", onSecondNode.take());
        assertFalse(onFirstNode.take());
    }

    @Test
    public void aRegistrationStoredWithoutTheFlagCanBeTakenOnce() throws Exception {
        WebAuthnRegistrationState state = new WebAuthnRegistrationState(REQUEST_JSON, USER, false, 1_000L);
        Field flag = WebAuthnRegistrationState.class.getDeclaredField("taken");
        flag.setAccessible(true);
        flag.set(state, null);

        WebAuthnRegistrationState restored = roundTrip(state);

        assertTrue(restored.take());
        assertFalse(restored.take());
    }

    /** Runs a finish on the calling thread, with the static mocks of that thread. */
    private String finishOnThisThread() {
        try (MockedStatic<MfaGraphqlAuth> threadAuth = mockStatic(MfaGraphqlAuth.class);
             MockedStatic<ContextUtil> threadContext = mockStatic(ContextUtil.class)) {
            threadAuth.when(MfaGraphqlAuth::currentNonGuestUser).thenReturn(user);
            threadContext.when(() -> ContextUtil.getHttpServletRequest(any())).thenReturn(request);
            mutation.finishRegistration(RESPONSE_JSON, null, environment);
            return "added";
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
    }

    private static WebAuthnRegistrationState roundTrip(WebAuthnRegistrationState state) throws Exception {
        return readBack(writeOut(state));
    }

    private static byte[] writeOut(WebAuthnRegistrationState state) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(state);
        }
        return bytes.toByteArray();
    }

    private static WebAuthnRegistrationState readBack(byte[] snapshot) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(snapshot))) {
            return (WebAuthnRegistrationState) in.readObject();
        }
    }

    private void pending(WebAuthnRegistrationState state) {
        when(httpSession.getAttribute(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR)).thenReturn(state);
    }

    private WebAuthnRegistrationState storedState() {
        ArgumentCaptor<Object> stored = ArgumentCaptor.forClass(Object.class);
        verify(httpSession).setAttribute(eq(WebAuthnFactorMutation.REGISTRATION_STATE_ATTR), stored.capture());
        return (WebAuthnRegistrationState) stored.getValue();
    }

    private String errorOfFinish() {
        try {
            mutation.finishRegistration(RESPONSE_JSON, null, environment);
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
        fail("the passkey was added");
        return null;
    }
}

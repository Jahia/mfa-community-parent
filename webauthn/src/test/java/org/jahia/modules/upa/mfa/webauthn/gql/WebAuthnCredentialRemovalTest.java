package org.jahia.modules.upa.mfa.webauthn.gql;

import graphql.schema.DataFetchingEnvironment;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.MfaSessionContext;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnAuditLog;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnManagementRateLimiter;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.servlet.http.HttpServletRequest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The removal of a passkey asks a signed-in user for the same proof of identity as the start of a
 * registration, and records its event under the site of the MFA session, if any.
 */
public class WebAuthnCredentialRemovalTest {

    private static final String USER = "alice";
    private static final String PASSKEY = "Y3JlZA";
    private static final String TYPED = "what-the-user-typed";
    private static final String PREFIX = "factor.webauthn.";
    private static final String NO_PROOF = "factor.webauthn.password_required";

    private WebAuthnCredentialStore credentialStore;
    private WebAuthnManagementRateLimiter rateLimiter;
    private WebAuthnAuditLog auditLog;
    private MfaService mfaService;
    private MfaEnrollmentProof proof;
    private WebAuthnFactorMutation mutation;
    private JahiaUser user;
    private HttpServletRequest request;
    private DataFetchingEnvironment environment;
    private MockedStatic<MfaGraphqlAuth> auth;
    private MockedStatic<ContextUtil> context;

    @Before
    public void setUp() throws Exception {
        credentialStore = mock(WebAuthnCredentialStore.class);
        when(credentialStore.deleteCredential(USER, PASSKEY)).thenReturn(true);
        rateLimiter = mock(WebAuthnManagementRateLimiter.class);
        auditLog = mock(WebAuthnAuditLog.class);
        mfaService = mock(MfaService.class);
        proof = mock(MfaEnrollmentProof.class);

        mutation = new WebAuthnFactorMutation();
        mutation.setCredentialStore(credentialStore);
        mutation.setRateLimiter(rateLimiter);
        mutation.setAuditLog(auditLog);
        mutation.setMfaService(mfaService);
        mutation.setEnrollmentProof(proof);

        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        request = mock(HttpServletRequest.class);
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
    public void removesThePasskeyAfterTheProof() throws Exception {
        assertTrue(mutation.deleteCredential(PASSKEY, TYPED, environment));

        verify(proof).require(same(user), eq(TYPED), same(rateLimiter), eq(PREFIX));
        verify(credentialStore).deleteCredential(USER, PASSKEY);
    }

    @Test
    public void keepsThePasskeyWhenTheProofIsRefused() throws Exception {
        doThrow(new DataFetchingException(NO_PROOF)).when(proof).require(any(), any(), any(), anyString());

        try {
            mutation.deleteCredential(PASSKEY, null, environment);
            fail("the passkey was removed");
        } catch (DataFetchingException e) {
            assertEquals(NO_PROOF, e.getMessage());
        }

        verifyNoInteractions(credentialStore);
        verify(auditLog, never()).reportEvent(anyString(), anyString(), anyString(), any(), any(), any());
    }

    @Test
    public void refusesAGuestBeforeAnyProof() {
        auth.when(MfaGraphqlAuth::currentNonGuestUser).thenReturn(null);

        try {
            mutation.deleteCredential(PASSKEY, TYPED, environment);
            fail("a guest removed a passkey");
        } catch (DataFetchingException e) {
            assertEquals("factor.webauthn.not_authenticated", e.getMessage());
        }

        verifyNoInteractions(proof, credentialStore);
    }

    @Test
    public void recordsTheRemovalUnderTheSiteOfTheMfaSession() {
        MfaSession session = mock(MfaSession.class);
        MfaSessionContext sessionContext = mock(MfaSessionContext.class);
        when(sessionContext.getSiteKey()).thenReturn("digitall");
        when(session.getContext()).thenReturn(sessionContext);
        when(mfaService.getMfaSession(request)).thenReturn(session);

        mutation.deleteCredential(PASSKEY, TYPED, environment);

        verify(auditLog).reportEvent("deregister", "success", USER, "digitall", null, request);
    }

    @Test
    public void recordsASelfServiceRemovalWithAnEmptySite() {
        mutation.deleteCredential(PASSKEY, TYPED, environment);

        verify(auditLog).reportEvent("deregister", "success", USER, "", null, request);
    }

    @Test
    public void recordsNothingForAPasskeyThatTheUserDoesNotHave() throws Exception {
        assertFalse(mutation.deleteCredential("b3RoZXI", TYPED, environment));

        verify(auditLog, never()).reportEvent(anyString(), anyString(), anyString(), any(), any(), any());
    }
}

package org.jahia.modules.upa.mfa.webauthn.gql;

import com.yubico.webauthn.data.ByteArray;
import graphql.schema.DataFetchingEnvironment;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.extensions.MfaPreAuthGuard;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnManagementRateLimiter;
import org.jahia.modules.upa.mfa.webauthn.WebAuthnService;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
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
 * The start of the registration of an authenticator asks a signed-in user for a proof of
 * identity: the current password. The registration in the middle of a login asks for no second
 * proof.
 */
public class WebAuthnRegistrationProofTest {

    private static final String USER = "alice";
    private static final String PREFIX = "factor.webauthn.";
    private static final String NO_PROOF = "factor.webauthn.password_required";
    private static final String TYPED = "what-the-user-typed";

    private WebAuthnCredentialStore credentialStore;
    private WebAuthnService webAuthnService;
    private WebAuthnManagementRateLimiter rateLimiter;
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
        ByteArray userHandle = new ByteArray(new byte[] {1});
        when(credentialStore.userHandleFor(USER)).thenReturn(Optional.of(userHandle));
        webAuthnService = mock(WebAuthnService.class);
        WebAuthnService.RegistrationCeremony ceremony = mock(WebAuthnService.RegistrationCeremony.class);
        when(ceremony.getClientOptionsJson()).thenReturn("{}");
        when(webAuthnService.startRegistration(USER, USER, userHandle)).thenReturn(ceremony);
        rateLimiter = mock(WebAuthnManagementRateLimiter.class);
        proof = mock(MfaEnrollmentProof.class);

        mutation = new WebAuthnFactorMutation();
        mutation.setCredentialStore(credentialStore);
        mutation.setWebAuthnService(webAuthnService);
        mutation.setRateLimiter(rateLimiter);
        mutation.setEnrollmentProof(proof);

        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        request = mock(HttpServletRequest.class);
        when(request.getSession(true)).thenReturn(mock(HttpSession.class));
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
    public void aSignedInUserCannotStartWithoutTheProof() throws Exception {
        doThrow(new DataFetchingException(NO_PROOF)).when(proof).require(any(), any(), any(), anyString());

        try {
            mutation.startRegistration(null, environment);
            fail("the registration started");
        } catch (DataFetchingException e) {
            assertEquals(NO_PROOF, e.getMessage());
        }

        verify(proof).require(same(user), eq(null), same(rateLimiter), eq(PREFIX));
        verify(webAuthnService, never()).startRegistration(anyString(), anyString(), any());
        verify(request, never()).getSession(true);
    }

    @Test
    public void theProofLetsASignedInUserStart() {
        assertNotNull(mutation.startRegistration(TYPED, environment));

        verify(proof).require(same(user), eq(TYPED), same(rateLimiter), eq(PREFIX));
    }

    @Test
    public void aUserWhoAlreadyHasAnAuthenticatorGivesTheProofToo() {
        // Each new authenticator opens the account: the second one is not a smaller risk.
        mutation.startRegistration(TYPED, environment);
        mutation.startRegistration(TYPED, environment);

        verify(proof, org.mockito.Mockito.times(2)).require(same(user), eq(TYPED), same(rateLimiter), eq(PREFIX));
    }

    @Test
    public void aRegistrationInTheMiddleOfALoginAsksForNoSecondProof() {
        // The user gave the password a moment ago: the guard of the login flow covers this path.
        auth.when(MfaGraphqlAuth::currentNonGuestUser).thenReturn(null);

        try (MockedStatic<MfaPreAuthGuard> guard = mockStatic(MfaPreAuthGuard.class)) {
            guard.when(() -> MfaPreAuthGuard.requireEnrollmentSubject(any(), anyString(), anyString(), any(),
                    any(), any())).thenReturn(USER);

            assertNotNull(mutation.startRegistration(null, environment));
        }
        verifyNoInteractions(proof);
    }
}

package org.jahia.modules.upa.mfa.totp.gql;

import graphql.schema.DataFetchingEnvironment;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.MfaSession;
import org.jahia.modules.upa.mfa.MfaSessionContext;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.jahia.modules.upa.mfa.extensions.MfaPreAuthGuard;
import org.jahia.modules.upa.mfa.totp.TotpAuditLog;
import org.jahia.modules.upa.mfa.totp.TotpManagementRateLimiter;
import org.jahia.modules.upa.mfa.totp.TotpService;
import org.jahia.modules.upa.mfa.totp.TotpUserStore;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.util.Collections;
import java.util.Locale;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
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
 * The start of a TOTP enrolment asks a signed-in user for a proof of identity: the current
 * password. The enrolment in the middle of a login asks for no second proof.
 */
public class TotpEnrollProofTest {

    private static final String USER = "alice";
    private static final String PREFIX = "factor.totp.";
    private static final String NO_PROOF = "factor.totp.password_required";
    private static final String TYPED = "what-the-user-typed";
    private static final String SECRET = "JBSWY3DPEHPK3PXP";

    private TotpUserStore userStore;
    private TotpUserStore.TotpUserSettings settings;
    private TotpManagementRateLimiter rateLimiter;
    private TotpService totpService;
    private MfaService mfaService;
    private MfaEnrollmentProof proof;
    private TotpAuditLog auditLog;
    private TotpFactorMutation mutation;
    private JahiaUser user;
    private HttpServletRequest request;
    private DataFetchingEnvironment environment;
    private MockedStatic<MfaGraphqlAuth> auth;
    private MockedStatic<ContextUtil> context;

    @Before
    public void setUp() throws Exception {
        userStore = mock(TotpUserStore.class);
        settings = mock(TotpUserStore.TotpUserSettings.class);
        when(userStore.load(USER)).thenReturn(settings);
        rateLimiter = mock(TotpManagementRateLimiter.class);
        when(rateLimiter.admitAttempt(anyString())).thenReturn(MfaManagementRateLimiterBase.Attempt.admitted(42L));
        totpService = mock(TotpService.class);
        when(totpService.generateSecret()).thenReturn(new byte[] {1});
        when(totpService.toBase32(any())).thenReturn(SECRET);
        mfaService = mock(MfaService.class);
        proof = mock(MfaEnrollmentProof.class);

        mutation = new TotpFactorMutation();
        mutation.setUserStore(userStore);
        mutation.setRateLimiter(rateLimiter);
        mutation.setTotpService(totpService);
        mutation.setMfaService(mfaService);
        auditLog = mock(TotpAuditLog.class);
        mutation.setAuditLog(auditLog);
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

    private void theProofIsRefused() {
        doThrow(new DataFetchingException(NO_PROOF)).when(proof).require(any(), any(), any(), anyString());
    }

    private String errorOfEnroll(Boolean force, String currentCode, String currentPassword) {
        try {
            mutation.enroll(force, currentCode, currentPassword, environment);
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
        fail("the enrolment started");
        return null;
    }

    @Test
    public void aSignedInUserWithoutAFactorCannotStartWithoutTheProof() {
        theProofIsRefused();

        assertEquals(NO_PROOF, errorOfEnroll(null, null, null));

        verify(proof).require(same(user), eq(null), same(rateLimiter), eq(PREFIX));
        verify(totpService, never()).generateSecret();
    }

    @Test
    public void tooManyWrongPasswordsAreReported() {
        doThrow(new DataFetchingException(PREFIX + "locked_out")).when(proof).require(any(), any(), any(), anyString());

        assertEquals(PREFIX + "locked_out", errorOfEnroll(null, null, TYPED));

        verify(auditLog).reportRefusedCheck(USER, request);
    }

    @Test
    public void aMissingPasswordIsNotReported() {
        theProofIsRefused();

        errorOfEnroll(null, null, null);

        verify(auditLog, never()).reportRefusedCheck(any(), any());
    }

    @Test
    public void theProofLetsASignedInUserStart() {
        TotpEnrollResult result = mutation.enroll(null, null, TYPED, environment);

        assertEquals(SECRET, result.getSecret());
        verify(proof).require(same(user), eq(TYPED), same(rateLimiter), eq(PREFIX));
    }

    @Test
    public void anEnrolmentInTheMiddleOfALoginAsksForNoSecondProof() {
        // The user gave the password a moment ago: the guard of the login flow covers this path.
        auth.when(MfaGraphqlAuth::currentNonGuestUser).thenReturn(null);
        when(mfaService.getMfaSession(request)).thenReturn(new MfaSession(new MfaSessionContext(
                USER, Locale.ENGLISH, "siteA", false, Collections.singletonList("totp"))));

        try (MockedStatic<MfaPreAuthGuard> guard = mockStatic(MfaPreAuthGuard.class)) {
            guard.when(() -> MfaPreAuthGuard.requireEnrollmentSubject(any(), anyString(), anyString(), any(),
                    any(), any())).thenReturn(USER);

            TotpEnrollResult result = mutation.enroll(null, null, null, environment);

            assertEquals(SECRET, result.getSecret());
        }
        verifyNoInteractions(proof);
    }

    @Test
    public void rootWhoReplacesAFactorWithoutItsCodeGivesTheProof() {
        // Root may replace a factor without its code, for a lost authenticator. Root gives the
        // current password for that.
        when(settings.isEnrolled()).thenReturn(true);
        when(user.isRoot()).thenReturn(true);
        theProofIsRefused();

        assertEquals(NO_PROOF, errorOfEnroll(true, null, null));

        verify(totpService, never()).generateSecret();
    }

    @Test
    public void rootWhoReplacesAFactorWithTheProofStarts() {
        when(settings.isEnrolled()).thenReturn(true);
        when(user.isRoot()).thenReturn(true);

        mutation.enroll(true, null, TYPED, environment);

        verify(proof).require(same(user), eq(TYPED), same(rateLimiter), eq(PREFIX));
        verify(totpService).generateSecret();
    }

    @Test
    public void aUserWhoReplacesAFactorWithItsCodeGivesNoPassword() throws Exception {
        // A code of the factor that is replaced is the proof of identity of this operation.
        when(settings.isEnrolled()).thenReturn(true);
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq("123456"), anyLong(), anyInt()))
                .thenReturn(Optional.of(1L));

        mutation.enroll(true, "123456", null, environment);

        verifyNoInteractions(proof);
        verify(totpService).generateSecret();
    }

    @Test
    public void aUserWhoReplacesAFactorWithoutItsCodeIsRefusedWhateverThePassword() {
        when(settings.isEnrolled()).thenReturn(true);

        assertEquals("factor.totp.force_not_allowed", errorOfEnroll(true, null, TYPED));

        verifyNoInteractions(proof);
    }
}

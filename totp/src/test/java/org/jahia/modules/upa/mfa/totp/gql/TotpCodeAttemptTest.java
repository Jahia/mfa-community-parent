package org.jahia.modules.upa.mfa.totp.gql;

import graphql.schema.DataFetchingEnvironment;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.modules.graphql.provider.dxm.util.ContextUtil;
import org.jahia.modules.upa.mfa.MfaService;
import org.jahia.modules.upa.mfa.extensions.BackupCodes;
import org.jahia.modules.upa.mfa.extensions.MfaEnrollmentProof;
import org.jahia.modules.upa.mfa.extensions.MfaGraphqlAuth;
import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.jahia.modules.upa.mfa.totp.TotpAuditLog;
import org.jahia.modules.upa.mfa.totp.TotpEnrollmentState;
import org.jahia.modules.upa.mfa.totp.TotpManagementRateLimiter;
import org.jahia.modules.upa.mfa.totp.TotpService;
import org.jahia.modules.upa.mfa.totp.TotpUserStore;
import org.jahia.services.usermanager.JahiaUser;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.util.Collections;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Each TOTP code that a management mutation reads is counted once, before it is read: a wrong code
 * stays counted, a request that compares no code counts nothing or gives its attempt back, a right
 * code whose result cannot be saved gives its attempt back, and a request whose attempt is refused
 * reads no code.
 */
public class TotpCodeAttemptTest {

    private static final String USER = "alice";
    private static final String CODE = "123456";
    private static final MfaManagementRateLimiterBase.Attempt ADMITTED = MfaManagementRateLimiterBase.Attempt.admitted(42L);

    private TotpUserStore userStore;
    private TotpAuditLog auditLog;
    private HttpServletRequest request;
    private TotpUserStore.TotpUserSettings settings;
    private TotpManagementRateLimiter rateLimiter;
    private TotpService totpService;
    private TotpFactorMutation mutation;
    private JahiaUser user;
    private HttpSession httpSession;
    private DataFetchingEnvironment environment;
    private MockedStatic<MfaGraphqlAuth> auth;
    private MockedStatic<ContextUtil> context;

    @Before
    public void setUp() throws Exception {
        userStore = mock(TotpUserStore.class);
        settings = mock(TotpUserStore.TotpUserSettings.class);
        when(settings.isEnrolled()).thenReturn(true);
        when(userStore.load(USER)).thenReturn(settings);
        when(userStore.verifyAndConsumeTotp(eq(USER), any(), anyString(), anyLong(), anyInt()))
                .thenReturn(Optional.empty());
        rateLimiter = mock(TotpManagementRateLimiter.class);
        when(rateLimiter.admitAttempt(USER)).thenReturn(ADMITTED);
        totpService = mock(TotpService.class);
        BackupCodes backupCodes = mock(BackupCodes.class);
        when(backupCodes.generate()).thenReturn(Collections.singletonList("plain"));
        when(backupCodes.hash(anyString())).thenReturn("hashed");

        mutation = new TotpFactorMutation();
        mutation.setUserStore(userStore);
        mutation.setRateLimiter(rateLimiter);
        mutation.setTotpService(totpService);
        mutation.setMfaService(mock(MfaService.class));
        auditLog = mock(TotpAuditLog.class);
        mutation.setAuditLog(auditLog);
        mutation.setBackupCodes(backupCodes);
        mutation.setEnrollmentProof(mock(MfaEnrollmentProof.class));

        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        environment = mock(DataFetchingEnvironment.class);
        request = mock(HttpServletRequest.class);
        httpSession = mock(HttpSession.class);
        when(request.getSession(false)).thenReturn(httpSession);
        when(request.getSession(true)).thenReturn(httpSession);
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
    public void aWrongCodeStaysCountedOnce() {
        assertEquals("factor.totp.invalid_code", errorOfDisable());

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void readsNoCodeWhileTheUserIsLockedOut() throws Exception {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.LOCKED_OUT));

        assertEquals("factor.totp.locked_out", errorOfDisable());
        verify(auditLog).reportRefusedCheck(USER, request);

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }

    @Test
    public void readsNoCodeWhenTheAttemptCannotBeCounted() throws Exception {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.UNAVAILABLE));

        assertEquals("factor.totp.internal_error", errorOfDisable());

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }

    @Test
    public void givesTheAttemptBackForAUserWithoutAFactor() {
        when(settings.isEnrolled()).thenReturn(false);

        assertEquals("factor.totp.not_enrolled", errorOfDisable());

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
    }

    @Test
    public void givesTheAttemptBackWhenTheFactorCannotBeRead() throws Exception {
        when(userStore.load(USER)).thenThrow(new RepositoryException("repository down"));

        assertEquals("factor.totp.internal_error", errorOfDisable());

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
    }

    @Test
    public void readsNoCodeForAUserTheLimiterDoesNotFind() throws Exception {
        when(rateLimiter.admitAttempt(USER)).thenReturn(
                MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.UNKNOWN_USER));

        assertEquals("factor.totp.internal_error", errorOfDisable());

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }

    @Test
    public void givesTheAttemptBackWhenTheUseOfARightCodeCannotBeSaved() throws Exception {
        when(userStore.verifyAndConsumeTotp(eq(USER), any(), anyString(), anyLong(), anyInt()))
                .thenThrow(new RepositoryException("repository down"));

        assertEquals("factor.totp.internal_error", errorOfDisable());

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
    }

    @Test
    public void disableGivesTheAttemptBackWhenTheFactorCannotBeRemoved() throws Exception {
        aRightCode();
        doThrow(new RepositoryException("repository down")).when(userStore).disable(USER);

        assertEquals("factor.totp.internal_error", errorOfDisable());

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void regenerateBackupCodesGivesTheAttemptBackWhenTheCodesCannotBeSaved() throws Exception {
        aRightCode();
        doThrow(new RepositoryException("repository down")).when(userStore).replaceBackupCodes(eq(USER), any());

        try {
            mutation.regenerateBackupCodes(CODE, environment);
            fail("the backup codes were replaced");
        } catch (DataFetchingException e) {
            assertEquals("factor.totp.internal_error", e.getMessage());
        }

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void confirmEnrollReadsNoCodeWhileTheUserIsLockedOut() {
        aPendingEnrollment(false);
        when(rateLimiter.admitAttempt(USER)).thenReturn(
                MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.LOCKED_OUT));

        assertEquals("factor.totp.locked_out", errorOfConfirmEnroll());

        verify(totpService, never()).verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt());
    }

    @Test
    public void confirmEnrollCountsNothingWithoutAPendingEnrollment() {
        assertEquals("factor.totp.invalid_code", errorOfConfirmEnroll());

        verify(rateLimiter, never()).admitAttempt(anyString());
    }

    @Test
    public void confirmEnrollCountsNothingForAnExpiredEnrollment() {
        aPendingEnrollment(true);

        assertEquals("factor.totp.invalid_code", errorOfConfirmEnroll());

        verify(rateLimiter, never()).admitAttempt(anyString());
        verify(totpService, never()).verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt());
    }

    @Test
    public void confirmEnrollCountsAWrongCodeOnce() {
        aPendingEnrollment(false);
        when(totpService.verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt())).thenReturn(Optional.empty());

        assertEquals("factor.totp.invalid_code", errorOfConfirmEnroll());

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
    }

    @Test
    public void confirmEnrollGivesTheAttemptBackWhenARightCodeCannotBeSaved() throws Exception {
        aPendingEnrollment(false);
        when(totpService.verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt())).thenReturn(Optional.of(7L));
        doThrow(new RepositoryException("repository down")).when(userStore)
                .saveEnrollment(eq(USER), any(), any(), anyLong());

        assertEquals("factor.totp.internal_error", errorOfConfirmEnroll());

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void forcedReEnrollmentCountsAWrongCurrentCodeOnce() {
        when(settings.isEnrolled()).thenReturn(true);

        try {
            mutation.enroll(true, CODE, null, environment);
            fail("the enrollment started");
        } catch (DataFetchingException e) {
            assertEquals("factor.totp.invalid_code", e.getMessage());
        }

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void forcedReEnrollmentWithARightCurrentCodeClearsTheWindow() throws Exception {
        when(settings.isEnrolled()).thenReturn(true);
        aRightCode();

        assertNotNull(mutation.enroll(true, CODE, null, environment));

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter).recordSuccess(USER);
    }

    @Test
    public void forcedReEnrollmentGivesTheAttemptBackWhenTheUseOfTheCodeCannotBeSaved() throws Exception {
        when(settings.isEnrolled()).thenReturn(true);
        when(userStore.verifyAndConsumeTotp(eq(USER), any(), anyString(), anyLong(), anyInt()))
                .thenThrow(new RepositoryException("repository down"));

        try {
            mutation.enroll(true, CODE, null, environment);
            fail("the enrollment started");
        } catch (DataFetchingException e) {
            assertEquals("factor.totp.internal_error", e.getMessage());
        }

        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
    }

    private void aRightCode() throws RepositoryException {
        when(userStore.verifyAndConsumeTotp(eq(USER), any(), anyString(), anyLong(), anyInt()))
                .thenReturn(Optional.of(7L));
    }

    private void aPendingEnrollment(boolean expired) {
        TotpEnrollmentState state = mock(TotpEnrollmentState.class);
        when(state.isExpired()).thenReturn(expired);
        when(state.getSecretBase32()).thenReturn("ABCDEFGH");
        when(httpSession.getAttribute(anyString())).thenReturn(state);
    }

    private String errorOfConfirmEnroll() {
        try {
            mutation.confirmEnroll(CODE, environment);
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
        fail("the enrollment was confirmed");
        return null;
    }

    private String errorOfDisable() {
        try {
            mutation.disable(CODE, environment);
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
        fail("the factor was disabled");
        return null;
    }

    @Test
    public void aChangeOfTheFactorIsReportedWithTheRequest() throws Exception {
        aRightCode();
        mutation.regenerateBackupCodes(CODE, environment);
        verify(auditLog).reportEvent("regenerateBackupCodes", "success", USER, "", null, request);

        mutation.disable(CODE, environment);
        verify(auditLog).reportEvent("disable", "success", USER, "", null, request);
    }

    @Test
    public void anEnrollmentIsReportedEvenWhenTheGracePeriodCannotBeCleared() throws Exception {
        aPendingEnrollment(false);
        when(totpService.verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt())).thenReturn(Optional.of(7L));
        doThrow(new RepositoryException("repository down")).when(userStore).clearGrace(USER);

        assertEquals("factor.totp.internal_error", errorOfConfirmEnroll());

        verify(auditLog).reportEvent("confirmEnroll", "success", USER, "", null, request);
    }
}

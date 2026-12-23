package org.jahia.modules.upa.mfa.totp;

import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.junit.Before;
import org.junit.Test;

import javax.jcr.RepositoryException;
import java.util.Optional;
import java.util.OptionalLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.longThat;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The step-up verifier lets another module ask "does this code prove that the signed-in user holds
 * their TOTP device?" outside the login flow. It is a new way to reach the code check, so these
 * tests pin what makes that safe: it goes through the replay chokepoint and nothing else, it shares
 * the brute-force throttle of the management mutations, a backup code is not a step-up proof, and a
 * factor that is younger than the caller accepts is refused.
 */
public class TotpStepUpVerifierTest {

    private static final String USER = "alice";
    private static final String CODE = "123456";
    /** The factor of the user was enrolled at this instant. */
    private static final long ENROLLED_AT = 1_000L;
    /** The caller only trusts a factor that was enrolled before this instant. */
    private static final long ENROLLED_BEFORE = 2_000L;

    private TotpStepUpVerifier verifier;
    private TotpUserStore userStore;
    private TotpService totpService;
    private TotpManagementRateLimiter rateLimiter;

    @Before
    public void setUp() throws Exception {
        userStore = mock(TotpUserStore.class);
        totpService = mock(TotpService.class);
        rateLimiter = mock(TotpManagementRateLimiter.class);
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.admitted(42L));
        when(userStore.getEnrolledAt(USER)).thenReturn(OptionalLong.of(ENROLLED_AT));
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS), eq(ENROLLED_BEFORE))).thenReturn(Optional.of(42L));

        verifier = new TotpStepUpVerifier();
        verifier.setUserStore(userStore);
        verifier.setTotpService(totpService);
        verifier.setRateLimiter(rateLimiter);
    }

    @Test
    public void itsFactorTypeIsTheOneOfTheTotpFactor() {
        assertEquals(TotpFactorProvider.FACTOR_TYPE, verifier.getFactorType());
    }

    @Test
    public void acceptsACodeThatTheChokepointConsumes() throws Exception {
        assertTrue(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verify(userStore).verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS), eq(ENROLLED_BEFORE));
    }

    @Test
    public void neverChecksACodeWithoutConsumingIt() throws Exception {
        verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE);

        // TotpService.verifyCode alone would accept the same code twice.
        verify(totpService, never()).verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt());
    }

    @Test
    public void givesTheCurrentTimeInSecondsToTheChokepoint() throws Exception {
        long before = System.currentTimeMillis() / 1000L;

        verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE);

        long after = System.currentTimeMillis() / 1000L;
        verify(userStore).verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE),
                longThat(now -> now >= before && now <= after), eq(TotpService.DRIFT_WINDOWS), eq(ENROLLED_BEFORE));
    }

    @Test
    public void clearsTheFailuresOfTheUserAfterAValidCode() {
        verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE);

        verify(rateLimiter).recordSuccess(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
    }

    @Test
    public void trimsTheCode() {
        assertTrue(verifier.verifyAndConsume(USER, "  " + CODE + " ", ENROLLED_BEFORE));
    }

    @Test
    public void refusesAWrongCodeAndCountsTheFailure() throws Exception {
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq("654321"), anyLong(), anyInt(),
                anyLong())).thenReturn(Optional.empty());

        assertFalse(verifier.verifyAndConsume(USER, "654321", ENROLLED_BEFORE));

        // Counted once, before the code was read, and not given back.
        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void refusesWithoutCheckingTheCodeWhileTheUserIsLockedOut() throws Exception {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.LOCKED_OUT));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
    }

    @Test
    public void refusesWithoutCheckingTheCodeWhenTheAttemptCannotBeCounted() throws Exception {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.UNAVAILABLE));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
    }

    @Test
    public void refusesAUserThatIsNotEnrolledWithoutCountingAFailure() throws Exception {
        // Counting would write lockout properties on the node of a user that has no TOTP at all.
        when(userStore.getEnrolledAt(USER)).thenReturn(OptionalLong.empty());

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
        verify(rateLimiter, never()).admitAttempt(anyString());
    }

    @Test
    public void refusesAFactorEnrolledAfterTheInstantOfTheCallerWithoutCheckingTheCode() throws Exception {
        // The factor is younger than the caller accepts. Its code is not checked, so the refusal
        // is not a wrong guess either.
        when(userStore.getEnrolledAt(USER)).thenReturn(OptionalLong.of(ENROLLED_BEFORE + 1));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
        verify(rateLimiter, never()).admitAttempt(anyString());
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void refusesAFactorEnrolledExactlyAtTheInstantOfTheCaller() throws Exception {
        when(userStore.getEnrolledAt(USER)).thenReturn(OptionalLong.of(ENROLLED_BEFORE));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
    }

    @Test
    public void acceptsAFactorThatHasNoEnrollmentDate() throws Exception {
        // Enrolled with a version that did not record the date: the store reports 0, the oldest.
        when(userStore.getEnrolledAt(USER)).thenReturn(OptionalLong.of(0L));

        assertTrue(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));
    }

    @Test
    public void theChokepointDecidesWhenTheFactorChangesAfterTheFirstRead() throws Exception {
        // The first read saw an old factor; the chokepoint reads the date again with the secret
        // and refuses. The chokepoint does not say why it refuses, so this refusal is counted
        // like a wrong code: a factor that changes in the middle of a check deserves no better.
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS), eq(ENROLLED_BEFORE))).thenReturn(Optional.empty());

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void aBackupCodeIsNotAStepUpProof() throws Exception {
        // A backup code is a single-use recovery credential for sign-in. Spending one here would
        // also let a caller probe them outside the login flow.
        assertFalse(verifier.verifyAndConsume(USER, "abcd-efgh-ijkl", ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(USER, "12345", ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(USER, "1234567", ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(USER, "12345a", ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
        verify(userStore, never()).getEnrolledAt(anyString());
        verify(rateLimiter, never()).admitAttempt(anyString());
    }

    @Test
    public void refusesMissingInput() throws Exception {
        assertFalse(verifier.verifyAndConsume(null, CODE, ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(" ", CODE, ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(USER, null, ENROLLED_BEFORE));
        assertFalse(verifier.verifyAndConsume(USER, "", ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
    }

    @Test
    public void refusesWhenTheConsumptionCannotBeRecorded() throws Exception {
        // Without the recorded counter the same code could be used again: refuse, and do not
        // count a failure that the user did not cause.
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(), anyInt(), anyLong()))
                .thenThrow(new RepositoryException("repository down"));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verify(rateLimiter, never()).recordSuccess(anyString());
        verify(rateLimiter).withdrawAttempt(eq(USER), any());
    }

    @Test
    public void refusesWhenTheEnrollmentCannotBeRead() throws Exception {
        when(userStore.getEnrolledAt(USER)).thenThrow(new RepositoryException("repository down"));

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        verifyTheCodeWasNeverChecked();
    }

    @Test
    public void anyFailureOfAStoreOrOfTheLimiterIsARefusalAndNeverAnException() throws Exception {
        // The contract of the interface: a caller gets false, it never has to catch.
        when(rateLimiter.admitAttempt(USER)).thenThrow(new IllegalStateException("limiter down"));
        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));

        reset(rateLimiter);
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.admitted(42L));
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS), anyLong())).thenThrow(new IllegalStateException("store down"));
        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));
        verify(rateLimiter, never()).recordSuccess(USER);
    }

    @Test
    public void aCodeThatWasConsumedIsNotAcceptedWhenItsSuccessCannotBeRecorded() {
        // Refusing here is the safe side: the code is spent, the user asks for the next one.
        doThrow(new IllegalStateException("limiter down")).when(rateLimiter).recordSuccess(USER);

        assertFalse(verifier.verifyAndConsume(USER, CODE, ENROLLED_BEFORE));
    }

    private void verifyTheCodeWasNeverChecked() throws RepositoryException {
        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt(),
                anyLong());
        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }
}

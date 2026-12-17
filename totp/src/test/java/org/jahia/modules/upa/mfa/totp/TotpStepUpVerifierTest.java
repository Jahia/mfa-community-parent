package org.jahia.modules.upa.mfa.totp;

import org.junit.Before;
import org.junit.Test;

import javax.jcr.RepositoryException;
import java.util.Optional;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The step-up verifier lets another module ask "does this code prove that the signed-in user holds
 * their TOTP device?" outside the login flow. It is a new way to reach the code check, so these
 * tests pin what makes that safe: it goes through the replay chokepoint and nothing else, it shares
 * the brute-force throttle of the management mutations, and a backup code is not a step-up proof.
 */
public class TotpStepUpVerifierTest {

    private static final String USER = "alice";
    private static final String CODE = "123456";

    private TotpStepUpVerifier verifier;
    private TotpUserStore userStore;
    private TotpService totpService;
    private TotpManagementRateLimiter rateLimiter;

    @Before
    public void setUp() throws Exception {
        userStore = mock(TotpUserStore.class);
        totpService = mock(TotpService.class);
        rateLimiter = mock(TotpManagementRateLimiter.class);
        when(userStore.isEnrolled(USER)).thenReturn(true);
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS))).thenReturn(Optional.of(42L));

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
        assertTrue(verifier.verifyAndConsume(USER, CODE));

        verify(userStore).verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS));
    }

    @Test
    public void neverChecksACodeWithoutConsumingIt() throws Exception {
        verifier.verifyAndConsume(USER, CODE);

        // TotpService.verifyCode alone would accept the same code twice.
        verify(totpService, never()).verifyCode(any(), anyString(), anyLong(), anyLong(), anyInt());
    }

    @Test
    public void givesTheCurrentTimeInSecondsToTheChokepoint() throws Exception {
        long before = System.currentTimeMillis() / 1000L;

        verifier.verifyAndConsume(USER, CODE);

        long after = System.currentTimeMillis() / 1000L;
        verify(userStore).verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE),
                org.mockito.ArgumentMatchers.longThat(now -> now >= before && now <= after),
                eq(TotpService.DRIFT_WINDOWS));
    }

    @Test
    public void clearsTheFailuresOfTheUserAfterAValidCode() {
        verifier.verifyAndConsume(USER, CODE);

        verify(rateLimiter).recordSuccess(USER);
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void trimsTheCode() {
        assertTrue(verifier.verifyAndConsume(USER, "  " + CODE + " "));
    }

    @Test
    public void refusesAWrongCodeAndCountsTheFailure() throws Exception {
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq("654321"), anyLong(), anyInt()))
                .thenReturn(Optional.empty());

        assertFalse(verifier.verifyAndConsume(USER, "654321"));

        verify(rateLimiter).recordFailure(USER);
        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void refusesWithoutCheckingTheCodeWhileTheUserIsLockedOut() throws Exception {
        when(rateLimiter.isLockedOut(USER)).thenReturn(true);

        assertFalse(verifier.verifyAndConsume(USER, CODE));

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void refusesAUserThatIsNotEnrolledWithoutCountingAFailure() throws Exception {
        // Counting would write lockout properties on the node of a user that has no TOTP at all.
        when(userStore.isEnrolled(USER)).thenReturn(false);

        assertFalse(verifier.verifyAndConsume(USER, CODE));

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void aBackupCodeIsNotAStepUpProof() throws Exception {
        // A backup code is a single-use recovery credential for sign-in. Spending one here would
        // also let a caller probe them outside the login flow.
        assertFalse(verifier.verifyAndConsume(USER, "abcd-efgh-ijkl"));
        assertFalse(verifier.verifyAndConsume(USER, "12345"));
        assertFalse(verifier.verifyAndConsume(USER, "1234567"));
        assertFalse(verifier.verifyAndConsume(USER, "12345a"));

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
        verify(userStore, never()).isEnrolled(anyString());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void refusesMissingInput() throws Exception {
        assertFalse(verifier.verifyAndConsume(null, CODE));
        assertFalse(verifier.verifyAndConsume(" ", CODE));
        assertFalse(verifier.verifyAndConsume(USER, null));
        assertFalse(verifier.verifyAndConsume(USER, ""));

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }

    @Test
    public void refusesWhenTheConsumptionCannotBeRecorded() throws Exception {
        // Without the recorded counter the same code could be used again: refuse, and do not
        // count a failure that the user did not cause.
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(), anyInt()))
                .thenThrow(new RepositoryException("repository down"));

        assertFalse(verifier.verifyAndConsume(USER, CODE));

        verify(rateLimiter, never()).recordSuccess(anyString());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void refusesWhenTheEnrollmentCannotBeRead() throws Exception {
        when(userStore.isEnrolled(USER)).thenThrow(new RepositoryException("repository down"));

        assertFalse(verifier.verifyAndConsume(USER, CODE));

        verify(userStore, never()).verifyAndConsumeTotp(anyString(), any(), anyString(), anyLong(), anyInt());
    }

    @Test
    public void anyFailureOfAStoreOrOfTheLimiterIsARefusalAndNeverAnException() throws Exception {
        // The contract of the interface: a caller gets false, it never has to catch.
        when(rateLimiter.isLockedOut(USER)).thenThrow(new IllegalStateException("limiter down"));
        assertFalse(verifier.verifyAndConsume(USER, CODE));

        org.mockito.Mockito.reset(rateLimiter);
        when(userStore.verifyAndConsumeTotp(eq(USER), same(totpService), eq(CODE), anyLong(),
                eq(TotpService.DRIFT_WINDOWS))).thenThrow(new IllegalStateException("store down"));
        assertFalse(verifier.verifyAndConsume(USER, CODE));
        verify(rateLimiter, never()).recordSuccess(USER);
    }

    @Test
    public void aCodeThatWasConsumedIsNotAcceptedWhenItsSuccessCannotBeRecorded() {
        // Refusing here is the safe side: the code is spent, the user asks for the next one.
        org.mockito.Mockito.doThrow(new IllegalStateException("limiter down")).when(rateLimiter).recordSuccess(USER);

        assertFalse(verifier.verifyAndConsume(USER, CODE));
    }
}

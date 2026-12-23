package org.jahia.modules.upa.mfa.extensions;

import org.jahia.services.content.JCRTemplate;
import org.junit.Test;
import org.mockito.MockedStatic;

import javax.jcr.RepositoryException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

/**
 * {@link MfaManagementRateLimiterBase} keeps its count in JCR. When the repository does not answer,
 * the request that needs the count is refused, and nothing is stored: the next request after the
 * repository recovers is judged on the stored count alone. This covers the plumbing shared by the
 * {@code upaTotp:} and {@code upaWebauthn:} namespaces.
 * <p>
 * The static {@code JCRTemplate.getInstance()} is mocked (mockito-inline) so the system session
 * execution throws.
 */
public class MfaManagementRateLimiterRepositoryErrorTest {

    /** A concrete limiter over a test namespace — the base holds the shared JCR plumbing. */
    private static final class TestRateLimiter extends MfaManagementRateLimiterBase {
        @Override protected MfaRecordTree.Spec recordSpec() {
            return new MfaRecordTree.Spec("mfaTestUsers", "upaTest:recordFolder", "upaTest:recordFolder",
                    "upaTest:userRecord", "upaTest:userName", "upaTest:userProvider");
        }
        @Override protected String propFailedAttempts() { return "upaTest:failedAttempts"; }
        @Override protected String propWindowStart() { return "upaTest:windowStart"; }
        @Override protected String propAttemptToken() { return "upaTest:attemptToken"; }
        @Override protected String factorLabel() { return "TEST"; }
    }

    @Test
    public void admitAttempt_refusesTheAttemptWhenTheCountCannotBeSaved() throws Exception {
        TestRateLimiter limiter = new TestRateLimiter();
        try (MockedStatic<JCRTemplate> statics = throwingTemplate()) {
            assertEquals(MfaManagementRateLimiterBase.Admission.UNAVAILABLE, limiter.admitAttempt("alice").getAdmission());
        }
    }

    @Test
    public void isLockedOut_refusesTheRequestWhenTheCountCannotBeRead() throws Exception {
        TestRateLimiter limiter = new TestRateLimiter();
        try (MockedStatic<JCRTemplate> statics = throwingTemplate()) {
            assertTrue(limiter.isLockedOut("alice"));
        }
    }

    @Test
    public void recordFailure_reportsALockoutWhenTheFailureCannotBeSaved() throws Exception {
        TestRateLimiter limiter = new TestRateLimiter();
        try (MockedStatic<JCRTemplate> statics = throwingTemplate()) {
            assertTrue(limiter.recordFailure("alice"));
        }
    }

    @Test
    public void withdrawAndSuccess_doNotThrowWhenTheCountCannotBeSaved() throws Exception {
        TestRateLimiter limiter = new TestRateLimiter();
        try (MockedStatic<JCRTemplate> statics = throwingTemplate()) {
            limiter.withdrawAttempt("alice", MfaManagementRateLimiterBase.Attempt.admitted(1L));
            limiter.recordSuccess("alice");
        }
    }

    @Test
    public void nullUser_isNeverAdmittedAndNeverTouchesJcr() {
        // The null-user short-circuit must not even reach JCR (no static stubbing needed).
        TestRateLimiter limiter = new TestRateLimiter();
        assertEquals(MfaManagementRateLimiterBase.Admission.UNAVAILABLE, limiter.admitAttempt(null).getAdmission());
        assertFalse(limiter.isLockedOut(null));
        assertFalse(limiter.recordFailure(null));
        limiter.withdrawAttempt(null, MfaManagementRateLimiterBase.Attempt.admitted(1L));
        limiter.recordSuccess(null);
    }

    @Test
    public void afterWithdrawal_givesBackOneFailureOfTheWindowThatCountedIt() {
        long now = 1_000_000L;
        long window = now - 1_000L;
        long[] next = MfaManagementRateLimiterBase.afterWithdrawal(3, window, window, now);
        assertEquals(2L, next[0]);
        assertEquals(window, next[1]);
        assertEquals(null, MfaManagementRateLimiterBase.afterWithdrawal(0, now, now, now));
        assertEquals("a window that ended", null, MfaManagementRateLimiterBase.afterWithdrawal(3,
                now - MfaManagementRateLimiterBase.WINDOW_MILLIS - 1, now - MfaManagementRateLimiterBase.WINDOW_MILLIS - 1, now));
        assertEquals("another window", null, MfaManagementRateLimiterBase.afterWithdrawal(3, window, window - 1L, now));
    }

    private static MockedStatic<JCRTemplate> throwingTemplate() throws Exception {
        JCRTemplate template = mock(JCRTemplate.class);
        when(template.doExecuteWithSystemSession(any()))
                .thenThrow(new RepositoryException("simulated JCR outage"));
        MockedStatic<JCRTemplate> statics = mockStatic(JCRTemplate.class);
        statics.when(JCRTemplate::getInstance).thenReturn(template);
        return statics;
    }
}

package org.jahia.modules.upa.mfa.extensions;

import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.content.interceptor.UserPasswordUpdateInterceptor;
import org.jahia.services.usermanager.JahiaUser;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;

import static org.junit.Assert.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * A signed-in user who starts the enrolment of a factor gives their current password: the proof
 * of identity of this operation.
 */
public class MfaEnrollmentProofTest {

    private static final MfaManagementRateLimiterBase.Attempt ADMITTED = MfaManagementRateLimiterBase.Attempt.admitted(42L);
    private static final String USER = "alice";
    private static final String PASSWORD = "the-current-password";

    private MfaGlobalPolicy policy;
    private JahiaUserManagerService userManager;
    private MfaManagementRateLimiterBase rateLimiter;
    private JahiaUser user;
    private JCRUserNode userNode;
    private MfaEnrollmentProof proof;

    @Before
    public void setUp() {
        policy = mock(MfaGlobalPolicy.class);
        when(policy.isEnrollmentPasswordRequired()).thenReturn(true);
        userManager = mock(JahiaUserManagerService.class);
        rateLimiter = mock(MfaManagementRateLimiterBase.class);
        when(rateLimiter.admitAttempt(USER)).thenReturn(ADMITTED);
        user = mock(JahiaUser.class);
        when(user.getName()).thenReturn(USER);
        userNode = mock(JCRUserNode.class);
        when(userManager.lookupUser(USER)).thenReturn(userNode);
        when(userNode.verifyPassword(PASSWORD)).thenReturn(true);

        proof = new MfaEnrollmentProof();
        proof.setGlobalPolicy(policy);
        proof.setUserManagerService(userManager);
    }

    @Test
    public void acceptsTheCurrentPassword() {
        assertEquals(MfaEnrollmentProof.Result.ACCEPTED, proof.check(user, PASSWORD, rateLimiter));

        // The attempt was counted before the check, and a right password gives it back.
        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter).withdrawAttempt(USER, ADMITTED);
    }

    @Test
    public void aRightPasswordDoesNotClearTheFailuresOfTheFactor() {
        // The failures of the factor count wrong codes too. A password must not reset them.
        proof.check(user, PASSWORD, rateLimiter);

        verify(rateLimiter, never()).recordSuccess(anyString());
    }

    @Test
    public void refusesAValueThatIsTooLongToBeAPasswordAndChecksNothing() {
        // Such a value would otherwise go as it is to the hash of Jahia or to an LDAP server.
        String tooLong = "a".repeat(MfaEnrollmentProof.MAX_PASSWORD_LENGTH + 1);

        assertEquals(MfaEnrollmentProof.Result.WRONG, proof.check(user, tooLong, rateLimiter));

        verifyNoInteractions(userManager);
        verify(rateLimiter, never()).admitAttempt(anyString());
    }

    @Test
    public void checksAPasswordOfTheLongestLengthThatItAccepts() {
        String longest = "a".repeat(MfaEnrollmentProof.MAX_PASSWORD_LENGTH);
        when(userNode.verifyPassword(longest)).thenReturn(true);

        assertEquals(MfaEnrollmentProof.Result.ACCEPTED, proof.check(user, longest, rateLimiter));
    }

    @Test
    public void refusesAWrongPasswordAndCountsIt() {
        assertEquals(MfaEnrollmentProof.Result.WRONG, proof.check(user, "a-guess", rateLimiter));

        // Counted once, when it was admitted, and not given back.
        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
        verify(rateLimiter, never()).recordFailure(anyString());
    }

    @Test
    public void asksForThePasswordWhenNoneIsGivenAndCountsNothing() {
        assertEquals(MfaEnrollmentProof.Result.MISSING, proof.check(user, null, rateLimiter));
        assertEquals(MfaEnrollmentProof.Result.MISSING, proof.check(user, "", rateLimiter));

        verify(rateLimiter, never()).admitAttempt(anyString());
        verify(userNode, never()).verifyPassword(anyString());
    }

    @Test
    public void doesNotCheckAPasswordWhileTheUserIsLockedOut() {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.LOCKED_OUT));

        assertEquals(MfaEnrollmentProof.Result.LOCKED_OUT, proof.check(user, PASSWORD, rateLimiter));

        verify(userNode, never()).verifyPassword(anyString());
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
    }

    @Test
    public void doesNotCheckAPasswordWhoseAttemptCannotBeCounted() {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.UNAVAILABLE));

        assertEquals(MfaEnrollmentProof.Result.LOCKED_OUT, proof.check(user, PASSWORD, rateLimiter));

        verify(userNode, never()).verifyPassword(anyString());
    }

    @Test
    public void asksNothingWhenThePolicyRemovesThePassword() {
        when(policy.isEnrollmentPasswordRequired()).thenReturn(false);

        assertEquals(MfaEnrollmentProof.Result.ACCEPTED, proof.check(user, null, rateLimiter));

        verifyNoInteractions(rateLimiter, userManager);
    }

    @Test
    public void refusesWhenTheUserCannotBeFound() {
        when(userManager.lookupUser(USER)).thenReturn(null);

        assertEquals(MfaEnrollmentProof.Result.WRONG, proof.check(user, PASSWORD, rateLimiter));

        verify(rateLimiter).admitAttempt(USER);
        verify(rateLimiter, never()).withdrawAttempt(anyString(), any());
    }

    @Test
    public void refusesWhenThePasswordCannotBeChecked() {
        when(userNode.verifyPassword(PASSWORD)).thenThrow(new IllegalStateException("the provider is down"));

        assertEquals(MfaEnrollmentProof.Result.WRONG, proof.check(user, PASSWORD, rateLimiter));
    }

    @Test
    public void refusesWhenNoUserIsGiven() {
        assertEquals(MfaEnrollmentProof.Result.WRONG, proof.check(null, PASSWORD, rateLimiter));
    }

    @Test
    public void checksThePasswordOfTheAccountThatGetsTheFactor() {
        // The stores of the factors find a user by name among the global users. A user of a site
        // with the same name as a global user must not enrol a factor for the global user.
        proof.check(user, PASSWORD, rateLimiter);

        verify(userManager).lookupUser(USER);
        verify(user, never()).getLocalPath();
    }

    // --- the same check for a GraphQL mutation ----------------------------------------------

    @Test
    public void aMutationGoesOnWhenTheProofIsAccepted() {
        proof.require(user, PASSWORD, rateLimiter, "factor.totp.");
    }

    @Test
    public void aMutationTellsTheClientToAskForThePassword() {
        assertEquals("factor.totp.password_required", errorOf(null));
    }

    @Test
    public void aMutationReportsAWrongPassword() {
        assertEquals("factor.totp.invalid_password", errorOf("a-guess"));
    }

    @Test
    public void aMutationReportsTheLockout() {
        when(rateLimiter.admitAttempt(USER)).thenReturn(MfaManagementRateLimiterBase.Attempt.of(MfaManagementRateLimiterBase.Admission.LOCKED_OUT));

        assertEquals("factor.totp.locked_out", errorOf(PASSWORD));
    }

    private String errorOf(String candidate) {
        try {
            proof.require(user, candidate, rateLimiter, "factor.totp.");
        } catch (DataFetchingException e) {
            return e.getMessage();
        }
        throw new AssertionError("the mutation went on without a proof");
    }

    @Test
    public void doesNotLeaveAnAuthorizationToChangeThePassword() {
        // In Jahia, a password that was just checked authorizes a password change for the rest of
        // the thread. An enrolment is not a password change.
        try (MockedStatic<UserPasswordUpdateInterceptor> interceptor = mockStatic(UserPasswordUpdateInterceptor.class)) {
            proof.check(user, PASSWORD, rateLimiter);
            interceptor.verify(UserPasswordUpdateInterceptor::clearPasswordUpdateAuthorization);
        }
        try (MockedStatic<UserPasswordUpdateInterceptor> interceptor = mockStatic(UserPasswordUpdateInterceptor.class)) {
            proof.check(user, "a-guess", rateLimiter);
            interceptor.verify(UserPasswordUpdateInterceptor::clearPasswordUpdateAuthorization);
        }
    }
}

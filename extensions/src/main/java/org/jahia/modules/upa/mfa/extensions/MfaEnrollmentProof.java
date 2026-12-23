package org.jahia.modules.upa.mfa.extensions;

import org.apache.commons.lang3.StringUtils;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.services.content.decorator.JCRUserNode;
import org.jahia.services.content.interceptor.UserPasswordUpdateInterceptor;
import org.jahia.services.usermanager.JahiaUser;
import org.jahia.services.usermanager.JahiaUserManagerService;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The proof of identity that a signed-in user gives to start the enrolment of a factor: their
 * current password.
 * <p>
 * The password is the proof of identity of this operation. The enrolment in the middle of a
 * login needs no second proof: the user gave the password a moment ago, and
 * {@link MfaPreAuthGuard} covers that path.
 * <p>
 * Each factor module calls {@link #check} with its own rate limiter, so wrong passwords and wrong
 * codes of one factor share one lockout. A right password does not clear this lockout: only a
 * right code of the factor does.
 * <p>
 * The policy key {@code enrollment.requireCurrentPassword} turns the check off when it holds the
 * word {@code false}, for a platform whose users have no password that Jahia can check.
 */
@Component(service = MfaEnrollmentProof.class, immediate = true)
public class MfaEnrollmentProof {

    /** What the check found. */
    public enum Result {
        /** The password is the current one, or the policy asks for none. */
        ACCEPTED,
        /** No password was given: the client must ask the user for it. Nothing was counted. */
        MISSING,
        /** Too many wrong proofs, or the attempt could not be counted: the password was not checked. */
        LOCKED_OUT,
        /**
         * The password is not the current one, or it could not be checked: a failure was counted.
         * Or the value is too long to be a password: nothing was checked and nothing was counted.
         */
        WRONG
    }

    /** The client must ask the user for the current password, then call again. */
    public static final String ERROR_PASSWORD_REQUIRED = "password_required";
    public static final String ERROR_INVALID_PASSWORD = "invalid_password";
    public static final String ERROR_LOCKED_OUT = "locked_out";
    /**
     * A longer value is not a password. It is refused before anything reads it, so it reaches
     * neither the hash of Jahia nor the directory of an external user provider.
     */
    public static final int MAX_PASSWORD_LENGTH = 1024;

    private static final Logger logger = LoggerFactory.getLogger(MfaEnrollmentProof.class);

    private MfaGlobalPolicy globalPolicy;
    private JahiaUserManagerService userManagerService;

    @Reference
    public void setGlobalPolicy(MfaGlobalPolicy globalPolicy) {
        this.globalPolicy = globalPolicy;
    }

    @Reference
    public void setUserManagerService(JahiaUserManagerService userManagerService) {
        this.userManagerService = userManagerService;
    }

    /**
     * Checks the current password of a signed-in user who starts the enrolment of a factor.
     *
     * @param user            the signed-in user, never a guest
     * @param currentPassword what the user typed, or null
     * @param rateLimiter     the rate limiter of the factor that is enrolled
     * @return never null; only {@link Result#ACCEPTED} lets the enrolment start
     */
    public Result check(JahiaUser user, String currentPassword, MfaManagementRateLimiterBase rateLimiter) {
        if (!globalPolicy.isEnrollmentPasswordRequired()) {
            return Result.ACCEPTED;
        }
        if (user == null) {
            return Result.WRONG;
        }
        if (StringUtils.isEmpty(currentPassword)) {
            return Result.MISSING;
        }
        if (currentPassword.length() > MAX_PASSWORD_LENGTH) {
            // Nothing was checked, so nothing is counted: this refusal tells nothing about the password.
            return Result.WRONG;
        }
        String userId = user.getName();
        // The attempt is counted before the password is read, in one step with the lockout check,
        // so that concurrent requests cannot read more passwords than the window allows.
        MfaManagementRateLimiterBase.Attempt attempt = rateLimiter.admitAttempt(userId);
        if (!attempt.isAdmitted()) {
            return Result.LOCKED_OUT;
        }
        if (isCurrentPassword(user, currentPassword)) {
            rateLimiter.withdrawAttempt(userId, attempt);
            return Result.ACCEPTED;
        }
        logger.warn("Refused the enrolment of a factor for user {}: wrong current password", userId);
        return Result.WRONG;
    }

    /**
     * The same check for a GraphQL mutation: it returns only when the proof is accepted, and
     * otherwise throws the error of the factor.
     *
     * @param errorPrefix the prefix of the error codes of the factor, for example {@code factor.totp.}
     * @throws DataFetchingException {@code password_required} when no password was given,
     *                               {@code locked_out}, or {@code invalid_password}
     */
    public void require(JahiaUser user, String currentPassword, MfaManagementRateLimiterBase rateLimiter,
                        String errorPrefix) {
        switch (check(user, currentPassword, rateLimiter)) {
            case ACCEPTED:
                return;
            case MISSING:
                throw new DataFetchingException(errorPrefix + ERROR_PASSWORD_REQUIRED);
            case LOCKED_OUT:
                throw new DataFetchingException(errorPrefix + ERROR_LOCKED_OUT);
            default:
                throw new DataFetchingException(errorPrefix + ERROR_INVALID_PASSWORD);
        }
    }

    private boolean isCurrentPassword(JahiaUser user, String candidate) {
        try {
            // The same lookup as the stores of the factors, which find a user by name among the
            // global users. The password that counts is the one of the account that gets the factor.
            JCRUserNode node = userManagerService.lookupUser(user.getName());
            return node != null && node.verifyPassword(candidate);
        } catch (RuntimeException e) {
            logger.warn("The password of user {} could not be checked: treated as wrong", user.getName(), e);
            return false;
        } finally {
            // In Jahia, a password that was just checked authorizes a password change for the rest
            // of the thread. An enrolment is not a password change: withdraw the authorization.
            // This also withdraws an authorization that the thread held before the check. Jahia
            // 8.2.3.0 has no method to read it and put it back, and a withdrawal can only make a
            // later password change ask for the current password again.
            UserPasswordUpdateInterceptor.clearPasswordUpdateAuthorization();
        }
    }
}

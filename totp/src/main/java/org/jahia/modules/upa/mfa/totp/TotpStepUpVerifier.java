package org.jahia.modules.upa.mfa.totp;

import org.apache.commons.lang3.StringUtils;
import org.jahia.modules.upa.mfa.extensions.MfaManagementRateLimiterBase;
import org.jahia.modules.upa.mfa.extensions.MfaStepUpVerifier;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.RepositoryException;
import java.util.OptionalLong;

/**
 * Step-up verification with a TOTP code, for other modules (see {@link MfaStepUpVerifier}).
 * <p>
 * It is one more way to reach the code check, so it keeps the invariants of the bundle:
 * <ul>
 *   <li>the code goes through {@link TotpUserStore#verifyAndConsumeTotp}, the replay-protection
 *       chokepoint, and through nothing else;</li>
 *   <li>each attempt is counted by {@link TotpManagementRateLimiter}, the throttle that the
 *       management mutations use, so the two share one budget per user; the count is taken
 *       before the code is read;</li>
 *   <li>a backup code is refused: it is a single-use recovery credential for sign-in;</li>
 *   <li>a factor that is not older than the caller asks is refused before its code is looked at,
 *       and the chokepoint checks the date again with the secret.</li>
 * </ul>
 */
@Component(service = MfaStepUpVerifier.class, immediate = true,
        property = MfaStepUpVerifier.FACTOR_TYPE_PROPERTY + "=" + TotpFactorProvider.FACTOR_TYPE)
public class TotpStepUpVerifier implements MfaStepUpVerifier {

    private static final Logger logger = LoggerFactory.getLogger(TotpStepUpVerifier.class);
    private static final long MILLIS_PER_SECOND = 1000L;

    private TotpService totpService;
    private TotpUserStore userStore;
    private TotpManagementRateLimiter rateLimiter;

    @Reference
    public void setTotpService(TotpService totpService) { this.totpService = totpService; }

    @Reference
    public void setUserStore(TotpUserStore userStore) { this.userStore = userStore; }

    @Reference
    public void setRateLimiter(TotpManagementRateLimiter rateLimiter) { this.rateLimiter = rateLimiter; }

    @Override
    public String getFactorType() {
        return TotpFactorProvider.FACTOR_TYPE;
    }

    @Override
    public boolean verifyAndConsume(String userId, String code, long enrolledBefore) {
        if (StringUtils.isBlank(userId) || StringUtils.isBlank(code)) {
            return false;
        }
        String submitted = code.trim();
        // Anything that is not exactly the digits of a TOTP code would be read as a backup code
        // at login. Here it is not a proof at all, and it costs the user nothing.
        if (TotpService.looksLikeBackupCode(submitted)) {
            return false;
        }
        try {
            return verifyThrottled(userId, submitted, enrolledBefore);
        } catch (RepositoryException | RuntimeException e) {
            // The contract: every problem is a refusal, and a caller never has to catch. If the
            // consumption cannot be recorded, refusing also preserves replay protection.
            logger.warn("Failed to verify/consume TOTP step-up code for user {}: {}", userId, e.getMessage());
            return false;
        }
    }

    private boolean verifyThrottled(String userId, String submitted, long enrolledBefore)
            throws RepositoryException {
        OptionalLong enrolledAt = userStore.getEnrolledAt(userId);
        if (!enrolledAt.isPresent()) {
            return false;
        }
        // No code is compared here, so no attempt is counted. The chokepoint checks the date again
        // with the secret; if the factor changed meanwhile, its refusal counts as a wrong code.
        if (enrolledAt.getAsLong() >= enrolledBefore) {
            logger.warn("Refused TOTP step-up for user {}: the factor was enrolled too recently for the caller",
                    userId);
            return false;
        }
        // The attempt is counted before the code is read, in one step with the lockout check, so
        // that concurrent requests cannot try more codes than the window allows.
        MfaManagementRateLimiterBase.Attempt attempt = rateLimiter.admitAttempt(userId);
        if (!attempt.isAdmitted()) {
            logger.warn("Refused TOTP step-up for user {}: {}", userId,
                    attempt.getAdmission() == MfaManagementRateLimiterBase.Admission.LOCKED_OUT
                            ? "rate-limited" : "the attempt could not be counted");
            return false;
        }
        try {
            long now = System.currentTimeMillis() / MILLIS_PER_SECOND;
            boolean matched = userStore.verifyAndConsumeTotp(userId, totpService, submitted, now,
                    TotpService.DRIFT_WINDOWS, enrolledBefore).isPresent();
            if (matched) {
                rateLimiter.recordSuccess(userId);
                return true;
            }
        } catch (RepositoryException | RuntimeException e) {
            // The code could not be compared, or its success not recorded: the request is refused,
            // and the user did not cause a failure.
            rateLimiter.withdrawAttempt(userId, attempt);
            throw e;
        }
        logger.warn("TOTP step-up verification failed for user {}", userId);
        return false;
    }
}

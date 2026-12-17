package org.jahia.modules.upa.mfa.extensions;

/**
 * Step-up verification: lets another module ask a user who is ALREADY signed in to prove again
 * that they hold a second factor, before a sensitive action. A factor bundle that supports it
 * registers one OSGi service of this type.
 * <p>
 * This is not part of the login flow and it changes nothing in it: it opens no MFA session, it
 * never marks a login as verified, and it gives no access by itself. The caller decides what a
 * valid proof allows.
 * <p>
 * Contract of an implementation:
 * <ul>
 *   <li>a code is checked AND consumed in one step: a code that was accepted is refused the next
 *       time, here and at login;</li>
 *   <li>wrong codes are throttled per user by the factor bundle itself, so a caller cannot turn
 *       this service into an unlimited guessing oracle;</li>
 *   <li>a factor that was enrolled at or after the instant that the caller gives is refused,
 *       and its code is not consumed;</li>
 *   <li>every problem is a refusal: the method returns {@code false} and does not throw.</li>
 * </ul>
 * Contract of a caller: {@code userId} must be the user that the caller has authenticated itself
 * (never a name taken from the request), and the caller must not log the code.
 * <p>
 * Why a caller gives an instant: the caller decides how old a factor must be for the action that
 * it protects. It passes the instant from which it stops trusting a new factor, for example the
 * start of the HTTP session.
 */
public interface MfaStepUpVerifier {

    /**
     * Name of the OSGi service property that carries {@link #getFactorType()}, so that a caller can
     * select one factor with a target filter such as {@code (factorType=totp)}.
     */
    String FACTOR_TYPE_PROPERTY = "factorType";

    /**
     * @return the type of the factor, the same value as the factor provider of the bundle uses
     *         (for example {@code totp})
     */
    String getFactorType();

    /**
     * Checks a code for a user and consumes it.
     *
     * @param userId         name of a GLOBAL user, as every store of the MFA bundles resolves users
     * @param code           what the user typed
     * @param enrolledBefore epoch-millis; the factor must have been enrolled before this instant.
     *                       A factor whose enrollment date was never recorded counts as the oldest.
     * @return {@code true} only if the code is valid for this user now, was not used before, and
     *         comes from a factor that is old enough
     */
    boolean verifyAndConsume(String userId, String code, long enrolledBefore);
}

import type { BaseError } from "./common";

/**
 * What the self-service settings panel does after a call that the server may guard with the
 * current password of the signed-in user (TOTP enroll, WebAuthn startRegistration):
 * - "accepted": the server accepted the call, the enrollment goes on;
 * - "askPassword": the server asks for the current password. Show the password field, then call
 *   again with the password;
 * - "retryPassword": a call that carried a password was refused (wrong password, lockout). Show
 *   the error and keep the password field;
 * - "failed": a call without a password was refused for another reason. Show the error.
 */
export type EnrollmentProofStep = "accepted" | "askPassword" | "retryPassword" | "failed";

const PASSWORD_REQUIRED_SUFFIX = ".password_required";

/**
 * Decides the next step from the answer of the server. The panel cannot read the policy
 * {@code enrollment.requireCurrentPassword}, so the flow is progressive: the first call sends no
 * password, and only a {@code factor.<type>.password_required} answer makes the panel ask for it.
 */
export function enrollmentProofStep(
  result: { success: true } | BaseError,
  passwordSent: boolean,
): EnrollmentProofStep {
  if (result.success) {
    return "accepted";
  }
  if (result.error.code.endsWith(PASSWORD_REQUIRED_SUFFIX)) {
    return "askPassword";
  }
  return passwordSent ? "retryPassword" : "failed";
}

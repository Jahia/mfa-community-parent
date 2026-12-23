import { type BaseError, networkError, topLevelError } from "./common";

export interface DeleteWebauthnCredentialResultSuccess {
  success: true;
}
export type DeleteWebauthnCredentialResult = DeleteWebauthnCredentialResultSuccess | BaseError;

/** Options of the removal of a passkey from the self-service settings panel. */
export interface DeleteWebauthnCredentialOptions {
  /**
   * The current password of the signed-in user. The server asks for it with the error
   * {@code factor.webauthn.password_required}, as for the start of a registration.
   */
  currentPassword?: string;
}

/**
 * Removes one of the current user's registered passkeys (self-service). The server scopes the
 * operation to the logged-in user, so a user can only delete their own credentials. The first
 * call sends no password; the server answers {@code factor.webauthn.password_required} when the
 * policy asks for one, and the panel calls again with the password.
 */
export default async function deleteWebauthnCredential(
  apiRoot: string,
  credentialId: string,
  options: DeleteWebauthnCredentialOptions = {},
): Promise<DeleteWebauthnCredentialResult> {
  try {
    const response = await fetch(apiRoot, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query: /* GraphQL */ `
          mutation deleteWebauthnCredential($credentialId: String!, $currentPassword: String) {
            upa {
              mfaFactors {
                webauthn {
                  deleteCredential(credentialId: $credentialId, currentPassword: $currentPassword)
                }
              }
            }
          }
        `,
        // Left out when there is none, so a call without a password carries no password key.
        variables: options.currentPassword
          ? { credentialId, currentPassword: options.currentPassword }
          : { credentialId },
      }),
    });
    const result = await response.json();
    if (result?.data?.upa?.mfaFactors?.webauthn?.deleteCredential === true) {
      return { success: true };
    }
    return {
      success: false,
      error: topLevelError(result) ?? { code: "unexpected_error" },
      fatalError: false,
    };
  } catch {
    return networkError();
  }
}

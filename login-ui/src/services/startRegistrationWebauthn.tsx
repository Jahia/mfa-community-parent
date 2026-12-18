import { type BaseError, networkError, topLevelError } from "./common";

export interface StartRegistrationWebauthnResultSuccess {
  success: true;
  /** The navigator.credentials.create() options JSON the browser must consume. */
  creationOptionsJson: string;
}
export type StartRegistrationWebauthnResult = StartRegistrationWebauthnResultSuccess | BaseError;

/** Options of a registration that a signed-in user starts from the self-service settings panel. */
export interface StartRegistrationWebauthnOptions {
  /**
   * The current password of the signed-in user. The server asks for it with the error
   * {@code factor.webauthn.password_required}. Never set during sign-in: the user gave the
   * password a moment ago.
   */
  currentPassword?: string;
}

/**
 * Begins a WebAuthn registration ceremony. During sign-in (inline, pre-authentication) it is
 * called with no options: the server allows it only for an initiated MFA session whose user has
 * no enforced factor configured — see the pre-auth guard on {@code webauthn.startRegistration}.
 * From the self-service settings panel it is called with {@code currentPassword} once the server
 * asked for it (see {@code enrollmentProofStep}).
 */
export default async function startRegistrationWebauthn(
  apiRoot: string,
  options: StartRegistrationWebauthnOptions = {},
): Promise<StartRegistrationWebauthnResult> {
  try {
    const response = await fetch(apiRoot, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query: /* GraphQL */ `
          mutation startRegistrationWebauthn($currentPassword: String) {
            upa {
              mfaFactors {
                webauthn {
                  startRegistration(currentPassword: $currentPassword) {
                    publicKeyCredentialCreationOptions
                  }
                }
              }
            }
          }
        `,
        // Left out when there is none, so a call without a password carries no password key.
        variables: options.currentPassword ? { currentPassword: options.currentPassword } : {},
      }),
    });
    const result = await response.json();
    const creationOptions =
      result?.data?.upa?.mfaFactors?.webauthn?.startRegistration?.publicKeyCredentialCreationOptions;
    if (creationOptions) {
      return { success: true, creationOptionsJson: creationOptions };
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

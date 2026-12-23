import { useEffect, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { useApiRoot } from "../../hooks/ApiRootContext";
import {
  deleteWebauthnCredential,
  finishRegistrationWebauthn,
  renameWebauthnCredential,
  startRegistrationWebauthn,
  webauthnStatus,
} from "../../services";
import type { WebauthnCredential } from "../../services/webauthnStatus";
import { createCredential, isWebauthnSupported } from "../../services/webauthnBrowser";
import { enrollmentProofStep } from "../../services/enrollmentProof";
import { translateError } from "../../services/i18n";
import classes from "../Authentication/component.module.css";
import ErrorMessage from "../Authentication/ErrorMessage.client";
import PasswordPrompt from "./PasswordPrompt.client";

/** Render an ISO timestamp as a locale date, or a dash when absent. */
function formatDate(value: string | null): string {
  if (!value) {
    return "-";
  }
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleDateString();
}

/** The call that waits for the current password of the user. */
type PendingProof = { action: "add" } | { action: "remove"; credentialId: string };

/**
 * Self-service WebAuthn passkey management: list registered credentials, add a new one (a single
 * registration ceremony — post-auth there is no assertion "second touch"), rename, and remove.
 * Every op is scoped server-side to the logged-in user.
 *
 * Adding or removing a passkey needs the current password of the user when the server policy
 * {@code enrollment.requireCurrentPassword} is on. The panel cannot read this policy, so the flow
 * is progressive: the first startRegistration or deleteCredential call sends no password. When the
 * server answers {@code factor.webauthn.password_required}, the password prompt shows and the call is
 * sent again with the password.
 */
export default function WebauthnSection() {
  const { t } = useTranslation();
  const apiRoot = useApiRoot();
  const supported = isWebauthnSupported();

  const [loading, setLoading] = useState(true);
  const [credentials, setCredentials] = useState<WebauthnCredential[]>([]);
  const [platformSupported, setPlatformSupported] = useState(true);
  const [unavailable, setUnavailable] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameValue, setRenameValue] = useState("");
  // The action that the server answered with password_required: the password prompt shows for it.
  const [passwordPrompt, setPasswordPrompt] = useState<PendingProof | null>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const load = () => {
    webauthnStatus(apiRoot).then((res) => {
      if (res.success) {
        setPlatformSupported(res.supported);
        setCredentials(res.credentials);
      } else if ("unavailable" in res) {
        // WebAuthn factor not installed on this node — true soft-wire (D4): hide the whole section.
        setUnavailable(true);
      } else {
        setError(translateError(t, res.error));
      }
      setLoading(false);
    });
  };

  useEffect(() => {
    load();
    // Load once on mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const addPasskey = async (currentPassword?: string) => {
    setBusy(true);
    setError("");
    try {
      const start = await startRegistrationWebauthn(
        apiRoot,
        currentPassword ? { currentPassword } : {},
      );
      if (!start.success) {
        if (enrollmentProofStep(start, Boolean(currentPassword)) === "askPassword") {
          // The server asks for the current password: show the prompt, then call again with it.
          setPasswordPrompt({ action: "add" });
        } else {
          // With a password (wrong password, lockout) the prompt stays so the user can try again.
          setError(translateError(t, start.error));
        }
        return;
      }
      // The server accepted the call: unmounting the prompt drops the password from its state.
      setPasswordPrompt(null);
      const attestation = await createCredential(start.creationOptionsJson);
      const finish = await finishRegistrationWebauthn(apiRoot, attestation);
      if (!finish.success) {
        setError(translateError(t, finish.error));
        return;
      }
      load();
    } catch (e) {
      setError(
        t(
          (e as DOMException)?.name === "NotAllowedError"
            ? "factor.webauthn.cancelled"
            : "enroll.webauthn.failed",
        ),
      );
    } finally {
      setBusy(false);
    }
  };

  const submitRename = (credentialId: string) => {
    const nickname = renameValue.trim();
    if (!nickname) return;
    setBusy(true);
    setError("");
    renameWebauthnCredential(apiRoot, credentialId, nickname)
      .then((res) => {
        if (res.success) {
          setRenamingId(null);
          setRenameValue("");
          load();
        } else {
          setError(translateError(t, res.error));
        }
      })
      .finally(() => setBusy(false));
  };

  const remove = (credentialId: string, label: string, currentPassword?: string) => {
    // The confirmation is asked once: a call with the password follows a confirmed removal.
    if (!currentPassword && !window.confirm(t("settings.webauthn.removeConfirm", { name: label }))) {
      return;
    }
    setBusy(true);
    setError("");
    deleteWebauthnCredential(apiRoot, credentialId, currentPassword ? { currentPassword } : {})
      .then((res) => {
        if (res.success) {
          // Unmounting the prompt drops the password from its state.
          setPasswordPrompt(null);
          load();
        } else if (enrollmentProofStep(res, Boolean(currentPassword)) === "askPassword") {
          setPasswordPrompt({ action: "remove", credentialId });
        } else {
          // With a password (wrong password, lockout) the prompt stays so the user can try again.
          setError(translateError(t, res.error));
        }
      })
      .finally(() => setBusy(false));
  };

  const wrap = (children: React.ReactNode) => (
    <section
      aria-labelledby="mfa-webauthn-heading"
      data-testid="mfa-webauthn-section"
      className={classes.mfaSection}
    >
      <h2 id="mfa-webauthn-heading" ref={headingRef} tabIndex={-1}>
        <Trans i18nKey="settings.webauthn.heading" />
      </h2>
      {children}
    </section>
  );

  if (loading) {
    return wrap(
      <div role="status" aria-live="polite" className={classes.helpText}>
        <Trans i18nKey="settings.loading" />
      </div>,
    );
  }

  // Soft-wire (D4): the mfa-factors-webauthn bundle is absent on this node, so there is no WebAuthn
  // GraphQL type to talk to. Render nothing at all — the panel degrades to the factors that ARE
  // installed (e.g. TOTP) instead of showing a broken/erroring passkey section.
  if (unavailable) {
    return null;
  }

  if (!supported || !platformSupported) {
    return wrap(
      <p className={classes.helpText} role="alert" data-testid="mfa-webauthn-unsupported">
        <Trans i18nKey="factor.webauthn.unsupported" />
      </p>,
    );
  }

  if (passwordPrompt) {
    return wrap(
      <PasswordPrompt
        promptKey={
          passwordPrompt.action === "add"
            ? "settings.webauthn.passwordPrompt"
            : "settings.webauthn.removePasswordPrompt"
        }
        submitting={busy}
        error={error}
        testIdPrefix="mfa-webauthn-password"
        onCancel={() => {
          setPasswordPrompt(null);
          setError("");
        }}
        onSubmit={(password) =>
          passwordPrompt.action === "add"
            ? addPasskey(password)
            : remove(passwordPrompt.credentialId, "", password)
        }
      />,
    );
  }

  return wrap(
    <>
      {credentials.length === 0 ? (
        <p className={classes.helpText} data-testid="mfa-webauthn-empty">
          <Trans i18nKey="settings.webauthn.noCredentials" />
        </p>
      ) : (
        <ul className={classes.credentialList} data-testid="mfa-webauthn-credentials">
          {credentials.map((c) => {
            const label = c.nickname || t("settings.webauthn.unnamed");
            return (
              <li key={c.credentialId} className={classes.credentialRow}>
                {renamingId === c.credentialId ? (
                  <div className={classes.credentialMain}>
                    <input
                      type="text"
                      className={classes.backupCodeInput}
                      data-testid="mfa-webauthn-rename-input"
                      aria-label={t("settings.webauthn.renamePrompt")}
                      value={renameValue}
                      disabled={busy}
                      onChange={(e) => setRenameValue(e.target.value)}
                    />
                    <div className={classes.mfaActions}>
                      <button
                        type="button"
                        className={classes.submitButton}
                        data-testid="mfa-webauthn-rename-save"
                        disabled={!renameValue.trim() || busy}
                        onClick={() => submitRename(c.credentialId)}
                      >
                        {t("settings.confirm")}
                      </button>
                      <button
                        type="button"
                        className={classes.secondaryButton}
                        data-testid="mfa-webauthn-rename-cancel"
                        onClick={() => {
                          setRenamingId(null);
                          setRenameValue("");
                        }}
                      >
                        {t("settings.cancel")}
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className={classes.credentialMain}>
                      <span className={classes.credentialName} data-testid="mfa-webauthn-name">
                        {label}
                      </span>
                      <span className={classes.helpText}>
                        {t("settings.webauthn.created", { date: formatDate(c.createdAt) })}
                        {" · "}
                        {t("settings.webauthn.lastUsed", { date: formatDate(c.lastUsedAt) })}
                      </span>
                    </div>
                    <div className={classes.mfaActions}>
                      <button
                        type="button"
                        className={classes.secondaryButton}
                        data-testid="mfa-webauthn-rename"
                        disabled={busy}
                        onClick={() => {
                          setRenamingId(c.credentialId);
                          setRenameValue(c.nickname || "");
                        }}
                      >
                        {t("settings.webauthn.rename")}
                      </button>
                      <button
                        type="button"
                        className={classes.dangerButton}
                        data-testid="mfa-webauthn-remove"
                        disabled={busy}
                        onClick={() => remove(c.credentialId, label)}
                      >
                        {t("settings.webauthn.remove")}
                      </button>
                    </div>
                  </>
                )}
              </li>
            );
          })}
        </ul>
      )}
      <ErrorMessage message={error} id="mfa-webauthn-error" />
      <div style={{ textAlign: "center", marginTop: "0.5rem" }}>
        <button
          type="button"
          className={classes.submitButton}
          data-testid="mfa-webauthn-add"
          disabled={busy}
          aria-busy={busy}
          onClick={() => addPasskey()}
        >
          {busy ? t("factor.webauthn.inProgress") : t("settings.webauthn.add")}
        </button>
      </div>
    </>,
  );
}

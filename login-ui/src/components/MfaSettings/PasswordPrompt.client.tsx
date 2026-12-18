import { type FormEvent, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import classes from "../Authentication/component.module.css";
import ErrorMessage from "../Authentication/ErrorMessage.client";
import { submitOnEnter } from "../Authentication/formKeyboard";

/**
 * Asks a signed-in user for their current password: the proof of identity that the server wants
 * before it starts a self-service enrollment (TOTP) or registration (passkey). The section shows
 * this prompt only after the server answered {@code factor.<type>.password_required}.
 *
 * The password lives only in the state of this component: the section unmounts the prompt when
 * the server accepts the password or when the user cancels, and the password goes with it.
 */
export default function PasswordPrompt({
  promptKey,
  submitting,
  error,
  testIdPrefix,
  onSubmit,
  onCancel,
}: Readonly<{
  promptKey: string;
  submitting: boolean;
  error: string;
  testIdPrefix: string;
  onSubmit: (password: string) => void;
  onCancel: () => void;
}>) {
  const { t } = useTranslation();
  const [password, setPassword] = useState("");
  const inputId = `${testIdPrefix}-input`;
  const errorId = `${testIdPrefix}-error`;

  const submit = () => {
    if (password === "" || submitting) return;
    onSubmit(password);
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    submit();
  };

  return (
    <form className={classes.otpFormWrapper} onSubmit={handleSubmit}>
      <p className={classes.helpText}>
        <Trans i18nKey={promptKey} />
      </p>
      <div className={classes.formField}>
        <label htmlFor={inputId}>{t("settings.password.label")}</label>
        <input
          id={inputId}
          name="current-password"
          type="password"
          autoComplete="current-password"
          data-testid={inputId}
          value={password}
          aria-describedby={errorId}
          autoFocus
          onChange={(e) => setPassword(e.target.value)}
          onKeyDown={submitOnEnter(submit)}
        />
      </div>
      <ErrorMessage message={error} id={errorId} />
      <div style={{ textAlign: "center", marginTop: "0.5rem" }}>
        <button
          type="submit"
          className={classes.submitButton}
          data-testid={`${testIdPrefix}-submit`}
          disabled={password === "" || submitting}
          aria-busy={submitting}
        >
          {t("settings.confirm")}
        </button>
      </div>
      <div className={classes.additionalAction}>
        <button
          type="button"
          className={classes.secondaryButton}
          data-testid={`${testIdPrefix}-cancel`}
          onClick={onCancel}
        >
          {t("settings.cancel")}
        </button>
      </div>
    </form>
  );
}

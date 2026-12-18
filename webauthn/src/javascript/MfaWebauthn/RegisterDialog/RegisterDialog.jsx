import React, {useEffect, useState} from 'react';
import {useTranslation} from 'react-i18next';
import {useApolloClient} from '@apollo/client';
import {Button, Input, Typography, Modal, ModalHeader, ModalBody, ModalFooter} from '@jahia/moonstone';
import {StartRegistrationMutation, FinishRegistrationMutation} from '../MfaWebauthn.gql';
import {createCredential, isWebauthnSupported} from '../webauthnBrowser';

const errorMessage = err => {
    const gql = err && err.graphQLErrors && err.graphQLErrors[0];
    return (gql && gql.message) || (err && err.message) || '';
};

// The server asks a signed-in user for the current password before it starts a registration. This
// is not a failure: the dialog shows the password field, and the next call carries the password.
const isPasswordRequired = err => errorMessage(err).indexOf('password_required') !== -1;

const mapError = err => {
    // NotAllowedError = user cancelled / timed out.
    if (err && err.name === 'NotAllowedError') {
        return 'cancelled';
    }

    const msg = errorMessage(err);
    if (msg.indexOf('invalid_password') !== -1) {
        return 'invalidPassword';
    }

    if (msg.indexOf('locked_out') !== -1) {
        return 'lockedOut';
    }

    // Everything else is a generic failure.
    return 'failed';
};

/**
 * Runs a WebAuthn registration ceremony: startRegistration → navigator.credentials.create →
 * finishRegistration. The browser prompts the user for their authenticator (fingerprint,
 * security key, platform passkey); the private key never leaves the authenticator.
 *
 * The dialog cannot read the policy enrollment.requireCurrentPassword, so the flow is progressive:
 * the first startRegistration sends no password; when the server answers password_required, the
 * password field appears and the next call carries currentPassword. The password lives only in
 * the state of this dialog, and it is dropped when the server accepts it or the dialog closes.
 */
const RegisterDialog = ({isOpen, onClose, onRegistered}) => {
    const {t} = useTranslation('mfa-factors-webauthn');
    const client = useApolloClient();
    const [nickname, setNickname] = useState('');
    const [passwordRequired, setPasswordRequired] = useState(false);
    const [password, setPassword] = useState('');
    const [busy, setBusy] = useState(false);
    const [errorKey, setErrorKey] = useState(null);

    useEffect(() => {
        if (!isOpen) {
            setPassword('');
            setPasswordRequired(false);
        }
    }, [isOpen]);

    if (!isOpen) {
        return null;
    }

    const supported = isWebauthnSupported();
    const canRegister = !busy && supported && (!passwordRequired || password !== '');

    const register = async () => {
        if (!canRegister) {
            return;
        }

        setBusy(true);
        setErrorKey(null);
        try {
            const start = await client.mutate({
                mutation: StartRegistrationMutation,
                variables: passwordRequired ? {currentPassword: password} : {}
            });
            // The server accepted the call: the password has done its work.
            setPassword('');
            setPasswordRequired(false);
            const optionsJson = start?.data?.upa?.mfaFactors?.webauthn?.startRegistration?.publicKeyCredentialCreationOptions;
            if (!optionsJson) {
                throw new Error('no-options');
            }

            const responseJson = await createCredential(optionsJson);
            await client.mutate({
                mutation: FinishRegistrationMutation,
                variables: {response: responseJson, nickname: nickname.trim() || null}
            });
            setNickname('');
            onRegistered();
        } catch (e) {
            if (isPasswordRequired(e)) {
                setPasswordRequired(true);
            } else {
                setErrorKey(mapError(e));
            }
        } finally {
            setBusy(false);
        }
    };

    return (
        <Modal isOpen={isOpen}
               size="medium"
               onOpenChange={open => {
                   if (!open && !busy) {
                       onClose();
                   }
               }}
        >
            <div data-testid="webauthn-register-dialog">
                <ModalHeader title={t('register.title')}/>
                <ModalBody>
                    {supported ? (
                        <>
                            <Typography style={{display: 'block', marginBottom: 16}}>
                                {t('register.description')}
                            </Typography>
                            <label htmlFor="webauthn-nickname" style={{fontWeight: 600, display: 'block', marginBottom: 4}}>
                                {t('register.nicknameLabel')}
                            </label>
                            <Input id="webauthn-nickname"
                                   value={nickname}
                                   maxLength={60}
                                   placeholder={t('register.nicknamePlaceholder')}
                                   data-testid="webauthn-nickname-input"
                                   onChange={e => setNickname(e.target.value)}/>
                            {passwordRequired && (
                                <>
                                    <Typography id="webauthn-password-help" style={{display: 'block', marginTop: 16, marginBottom: 8}}>
                                        {t('register.passwordHelp')}
                                    </Typography>
                                    <label htmlFor="webauthn-password" style={{fontWeight: 600, display: 'block', marginBottom: 4}}>
                                        {t('register.passwordLabel')}
                                    </label>
                                    <Input autoFocus
                                           id="webauthn-password"
                                           type="password"
                                           autoComplete="current-password"
                                           value={password}
                                           aria-describedby={errorKey ? 'webauthn-register-error' : 'webauthn-password-help'}
                                           data-testid="webauthn-password-input"
                                           onChange={e => setPassword(e.target.value)}
                                           onKeyDown={e => {
                                               if (e.key === 'Enter') {
                                                   register();
                                               }
                                           }}/>
                                </>
                            )}
                            {errorKey && (
                                <Typography id="webauthn-register-error"
                                            role="alert"
                                            style={{color: '#a00000', display: 'block', marginTop: 12}}
                                            data-testid="webauthn-register-error"
                                >
                                    {t('errors.' + errorKey)}
                                </Typography>
                            )}
                        </>
                    ) : (
                        <Typography role="alert" style={{color: '#a00000', display: 'block'}} data-testid="webauthn-unsupported">
                            {t('errors.unsupported')}
                        </Typography>
                    )}
                </ModalBody>
                <ModalFooter>
                    <Button label={t('cancel')} isDisabled={busy} onClick={onClose}/>
                    <Button color="accent"
                            data-testid="webauthn-register-confirm"
                            label={busy ? t('register.inProgress') : t('register.button')}
                            isDisabled={!canRegister}
                            onClick={register}/>
                </ModalFooter>
            </div>
        </Modal>
    );
};

export default RegisterDialog;

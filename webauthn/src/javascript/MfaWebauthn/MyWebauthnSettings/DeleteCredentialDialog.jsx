import React, {useState} from 'react';
import {useTranslation} from 'react-i18next';
import {useMutation} from '@apollo/client';
import {Button, Input, Typography, Modal, ModalHeader, ModalBody, ModalFooter} from '@jahia/moonstone';
import {DeleteCredentialMutation} from '../MfaWebauthn.gql';

const errorMessage = err => {
    const gql = err && err.graphQLErrors && err.graphQLErrors[0];
    return (gql && gql.message) || (err && err.message) || '';
};

// The server asks a signed-in user for the current password before it removes a passkey, as
// before it starts a registration. This is not a failure: the dialog shows the password field,
// and the next call carries the password.
const isPasswordRequired = err => errorMessage(err).indexOf('password_required') !== -1;

const mapError = err => {
    const msg = errorMessage(err);
    if (msg.indexOf('invalid_password') !== -1) {
        return 'errors.invalidPassword';
    }

    if (msg.indexOf('locked_out') !== -1) {
        return 'errors.lockedOut';
    }

    if (msg.indexOf('not_found') !== -1) {
        return 'errors.notFound';
    }

    return 'errors.generic';
};

/**
 * Confirms the removal of one passkey of the signed-in user.
 * <p>
 * The dialog cannot read the policy enrollment.requireCurrentPassword, so the flow is progressive:
 * the first deleteCredential sends no password; when the server answers password_required, the
 * password field appears and the next call carries currentPassword. The password lives only in
 * the state of this dialog, which the parent unmounts when the dialog closes.
 */
const DeleteCredentialDialog = ({credential, onClose, onDeleted}) => {
    const {t} = useTranslation('mfa-factors-webauthn');
    const [passwordRequired, setPasswordRequired] = useState(false);
    const [password, setPassword] = useState('');
    const [errorKey, setErrorKey] = useState(null);
    const [deleteMutation, {loading: deleting}] = useMutation(DeleteCredentialMutation);

    const canDelete = !deleting && (!passwordRequired || password !== '');

    const confirmDelete = async () => {
        if (!canDelete) {
            return;
        }

        const variables = passwordRequired ?
            {credentialId: credential.credentialId, currentPassword: password} :
            {credentialId: credential.credentialId};
        try {
            await deleteMutation({variables});
            setPassword('');
            onDeleted();
        } catch (err) {
            if (isPasswordRequired(err)) {
                setPasswordRequired(true);
                setErrorKey(null);
                return;
            }

            setErrorKey(mapError(err));
        }
    };

    return (
        <Modal isOpen
               size="medium"
               onOpenChange={open => {
                   if (!open && !deleting) {
                       onClose();
                   }
               }}
        >
            <div data-testid="webauthn-delete-dialog" role="alertdialog">
                <ModalHeader title={t('list.deleteTitle')}/>
                <ModalBody>
                    <Typography>{t('list.deleteConfirm', {nickname: credential.nickname})}</Typography>
                    {passwordRequired && (
                        <>
                            <Typography id="webauthn-delete-password-help" style={{display: 'block', marginTop: 16, marginBottom: 8}}>
                                {t('list.deletePasswordHelp')}
                            </Typography>
                            <label htmlFor="webauthn-delete-password" style={{fontWeight: 600, display: 'block', marginBottom: 4}}>
                                {t('register.passwordLabel')}
                            </label>
                            <Input autoFocus
                                   id="webauthn-delete-password"
                                   type="password"
                                   autoComplete="current-password"
                                   value={password}
                                   aria-describedby={errorKey ? 'webauthn-delete-error' : 'webauthn-delete-password-help'}
                                   data-testid="webauthn-delete-password-input"
                                   onChange={e => setPassword(e.target.value)}
                                   onKeyDown={e => {
                                       if (e.key === 'Enter') {
                                           confirmDelete();
                                       }
                                   }}/>
                        </>
                    )}
                    {errorKey && (
                        <Typography id="webauthn-delete-error"
                                    role="alert"
                                    style={{marginTop: 12, color: '#a00000', display: 'block'}}
                                    data-testid="webauthn-delete-error"
                        >
                            {t(errorKey)}
                        </Typography>
                    )}
                </ModalBody>
                <ModalFooter>
                    <Button label={t('cancel')} isDisabled={deleting} onClick={onClose}/>
                    <Button color="danger"
                            data-testid="webauthn-delete-confirm"
                            label={t('list.delete')}
                            isDisabled={!canDelete}
                            onClick={confirmDelete}/>
                </ModalFooter>
            </div>
        </Modal>
    );
};

export default DeleteCredentialDialog;

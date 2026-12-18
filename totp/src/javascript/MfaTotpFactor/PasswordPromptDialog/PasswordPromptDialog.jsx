import React, {useEffect, useState} from 'react';
import PropTypes from 'prop-types';
import {useTranslation} from 'react-i18next';
import {Button, Input, Typography, Modal, ModalHeader, ModalBody, ModalFooter} from '@jahia/moonstone';

/**
 * Asks a signed-in user for their current password, the proof of identity that the server wants
 * before it starts a self-service enrolment (error factor.totp.password_required).
 * The password lives only in the state of this dialog, and it is dropped when the dialog closes.
 */
const PasswordPromptDialog = ({isOpen, isLoading, errorKey, onCancel, onAccept}) => {
    const {t} = useTranslation('mfa-factors-totp');
    const [password, setPassword] = useState('');

    useEffect(() => {
        if (!isOpen) {
            setPassword('');
        }
    }, [isOpen]);

    if (!isOpen) {
        return null;
    }

    const canSubmit = !isLoading && password !== '';
    const submit = () => {
        if (canSubmit) {
            onAccept(password);
        }
    };

    return (
        <Modal isOpen={isOpen}
               size="small"
               onOpenChange={open => {
                   if (!open) {
                       onCancel();
                   }
               }}
        >
            <div data-testid="password-prompt-dialog">
                <ModalHeader title={t('passwordDialog.title')}/>
                <ModalBody>
                    <Typography style={{display: 'block', marginBottom: 16}}>
                        {t('passwordDialog.description')}
                    </Typography>
                    <label htmlFor="password-prompt-input" style={{fontWeight: 600, display: 'block', marginBottom: 4}}>
                        {t('passwordDialog.label')}
                    </label>
                    <Input id="password-prompt-input"
                           type="password"
                           autoComplete="current-password"
                           data-testid="password-prompt-input"
                           value={password}
                           aria-describedby={errorKey ? 'password-prompt-error' : undefined}
                           onChange={e => setPassword(e.target.value)}
                           onKeyDown={e => {
                               if (e.key === 'Enter') {
                                   submit();
                               }
                           }}/>
                    {errorKey && (
                        <Typography id="password-prompt-error"
                                    role="alert"
                                    style={{marginTop: 12, color: '#a00000', display: 'block'}}
                                    data-testid="password-prompt-error"
                        >
                            {t(errorKey)}
                        </Typography>
                    )}
                </ModalBody>
                <ModalFooter>
                    <Button label={t('cancel')} onClick={onCancel}/>
                    <Button color="accent"
                            data-testid="password-prompt-accept-btn"
                            label={t('confirm')}
                            isDisabled={!canSubmit}
                            onClick={submit}/>
                </ModalFooter>
            </div>
        </Modal>
    );
};

PasswordPromptDialog.propTypes = {
    isOpen: PropTypes.bool.isRequired,
    isLoading: PropTypes.bool,
    errorKey: PropTypes.string,
    onCancel: PropTypes.func.isRequired,
    onAccept: PropTypes.func.isRequired
};

export default PasswordPromptDialog;

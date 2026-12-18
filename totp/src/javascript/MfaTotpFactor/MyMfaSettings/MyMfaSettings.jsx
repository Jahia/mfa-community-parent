import React, {useState} from 'react';
import {useTranslation} from 'react-i18next';
import {useQuery, useMutation} from '@apollo/client';
import {Button, Header, Typography, Chip, Loader} from '@jahia/moonstone';
import {ContentLayout} from '@jahia/moonstone-alpha';
import {
    StatusQuery,
    EnrollMutation,
    ConfirmEnrollMutation,
    DisableMutation,
    RegenerateBackupCodesMutation
} from '../MfaTotpFactor.gql';
import EnrollDialog from '../EnrollDialog/EnrollDialog';
import CodePromptDialog from '../CodePromptDialog/CodePromptDialog';
import PasswordPromptDialog from '../PasswordPromptDialog/PasswordPromptDialog';
import BackupCodesDialog from '../BackupCodesDialog/BackupCodesDialog';

const errorMessage = err => {
    const gql = err && err.graphQLErrors && err.graphQLErrors[0];
    return (gql && gql.message) || (err && err.message) || 'unknown_error';
};

// The server asks a signed-in user for the current password before it starts an enrolment. This
// is not a failure: the page asks the user for the password, then calls again.
const isPasswordRequired = err => errorMessage(err).indexOf('password_required') !== -1;

const mapError = err => {
    const msg = errorMessage(err);
    if (msg.indexOf('invalid_code') !== -1) {
        return 'errors.invalidCode';
    }

    if (msg.indexOf('invalid_password') !== -1) {
        return 'errors.invalidPassword';
    }

    if (msg.indexOf('locked_out') !== -1) {
        return 'errors.lockedOut';
    }

    if (msg.indexOf('already_enrolled') !== -1) {
        return 'errors.alreadyEnrolled';
    }

    if (msg.indexOf('not_enrolled') !== -1) {
        return 'errors.notEnrolled';
    }

    return 'errors.generic';
};

const MyMfaSettings = () => {
    const {t} = useTranslation('mfa-factors-totp');

    const [enrollOpen, setEnrollOpen] = useState(false);
    const [enrollData, setEnrollData] = useState(null);
    const [passwordOpen, setPasswordOpen] = useState(false);
    const [disableOpen, setDisableOpen] = useState(false);
    const [regenOpen, setRegenOpen] = useState(false);
    const [backupCodes, setBackupCodes] = useState(null);
    // Error state is scoped per surface so a dialog error never leaks under the page header:
    // pageErrorKey covers the enroll-start action shown on the page, the others are per-dialog.
    const [pageErrorKey, setPageErrorKey] = useState(null);
    const [passwordErrorKey, setPasswordErrorKey] = useState(null);
    const [enrollErrorKey, setEnrollErrorKey] = useState(null);
    const [disableErrorKey, setDisableErrorKey] = useState(null);
    const [regenErrorKey, setRegenErrorKey] = useState(null);

    const {data, loading, refetch} = useQuery(StatusQuery, {fetchPolicy: 'network-only'});

    const status = data && data.mfaTotp && data.mfaTotp.status;
    const isEnrolled = Boolean(status && status.enrolled);

    // The page cannot read the policy enrollment.requireCurrentPassword, so the flow is progressive:
    // the first call sends no password; when the server answers password_required, the password
    // dialog opens and the call is sent again with currentPassword.
    const [enrollMutation, {loading: enrollLoading}] = useMutation(EnrollMutation, {
        onCompleted: res => {
            // Closing the password dialog drops the password from its state.
            setPasswordOpen(false);
            setPasswordErrorKey(null);
            setEnrollData(res.upa.mfaFactors.totp.enroll);
            setEnrollErrorKey(null);
            setEnrollOpen(true);
        },
        onError: err => {
            if (isPasswordRequired(err)) {
                setPasswordErrorKey(null);
                setPasswordOpen(true);
            } else if (passwordOpen) {
                // A wrong password or a lockout: the dialog stays open so the user can try again.
                setPasswordErrorKey(mapError(err));
            } else {
                setPageErrorKey(mapError(err));
            }
        }
    });

    const [confirmMutation, {loading: confirmLoading}] = useMutation(ConfirmEnrollMutation, {
        onCompleted: res => {
            setEnrollData(null);
            setEnrollOpen(false);
            setBackupCodes(res.upa.mfaFactors.totp.confirmEnroll.backupCodes);
            setEnrollErrorKey(null);
            refetch();
        },
        onError: err => setEnrollErrorKey(mapError(err))
    });

    const [disableMutation, {loading: disableLoading}] = useMutation(DisableMutation, {
        refetchQueries: [{query: StatusQuery}],
        awaitRefetchQueries: true,
        onCompleted: () => {
            setDisableOpen(false);
            setDisableErrorKey(null);
        },
        onError: err => setDisableErrorKey(mapError(err))
    });

    const [regenMutation, {loading: regenLoading}] = useMutation(RegenerateBackupCodesMutation, {
        onCompleted: res => {
            setRegenOpen(false);
            setBackupCodes(res.upa.mfaFactors.totp.regenerateBackupCodes.backupCodes);
            setRegenErrorKey(null);
            refetch();
        },
        onError: err => setRegenErrorKey(mapError(err))
    });

    const startEnroll = () => {
        setPageErrorKey(null);
        setEnrollErrorKey(null);
        enrollMutation({variables: {force: false}});
    };

    const openRegen = () => {
        setRegenErrorKey(null);
        setRegenOpen(true);
    };

    const openDisable = () => {
        setDisableErrorKey(null);
        setDisableOpen(true);
    };

    const closePassword = () => {
        setPasswordOpen(false);
        setPasswordErrorKey(null);
    };

    const closeEnroll = () => {
        setEnrollOpen(false);
        setEnrollData(null);
        setEnrollErrorKey(null);
    };

    const mainActions = isEnrolled ? [
        <Button key="regen"
                size="big"
                data-testid="regen-backup-btn"
                label={t('regenerateBackupCodes')}
                onClick={openRegen}/>,
        <Button key="disable"
                size="big"
                color="danger"
                data-testid="disable-mfa-btn"
                label={t('disable')}
                onClick={openDisable}/>
    ] : [
        <Button key="enable"
                size="big"
                color="accent"
                isDisabled={enrollLoading}
                data-testid="enable-mfa-btn"
                label={t('enable')}
                onClick={startEnroll}/>
    ];

    return (
        <ContentLayout
            paper
            header={(
                <div style={{backgroundColor: 'white'}}>
                    <Header title={t('title')} mainActions={mainActions}/>
                </div>
            )}
            content={(
                <div style={{padding: '24px'}}>
                    {loading ? (
                        <Loader/>
                    ) : (
                        <>
                            <Typography variant="heading" data-testid="mfa-status">
                                {t('status')}{' '}
                                <Chip color={isEnrolled ? 'accent' : 'default'}
                                      label={isEnrolled ? t('enabled') : t('disabled')}/>
                            </Typography>
                            <Typography style={{marginTop: 16, maxWidth: 720, display: 'block'}}>
                                {isEnrolled ?
                                    t('descriptionEnabled', {count: (status && status.remainingBackupCodes) || 0}) :
                                    t('descriptionDisabled')}
                            </Typography>
                            {pageErrorKey && (
                                <Typography role="alert"
                                            style={{marginTop: 16, color: '#a00000', display: 'block'}}
                                            data-testid="mfa-error"
                                >
                                    {t(pageErrorKey)}
                                </Typography>
                            )}
                        </>
                    )}

                    <PasswordPromptDialog
                        isOpen={passwordOpen}
                        isLoading={enrollLoading}
                        errorKey={passwordErrorKey}
                        onCancel={closePassword}
                        onAccept={currentPassword => enrollMutation({variables: {force: false, currentPassword}})}
                    />

                    <EnrollDialog
                        isOpen={enrollOpen}
                        enrollData={enrollData}
                        isLoading={confirmLoading}
                        errorKey={enrollErrorKey}
                        onCancel={closeEnroll}
                        onConfirm={code => confirmMutation({variables: {code}})}
                    />

                    {/* Neither mutation below has a backup-code branch server-side (see
                        TotpUserStore#verifyAndConsumeTotp / TotpFactorMutation): both call sites
                        used to pass isBackupCodeAllowed, prompting the user to enter a backup code
                        that the server would then reject as invalid_code, burning rate-limiter
                        attempts on an honest, on-screen-instructed action. Accepting backup codes
                        here would be a reasonable product enhancement, but deciding what a
                        recovery credential may authorise is a security decision that belongs
                        server-side, not in this dialog - left as a TODO, out of scope here. */}
                    <CodePromptDialog
                        isOpen={disableOpen}
                        title={t('disableDialog.title')}
                        description={t('disableDialog.description')}
                        acceptLabel={t('disable')}
                        acceptColor="danger"
                        isLoading={disableLoading}
                        errorKey={disableErrorKey}
                        onCancel={() => setDisableOpen(false)}
                        onAccept={code => disableMutation({variables: {code}})}
                    />

                    <CodePromptDialog
                        isOpen={regenOpen}
                        title={t('regenDialog.title')}
                        description={t('regenDialog.description')}
                        acceptLabel={t('regenerate')}
                        isLoading={regenLoading}
                        errorKey={regenErrorKey}
                        onCancel={() => setRegenOpen(false)}
                        onAccept={code => regenMutation({variables: {code}})}
                    />

                    <BackupCodesDialog
                        isOpen={Boolean(backupCodes)}
                        codes={backupCodes || []}
                        onClose={() => setBackupCodes(null)}
                    />
                </div>
            )}
        />
    );
};

export default MyMfaSettings;

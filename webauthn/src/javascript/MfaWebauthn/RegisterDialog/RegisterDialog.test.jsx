import React from 'react';
import {describe, it, expect, vi, afterEach} from 'vitest';
import {render, screen, waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {MockedProvider} from '@apollo/client/testing';
import {GraphQLError} from 'graphql';
import RegisterDialog from './RegisterDialog';
import {StartRegistrationMutation, FinishRegistrationMutation} from '../MfaWebauthn.gql';
import {createCredential, isWebauthnSupported} from '../webauthnBrowser';

// RegisterDialog only needs the presentational shell from moonstone - render small native
// substitutes instead of the real design-system bundle, same rationale as the other admin
// screens' tests. Modal renders its children unconditionally while isOpen so tests can interact
// with the form (the real component already guards `if (!isOpen) return null` before reaching it).
vi.mock('@jahia/moonstone', () => ({
    Button: ({label, onClick, isDisabled, ...props}) => (
        <button type="button" disabled={isDisabled} onClick={onClick} {...props}>{label}</button>
    ),
    Typography: ({children, ...props}) => <span {...props}>{children}</span>,
    Input: ({value, onChange, ...props}) => <input value={value} onChange={onChange} {...props}/>,
    Modal: ({isOpen, children}) => (isOpen ? <div role="dialog">{children}</div> : null),
    ModalHeader: ({title}) => <h2>{title}</h2>,
    ModalBody: ({children}) => <div>{children}</div>,
    ModalFooter: ({children}) => <div>{children}</div>
}));

// The actual WebAuthn ceremony (navigator.credentials.create + base64url<->ArrayBuffer
// conversion) is a browser API boundary this component just calls through to - it is unit-tested
// on its own in webauthnBrowser.test.js. Stubbing it here keeps this test focused on
// RegisterDialog's own orchestration (busy state, nickname handling, error mapping) rather than
// re-proving the ceremony plumbing.
vi.mock('../webauthnBrowser', () => ({
    createCredential: vi.fn(),
    isWebauthnSupported: vi.fn()
}));

const START_MOCK = {
    request: {query: StartRegistrationMutation},
    result: {
        data: {
            upa: {
                mfaFactors: {
                    webauthn: {
                        startRegistration: {publicKeyCredentialCreationOptions: '{"publicKey":{}}'}
                    }
                }
            }
        }
    }
};

function finishMock(nickname) {
    return {
        request: {query: FinishRegistrationMutation, variables: {response: '{"id":"cred-1"}', nickname}},
        result: {
            data: {
                upa: {
                    mfaFactors: {
                        webauthn: {
                            finishRegistration: {
                                registered: true,
                                credentials: [{credentialId: 'cred-1', nickname, signCount: 0, createdAt: '0', lastUsedAt: null, transports: []}]
                            }
                        }
                    }
                }
            }
        }
    };
}

function renderDialog(mocks, props = {}) {
    return render(
        <MockedProvider mocks={mocks}>
            <RegisterDialog isOpen onClose={vi.fn()} onRegistered={vi.fn()} {...props}/>
        </MockedProvider>
    );
}

afterEach(() => {
    vi.resetAllMocks();
});

describe('RegisterDialog - unsupported browser', () => {
    it('shows the unsupported message and disables the confirm button', () => {
        isWebauthnSupported.mockReturnValue(false);
        renderDialog([]);

        expect(screen.getByTestId('webauthn-unsupported')).toBeInTheDocument();
        expect(screen.queryByTestId('webauthn-nickname-input')).not.toBeInTheDocument();
        expect(screen.getByTestId('webauthn-register-confirm')).toBeDisabled();
    });
});

describe('RegisterDialog - nickname field', () => {
    it('lets the admin type a nickname and submits it trimmed', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog([START_MOCK, finishMock('YubiKey')], {onRegistered});

        await user.type(screen.getByTestId('webauthn-nickname-input'), '  YubiKey  ');
        await user.click(screen.getByTestId('webauthn-register-confirm'));

        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
        expect(createCredential).toHaveBeenCalledWith('{"publicKey":{}}');
    });

    it('submits a null nickname when the admin leaves it blank', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog([START_MOCK, finishMock(null)], {onRegistered});

        await user.click(screen.getByTestId('webauthn-register-confirm'));

        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
    });
});

describe('RegisterDialog - in-flight state', () => {
    it('shows the in-progress label and disables Cancel/Confirm while the ceremony is running', async () => {
        isWebauthnSupported.mockReturnValue(true);
        let resolveCeremony;
        createCredential.mockReturnValue(new Promise(resolve => {
            resolveCeremony = resolve;
        }));
        const user = userEvent.setup();

        renderDialog([START_MOCK, finishMock(null)]);

        await user.click(screen.getByTestId('webauthn-register-confirm'));

        await waitFor(() => {
            expect(screen.getByTestId('webauthn-register-confirm')).toHaveTextContent('register.inProgress');
        });
        expect(screen.getByTestId('webauthn-register-confirm')).toBeDisabled();
        expect(screen.getByText('cancel')).toBeDisabled();

        resolveCeremony('{"id":"cred-1"}');
    });
});

describe('RegisterDialog - error paths', () => {
    it('maps a cancelled/timed-out ceremony (NotAllowedError) to the cancelled error message', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const notAllowed = new Error('timed out');
        notAllowed.name = 'NotAllowedError';
        createCredential.mockRejectedValue(notAllowed);
        const user = userEvent.setup();

        renderDialog([START_MOCK]);

        await user.click(screen.getByTestId('webauthn-register-confirm'));

        expect(await screen.findByTestId('webauthn-register-error')).toHaveTextContent('errors.cancelled');
    });

    it('maps any other ceremony failure to the generic failed error message', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockRejectedValue(new Error('boom'));
        const user = userEvent.setup();

        renderDialog([START_MOCK]);

        await user.click(screen.getByTestId('webauthn-register-confirm'));

        expect(await screen.findByTestId('webauthn-register-error')).toHaveTextContent('errors.failed');
    });

    it('surfaces the generic failed error when the server returns no creation options', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const noOptionsMock = {
            request: {query: StartRegistrationMutation},
            result: {
                data: {
                    upa: {mfaFactors: {webauthn: {startRegistration: {publicKeyCredentialCreationOptions: null}}}}
                }
            }
        };
        const user = userEvent.setup();

        renderDialog([noOptionsMock]);

        await user.click(screen.getByTestId('webauthn-register-confirm'));

        expect(await screen.findByTestId('webauthn-register-error')).toHaveTextContent('errors.failed');
        expect(createCredential).not.toHaveBeenCalled();
    });
});

describe('RegisterDialog - current password', () => {
    const RIGHT_PASSWORD = 'correct horse battery staple';
    const WRONG_PASSWORD = 'not my password';

    /** The first call: no variable at all, so no password. The server answers with `code`. */
    const startRefusedWithoutPassword = code => ({
        request: {query: StartRegistrationMutation},
        result: {errors: [new GraphQLError(code)]}
    });

    /** A call that carries exactly this password, and what the server answers. */
    const startWithPassword = (currentPassword, result) => ({
        request: {query: StartRegistrationMutation, variables: {currentPassword}},
        result
    });

    const PASSWORD_REQUIRED = startRefusedWithoutPassword('factor.webauthn.password_required');

    async function submitPassword(user, password) {
        const input = await screen.findByTestId('webauthn-password-input');
        await user.clear(input);
        await user.type(input, password);
        await user.click(screen.getByTestId('webauthn-register-confirm'));
    }

    it('sends no password on the first call and shows no password field', async () => {
        // START_MOCK only matches a call without variables: the registration completes, so the
        // first call carried no password. This is also the case of a platform whose operator
        // turned enrollment.requireCurrentPassword off.
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog([START_MOCK, finishMock(null)], {onRegistered});

        expect(screen.queryByTestId('webauthn-password-input')).not.toBeInTheDocument();
        await user.click(screen.getByTestId('webauthn-register-confirm'));

        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
        expect(screen.queryByTestId('webauthn-password-input')).not.toBeInTheDocument();
    });

    it('shows the password field, and no error, when the server answers password_required', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const user = userEvent.setup();

        renderDialog([PASSWORD_REQUIRED]);
        await user.click(screen.getByTestId('webauthn-register-confirm'));

        // No i18n instance is initialised in this test environment, so `t()` renders the raw key.
        // getByLabelText only finds the input through a programmatically associated <label>.
        const input = await screen.findByLabelText('register.passwordLabel');
        expect(input).toBe(screen.getByTestId('webauthn-password-input'));
        expect(input).toHaveAttribute('type', 'password');
        expect(input).toHaveAttribute('autocomplete', 'current-password');
        expect(screen.queryByTestId('webauthn-register-error')).not.toBeInTheDocument();
        expect(createCredential).not.toHaveBeenCalled();
    });

    it('keeps Register disabled until the password that the server asked for is typed', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const user = userEvent.setup();

        renderDialog([PASSWORD_REQUIRED]);
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        const input = await screen.findByTestId('webauthn-password-input');

        expect(screen.getByTestId('webauthn-register-confirm')).toBeDisabled();

        await user.type(input, 'x');

        expect(screen.getByTestId('webauthn-register-confirm')).toBeEnabled();
    });

    it('sends the password on the second call, then runs the ceremony', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog(
            [PASSWORD_REQUIRED, startWithPassword(RIGHT_PASSWORD, START_MOCK.result), finishMock(null)],
            {onRegistered}
        );
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await submitPassword(user, RIGHT_PASSWORD);

        // The second mock only matches a call whose variables are exactly {currentPassword}.
        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
        expect(createCredential).toHaveBeenCalledWith('{"publicKey":{}}');
    });

    it('sends the password when the user presses Enter in the field', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog(
            [PASSWORD_REQUIRED, startWithPassword(RIGHT_PASSWORD, START_MOCK.result), finishMock(null)],
            {onRegistered}
        );
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await user.type(await screen.findByTestId('webauthn-password-input'), `${RIGHT_PASSWORD}{Enter}`);

        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
    });

    it('shows an error and keeps the field when the server answers invalid_password', async () => {
        isWebauthnSupported.mockReturnValue(true);
        createCredential.mockResolvedValue('{"id":"cred-1"}');
        const onRegistered = vi.fn();
        const user = userEvent.setup();

        renderDialog(
            [
                PASSWORD_REQUIRED,
                startWithPassword(WRONG_PASSWORD, {errors: [new GraphQLError('factor.webauthn.invalid_password')]}),
                startWithPassword(RIGHT_PASSWORD, START_MOCK.result),
                finishMock(null)
            ],
            {onRegistered}
        );
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await submitPassword(user, WRONG_PASSWORD);

        const error = await screen.findByTestId('webauthn-register-error');
        expect(error).toHaveTextContent('errors.invalidPassword');
        expect(error).toHaveAttribute('role', 'alert');
        expect(screen.getByTestId('webauthn-password-input')).toHaveAccessibleDescription('errors.invalidPassword');
        expect(createCredential).not.toHaveBeenCalled();

        // The user can try again in the same dialog.
        await submitPassword(user, RIGHT_PASSWORD);

        await waitFor(() => expect(onRegistered).toHaveBeenCalledTimes(1));
    });

    it('shows the lockout error when the server answers locked_out', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const user = userEvent.setup();

        renderDialog([
            PASSWORD_REQUIRED,
            startWithPassword(WRONG_PASSWORD, {errors: [new GraphQLError('factor.webauthn.locked_out')]})
        ]);
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await submitPassword(user, WRONG_PASSWORD);

        expect(await screen.findByTestId('webauthn-register-error')).toHaveTextContent('errors.lockedOut');
        expect(screen.getByTestId('webauthn-password-input')).toBeInTheDocument();
    });

    it('drops the password once the server accepted it, even when the ceremony then fails', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const notAllowed = new Error('timed out');
        notAllowed.name = 'NotAllowedError';
        createCredential.mockRejectedValue(notAllowed);
        const user = userEvent.setup();

        renderDialog([PASSWORD_REQUIRED, startWithPassword(RIGHT_PASSWORD, START_MOCK.result)]);
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await submitPassword(user, RIGHT_PASSWORD);

        expect(await screen.findByTestId('webauthn-register-error')).toHaveTextContent('errors.cancelled');
        expect(screen.queryByTestId('webauthn-password-input')).not.toBeInTheDocument();
    });

    it('forgets the password when the dialog closes', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const user = userEvent.setup();
        const dialog = isOpen => (
            <MockedProvider mocks={[PASSWORD_REQUIRED]}>
                <RegisterDialog isOpen={isOpen} onClose={vi.fn()} onRegistered={vi.fn()}/>
            </MockedProvider>
        );

        const {rerender} = render(dialog(true));
        await user.click(screen.getByTestId('webauthn-register-confirm'));
        await user.type(await screen.findByTestId('webauthn-password-input'), RIGHT_PASSWORD);

        rerender(dialog(false));
        rerender(dialog(true));

        // A new attempt starts again without a password: the field is back only if the server asks.
        expect(screen.queryByTestId('webauthn-password-input')).not.toBeInTheDocument();
        expect(screen.getByTestId('webauthn-register-confirm')).toBeEnabled();
    });
});

describe('RegisterDialog - dismissal', () => {
    it('lets the admin cancel without registering anything', async () => {
        isWebauthnSupported.mockReturnValue(true);
        const onClose = vi.fn();
        const user = userEvent.setup();

        renderDialog([], {onClose});
        await user.click(screen.getByText('cancel'));

        expect(onClose).toHaveBeenCalledTimes(1);
        expect(createCredential).not.toHaveBeenCalled();
    });

    it('renders nothing when closed', () => {
        isWebauthnSupported.mockReturnValue(true);
        render(
            <MockedProvider mocks={[]}>
                <RegisterDialog isOpen={false} onClose={vi.fn()} onRegistered={vi.fn()}/>
            </MockedProvider>
        );

        expect(screen.queryByTestId('webauthn-register-dialog')).not.toBeInTheDocument();
    });
});

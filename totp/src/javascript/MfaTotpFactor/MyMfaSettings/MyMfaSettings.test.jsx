import React from 'react';
import {describe, it, expect, vi} from 'vitest';
import {render, screen, waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {MockedProvider} from '@apollo/client/testing';
import {GraphQLError} from 'graphql';
import MyMfaSettings from './MyMfaSettings';
import {StatusQuery, EnrollMutation} from '../MfaTotpFactor.gql';

// MyMfaSettings only needs the presentational shell from moonstone/moonstone-alpha - render small
// native substitutes instead of the real design-system bundle, same rationale as the other
// screens' tests. Modal renders its children unconditionally while isOpen so tests can interact
// with the dialogs.
vi.mock('@jahia/moonstone', () => ({
    Button: ({label, onClick, isDisabled, ...props}) => (
        <button type="button" disabled={isDisabled} onClick={onClick} {...props}>{label}</button>
    ),
    Header: ({title, mainActions}) => (
        <div>
            <h1>{title}</h1>
            {mainActions}
        </div>
    ),
    Typography: ({children, ...props}) => <span {...props}>{children}</span>,
    Chip: ({label}) => <span>{label}</span>,
    Loader: () => <div data-testid="loader">loading</div>,
    Input: ({value, onChange, ...props}) => <input value={value} onChange={onChange} {...props}/>,
    Modal: ({isOpen, children}) => (isOpen ? <div role="dialog">{children}</div> : null),
    ModalHeader: ({title}) => <h2>{title}</h2>,
    ModalBody: ({children}) => <div>{children}</div>,
    ModalFooter: ({children}) => <div>{children}</div>
}));

vi.mock('@jahia/moonstone-alpha', () => ({
    ContentLayout: ({header, content}) => <div>{header}{content}</div>
}));

// The QR code is not what these tests are about, and jsdom has no canvas to draw it on.
vi.mock('qrcode.react', () => ({
    QRCodeCanvas: ({value}) => <div data-testid="mock-qr" data-value={value}/>
}));

const RIGHT_PASSWORD = 'correct horse battery staple';
const WRONG_PASSWORD = 'not my password';

const STATUS_NOT_ENROLLED = {
    request: {query: StatusQuery},
    result: {data: {mfaTotp: {status: {enrolled: false, hasBackupCodes: false, remainingBackupCodes: 0}}}}
};

const ENROLLED = {
    data: {
        upa: {
            mfaFactors: {
                totp: {
                    enroll: {
                        secret: 'JBSWY3DPEHPK3PXP',
                        otpauthUri: 'otpauth://totp/Jahia:alice?secret=JBSWY3DPEHPK3PXP',
                        issuer: 'Jahia',
                        accountName: 'alice'
                    }
                }
            }
        }
    }
};

/** What the server answers when it refuses a call: a top-level GraphQL error with the code. */
const refusal = code => ({errors: [new GraphQLError(code)]});

/**
 * Renders the page with an enroll mutation that answers each call with the next entry of
 * `answers`. Returns the spy that received the variables of each call, in order.
 */
function renderSettings(...answers) {
    const enrollCalls = vi.fn();
    answers.forEach(answer => enrollCalls.mockReturnValueOnce(answer));
    const enrollMock = {
        request: {query: EnrollMutation},
        variableMatcher: () => true,
        result: enrollCalls,
        maxUsageCount: answers.length
    };
    render(
        <MockedProvider mocks={[STATUS_NOT_ENROLLED, enrollMock]}>
            <MyMfaSettings/>
        </MockedProvider>
    );
    return enrollCalls;
}

async function clickEnable(user) {
    await user.click(await screen.findByTestId('enable-mfa-btn'));
}

async function submitPassword(user, password) {
    const input = await screen.findByTestId('password-prompt-input');
    await user.clear(input);
    await user.type(input, password);
    await user.click(screen.getByTestId('password-prompt-accept-btn'));
}

describe('MyMfaSettings - current password at enrolment', () => {
    it('sends no password on the first call', async () => {
        const user = userEvent.setup();
        const enrollCalls = renderSettings(refusal('factor.totp.password_required'));

        await clickEnable(user);

        await waitFor(() => expect(enrollCalls).toHaveBeenCalledTimes(1));
        expect(enrollCalls).toHaveBeenCalledWith({force: false});
    });

    it('starts the enrolment without a password prompt when the server asks for none', async () => {
        // The operator turned enrollment.requireCurrentPassword off: the first call succeeds.
        const user = userEvent.setup();
        const enrollCalls = renderSettings(ENROLLED);

        await clickEnable(user);

        expect(await screen.findByTestId('enroll-secret')).toHaveTextContent('JBSWY3DPEHPK3PXP');
        expect(screen.queryByTestId('password-prompt-input')).not.toBeInTheDocument();
        expect(enrollCalls).toHaveBeenCalledTimes(1);
    });

    it('shows the password field, and no error, when the server answers password_required', async () => {
        const user = userEvent.setup();
        renderSettings(refusal('factor.totp.password_required'));

        await clickEnable(user);

        expect(await screen.findByLabelText('passwordDialog.label')).toHaveAttribute('type', 'password');
        expect(screen.queryByTestId('mfa-error')).not.toBeInTheDocument();
        expect(screen.queryByTestId('password-prompt-error')).not.toBeInTheDocument();
        expect(screen.queryByTestId('enroll-secret')).not.toBeInTheDocument();
    });

    it('sends the password on the second call, then starts the enrolment', async () => {
        const user = userEvent.setup();
        const enrollCalls = renderSettings(refusal('factor.totp.password_required'), ENROLLED);

        await clickEnable(user);
        await submitPassword(user, RIGHT_PASSWORD);

        expect(await screen.findByTestId('enroll-secret')).toHaveTextContent('JBSWY3DPEHPK3PXP');
        expect(enrollCalls).toHaveBeenCalledTimes(2);
        expect(enrollCalls).toHaveBeenNthCalledWith(2, {force: false, currentPassword: RIGHT_PASSWORD});
        // The password prompt is gone once the server accepted the password.
        expect(screen.queryByTestId('password-prompt-input')).not.toBeInTheDocument();
    });

    it('shows an error and keeps the field when the server answers invalid_password', async () => {
        const user = userEvent.setup();
        const enrollCalls = renderSettings(
            refusal('factor.totp.password_required'),
            refusal('factor.totp.invalid_password'),
            ENROLLED
        );

        await clickEnable(user);
        await submitPassword(user, WRONG_PASSWORD);

        expect(await screen.findByTestId('password-prompt-error')).toHaveTextContent('errors.invalidPassword');
        expect(screen.getByTestId('password-prompt-input')).toBeInTheDocument();
        expect(screen.queryByTestId('enroll-secret')).not.toBeInTheDocument();
        // The error belongs to the dialog: it does not leak under the page header.
        expect(screen.queryByTestId('mfa-error')).not.toBeInTheDocument();

        // The user can try again in the same dialog.
        await submitPassword(user, RIGHT_PASSWORD);

        expect(await screen.findByTestId('enroll-secret')).toBeInTheDocument();
        expect(enrollCalls).toHaveBeenNthCalledWith(3, {force: false, currentPassword: RIGHT_PASSWORD});
    });

    it('shows the lockout error in the dialog when the server answers locked_out', async () => {
        const user = userEvent.setup();
        renderSettings(refusal('factor.totp.password_required'), refusal('factor.totp.locked_out'));

        await clickEnable(user);
        await submitPassword(user, WRONG_PASSWORD);

        expect(await screen.findByTestId('password-prompt-error')).toHaveTextContent('errors.lockedOut');
        expect(screen.getByTestId('password-prompt-input')).toBeInTheDocument();
    });

    it('forgets the password and the error when the user cancels the prompt', async () => {
        const user = userEvent.setup();
        renderSettings(
            refusal('factor.totp.password_required'),
            refusal('factor.totp.invalid_password'),
            refusal('factor.totp.password_required')
        );

        await clickEnable(user);
        await submitPassword(user, WRONG_PASSWORD);
        await screen.findByTestId('password-prompt-error');
        await user.click(screen.getByText('cancel'));

        expect(screen.queryByTestId('password-prompt-input')).not.toBeInTheDocument();

        // A new attempt starts from an empty field, with no stale error.
        await clickEnable(user);

        expect(await screen.findByTestId('password-prompt-input')).toHaveValue('');
        expect(screen.queryByTestId('password-prompt-error')).not.toBeInTheDocument();
    });

    it('shows an error of the first call on the page, not in a prompt', async () => {
        const user = userEvent.setup();
        renderSettings(refusal('factor.totp.locked_out'));

        await clickEnable(user);

        expect(await screen.findByTestId('mfa-error')).toHaveTextContent('errors.lockedOut');
        expect(screen.queryByTestId('password-prompt-input')).not.toBeInTheDocument();
    });
});

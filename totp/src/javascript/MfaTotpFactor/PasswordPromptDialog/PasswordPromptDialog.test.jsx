import React from 'react';
import {describe, it, expect, vi} from 'vitest';
import {render, screen} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import PasswordPromptDialog from './PasswordPromptDialog';

// PasswordPromptDialog only needs the presentational shell from moonstone - render small native
// substitutes instead of the real design-system bundle, same rationale as the other dialogs'
// tests. Modal renders its children unconditionally while isOpen so tests can interact with the
// form (the real component already guards `if (!isOpen) return null` before reaching it).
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

const TYPED_PASSWORD = 'correct horse battery staple';

function renderDialog(props = {}) {
    return render(<PasswordPromptDialog isOpen onCancel={vi.fn()} onAccept={vi.fn()} {...props}/>);
}

describe('PasswordPromptDialog - the password field', () => {
    it('is a password input with a visible label that the browser can fill in', () => {
        renderDialog();

        // No i18n instance is initialised in this test environment, so `t()` renders the raw key.
        // getByLabelText only finds the input through a programmatically associated <label>.
        const input = screen.getByLabelText('passwordDialog.label');
        expect(input).toBe(screen.getByTestId('password-prompt-input'));
        expect(input).toHaveAttribute('type', 'password');
        expect(input).toHaveAttribute('autocomplete', 'current-password');
    });

    it('renders nothing when closed', () => {
        renderDialog({isOpen: false});

        expect(screen.queryByTestId('password-prompt-input')).not.toBeInTheDocument();
    });

    it('forgets the typed password when the dialog closes', async () => {
        const user = userEvent.setup();
        const {rerender} = renderDialog();
        await user.type(screen.getByTestId('password-prompt-input'), TYPED_PASSWORD);

        rerender(<PasswordPromptDialog isOpen={false} onCancel={vi.fn()} onAccept={vi.fn()}/>);
        rerender(<PasswordPromptDialog isOpen onCancel={vi.fn()} onAccept={vi.fn()}/>);

        expect(screen.getByTestId('password-prompt-input')).toHaveValue('');
    });
});

describe('PasswordPromptDialog - submission', () => {
    it('keeps Accept disabled until a password has been typed', async () => {
        const user = userEvent.setup();
        renderDialog();

        expect(screen.getByTestId('password-prompt-accept-btn')).toBeDisabled();

        await user.type(screen.getByTestId('password-prompt-input'), 'x');

        expect(screen.getByTestId('password-prompt-accept-btn')).toBeEnabled();
    });

    it('submits exactly the password the user typed', async () => {
        const user = userEvent.setup();
        const onAccept = vi.fn();
        renderDialog({onAccept});

        await user.type(screen.getByTestId('password-prompt-input'), TYPED_PASSWORD);
        await user.click(screen.getByTestId('password-prompt-accept-btn'));

        expect(onAccept).toHaveBeenCalledTimes(1);
        expect(onAccept).toHaveBeenCalledWith(TYPED_PASSWORD);
    });

    it('submits when the user presses Enter in the field', async () => {
        const user = userEvent.setup();
        const onAccept = vi.fn();
        renderDialog({onAccept});

        await user.type(screen.getByTestId('password-prompt-input'), `${TYPED_PASSWORD}{Enter}`);

        expect(onAccept).toHaveBeenCalledTimes(1);
        expect(onAccept).toHaveBeenCalledWith(TYPED_PASSWORD);
    });

    it('does not submit an empty password on Enter', async () => {
        const user = userEvent.setup();
        const onAccept = vi.fn();
        renderDialog({onAccept});

        await user.type(screen.getByTestId('password-prompt-input'), '{Enter}');

        expect(onAccept).not.toHaveBeenCalled();
    });

    it('does not submit again while a submission is in flight', async () => {
        const user = userEvent.setup();
        const onAccept = vi.fn();
        renderDialog({onAccept, isLoading: true});

        await user.type(screen.getByTestId('password-prompt-input'), `${TYPED_PASSWORD}{Enter}`);

        expect(screen.getByTestId('password-prompt-accept-btn')).toBeDisabled();
        expect(onAccept).not.toHaveBeenCalled();
    });

    it('lets the user cancel without submitting anything', async () => {
        const user = userEvent.setup();
        const onAccept = vi.fn();
        const onCancel = vi.fn();
        renderDialog({onAccept, onCancel});

        await user.type(screen.getByTestId('password-prompt-input'), TYPED_PASSWORD);
        await user.click(screen.getByText('cancel'));

        expect(onCancel).toHaveBeenCalledTimes(1);
        expect(onAccept).not.toHaveBeenCalled();
    });
});

describe('PasswordPromptDialog - error', () => {
    it('announces the error and ties it to the field', () => {
        renderDialog({errorKey: 'errors.invalidPassword'});

        const error = screen.getByTestId('password-prompt-error');
        expect(error).toHaveTextContent('errors.invalidPassword');
        expect(error).toHaveAttribute('role', 'alert');
        expect(screen.getByTestId('password-prompt-input')).toHaveAccessibleDescription('errors.invalidPassword');
    });

    it('shows no error region when there is no error', () => {
        renderDialog();

        expect(screen.queryByTestId('password-prompt-error')).not.toBeInTheDocument();
        expect(screen.getByTestId('password-prompt-input')).not.toHaveAttribute('aria-describedby');
    });
});

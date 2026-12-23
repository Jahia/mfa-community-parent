import React from 'react';
import {describe, it, expect, vi} from 'vitest';
import {render, screen, waitFor} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {MockedProvider} from '@apollo/client/testing';
import {GraphQLError} from 'graphql';
import DeleteCredentialDialog from './DeleteCredentialDialog';
import {DeleteCredentialMutation} from '../MfaWebauthn.gql';

// Small native substitutes for the design system, as in the other dialog tests.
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

const PASSKEY = {credentialId: 'cred-1', nickname: 'Laptop'};
const TYPED = 'what-the-user-typed';

function removal(variables, result) {
    return {request: {query: DeleteCredentialMutation, variables}, result};
}

const removed = {data: {upa: {mfaFactors: {webauthn: {deleteCredential: true}}}}};
const refused = code => ({errors: [new GraphQLError(code)]});
const FIRST_CALL = {credentialId: 'cred-1'};
const CALL_WITH_PROOF = {credentialId: 'cred-1', currentPassword: TYPED};

function renderDialog(mocks, props = {}) {
    const handlers = {onClose: vi.fn(), onDeleted: vi.fn(), ...props};
    render(
        <MockedProvider mocks={mocks}>
            <DeleteCredentialDialog credential={PASSKEY} {...handlers}/>
        </MockedProvider>
    );
    return handlers;
}

describe('DeleteCredentialDialog', () => {
    it('removes the passkey on the first call when the server asks for no proof', async () => {
        const {onDeleted} = renderDialog([removal(FIRST_CALL, removed)]);

        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));

        await waitFor(() => expect(onDeleted).toHaveBeenCalled());
        expect(screen.queryByTestId('webauthn-delete-password-input')).not.toBeInTheDocument();
    });

    it('shows the field, and no error, when the server asks for the current password', async () => {
        const {onDeleted} = renderDialog([removal(FIRST_CALL, refused('factor.webauthn.password_required'))]);

        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));

        expect(await screen.findByTestId('webauthn-delete-password-input')).toBeInTheDocument();
        expect(screen.queryByTestId('webauthn-delete-error')).not.toBeInTheDocument();
        expect(screen.getByTestId('webauthn-delete-confirm')).toBeDisabled();
        expect(onDeleted).not.toHaveBeenCalled();
    });

    it('sends the typed value on the second call, then reports the removal', async () => {
        const {onDeleted} = renderDialog([
            removal(FIRST_CALL, refused('factor.webauthn.password_required')),
            removal(CALL_WITH_PROOF, removed)
        ]);

        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));
        await userEvent.type(await screen.findByTestId('webauthn-delete-password-input'), TYPED);
        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));

        await waitFor(() => expect(onDeleted).toHaveBeenCalled());
    });

    it('keeps the field and shows an error when the value is not the current password', async () => {
        const {onDeleted} = renderDialog([
            removal(FIRST_CALL, refused('factor.webauthn.password_required')),
            removal(CALL_WITH_PROOF, refused('factor.webauthn.invalid_password'))
        ]);

        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));
        await userEvent.type(await screen.findByTestId('webauthn-delete-password-input'), TYPED);
        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));

        expect(await screen.findByTestId('webauthn-delete-error')).toHaveTextContent('errors.invalidPassword');
        expect(screen.getByTestId('webauthn-delete-password-input')).toBeInTheDocument();
        expect(onDeleted).not.toHaveBeenCalled();
    });

    it('shows the lockout error when the server answers locked_out', async () => {
        renderDialog([removal(FIRST_CALL, refused('factor.webauthn.locked_out'))]);

        await userEvent.click(screen.getByTestId('webauthn-delete-confirm'));

        expect(await screen.findByTestId('webauthn-delete-error')).toHaveTextContent('errors.lockedOut');
    });

    it('lets the user cancel without removing anything', async () => {
        const {onClose, onDeleted} = renderDialog([]);

        await userEvent.click(screen.getByText('cancel'));

        expect(onClose).toHaveBeenCalled();
        expect(onDeleted).not.toHaveBeenCalled();
    });
});

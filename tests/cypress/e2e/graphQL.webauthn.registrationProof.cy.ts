/**
 * The current password at a self-service WebAuthn registration (MfaEnrollmentProof, policy
 * enrollment.requireCurrentPassword, on by default).
 *
 * A signed-in user must always give their current password to webauthn.startRegistration. The
 * password is the proof of identity of this operation.
 *
 *   - no password            → factor.webauthn.password_required, no creation options
 *   - a wrong password       → factor.webauthn.invalid_password, no creation options
 *   - the right password     → the navigator.credentials.create() options
 *
 * Only startRegistration is called: it needs no authenticator and no secure context. The whole
 * ceremony as a signed-in user is in ui.settings.webauthn. Every test runs as a fresh NON-root
 * user. The registration in the middle of a login needs no password: ui.webauthn.registerAtLogin
 * proves it (the inline form has no password field).
 */
import {jfaker, deleteUser} from '@jahia/cypress';
import {createUserForMFA, firstErrorMessage, startRegistration} from './utils';

describe('WebAuthn registration - current password of a signed-in user', () => {
    let usr: string;
    let pwd: string;

    beforeEach(() => {
        usr = jfaker.internet.username();
        pwd = jfaker.internet.password();
        createUserForMFA(usr, pwd, jfaker.internet.email());
        cy.apolloClient({username: usr, password: pwd});
    });

    afterEach(() => {
        try { deleteUser(usr); } catch (e) { /* ignore */ }
    });

    it('answers password_required, and no options, when a signed-in user sends no password', () => {
        startRegistration().then(response => {
            expect(firstErrorMessage(response), 'startRegistration without a password')
                .to.match(/factor\.webauthn\.password_required/);
            expect(response?.data?.upa?.mfaFactors?.webauthn?.startRegistration, 'no options without the password')
                .to.not.exist;
        });
    });

    it('answers invalid_password, and no options, when the password is wrong', () => {
        startRegistration(`${pwd}-wrong`).then(response => {
            expect(firstErrorMessage(response), 'startRegistration with a wrong password')
                .to.match(/factor\.webauthn\.invalid_password/);
            expect(response?.data?.upa?.mfaFactors?.webauthn?.startRegistration, 'no options with a wrong password')
                .to.not.exist;
        });
    });

    it('returns the creation options when the password is the current one', () => {
        startRegistration(pwd).then(response => {
            expect(firstErrorMessage(response), 'startRegistration with the current password').to.be.undefined;
            const options = response?.data?.upa?.mfaFactors?.webauthn?.startRegistration?.publicKeyCredentialCreationOptions;
            expect(options, 'creation options JSON').to.be.a('string').and.have.length.greaterThan(10);
        });
    });
});

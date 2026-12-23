/**
 * Live-site self-service MFA panel (totpui:mfaSettings) — WebAuthn section, as a logged-in user.
 *
 * Drives the passkey lifecycle from a front-end page: add (registration ceremony via a CDP virtual
 * authenticator), rename, and remove. Post-auth registration completes directly (no assertion
 * "second touch" like the login flow). RP id is pointed at `jahia` because the browser runs on
 * http://jahia:8080 inside the compose network.
 *
 * A signed-in user gives the current password to add a passkey (policy
 * enrollment.requireCurrentPassword, on by default): the panel shows the password prompt once the
 * server answered factor.webauthn.password_required. The removal of a passkey asks for it the same way.
 */
import {deleteSite, deleteUser, jfaker} from '@jahia/cypress';
import {
    addVirtualAuthenticator,
    createSiteWithMfaSettingsPage,
    createUserForMFA,
    getMfaSettingsPageURL,
    setWebauthnRpId,
} from './utils';

const SITE_KEY = 'sample-mfa-settings';

describe('MFA self-service settings UI — WebAuthn', () => {
    let username: string;
    let password: string;

    before(() => {
        createSiteWithMfaSettingsPage(SITE_KEY);
        setWebauthnRpId('jahia');
    });

    after(() => {
        setWebauthnRpId('localhost');
        try {
            deleteSite(SITE_KEY);
        } catch (_e) {
            // ignore
        }
    });

    beforeEach(() => {
        username = jfaker.internet.username();
        password = jfaker.internet.password();
        createUserForMFA(username, password, jfaker.internet.email());
        cy.login(username, password);
        addVirtualAuthenticator();
        cy.visit(getMfaSettingsPageURL(SITE_KEY));
        cy.get('[data-testid="mfa-webauthn-section"]', {timeout: 30000}).should('be.visible');
    });

    afterEach(() => {
        cy.logout();
        try {
            deleteUser(username);
        } catch (_e) {
            // ignore
        }
    });

    it('adds, renames, then removes a passkey', () => {
        // Start empty.
        cy.get('[data-testid="mfa-webauthn-empty"]', {timeout: 30000}).should('be.visible');

        // Add: the server asks a signed-in user for the current password first (the first
        // startRegistration call carries none, the answer is factor.webauthn.password_required).
        cy.get('[data-testid="mfa-webauthn-add"]').click();
        cy.get('[data-testid="mfa-webauthn-password-input"]', {timeout: 15000})
            .should('be.visible')
            .and('have.attr', 'type', 'password')
            .and('have.attr', 'autocomplete', 'current-password');
        cy.get('label[for="mfa-webauthn-password-input"]').should('be.visible');

        // A wrong password: an announced error, and the field is still there.
        cy.get('[data-testid="mfa-webauthn-password-input"]').type(`${password}-wrong`);
        cy.get('[data-testid="mfa-webauthn-password-submit"]').click();
        cy.get('#mfa-webauthn-password-error [role="alert"]', {timeout: 15000})
            .should('be.visible')
            .and('contain', 'Incorrect password');

        // The right password starts the ceremony: the virtual authenticator auto-answers it.
        cy.get('[data-testid="mfa-webauthn-password-input"]').clear().type(password);
        cy.get('[data-testid="mfa-webauthn-password-submit"]').click();
        cy.get('[data-testid="mfa-webauthn-credentials"]', {timeout: 30000}).should('be.visible');
        cy.get('[data-testid="mfa-webauthn-name"]').should('have.length', 1);

        // Rename.
        cy.get('[data-testid="mfa-webauthn-rename"]').click();
        cy.get('[data-testid="mfa-webauthn-rename-input"]').clear().type('My laptop');
        cy.get('[data-testid="mfa-webauthn-rename-save"]').click();
        cy.get('[data-testid="mfa-webauthn-name"]', {timeout: 15000}).should('contain', 'My laptop');

        // Remove (the window.confirm is auto-accepted): the server asks for the current password
        // again, as for the start of a registration.
        cy.on('window:confirm', () => true);
        cy.get('[data-testid="mfa-webauthn-remove"]').click();
        cy.get('[data-testid="mfa-webauthn-password-input"]', {timeout: 15000}).should('be.visible');
        cy.contains('Enter your current password to remove the passkey.').should('be.visible');
        cy.get('[data-testid="mfa-webauthn-password-input"]').type(password);
        cy.get('[data-testid="mfa-webauthn-password-submit"]').click();
        cy.get('[data-testid="mfa-webauthn-empty"]', {timeout: 15000}).should('be.visible');
    });
});

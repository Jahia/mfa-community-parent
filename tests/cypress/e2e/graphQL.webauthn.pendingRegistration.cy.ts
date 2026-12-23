/**
 * A pending passkey registration serves one finish only, whatever its outcome.
 *
 * A NON-root user, signed in with the login form, starts a registration, then sends a response
 * that the server rejects. A second finish with the same session finds no pending registration:
 * the user starts a new one. The lifetime of 5 minutes, the user and the mode of a pending registration are
 * covered by WebAuthnPendingRegistrationTest.
 */
import {jfaker, deleteUser} from '@jahia/cypress';
import {createUserForMFA} from './utils';

const START = 'mutation Start($currentPassword: String) { upa { mfaFactors { webauthn { '
    + 'startRegistration(currentPassword: $currentPassword) { publicKeyCredentialCreationOptions } } } } }';
const FINISH = 'mutation Finish($response: String!) { upa { mfaFactors { webauthn { '
    + 'finishRegistration(response: $response) { registered } } } } }';

/** A response that is well-formed JSON but carries no valid attestation. */
const UNUSABLE_RESPONSE = JSON.stringify({
    id: 'AQIDBA',
    rawId: 'AQIDBA',
    type: 'public-key',
    response: {clientDataJSON: 'AQIDBA', attestationObject: 'AQIDBA'},
    clientExtensionResults: {}
});

/** One GraphQL call in the HTTP session of the signed-in user. */
function call(query: string, variables: Record<string, unknown>): Cypress.Chainable<any> {
    return cy.request({
        method: 'POST',
        url: '/modules/graphql',
        headers: {'Content-Type': 'application/json'},
        body: {query, variables},
        failOnStatusCode: false
    }).then(response => response.body);
}

describe('WebAuthn registration - one finish per pending registration', () => {
    let usr: string;
    let pwd: string;

    beforeEach(() => {
        usr = jfaker.internet.username();
        pwd = jfaker.internet.password();
        createUserForMFA(usr, pwd, jfaker.internet.email());
        cy.login(usr, pwd);
    });

    afterEach(() => {
        try { deleteUser(usr); } catch (e) { /* ignore */ }
    });

    it('finds no pending registration after a rejected finish', () => {
        call(START, {currentPassword: pwd}).then(body => {
            expect(body?.errors, 'the registration starts').to.be.undefined;
            expect(body?.data?.upa?.mfaFactors?.webauthn?.startRegistration?.publicKeyCredentialCreationOptions).to.be.a('string');
        });

        call(FINISH, {response: UNUSABLE_RESPONSE}).then(body => {
            expect(body?.errors?.[0]?.message, 'the response is rejected')
                .to.match(/factor\.webauthn\.(registration_failed|internal_error)/);
        });

        call(FINISH, {response: UNUSABLE_RESPONSE}).then(body => {
            expect(body?.errors?.[0]?.message, 'the first finish used the pending registration')
                .to.match(/factor\.webauthn\.no_registration_state/);
        });
    });
});

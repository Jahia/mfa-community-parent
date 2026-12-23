/**
 * The removal of a passkey asks a signed-in user for the current password, the proof of the start
 * of a registration (policy enrollment.requireCurrentPassword, on by default).
 *
 * The passkey of a NON-root user is written as root, the way the credential store keeps it, so
 * no browser authenticator is needed. The user then calls deleteCredential: without a password,
 * with a wrong one, then with the right one.
 */
import gql from 'graphql-tag';
import {jfaker, deleteUser} from '@jahia/cypress';
import {createUserForMFA, firstErrorMessage} from './utils';

const PASSKEY = 'AQIDBA';

const DELETE = gql`
    mutation Delete($credentialId: String!, $currentPassword: String) {
        upa { mfaFactors { webauthn {
            deleteCredential(credentialId: $credentialId, currentPassword: $currentPassword)
        } } }
    }
`;
const STATUS = gql`query { mfaWebauthn { status { registered credentials { credentialId } } } }`;

/** Runs a script in the groovy console as root and returns its result. */
function rootGroovy(script: string): Cypress.Chainable<string> {
    return cy.request({
        method: 'POST',
        url: '/modules/tools/groovyConsole.jsp',
        auth: {user: 'root', pass: Cypress.env('SUPER_USER_PASSWORD') as string},
        form: true,
        body: {script, runScript: 'true'}
    }).then(response => {
        const match = /<strong>Result:<\/strong>[\s\S]*?<pre>([\s\S]*?)<\/pre>/.exec(response.body as string);
        return match ? match[1].trim() : '';
    });
}

function givePasskey(username: string) {
    // Through the credential store, which writes the passkey where the module reads it.
    return rootGroovy(`
import org.jahia.osgi.BundleUtils
def store = BundleUtils.getOsgiService("org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore", null)
def builder = store.class.classLoader
        .loadClass("org.jahia.modules.upa.mfa.webauthn.WebAuthnCredentialStore\\$NewCredential")
        .getMethod("builder").invoke(null)
store.addCredential("${username}", builder.credentialIdB64("${PASSKEY}").publicKeyCoseB64("${PASSKEY}").signCount(0L).build())
return "ok"
`).then(result => expect(result, 'the passkey is written').to.eq('ok'));
}

function removePasskey(currentPassword?: string) {
    return cy.apollo({mutation: DELETE, variables: {credentialId: PASSKEY, currentPassword}, errorPolicy: 'all'});
}

function passkeys(): Cypress.Chainable<string[]> {
    return cy.apollo({query: STATUS, fetchPolicy: 'no-cache', errorPolicy: 'all'}).then(r => {
        const credentials: Array<{credentialId: string}> = r?.data?.mfaWebauthn?.status?.credentials ?? [];
        return credentials.map(c => c.credentialId);
    });
}

describe('WebAuthn - current password at the removal of a passkey', () => {
    let usr: string;
    let pwd: string;

    beforeEach(() => {
        usr = jfaker.internet.username();
        pwd = jfaker.internet.password();
        createUserForMFA(usr, pwd, jfaker.internet.email());
        givePasskey(usr);
        cy.apolloClient({username: usr, password: pwd});
    });

    afterEach(() => {
        try { deleteUser(usr); } catch (e) { /* ignore */ }
    });

    it('keeps the passkey until the user gives the current password', () => {
        passkeys().should('deep.equal', [PASSKEY]);

        removePasskey().then(response => {
            expect(firstErrorMessage(response)).to.match(/factor\.webauthn\.password_required/);
        });
        passkeys().should('deep.equal', [PASSKEY]);

        removePasskey(`${pwd}-wrong`).then(response => {
            expect(firstErrorMessage(response)).to.match(/factor\.webauthn\.invalid_password/);
        });
        passkeys().should('deep.equal', [PASSKEY]);

        removePasskey(pwd).then(response => {
            expect(firstErrorMessage(response), 'the right password').to.be.undefined;
            expect(response?.data?.upa?.mfaFactors?.webauthn?.deleteCredential).to.eq(true);
        });
        passkeys().should('deep.equal', []);
    });
});

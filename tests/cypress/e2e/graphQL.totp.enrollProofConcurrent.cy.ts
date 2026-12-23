/**
 * The lockout of the current password at a self-service TOTP enrollment counts each attempt once,
 * also when the attempts of one user arrive at the same time.
 *
 * A signed-in NON-root user sends 12 wrong passwords to totp.enroll in parallel. The lockout of the
 * factor is 5 failures in 10 minutes: at most 5 answers are invalid_password, every other answer is
 * locked_out, and the right password is refused afterwards because the window is full.
 */
import {jfaker, deleteUser} from '@jahia/cypress';
import {createUserForMFA, enroll, firstErrorMessage} from './utils';

const PARALLEL_CALLS = 12;
const LOCKOUT_THRESHOLD = 5;

const ENROLL = 'mutation Enroll($currentPassword: String) { upa { mfaFactors { totp { '
    + 'enroll(currentPassword: $currentPassword) { secret } } } } }';

/** Sends every call at once from the browser, with the Basic credentials of the user. */
function enrollInParallel(username: string, password: string, wrongPasswords: string[]): Cypress.Chainable<string[]> {
    const authorization = `Basic ${btoa(`${username}:${password}`)}`;
    const calls = wrongPasswords.map(wrongPassword => fetch('/modules/graphql', {
        method: 'POST',
        headers: {'Content-Type': 'application/json', Authorization: authorization},
        body: JSON.stringify({query: ENROLL, variables: {currentPassword: wrongPassword}})
    }).then(response => response.json()).then(body => body?.errors?.[0]?.message ?? 'no error'));
    return cy.wrap(Promise.all(calls), {timeout: 60000});
}

describe('TOTP enrollment - one count per attempt of the current password', () => {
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

    it('checks at most 5 wrong passwords when 12 arrive at the same time', () => {
        const wrongPasswords = Array.from({length: PARALLEL_CALLS}, (_, i) => `${pwd}-wrong-${i}`);

        enrollInParallel(usr, pwd, wrongPasswords).then(answers => {
            const checked = answers.filter(answer => /factor\.totp\.invalid_password/.test(answer)).length;
            const refused = answers.filter(answer => /factor\.totp\.locked_out/.test(answer)).length;
            expect(checked, `wrong passwords checked: ${JSON.stringify(answers)}`).to.be.at.most(LOCKOUT_THRESHOLD);
            expect(checked + refused, 'every call is either checked or refused').to.eq(PARALLEL_CALLS);
        });

        enroll({currentPassword: pwd}).then(response => {
            expect(firstErrorMessage(response), 'the window is full').to.match(/factor\.totp\.locked_out/);
        });
    });
});

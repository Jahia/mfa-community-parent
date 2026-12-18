/**
 * The current password at a self-service TOTP enrollment (MfaEnrollmentProof, policy
 * enrollment.requireCurrentPassword, on by default).
 *
 * A signed-in user who has no TOTP factor must give their current password to totp.enroll. The
 * password is the proof of identity of this operation.
 *
 *   - no password            → factor.totp.password_required, no secret, nothing counted
 *   - a wrong password       → factor.totp.invalid_password, no secret
 *   - the right password     → a secret
 *
 * Every test runs as a fresh NON-root user. The enrollment in the middle of a login needs no
 * password: ui.totp.enrollAtLogin proves it (the inline form has no password field).
 */
import {jfaker, deleteUser} from '@jahia/cypress';
import {createUserForMFA, enroll, firstErrorMessage} from './utils';

/** One more than the lockout threshold of the factor (5 failures in 10 minutes). */
const CALLS_PAST_THE_LOCKOUT_THRESHOLD = 6;

describe('TOTP enrollment - current password of a signed-in user', () => {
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

    it('answers password_required, and no secret, when a signed-in user sends no password', () => {
        enroll().then(response => {
            expect(firstErrorMessage(response), 'enroll without a password').to.match(/factor\.totp\.password_required/);
            expect(response?.data?.upa?.mfaFactors?.totp?.enroll, 'no secret without the password').to.not.exist;
        });
    });

    it('answers invalid_password, and no secret, when the password is wrong', () => {
        enroll({currentPassword: `${pwd}-wrong`}).then(response => {
            expect(firstErrorMessage(response), 'enroll with a wrong password').to.match(/factor\.totp\.invalid_password/);
            expect(response?.data?.upa?.mfaFactors?.totp?.enroll, 'no secret with a wrong password').to.not.exist;
        });
    });

    it('returns a secret when the password is the current one', () => {
        enroll({currentPassword: pwd}).then(response => {
            expect(firstErrorMessage(response), 'enroll with the current password').to.be.undefined;
            const enr = response?.data?.upa?.mfaFactors?.totp?.enroll;
            expect(enr.secret, 'secret should be present').to.be.a('string').and.have.length.greaterThan(10);
            expect(enr.otpauthUri).to.match(/^otpauth:\/\/totp\//);
            expect(enr.accountName).to.eq(usr);
        });
    });

    it('does not count a call without a password in the lockout', () => {
        // The client calls without a password first, to learn whether the server wants one. If
        // these calls were counted, the progressive flow itself would lock the user out.
        for (let i = 0; i < CALLS_PAST_THE_LOCKOUT_THRESHOLD; i++) {
            enroll().then(response => {
                expect(firstErrorMessage(response), `call ${i + 1} without a password`).to.match(/factor\.totp\.password_required/);
            });
        }

        enroll({currentPassword: pwd}).then(response => {
            expect(firstErrorMessage(response), 'the current password still works').to.be.undefined;
            expect(response?.data?.upa?.mfaFactors?.totp?.enroll?.secret).to.be.a('string');
        });
    });
});

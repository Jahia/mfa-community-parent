/**
 * A user whose record the copy from release 0.4 failed closed, in both factor trees, as the copy
 * writes it: a new record with the user name and provider, marked as copy-failed (and, for TOTP,
 * as enrolled), with no secret and no passkey.
 *
 * Checked: both factors count as set up; the user cannot disable TOTP, make new backup codes,
 * enroll again with force, or start a passkey registration; a sign-in asks for TOTP and accepts
 * no code, not even one of the secret of the first enrollment; while TOTP is enforced, the
 * enrollment and the passkey registration of the sign-in are refused; only the reset by an
 * administrator clears each record, after which the user can enroll again.
 */
import {createSite, deleteSite, deleteUser, jfaker} from '@jahia/cypress';
import gql from 'graphql-tag';
import {
    confirmEnroll,
    createUserForMFA,
    disableTotp,
    enroll,
    firstErrorMessage,
    initiate,
    nextWindowCode,
    prepareTotp,
    regenerateBackupCodes,
    setGlobalEnforcement,
    startRegistration,
    totpCode,
    verifyTotp
} from './utils';

const SITE_KEY = 'sample-failed-closed';
const ROOT = {username: 'root', password: Cypress.env('SUPER_USER_PASSWORD') as string};

/** Runs a Groovy script as root and gives its result. */
const groovy = (script: string): Cypress.Chainable<string> => cy.request({
    method: 'POST',
    url: '/modules/tools/groovyConsole.jsp',
    auth: {user: ROOT.username, pass: ROOT.password},
    form: true,
    body: {script, runScript: 'true'}
}).then(response => {
    expect(response.status, 'the Groovy console answers').to.eq(200);
    const match = /<strong>Result:<\/strong>[\s\S]*?<pre>([\s\S]*?)<\/pre>/.exec(response.body as string);
    return match ? match[1].trim() : 'NO RESULT';
});

/** Replaces the records of {@code userName} in both trees with failed-closed records. */
const failClosed = (userName: string) => groovy(`
import org.jahia.services.content.*
import org.jahia.services.usermanager.JahiaUserManagerService
return JCRTemplate.getInstance().doExecuteWithSystemSession({ JCRSessionWrapper s ->
    def key = JahiaUserManagerService.getInstance().lookupUser("${userName}", s).identifier.toLowerCase()
    def a = key.substring(key.length() - 4, key.length() - 2)
    def b = key.substring(key.length() - 2)
    def out = []
    [["mfaTotpUsers", "upaTotp"], ["mfaWebauthnUsers", "upaWebauthn"]].each { t ->
        def root = s.getNode("/settings/" + t[0])
        def fa = root.hasNode(a) ? root.getNode(a) : root.addNode(a, t[1] + ":recordFolder")
        def fb = fa.hasNode(b) ? fa.getNode(b) : fa.addNode(b, t[1] + ":recordFolder")
        if (fb.hasNode(key)) { fb.getNode(key).remove() }
        def r = fb.addNode(key, t[1] + ":userRecord")
        r.setProperty(t[1] + ":userName", "${userName}")
        r.setProperty(t[1] + ":userProvider", "default")
        if (t[1] == "upaTotp") { r.setProperty("upaTotp:enrolled", true) }
        r.setProperty(t[1] + ":copyFailed", true)
        out << r.path
    }
    s.save()
    return "failed closed " + out.size()
} as JCRCallback)
`);

const status = () => cy.apollo({
    query: gql`query { mfaTotp { status { enrolled } } mfaWebauthn { status { registered credentials { credentialId } } } }`,
    fetchPolicy: 'no-cache',
    errorPolicy: 'all'
});

const resetBoth = (userName: string) => {
    cy.apolloClient(ROOT);
    cy.apollo({
        mutation: gql`mutation($u: String!, $s: String!) { upa { mfaFactors { totp { resetUserMfa(userId: $u, siteKey: $s) } } } }`,
        variables: {u: userName, s: SITE_KEY},
        errorPolicy: 'all'
    }).then(res => expect(firstErrorMessage(res), 'TOTP reset').to.equal(undefined));
    cy.apollo({
        mutation: gql`mutation($u: String!, $s: String!) { upa { mfaFactors { webauthn { resetUserWebauthn(userId: $u, siteKey: $s) } } } }`,
        variables: {u: userName, s: SITE_KEY},
        errorPolicy: 'all'
    }).then(res => expect(firstErrorMessage(res), 'WebAuthn reset').to.equal(undefined));
};

/** The answer to a TOTP code at sign-in names its refusal, and TOTP is not verified. */
const expectRefusedCode = (res: any) => {
    const session = res?.data?.upa?.mfaFactors?.totp?.verify?.session;
    const refusal = firstErrorMessage(res) ?? session?.factorState?.error?.code ?? session?.error?.code;
    expect(refusal, 'the refusal').to.be.a('string');
    expect(session?.verifiedFactors ?? [], 'verified factors').not.to.include('totp');
};

describe('A record that the copy failed closed', () => {
    let usr: string;
    let pwd: string;
    let firstSecret: string;

    before(() => {
        cy.apolloClient(ROOT);
        deleteSite(SITE_KEY);
        createSite(SITE_KEY, {locale: 'en', languages: 'en', serverName: 'localhost'});
    });

    beforeEach(() => {
        usr = jfaker.internet.username();
        pwd = jfaker.internet.password();
        createUserForMFA(usr, pwd, jfaker.internet.email());
        cy.apolloClient({username: usr, password: pwd});
        enroll({currentPassword: pwd}).then(res => {
            firstSecret = res?.data?.upa?.mfaFactors?.totp?.enroll?.secret;
            confirmEnroll(totpCode(firstSecret)).then(c => expect(firstErrorMessage(c)).to.equal(undefined));
        });
        failClosed(usr).should('eq', 'failed closed 2');
        cy.apolloClient({username: usr, password: pwd});
    });

    afterEach(() => {
        cy.apolloClient(ROOT);
        try { deleteUser(usr); } catch (e) { /* ignore */ }
    });

    after(() => {
        cy.apolloClient(ROOT);
        setGlobalEnforcement('', 0);
        try { deleteSite(SITE_KEY); } catch (e) { /* ignore */ }
    });

    it('counts both factors as set up, with no passkey listed', () => {
        status().then(res => {
            expect(firstErrorMessage(res)).to.equal(undefined);
            expect(res.data.mfaTotp.status.enrolled, 'TOTP').to.equal(true);
            expect(res.data.mfaWebauthn.status.registered, 'WebAuthn').to.equal(true);
            expect(res.data.mfaWebauthn.status.credentials, 'passkeys').to.have.length(0);
        });
    });

    it('refuses every change that the user asks for, and the record stays', () => {
        const code = totpCode(firstSecret);
        disableTotp(code).then(res => expect(firstErrorMessage(res), 'disable').to.be.a('string'));
        regenerateBackupCodes(code).then(res => {
            expect(firstErrorMessage(res), 'backup codes').to.be.a('string');
            expect(res?.data?.upa?.mfaFactors?.totp?.regenerateBackupCodes ?? null).to.equal(null);
        });
        enroll({force: true, currentCode: code, currentPassword: pwd}).then(res => {
            expect(firstErrorMessage(res), 'enroll with force').to.be.a('string');
            expect(res?.data?.upa?.mfaFactors?.totp?.enroll ?? null).to.equal(null);
        });
        startRegistration(pwd).then(res => {
            expect(firstErrorMessage(res), 'passkey registration').to.equal('factor.webauthn.reset_required');
            expect(res?.data?.upa?.mfaFactors?.webauthn?.startRegistration ?? null).to.equal(null);
        });
        status().then(res => {
            expect(res.data.mfaTotp.status.enrolled, 'TOTP').to.equal(true);
            expect(res.data.mfaWebauthn.status.registered, 'WebAuthn').to.equal(true);
        });
    });

    it('asks for TOTP at sign-in and accepts no code', () => {
        cy.logout();
        initiate(usr, pwd);
        prepareTotp();
        verifyTotp(nextWindowCode(firstSecret)).then(expectRefusedCode);
        initiate(usr, pwd);
        prepareTotp();
        verifyTotp('000000').then(expectRefusedCode);
    });

    it('refuses the enrollment and the passkey registration of the sign-in while TOTP is enforced', () => {
        cy.apolloClient(ROOT);
        setGlobalEnforcement('totp', 0);
        cy.logout();
        initiate(usr, pwd);
        enroll().then(res => {
            expect(firstErrorMessage(res), 'enrollment at sign-in').to.be.a('string');
            expect(res?.data?.upa?.mfaFactors?.totp?.enroll ?? null).to.equal(null);
        });
        initiate(usr, pwd);
        startRegistration().then(res => {
            expect(firstErrorMessage(res), 'passkey registration at sign-in').to.be.a('string');
            expect(res?.data?.upa?.mfaFactors?.webauthn?.startRegistration ?? null).to.equal(null);
        });
        cy.apolloClient(ROOT);
        setGlobalEnforcement('', 0);
        cy.apolloClient({username: usr, password: pwd});
        status().then(res => {
            expect(res.data.mfaTotp.status.enrolled, 'TOTP').to.equal(true);
            expect(res.data.mfaWebauthn.status.registered, 'WebAuthn').to.equal(true);
        });
    });

    it('is cleared by the reset of an administrator, after which the user enrolls again', () => {
        resetBoth(usr);
        cy.apolloClient({username: usr, password: pwd});
        status().then(res => {
            expect(res.data.mfaTotp.status.enrolled, 'TOTP').to.equal(false);
            expect(res.data.mfaWebauthn.status.registered, 'WebAuthn').to.equal(false);
        });
        enroll({currentPassword: pwd}).then(res => {
            const secret = res?.data?.upa?.mfaFactors?.totp?.enroll?.secret;
            expect(secret, 'a new secret').to.be.a('string');
            confirmEnroll(totpCode(secret)).then(c => expect(firstErrorMessage(c)).to.equal(undefined));
        });
        status().then(res => expect(res.data.mfaTotp.status.enrolled, 'TOTP').to.equal(true));
    });
});

/**
 * The MFA events and user records of both factors stay out of reach of the JCR API for a signed-in
 * user who is not root. The user is a member of `privileged`, so the JCR GraphQL API is open to
 * them; an event of each factor is recorded first, the user enrolls in TOTP so that their own
 * record exists, and the module API shows both.
 *
 * Checked as the user: a JCR query on the event and record types and on the folder types of the
 * trees answers with no error and no node, and a read of the roots of the trees, of the paths of
 * the logs of release 0.4, and of an event and a record by identifier answers that the node is not
 * found. Each check has its control: as root, the same query, path or identifier finds the node.
 */
import {createSite, deleteSite, deleteUser, jfaker} from '@jahia/cypress';
import gql from 'graphql-tag';
import {confirmEnroll, createUserForMFA, enroll, firstErrorMessage, totpCode} from './utils';

const ROOT = {username: 'root', password: Cypress.env('SUPER_USER_PASSWORD') as string};

const SITE_KEY = 'sample-event-reads';

const EVENT_TYPES = ['upaTotp:auditEvent', 'upaWebauthn:auditEvent', 'upaTotp:eventFolder', 'upaWebauthn:eventFolder',
    'upaTotp:userRecord', 'upaWebauthn:userRecord', 'upaTotp:recordFolder', 'upaWebauthn:recordFolder'];
const EVENT_PATHS = [
    '/settings/mfaTotpEvents',
    '/settings/mfaWebauthnEvents',
    '/settings/mfaTotpAuditLog',
    '/settings/mfaWebauthnAuditLog',
    '/settings/mfaTotpUsers',
    '/settings/mfaWebauthnUsers'
];

const enableFactor = (factor: 'totp' | 'webauthn') => cy.apollo({
    mutation: factor === 'totp' ?
        gql`mutation($s: String!) { upa { mfaFactors { totp { setSiteSettings(siteKey: $s, enabled: true) { enabled } } } } }` :
        gql`mutation($s: String!) { upa { mfaFactors { webauthn { setSiteSettings(siteKey: $s, enabled: true) { enabled } } } } }`,
    variables: {s: SITE_KEY},
    errorPolicy: 'all'
});

const recordedEvents = (factor: 'mfaTotp' | 'mfaWebauthn') => cy.apollo({
    query: factor === 'mfaTotp' ?
        gql`query($s: String!) { mfaTotp { auditEvents(siteKey: $s, limit: 10) { eventType } } }` :
        gql`query($s: String!) { mfaWebauthn { auditEvents(siteKey: $s, limit: 10) { eventType } } }`,
    variables: {s: SITE_KEY},
    fetchPolicy: 'no-cache',
    errorPolicy: 'all'
}).then(res => res?.data?.[factor]?.auditEvents ?? []);

const jcrQuery = (type: string) => cy.apollo({
    query: gql`query($q: String!) { jcr { nodesByQuery(query: $q) { nodes { path } } } }`,
    variables: {q: `SELECT * FROM [${type}]`},
    fetchPolicy: 'no-cache',
    errorPolicy: 'all'
});

/** The types of which root finds nodes once the before() hook has run. */
const TYPES_FOUND_BY_ROOT = ['upaTotp:auditEvent', 'upaWebauthn:auditEvent', 'upaTotp:eventFolder', 'upaWebauthn:eventFolder',
    'upaTotp:userRecord', 'upaTotp:recordFolder'];
/** The roots of the trees, which root finds; the paths of release 0.4 exist on an upgraded server only. */
const TREES = ['/settings/mfaTotpEvents', '/settings/mfaWebauthnEvents', '/settings/mfaTotpUsers', '/settings/mfaWebauthnUsers'];
const NOT_FOUND = /PathNotFound|ItemNotFound|not found/i;

const jcrNodeById = (uuid: string) => cy.apollo({
    query: gql`query($u: String!) { jcr { nodeById(uuid: $u) { path } } }`,
    variables: {u: uuid},
    fetchPolicy: 'no-cache',
    errorPolicy: 'all'
});

const jcrNode = (path: string) => cy.apollo({
    query: gql`query($p: String!) { jcr { nodeByPath(path: $p) { path } } }`,
    variables: {p: path},
    fetchPolicy: 'no-cache',
    errorPolicy: 'all'
});

describe('MFA events and records through the JCR API', () => {
    const usr = jfaker.internet.username();
    const identifiers: string[] = [];
    const pwd = jfaker.internet.password();

    before(() => {
        cy.apolloClient(ROOT);
        deleteSite(SITE_KEY);
        createSite(SITE_KEY, {locale: 'en', languages: 'en', serverName: 'localhost'});
        enableFactor('totp');
        enableFactor('webauthn');
        createUserForMFA(usr, pwd, jfaker.internet.email());
        cy.apolloClient({username: usr, password: pwd});
        enroll({currentPassword: pwd}).then(res => {
            const secret = res?.data?.upa?.mfaFactors?.totp?.enroll?.secret;
            confirmEnroll(totpCode(secret));
        });
    });

    after(() => {
        cy.apolloClient(ROOT);
        try { deleteUser(usr); } catch (e) { /* ignore */ }
        try { deleteSite(SITE_KEY); } catch (e) { /* ignore */ }
    });

    it('records an event of each factor, shown to root by the module API', () => {
        cy.apolloClient(ROOT);
        recordedEvents('mfaTotp').then(events => {
            expect(events.map(e => e.eventType), 'TOTP events').to.include('setSiteSettings');
        });
        recordedEvents('mfaWebauthn').then(events => {
            expect(events.map(e => e.eventType), 'WebAuthn events').to.include('setSiteSettings');
        });
    });

    it('shows the user their own TOTP enrollment through the module API', () => {
        cy.apolloClient({username: usr, password: pwd});
        cy.apollo({query: gql`query { mfaTotp { status { enrolled } } }`, fetchPolicy: 'no-cache'}).then(res => {
            expect(res?.data?.mfaTotp?.status?.enrolled, 'enrolled').to.equal(true);
        });
    });

    it('finds the events, the records, the folders and the trees as root, the control of the checks below', () => {
        cy.apolloClient(ROOT);
        TYPES_FOUND_BY_ROOT.forEach(type => {
            jcrQuery(type).then(res => {
                expect(firstErrorMessage(res), `query of ${type}`).to.equal(undefined);
                expect(res.data.jcr.nodesByQuery.nodes, `nodes of ${type}`).to.have.length.greaterThan(0);
            });
        });
        TREES.forEach(path => {
            jcrNode(path).then(res => {
                expect(firstErrorMessage(res), path).to.equal(undefined);
                expect(res.data.jcr.nodeByPath.path, path).to.equal(path);
            });
        });
        cy.apollo({
            query: gql`query($q: String!) { jcr { nodesByQuery(query: $q, limit: 1) { nodes { uuid } } } }`,
            variables: {q: `SELECT * FROM [upaTotp:userRecord] WHERE [upaTotp:userName] = '${usr}'`},
            fetchPolicy: 'no-cache'
        }).then(res => identifiers.push(res.data.jcr.nodesByQuery.nodes[0].uuid));
        cy.apollo({
            query: gql`query { jcr { nodesByQuery(query: "SELECT * FROM [upaTotp:auditEvent]", limit: 1) { nodes { uuid } } } }`,
            fetchPolicy: 'no-cache'
        }).then(res => identifiers.push(res.data.jcr.nodesByQuery.nodes[0].uuid));
        cy.wrap(identifiers).should('have.length', 2).each((uuid: string) => {
            jcrNodeById(uuid).then(res => {
                expect(firstErrorMessage(res), uuid).to.equal(undefined);
                expect(res.data.jcr.nodeById.path, uuid).to.match(/^\/settings\//);
            });
        });
    });

    it('finds no event, no record and no folder with a JCR query as a user who is not root', () => {
        cy.apolloClient({username: usr, password: pwd});
        EVENT_TYPES.forEach(type => {
            jcrQuery(type).then(res => {
                expect(firstErrorMessage(res), `query of ${type}`).to.equal(undefined);
                expect(res.data.jcr.nodesByQuery.nodes, `nodes of ${type}`).to.have.length(0);
            });
        });
    });

    it('finds neither the trees nor the logs of release 0.4 by path as a user who is not root', () => {
        cy.apolloClient({username: usr, password: pwd});
        EVENT_PATHS.forEach(path => {
            jcrNode(path).then(res => {
                expect(firstErrorMessage(res), path).to.match(NOT_FOUND);
                expect(res?.data?.jcr?.nodeByPath, path).to.not.be.ok;
            });
        });
    });

    it('finds no event and no record by identifier as a user who is not root', () => {
        cy.apolloClient({username: usr, password: pwd});
        cy.wrap(identifiers).should('have.length', 2).each((uuid: string) => {
            jcrNodeById(uuid).then(res => {
                expect(firstErrorMessage(res), uuid).to.match(NOT_FOUND);
                expect(res?.data?.jcr?.nodeById, uuid).to.not.be.ok;
            });
        });
    });
});

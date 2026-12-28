# AGENTS.md

Notes for AI coding agents (Claude Code, Cursor, etc.) working on this repository.
Keep edits minimal and consistent with the conventions below.

## Project type

Third-party Jahia 8.2 **multi-module Maven project** (root `pom.xml` is a `packaging=pom`
aggregator with artifactId `mfa-community-parent`, mirroring UPA's layout). It has four modules:

- **`extensions/`** &mdash; an OSGi bundle (`packaging=bundle`, artifactId
  `mfa-factors-extensions`) holding the shared, factor-agnostic infrastructure: the
  `/cms/login` gate (`MfaLoginGateFilter`), the login/logout URL provider
  (`MfaLoginLogoutProvider`), the global enforcement policy (`MfaGlobalPolicy`), the backup-code
  generator (`BackupCodes`), the open-redirect URL guard (`MfaUrls`), and the `MfaSiteProvider`
  SPI each factor implements. Ships a GraphQL surface
  (`mfaExtensionsConfiguration` / `mfaExtensionsSaveConfiguration`, admin-only via
  ConfigurationAdmin) and a server-administration panel (webpack/MF, *Administration → Server →
  Configuration → MFA Community*) editing the `org.jahia.modules.mfa.extensions` PID. The factor
  bundles depend on it (`jahia-depends`), so it starts first.
- **`totp/`** &mdash; an OSGi bundle (`packaging=bundle`, artifactId `mfa-factors-totp`).
  Implements the `MfaFactorProvider` SPI exposed by the
  [User Password Authentication (UPA)](https://github.com/Jahia/user-password-authentication)
  module, contributes a TOTP factor to UPA's MFA pipeline, and bundles the self-service
  dashboard + per-site admin React UIs (webpack/Module Federation). Registers a `TotpSiteProvider`
  so the shared gate/provider see its per-site policy and URLs.
- **`webauthn/`** &mdash; an OSGi bundle (`packaging=bundle`, artifactId `mfa-factors-webauthn`)
  adding a WebAuthn / FIDO2 factor (embeds `com.yubico:webauthn-server-core`). Registers a
  `WebAuthnSiteProvider` (enforcement only).
- **`login-ui/`** &mdash; a Jahia JS-SDK module (`packaging=pom`, produces a `.tgz` via Vite)
  providing the sign-in template (`totpui:authentication`) with a factor chooser.

Published under groupId `org.jahia.community` (required by Jahia EE's license check
&mdash; do not change it).

The functional spec lives **outside this repository** at
`../SPEC-TOTP.md` (i.e. `SUPPORT/SUPPORT-591/SPEC-TOTP.md`). Keep the implementation in
sync with that document; do not duplicate its contents inside the module.

## Repo layout

```
pom.xml                            Root aggregator (packaging=pom, mfa-community-parent): <modules>extensions, totp, webauthn, login-ui</modules>.
extensions/                        Shared OSGi bundle (artifactId mfa-factors-extensions, no UI).
  src/main/java/org/jahia/modules/upa/mfa/extensions/
    MfaSiteProvider.java             SPI: factors expose per-site enforcement + login/logout URLs to the shared code (+ isInlineEnrollable / isForeignFactor markers).
    MfaForeignFactorDrain.java       Verify-mutation wrapper: a genuine verification releases enforced FOREIGN factors (UPA's email_code) and finishes authentication.
    BackupCodes.java                 Generates, PBKDF2-hashes, and constant-time-verifies backup codes.
    MfaUrls.java                     Open-redirect-safe server-relative URL validation (single chokepoint).
    internal/
      MfaLoginGateDecision.java      The shared gating decision (global enforcement, IP whitelist, login URL); used by BOTH the filter and the valve so they cannot drift.
      MfaLoginGateAuthValve.java     Auth valve at position 0 of Jahia's authPipeline — the decisive block, ahead of HttpBasicAuthValve and LoginEngineAuthValve. Gates the /cms/login form shape always; the Authorization: Basic shape unless loginGate.gateBasicAuth=false (on by default since 0.3.0 — SEC-285; the opt-out exists because it applies to EVERY endpoint).
      MfaLoginGateFilter.java        /cms/login gate (AbstractServletFilter, URL-scoped to /cms/login); defense-in-depth for the GET case; gates when ANY factor is enforced.
      MfaLoginLogoutProvider.java    LoginUrlProvider/LogoutUrlProvider; routes to the MFA login UI (per-site via SPI → global cfg → null).
      EmailCodeFactorAdapter.java    MfaSiteProvider adapter for UPA's built-in email_code factor (configured == j:email present; foreign, not inline-enrollable).
  src/main/resources/META-INF/configurations/org.jahia.modules.mfa.extensions.cfg   Gate + global login/logout URL config.
totp/                              OSGi bundle module (artifactId mfa-factors-totp).
  pom.xml
  src/main/java/org/jahia/modules/upa/mfa/totp/
    TotpService.java                 RFC 6238 primitive: generation + verification, Base32, otpauth:// URI; looksLikeBackupCode heuristic.
    TotpFactorProvider.java          UPA MfaFactorProvider SPI impl (verify at login; consults per-site settings).
    TotpUserStore.java               JCR persistence of per-user settings (secret, hashed backup codes, lastUsedCounter).
    TotpSiteSettingsStore.java       JCR persistence of per-site settings (enabled / enforced / loginUrl / logoutUrl) on the site node.
    TotpSiteProvider.java            MfaSiteProvider impl: surfaces TOTP enforcement + per-site URLs to the extensions bundle.
    TotpEnrollmentState.java         Transient (in-session) secret + TTL while the user is enrolling.
    TotpPreparationResult.java       MFA "preparation" DTO (carries the per-session "skipped" flag).
    TotpManagementRateLimiter.java   In-memory throttle for management mutations.
    gql/
      TotpFactorMutation.java        Mutations: enroll/confirmEnroll/prepare/verify/regenerateBackupCodes/disable/setSiteSettings.
      TotpFactorQuery.java           Queries: status (per-user) + siteSettings (per-site).
      TotpFactorMutationExtension / TotpFactorQueryExtension   @GraphQLTypeExtension graft points.
      ExtensionsAutoDiscovery.java   Registers the GraphQL extensions with graphql-dxm-provider.
      Totp*Result.java               Result DTOs.
  src/main/javascript/               Dashboard (self-service) + per-site admin React (webpack/Module Federation).
  src/main/resources/META-INF/
    definitions.cnd                  JCR node types: upaTotp:userRecord in upaTotp:recordFolder/recordRoot (per-user state), upaTotp:auditEvent in upaTotp:eventFolder/eventRoot (events), and the 0.4 mixins kept for the copy (userSettings, lockout, graceTracking, siteSettings, auditLog).
    configurations/org.jahia.modules.totp.cfg             TOTP-specific config (secret.encryption.key).
    configurations/...authorization-mfa-factors-totp.yml  Grants GraphQL mutation/query types.
  src/test/java/...                  JUnit 4 tests.
webauthn/                          OSGi bundle module (artifactId mfa-factors-webauthn; embeds yubico webauthn-server-core).
  src/main/java/org/jahia/modules/upa/mfa/webauthn/
    WebAuthnSiteSettingsStore.java   JCR per-site settings (enabled/enforced).
    WebAuthnSiteProvider.java        MfaSiteProvider impl (enforcement only; no per-site URLs).
    ...                              (relying-party ceremony, user store, GraphQL — mirrors totp's layout).
login-ui/                          JS-SDK module (Vite → .tgz): totpui:authentication sign-in template + factor chooser.
tests/                             Cypress / docker-compose E2E harness (isolated Compose project; mirrors UPA's tests/).
```

## Build

```bash
mvn clean install        # at the repo root: builds all modules (extensions + totp + webauthn JARs + login-ui .tgz)
```

The root reactor builds `extensions` first (the factor bundles depend on it), then `totp`,
`webauthn`, `login-ui`. Build a single module with `mvn -pl totp` (or `-pl extensions`,
`-pl webauthn`, `-pl login-ui`), optionally `-am` to also build its reactor dependencies (totp /
webauthn need `extensions` installed). Requires `user-password-authentication-api` (UPA's `api`
module) in the local Maven repo or Jahia's public Nexus; UPA must be built first when working
from a snapshot.

## Tests

- Unit: `mvn test` (JUnit 4).
- E2E: `cd tests && ./ci.build.sh && ./ci.startup.sh`, then
  `docker cp "cypress:/home/jahians/results" .`.

## Key invariants &mdash; do not bypass

- **Replay protection chokepoint:** `TotpUserStore.verifyAndConsumeTotp` is the single
  function that re-reads `lastUsedCounter`, verifies the code, and persists the consumed
  counter in the **same JCR transaction**. Every management mutation that consumes a TOTP
  code routes through this method via `TotpFactorMutation.verifyTotpAndConsume`, and so does
  `TotpStepUpVerifier`, the `MfaStepUpVerifier` service that other modules call to re-verify a
  signed-in user (it also shares `TotpManagementRateLimiter` and refuses backup codes). A step-up
  caller also gives an instant: the chokepoint refuses a factor whose `upaTotp:enrolledAt` is not
  before it, in the same read as the secret, and consumes nothing. `saveEnrollment` is the only
  writer of that date; keep it so: no other code path may set or change it. Do not
  add a sibling code path that verifies without consuming. The pre-auth inline enrollment
  (`confirmEnroll` during sign-in) persists the enrollment with `lastUsedCounter = -1` and
  immediately delegates to `mfaService.verifyFactor`, which consumes the same code through
  this chokepoint within the same request — it does not bypass it.
- **Pre-auth enrollment guard:** the inline enroll/registration mutations accept an
  unauthenticated caller ONLY with an initiated error-free MFA session (password proven), a
  globally enforced factor, and a user who owns NO enforced factor
  (`MfaFactorDirectory.hasAnyEnforcedFactorConfigured`, fail-closed). Never weaken the
  "owns nothing" check: it is the anti-takeover barrier for stolen passwords.
- **Self-service enrollment proof:** a self-service enrollment or registration (`totp.enroll`,
  `webauthn.startRegistration`, called by a signed-in user) goes through
  `MfaEnrollmentProof.require` before it creates any pending state. The removal of a passkey
  (`webauthn.deleteCredential`) goes through it before it deletes anything. With the policy
  key at `false`, `require` asks for nothing: a removal then rests on the signed-in session,
  as a registration does. `require` checks the current
  password of the user, unless the policy key `enrollment.requireCurrentPassword` holds the word
  `false`. No new enrollment entry point may skip it: the password is the proof of identity
  of this operation.
- **One count per attempt:** a code or password check behind `MfaManagementRateLimiterBase` calls
  `admitAttempt` before it reads the value. That call checks the lockout and counts the attempt in
  one step, under a lock of the user in the JVM. Across cluster nodes, each step sets the token
  property (`propAttemptToken`) to a new random value, then reads the count, then saves. Jackrabbit
  refuses a save only for a property that another session saved after this session set it. So
  never read the count before the token is set. Never create the token in the save that creates
  the counts. The caller then settles the attempt. A wrong value needs nothing more. A right code
  calls `recordSuccess`. When no value was compared, or a right value could not be saved, call
  `withdrawAttempt(userId, attempt)`. It changes only the window that counted the attempt. An answer
  other than `ADMITTED` means: read nothing and refuse the request. Do not go back to a separate
  `isLockedOut` check followed by `recordFailure` on a new check path.
- **Backup codes are PBKDF2-hashed at rest** (`BackupCodes.hash`, in the shared `extensions`
  bundle); never persist or compare raw codes. Verification uses `MessageDigest.isEqual`
  (constant time).
- **Pending passkey registration:** `startRegistration` stores a `WebAuthnRegistrationState` in the
  HTTP session: the ceremony, the user, the mode and the start time. `finishRegistration` takes it
  out of the session before any other check. `take()` lets only one of two finishes that read the
  state at once use it. The finish accepts the state within `TTL_MILLIS` (5 minutes, as
  `TotpEnrollmentState`), for the same user in the same mode only. Never store a bare ceremony.
  One finish holds within one node's session; a cluster needs sticky sessions for it.
- **Secrets are write-once towards the client:** the Base32 secret and `otpauth://` URI
  leave the server only on the `enroll` response. After `confirmEnroll`, the secret is
  never returned by any API and never logged. Preserve this when adding fields.
- **Constant-time comparisons** for all code/hash comparisons.
- **Per-user state stays in the module's record trees:** read and write it only through
  `MfaRecordTree` (`TotpRecords.tree`, `WebAuthnRecords.tree`), on a system session. The roots
  grant nothing to users. Declare every new record property in the record type. Read no state
  from user nodes once the root carries `copiedAt`. After that date, read no value of a user node
  and never create a record that accepts a proof. The removal step reads node types only. It
  writes only the failed-closed record of an enrolled user who has no record. It keys a local user
  node that the user manager does not resolve by the node's own identifier. A node whose check
  fails for any other cause keeps its state, and the removal date waits for it. Take the key of a
  node of release 0.4 only from `MfaUserNodeCheck`. It rests on the node type, the path and the
  provider mapping, and never on a property that a user can write. A copied time that a later decision
  compares with the clock is at most the time of the copy. A copied attempt count is between 0 and
  the maximum. A user whose state cannot be copied gets a failed-closed record
  (`copyFailed`), which every read takes as "set up, no proof accepted". It carries `copyFailed`
  only after an enrolment on the node. Data that a user controls never stops the copy. An answer
  that only the platform gives stops it, and fails users closed in bulk only when
  `failCloseAllUncopiedUsers` asks for it.
  Remove a record only on a "not found" answer of the repository session, never of the Jahia
  session. Register the removal listener of each factor under the factor's own class: Jahia keeps
  one event listener per listener class and workspace. The factors cover global users only: users
  below `/users`, local or from a user provider. A site-level user cannot sign in through the MFA
  login page or set up a factor; the README says so under Requirements. Keep what the stores and the limiter
  answer for a user that the user manager does not resolve.
- **Events stay in the module's event trees:** write and read them only through `MfaAuditLogBase`.
  The roots grant nothing to users.
- **Report an event with `reportEvent`, not `recordEvent`:** `reportEvent` also posts it on the OSGi event bus for a security log (`MfaSecurityEvents`). A new action needs an event type in `MfaSecurityEvents.describe`.
- **The TOTP encryption key fails closed:** `TotpSecretCipher` never replaces an unusable configured
  `secret.encryption.key` (not Base64, wrong length, still `ENC(...)` from the OSGi Configurations
  Manager) by the node-local key file, and never generates a key on a cluster node. Every node must
  encrypt with the same key; a node-local fallback silently splits enrollments between nodes.
- **The `/cms/login` gate is deliberately scoped to global enforcement:** `MfaLoginGateDecision.isGated`
  returns `MfaGlobalPolicy.isEnforcementActive()`, so it is `false` whenever `enforcedFactors` is empty
  — before `loginGate.enabled` is ever consulted — and a per-site opt-in deployment gets no gate.
  Reviewed, accepted, and documented (README, *Known limitation* under *The `/cms/login` gate*); do
  not "fix" it by reading a per-site setting in that method.
- **GroupId `org.jahia.community`** in `pom.xml` is required by Jahia EE license checks.
  Do not move the bundle under `org.jahia.modules`.

## GraphQL wiring

The mutation tree is grafted onto UPA's `FactorsMutation` via the `@GraphQLTypeExtension`
annotation in `TotpFactorMutationExtension` (the operations live under `upa { mfaFactors { totp { ... } } }`).
The query tree, however, is NOT attached to UPA's query type: UPA's `impl.gql` package is not
exported by the UPA API bundle, so `TotpFactorQueryExtension` attaches a flat field to the
ROOT `DXGraphQLProvider.Query` instead (queries live at `Query.mfaTotp` / `Query.mfaWebauthn`). Discovery happens
through `gql/ExtensionsAutoDiscovery`, registered as an OSGi `@Component` that exposes a
`DXGraphQLExtensionsProvider`. If you add new GraphQL types, mutations, or queries, register them
in the same file and grant them (mutation/query types and their result types) in `org.jahia.bundles.api.authorization-mfa-factors-totp.yml`.

## Common pitfalls

- Do **not** override the parent `maven-bundle-plugin` instructions wholesale. The
  bundle's `Import-Package` list must include `${jahia.plugin.projectPackageImport}` and
  the UPA SPI packages (`org.jahia.modules.upa.mfa[.gql]`); extend, do not replace.
  The extensions bundle exports its package with `-noimport:=true`, so that it never loads
  its own package from an older version that stays installed.
- A JCR query run through a Jahia session takes no bind variable. Jahia runs the
  query on every mounted provider, and an external provider (LDAP users, VFS) refuses bind
  variables, which fails the whole query. Write the value as a literal escaped with
  `JCRContentUtils.sqlEncode`.
- Do **not** add new third-party runtime dependencies without checking they are already
  on the Jahia classpath. Cryptography uses only `java.security` / `javax.crypto`;
  Base32 comes from `commons-codec` which Jahia ships.
- The Cypress suite runs in the **browser context**: do not introduce Node-only APIs
  (e.g. `Buffer.writeBigUInt64BE`) in test helpers. Use `Uint8Array` and `BigInt` math.
- The `enroll(force: true)` path is sensitive (it rotates the second factor). Keep its
  guards: admin OR a valid `currentCode` consumed through the chokepoint.

## Security review

To re-run a security review pass, prompt a fresh agent with something like:

> Review every file under `totp/src/main/java/org/jahia/modules/upa/mfa/totp/` for: replay,
> timing-attack, brute force, secret disclosure, JCR transaction races, logging of
> secrets/codes, and OWASP ASVS controls relevant to MFA. Cross-check against
> `../SECURITY-REVIEW.md`. Output findings as severity/title/file/lines/fix.

See `../SECURITY-REVIEW.md` and `../SECURITY-FIXES.md` for the previous pass.

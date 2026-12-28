# MFA factors

Third-party Jahia modules adding extra second factors to the
[User Password Authentication (UPA)](https://github.com/Jahia/user-password-authentication)
Multi-Factor Authentication framework. The reactor builds a family of `mfa-factors-*` modules
that share one sign-in UI:

| Module | artifactId | What it adds |
| --- | --- | --- |
| `extensions/` | `mfa-factors-extensions` | Shared, factor-agnostic infrastructure: the `/cms/login` gate, the login/logout URL provider, the backup-code generator, and the `MfaSiteProvider` SPI each factor implements. Has no UI. |
| `totp/` | `mfa-factors-totp` | TOTP (RFC 6238) factor: authenticator-app codes + one-shot backup codes; per-site policy. |
| `webauthn/` | `mfa-factors-webauthn` | WebAuthn / FIDO2 factor: passkeys, security keys, platform authenticators (fingerprint/face). Phishing-resistant, origin-bound. Built on `com.yubico:webauthn-server-core` (embedded). |
| `login-ui/` | `mfa-factors-login-ui` | Shared JS-SDK sign-in UI: username/password → factor chooser → TOTP / WebAuthn / email verification. |

The reactor root is `mfa-community-parent`. The two factor modules (`totp`, `webauthn`) depend on
`mfa-factors-extensions` (`jahia-depends`), which therefore starts first.

Each factor ships its own self-service dashboard panel. Site administration groups everything
under one **MFA Community** entry:

- **Extensions** — the per-site login/logout routing consumed by the shared login provider;
- **Two-factor authentication** — TOTP policy (enable / group scoping; enforcement is global —
  see `enforcedFactors`) plus user reset, which requires **server administration**;
- **Security and passkeys** — WebAuthn policy (same shape);
- **Audit & reporting** — every installed factor's audit log (per site) and enrollment/registration
  report (platform-wide, **server administration** required) on a single page (each factor
  contributes its section; the page shows whatever is installed).

## Requirements

- Jahia 8.2.3.0 or later (the modules build against the `jahia-modules` parent 8.2.3.0)
- `user-password-authentication-api` 0.2.0 (the UPA module must be installed and started; this is
  the version the reactor's `<upa.version>` pins and builds against)
- `graphql-dxm-provider` 3.4+
- Java 11+

The factors cover global users: the users below `/users`, local or from a user provider. A
site-level user (below `/sites/<site>/users`) cannot sign in through the MFA login page, and cannot
set up a factor. While no factor is enforced, such a user can sign in through the core login
(`/cms/login` with the site key), with a password only. While a factor is enforced, the
`/cms/login` gate refuses a password sign-in on that address to every user. A client address in
`loginGate.ipWhitelist` passes the gate. A password in an HTTP Basic header is refused only when
`loginGate.gateBasicAuth` is `true`.

## Installation

1. Build the project (`mvn clean install` at the repo root builds all modules):
   - `extensions/target/mfa-factors-extensions-<version>.jar` &mdash; the shared infrastructure
     bundle (the `/cms/login` gate, login/logout URL provider, backup-code generator). Required
     by both factor bundles; deploy it too.
   - `totp/target/mfa-factors-totp-<version>.jar` &mdash; the TOTP OSGi factor bundle.
   - `webauthn/target/mfa-factors-webauthn-<version>.jar` &mdash; the WebAuthn OSGi factor
     bundle (a ~6&nbsp;MB fat bundle; it embeds the yubico WebAuthn library).
   - `login-ui/target/mfa-factors-login-ui-<version>.tgz` &mdash; the sign-in UI (optional;
     install only if you want the bundled login template). The `.tgz` is an npm/JS-SDK
     package and must be installed via the Jahia provisioning API or the Modules UI &mdash;
     it is **not** picked up by the `digital-factory-data/modules/` hot-deploy folder.
2. Drop the bundle JAR(s) into Jahia's `digital-factory-data/modules/` directory, or upload them
   from the Jahia administration UI (*Server settings* &rarr; *Modules*). Install only the
   factors you want.
3. Make sure the `user-password-authentication` module is started first; these modules
   declare it as a hard dependency (`jahia-depends`).
   When you upgrade, install `mfa-factors-extensions` before the factor bundles. From version 0.5.1,
   a factor bundle does not start with an older version of the extensions.
4. Enable the factors you installed in `org.jahia.modules.upa` → `mfaEnabledFactors`
   (e.g. `totp`, `webauthn`), then enable them per site from each factor's administration page.

### Where the MFA state is kept

Each factor keeps the state of a user in a record below `/settings`: `/settings/mfaTotpUsers` for
TOTP and `/settings/mfaWebauthnUsers` for WebAuthn. A record holds the enrollment, the backup codes,
the grace start and the attempt counts of the user. A WebAuthn record also holds the passkeys of the
user as child nodes.

The path of a record is `<tree>/<2 hex>/<2 hex>/<key>`, where the folders are the last four
characters of the key. So each folder holds at most 256 folders, and a leaf holds about one record in
65,536: about 15 records for one million users.

The key is the identifier of the user node. For an external user (LDAP and other user providers),
Jahia maps this identifier from the provider and the user name. Jahia uses the same identity for
roles and ACLs. So an
account that is removed from the directory and created again with the same name finds the same MFA
state.

The root of each tree breaks the ACL inheritance of `/settings` and grants nothing. Only the module
reads and writes the records, through its own API and its permission checks.

When a local user is removed, the module removes the records of that user. An hourly sweep finds the
records of local users that were removed while the module was stopped. The records of external
users stay, because their provider can be offline.

### Upgrade from 0.4

At its first start, each factor module copies the state that release 0.4 keeps on user nodes into
its tree. The copy runs once per cluster, on every server that starts the module, and the servers
share the work. When the copy ends, the module sets the date `copiedAt` on the root of the tree.
From then on it reads only the tree.

To check that the copy ended, look for `copiedAt` on `/settings/mfaTotpUsers` and
`/settings/mfaWebauthnUsers`. Until it is there, the module reads the state of users without a
record from their user nodes. Each run that stops writes an ERROR line with the cause.

The copy takes the state of a user only from the node of that user:

- for a local user: a user node below `/users`, with only users folders as parents. The Jahia user
  manager must find this same node for its name. The key is the identifier of the node.
- for an external user: the extension node at the path of that user below the mount point of the
  provider. The key is the identifier that the provider maps to that path.

The copy reads both from the Jahia repository and the database, with no call to the provider. So
it also copies users whose provider is offline at that time. The mapping of external users belongs
to the `external-provider` module: while extension nodes carry the state, that module must be
started. When its mapping does not answer, the run stops, and the next run tries again.

Any other node that carries the state is not copied, and a WARN line gives its path. The removal
step clears that node later. One run writes at most 100 such lines, then one line with their count.

An extension node at the place of a user that the mapping does not know is not copied either. An
ERROR line gives its path. That user reads as not enrolled.

Sometimes the user manager finds no user for the name of a local user node. Then the run stops
with no date, and an ERROR line names the node.

Only administrators and Jahia create nodes in users folders. So this answer comes from the
platform: a search index that is behind, or the cache of the user manager. That cache keeps "no
such user" for 600 seconds. The next run, within an hour, tries again. When the same node stays in
the ERROR line, do one of these:

- repair the user, so that the user manager finds it by its name;
- or remove the state of release 0.4 from that node with the repository tools: the mixins listed
  below, and the passkey child nodes.

A user who signs in before the end of the copy gets a record at that time. Sometimes the check does
not give the user node to that user. Then no record is saved, and the sign-in fails for now. The
first such sign-in writes an ERROR line for the node, and the next ones write none. The next
sign-in or the copy decides again.

Sometimes the identifier stored on the extension node of an external user differs from the
mapping. The copy then copies the state under the identifier of the mapping, and a WARN line gives
the path of the node.

A grace start, a window start or a TOTP enrolment time later than the copy becomes the time of
the copy. So the grace of such a user counts from the copy. An attempt count becomes a value between 0 and 5. Counters and display times are copied as
they are. These are the last TOTP time step, the signature count of a passkey, and the creation and
last use of a passkey.

A user whose state cannot be copied in a save of its own, after four attempts, gets a record that
is failed closed. Two passkeys of the same name on one node are an example. The copy also reads no
binary value and no value longer than 16384 characters. It reads at most 64 values of a property
and 100 passkeys.

A failed-closed record marks the factor as set up only after an enrolment on the node. That is the
TOTP settings mixin, or the passkey settings mixin or a passkey child. Then the factor accepts no
code and no passkey. Otherwise, the factor is not set up, and the user can set it up.

Attempt counts on the node give a lockout of 10 minutes from the copy. That covers any lockout that
the node held. A grace start on the node gives an ended grace, so the sign-in asks the user to set
up a factor.

The copy keeps the users whose copy fails until the end of the run, and goes on. Just before the
date, it tries the copy of each such user once more. It writes a failed-closed record for each user
whose last try fails too. An ERROR line names each such user with the cause, and one ERROR line
gives their number in the run. Two cases stop the run with no date:

- the failed users are more than 20 and more than half of the users of the run. So many failures
  usually come from the platform, so nobody is failed closed. The ERROR line names the first 50
  users with the class of the cause, then gives the count of the rest;
- the write of a failed-closed record fails.

Sometimes the users in that ERROR line are not the regular users of the platform, for example
test accounts. Then set `failCloseAllUncopiedUsers=true` in `org.jahia.modules.mfa.extensions`. The next run fails
each listed user closed, whatever their number, and sets the date. Both factor modules read this
key, so it applies to the TOTP tree and to the passkey tree while their copy has not ended. Set it
back to `false` once both trees carry the date `copiedAt`.

To let a failed-closed user in, an administrator resets the factor of that user: the TOTP reset,
or the removal of all passkeys. The user then enrolls again.

The copy finds the user nodes with a JCR query, so it relies on the search index. The index of the
server that runs the copy is up to date. On another server of a cluster, a change reaches the index
once that server reads it from the cluster journal. The INFO line at the end of the copy gives
five numbers:

- the query rows read;
- the nodes refused;
- the external users that the mapping does not know;
- the records created;
- the failed-closed records of the run.

The copy relies on these points of the Jahia core:

- user nodes are of type `jnt:user`, below `/users` and users folders;
- the user manager finds a user by the name of its node;
- the extension node of an external user sits at the mount point plus the external path;
- the mapping service of `external-provider` gives the identifier of that path;
- the user splitting rule gives the depth of a user path.

To check later that no user node still carries the state, use the JCR query tool of the Tools area.
Run the query below in the default and in the live workspace, once for each of these mixins:
`upaTotp:userSettings`, `upaTotp:lockout`, `upaTotp:graceTracking`, `upaWebauthn:userSettings` and
`upaWebauthn:lockout`. Jahia publishes local user nodes, so their state is in both workspaces.

```sql
SELECT * FROM [upaTotp:userSettings] WHERE ISDESCENDANTNODE('/users')
```

At its first start, each factor module also moves the events of release 0.4 into its event tree.
The events older than `eventRetentionDays` (180 days by default) are removed at that time. To keep
older events, set `eventRetentionDays=0` before the deployment. A server that ran 0.4 keeps its own
file in `karaf/etc`, so set the key in that file.

The copy leaves the state on user nodes in place. Follow these steps on a cluster:

1. Deploy the new version of the four modules on all servers at once, through the module manager.
2. When no write may be lost, put the platform in maintenance mode or restart the whole cluster
   for the deployment. A server that still runs 0.4 writes to user nodes, and those writes are not
   copied once the copy has ended.
3. Once every server runs the new version, set `clearCopiedUserNodeState=true` in
   `org.jahia.modules.mfa.extensions`. Do it soon: the removal step is the pass that gives a
   failed-closed record to an enrolled user that the copy did not reach. A server that ran 0.4
   keeps its own file in `karaf/etc`, and the upgrade adds no key to it: add the line to that file.
   The module then removes the copied state from user nodes in batches, in the default and the
   live workspace. This step reads only the node types of a user node, never a value, and it never
   writes a factor that accepts a proof.

   Sometimes an enrolled user has no record in the tree, because the query of the copy did not
   return the node. The removal step then writes a failed-closed record for the user before it
   clears the node, with an ERROR line that names the user. An administrator then resets the factor
   of the user. When the failed-closed record does not save, the node keeps its state for the next
   run.

   Other state that is on a user node and absent from the tree is discarded, and a WARN line names
   the user. The user manager sometimes finds no user for a local user node. The removal step then
   takes the identifier of that node as the key, for that node only, and goes on as above.

   Like the copy, the removal step waits for the mapping of the `external-provider` module. While
   the mapping does not answer, an external user node keeps its state, with a WARN line. A node
   that cannot be cleared gets a WARN line too, and the run goes on with the other nodes. The next
   run tries such a node again. When no node is left, the module sets the date
   `userNodesClearedAt` on the root of each tree.

A downgrade to 0.4 is not supported after the copy. Release 0.4 reads the user nodes, so it sees
none of the changes made after the copy.

## Configuration

The **shared infrastructure** is configured under PID `org.jahia.modules.mfa.extensions`
(shipped by the extensions bundle). It can be edited from the UI — *Administration → Server →
Configuration → MFA Community* (server administrators) — or directly in the Karaf file:

- `extensions/src/main/resources/META-INF/configurations/org.jahia.modules.mfa.extensions.cfg`

| Key | Default | Effect |
| --- | --- | --- |
| `loginUrl` | _(empty)_ | **Global default** login URL. When resolved, `MfaLoginLogoutProvider` makes Jahia redirect unauthenticated users to this page instead of `/cms/login` — point it at the page that renders the `totpui:authentication` login UI (e.g. `/sites/mySite/login.html`). |
| `logoutUrl` | _(empty)_ | **Global default** custom sign-out page. |
| `loginGate.enabled` | `false` | Master switch for the `/cms/login` gate (see below). |
| `loginGate.ipWhitelist` | _(empty)_ | Comma-separated IPv4/IPv6 addresses or CIDR blocks allowed through the gate (e.g. `203.0.113.7, 10.0.0.0/8, 2001:db8::/32`). |
| `loginGate.trustForwardedFor` | `false` | Whether the whitelist match is taken from the **first `X-Forwarded-For` entry** instead of the raw socket peer address. Only enable behind a reverse proxy that **overwrites** (not merely appends to) the header — see the security note below. |
| `loginGate.gateBasicAuth` | `true` | Whether the gate also refuses a password presented in an **`Authorization: Basic`** header (SEC-285). Closes the same bypass on the machine-facing surface, and applies to **every endpoint** — read [Gating `Authorization: Basic`](#gating-authorization-basic) before you arm enforcement, and before you consider setting this to `false`. |
| `enrollment.requireCurrentPassword` | `true` | A signed-in user must give their current password to start a self-service TOTP enrollment, to register a passkey or to remove one. Only the word `false` turns the check off. See [Current password at a self-service enrollment](#current-password-at-a-self-service-enrollment). |
| `eventRetentionDays` | `180` | Number of days an MFA event is kept. `0` keeps every event; at most `3650`. |
| `clearCopiedUserNodeState` | `false` | Set to `true` once every server runs this release. The module then removes the copied state of release 0.4 from user nodes. See [Upgrade from 0.4](#upgrade-from-04). |
| `failCloseAllUncopiedUsers` | `false` | Set to `true` when the copy stops and the users that it names are not regular users. The next run fails each of them closed and ends. The key applies to both factor trees until both trees carry `copiedAt`, then set the key back to `false`. See [Upgrade from 0.4](#upgrade-from-04). |

Each factor keeps its events under `/settings/mfaTotpEvents` or `/settings/mfaWebauthnEvents`, in
folders by year, month, day, hour and the first two characters of the event identifier. Only the
module reads these folders, and administrators see the events in *Audit & reporting*. When a factor
module starts, and then each day, it removes the events older than `eventRetentionDays`. The first
start also moves the events of release 0.4 into these folders.

### Per-site configuration

Per-site MFA settings (loginUrl, logoutUrl, and per-factor enablement) live in a file-backed OSGi factory configuration:
**PID:** `org.jahia.modules.mfa.extensions.site`  
**File pattern:** `<karaf.etc>/org.jahia.modules.mfa.extensions.site-<siteKey>.cfg` (one file per site)

Sites are configured and managed from the Jahia administration UI (*MFA Community → Extensions*). The MfaSiteConfigService reads/writes these configs atomically.

| Key | Default | Effect |
| --- | --- | --- |
| `siteKey` | _(required)_ | JCR site key (e.g. `digitall`). File name derives from this: `org.jahia.modules.mfa.extensions.site-<siteKey>.cfg`. |
| `loginUrl` | _(empty)_ | **Per-site** login URL. Overrides the global `loginUrl`. |
| `logoutUrl` | _(empty)_ | **Per-site** logout URL. Overrides the global `logoutUrl`. |
| `totp.enabled` | `false` | Enable TOTP for this site. Opt-IN only: it cannot switch the factor off for a user who is enrolled, nor where TOTP is globally enforced (see *Global enforcement*). |
| `totp.enabledGroups` | _(empty)_ | Comma-separated list of user group names who may use TOTP (e.g. `editors,reviewers`). Empty or unset = all authenticated users. Same opt-IN restriction as `totp.enabled`. |
| `webauthn.enabled` | `false` | Enable WebAuthn for this site. Same opt-IN restriction as `totp.enabled`. |
| `webauthn.enabledGroups` | _(empty)_ | Comma-separated list of user group names who may use WebAuthn. Empty or unset = all authenticated users. Same opt-IN restriction as `totp.enabled`. |

Example `<karaf.etc>/org.jahia.modules.mfa.extensions.site-digitall.cfg`:

```properties
siteKey=digitall
loginUrl=/sites/digitall/login.html
logoutUrl=
totp.enabled=true
totp.enabledGroups=editors,reviewers
webauthn.enabled=false
webauthn.enabledGroups=
```

Each **factor** keeps its own PID for factor-specific keys. TOTP (`org.jahia.modules.totp`,
shipped by `totp/src/main/resources/META-INF/configurations/org.jahia.modules.totp.cfg`):

| Key | Default | Effect |
| --- | --- | --- |
| `secret.encryption.key` | _(empty)_ | Base64 256-bit AES key for encrypting TOTP secrets at rest. **Mandatory on a cluster** (see below). Empty on a standalone server = a key is auto-generated and persisted under `<jahiaVarDir>/mfa-factors/secret.key`. |

#### The TOTP encryption key on a cluster

Every node must encrypt TOTP secrets with the **same** key: a secret enrolled on one node is
otherwise unreadable on the others, and the user cannot sign in there. The `.cfg` file is
replicated to every node, but the Jahia var directory usually is not, so a key file generated by
each node would differ. Therefore:

- **Set `secret.encryption.key` before the first enrollment** (`openssl rand -base64 32`), and never
  change it afterwards: secrets encrypted with another key cannot be decrypted, and the users
  concerned must re-enroll.
- A cluster node with no configured key **does not generate one**: it logs an error and TOTP stays
  unavailable until the key is set. A key file that already exists is still used, with a warning,
  so existing deployments keep working; copy that key into the configuration.
- A configured value that is not usable (not Base64, not 16/24/32 bytes, or still `ENC(...)`)
  makes TOTP unavailable. The key file is never used in its place.

**Keep the key encrypted with the
[OSGi Configurations Manager](https://github.com/Jahia/osgi-configurations-manager) 1.3.0 or
later.** The property is declared as a password in the PID's metatype, so the manager masks it and
stores it as `ENC(...)`; its configuration plugin hands it decrypted to the module. The module
declares an optional dependency on the manager (`osgi-configurations-manager=[1.3.0,2);optional`):
it still installs without it. On a cluster, set the manager's own `cryptoSecret` **before**
encrypting the key, or each node derives a different manager key.

When the module starts before the manager (the usual case at startup), it receives the value still
encrypted. It then logs a warning and waits, instead of falling back to a node-local key, and picks
the key up when the manager delivers the configuration again, decrypted. A healthy start logs
`TOTP secret encryption key loaded from Karaf configuration` after that warning.

> **Migration note:** the `loginUrl` / `logoutUrl` and `loginGate.*` keys moved from
> `org.jahia.modules.totp` to `org.jahia.modules.mfa.extensions`. Existing deployments must
> copy any customized values to the new PID.

Each module ships an OSGi authorization configuration granting its GraphQL mutation/query types and result types to all
callers (the actual authentication / rate limiting happens at the resolver level), e.g.
`totp/src/main/resources/META-INF/configurations/org.jahia.bundles.api.authorization-mfa-factors-totp.yml` for the TOTP mutations, queries, and their result DTO types.

`MfaLoginLogoutProvider` (in the extensions bundle) implements Jahia's `LoginUrlProvider` /
`LogoutUrlProvider` SPI. URLs are resolved **per request** with this precedence: a **per-site**
`loginUrl` / `logoutUrl` from the file-backed per-site OSGi factory config (one
`<karaf.etc>/org.jahia.modules.mfa.extensions.site-<siteKey>.cfg` per site) → the **global**
`.cfg` value above → Jahia's default. When nothing is configured for a site the provider returns
nothing, so deploying the module never hijacks login on its own. Global `.cfg` edits are applied
live (no restart); per-site values take effect immediately on save.

**Return-to-target (`redirect=`):** the provider appends a `redirect=` parameter to the
login/logout URL it serves, carrying the page the user was actually after — the URL whose 401
triggered the redirect (read from the servlet ERROR/FORWARD dispatch attributes) or an explicit
`redirect=` parameter already present on a `/cms/login` / `/cms/logout` link. After a successful
sign-in the login UI sends the user there instead of the site root. The parameter is validated
on BOTH sides against open redirects (server: the same `MfaUrls` chokepoint; client: same-origin
check in `services/redirect.tsx`); an operator-hardcoded `redirect=` in the configured URL is
left untouched.

**Open-redirect guard:** per-site URLs must be server-relative paths starting with `/`
(e.g. `/sites/mySite/login.html`). Absolute (`https://…`), protocol-relative (`//host`,
`/\host`) and scheme-carrying (`javascript:`) values are rejected at save time, and any
pre-existing unsafe value is ignored at resolve time — a site administrator can never point
the login redirect off-site. The global `.cfg` values are operator-controlled (filesystem
trust level) and are not restricted, so an external SSO portal remains possible globally.

### Global enforcement (`enforcedFactors` / `graceDays`)

Enforcement is **platform-wide**: `enforcedFactors` (PID `org.jahia.modules.mfa.extensions`)
lists the factor types a user must satisfy — a user needs **at least one** of them configured
and verifies **one** of them at sign-in (the chooser lets them pick; the others skip). The
chooser only offers the factors the user actually **configured** (read post-password via the
`mfaSessionFactors` GraphQL query, scoped to the session's own user) — with a single configured
factor the chooser is skipped entirely; a skipped (drained) factor never satisfies pick-one for
its siblings, so a real challenge always happens for users who own one. A user
with **none** configured may still sign in during the global `graceDays` window (0–365, clamped;
tracked per user from their first enforced sign-in attempt); after that, the login page walks
them through **inline enrollment** (TOTP QR + code, or passkey registration) and signs them in
in the same flow. Empty `enforcedFactors` (the default) = no enforcement.

**One factor is enough without enforcement too.** A user who set up both TOTP and a passkey of
their own accord verifies one of them, not both. The one exception: an opt-in factor never excuses
an enforced one (`enforcedFactors=totp`, a user with a passkey only still has to set up TOTP). The
factors released this way are marked server-side by `MfaForeignFactorDrain` within the verify call:
the client has nothing more to prepare, so it never runs into UPA's rate limit on a factor the
user was offered and left.

> **Migration note:** the per-site *Enforce enrollment* checkbox and *grace period* were removed
> from both factor administration pages. Existing per-site `upaTotp:enforced` /
> `upaWebauthn:enforced` / `…graceDays` values become inert after upgrade (the CND retains the
> properties; nothing reads them). Operators opt in by setting `enforcedFactors` globally.

> **A per-site switch never removes a factor a user must, or does, answer.** The per-site
> `<factor>.enabled` flag and `<factor>.enabledGroups` scope are **opt-IN only**, and they decide
> a sign-in in exactly one case: the factor is **not** in `enforcedFactors` **and** the user has
> **not** configured it — there is nothing to challenge, so the factor is skipped. In every other
> case they are ignored at sign-in:
>
> - a factor listed in `enforcedFactors` is required on every site, including sites where it is
>   disabled or where the user is outside `enabledGroups` (the server logs a `WARN` naming the
>   overridden group scope). Scope enrollment to a subset of users by *not* enforcing the factor,
>   not with per-site groups;
> - a user who **is** enrolled is always challenged, even on a site that does not use the factor.
>
> This is a security property, not a preference: the site key is a **client-supplied** argument on
> UPA's `mfaInitiate`, and a skipped factor accepts any submission (an empty code included). Were a
> per-site switch allowed to suppress a challenge, a caller holding only a stolen password could
> name a site where the factor is off — or whose group list excludes the victim — and finish
> authenticating with no second factor. The resulting Jahia session is global anyway, not scoped to
> the site named at sign-in.
>
> `enabled` / `enabledGroups` keep their full effect on everything else: whether the factor is
> offered for enrollment in the dashboard and whether the login UI proposes it to users who do not
> own it.

> **UPA prerequisite for several factors:** UPA's `mfaEnabledFactors` (PID
> `org.jahia.modules.upa`) is an OSGi `String[]` and CANNOT hold several values in a plain
> `.cfg` file — `mfaEnabledFactors=totp,webauthn` becomes ONE bogus element and silently
> disables MFA, and indexed keys (`mfaEnabledFactors.0=…`) fall back to the `email_code`
> default. Use a Felix **typed `.config` file** instead (replacing the `.cfg`, same PID):
> `<karaf>/etc/org.jahia.modules.upa.config` containing
> `mfaEnabledFactors=["totp","webauthn"]` — verified to yield both factors. A single factor
> works fine in the `.cfg` (`mfaEnabledFactors=totp`).

> **Every enforced factor MUST also be listed in `mfaEnabledFactors`.** UPA only challenges
> the factors it requires. If a factor is in `enforcedFactors` but not in `mfaEnabledFactors`,
> a user who configured **only that factor** satisfies pick-one (the required factors skip)
> while the factor itself is never verified — the sign-in completes on password alone. The
> factor providers log a `WARN` (*"…is not in UPA's mfaEnabledFactors — this sign-in completes
> WITHOUT a second-factor challenge"*) when this happens.

### UPA's built-in email factor (`email_code`)

UPA ships an email one-time-code factor of its own (`email_code`: a 6-digit code sent to the
user's `j:email` profile property — no enrollment concept). It can be offered as a **pick-one
alternative** next to TOTP and WebAuthn by listing it in **both** places:

```
# <karaf>/etc/org.jahia.modules.upa.config        (typed .config — see the note above)
mfaEnabledFactors=["totp","webauthn","email_code"]

# PID org.jahia.modules.mfa.extensions
enforcedFactors = totp,webauthn,email_code
```

The login chooser then offers *Email code* to every user whose profile carries an email
address, and verifying **any one** factor completes the sign-in. Two pieces in the extensions
bundle make this work — UPA's provider lives in an unexported package and knows nothing about
the pick-one protocol:

- **`EmailCodeFactorAdapter`** (an `MfaSiteProvider`) makes the factor visible to the shared
  infrastructure: the chooser filter counts a non-blank `j:email` as "configured", the factor
  appears in the administration UI's enforcement options, and owning an email address counts
  as "owning an enforced factor" (which also closes pre-auth inline enrollment for those
  users — correct, since they can sign in with the email challenge and enroll a stronger
  factor from their dashboard). It is **not inline-enrollable**: the sign-in flow cannot add
  an email address to a profile.
- **`MfaForeignFactorDrain`** wraps the TOTP/WebAuthn verify mutations: after a **genuine**
  verification of an enforced factor it marks the still-required `email_code` verified (with
  the usual skip marker, so it never satisfies pick-one for anyone else) and finishes the
  authentication. Without it UPA would keep requiring the email challenge **in addition** to
  the factor the user picked — UPA requires *every* factor in `mfaEnabledFactors` and its
  email provider never skips itself. The reverse direction needs no help: after a genuine
  email verification the native factors skip themselves. Choosing TOTP/WebAuthn therefore
  sends **no email at all**.

Prerequisites: Jahia's **mail service** must be configured (Administration → Server →
Notifications) — a user picking *Email code* with a broken SMTP setup sees a clear
`sending_validation_code_failed` error. Users without an email address are simply not offered
the option. With `email_code` enabled in UPA but **not** listed in `enforcedFactors`, UPA's
vanilla semantics stand: every login requires the email challenge on top of everything else
(the drain only spans the enforced set).

### The `/cms/login` gate

Jahia's legacy `/cms/login` endpoint authenticates with username/password only — it never
consults MFA factors. While enforcement is active it is therefore a complete second-factor
bypass. Two components in the extensions bundle close it, sharing one decision object
(`MfaLoginGateDecision`) so they can never drift apart:

- `MfaLoginGateAuthValve` — a Jahia authentication valve registered at **position 0** of the
  `authPipeline`, ahead of every valve that consumes a credential. This is the decisive block:
  Jahia authenticates a `/cms/login` **POST** inside that pipeline, which runs *before* module
  servlet filters, so a filter alone would see the session already established. The valve blocks a
  gated password login **whenever enforcement is active**, independently of `loginGate.enabled`.
- `MfaLoginGateFilter` — an `AbstractServletFilter` bound to `/cms/login`, kept as
  defense-in-depth and mainly effective for the credential-free **GET** case. `loginGate.enabled`
  tunes this filter's behavior, described below.

The gate is factor-agnostic — it follows the global policy alone:

- nothing is gated while `enforcedFactors` is empty;
- every request is gated while `enforcedFactors` lists a factor, on every site and whatever the
  per-site `<factor>.enabled` settings say (`/cms/login` authenticates globally, and the session
  it grants is valid on every site);
- a client IP matching `loginGate.ipWhitelist` always passes (emergency/back-office door,
  e.g. your VPN range) — in both modes below.

Gated, non-whitelisted requests are handled in one of two modes:

- **automatic** (always on while enforcement is active): `/cms/login` stays reachable **only
  when the operator explicitly configured it as the login URL** (global or per-site). With a
  custom MFA login page configured, the request is **302-redirected** there (carrying the
  `redirect=` return-to-target); with **no** login URL configured at all it is rejected with
  **403** and a configuration-guidance warning — enforcement with the default password-only
  screen reachable would silently void the second factor;
- **explicit hard gate** (`loginGate.enabled=true`): always **HTTP 403**, regardless of any
  configured login URL — the strictest, opt-in behavior.

The client IP used for the whitelist match is the raw socket peer address by default; only
when `loginGate.trustForwardedFor=true` is the **first `X-Forwarded-For` entry** used instead,
when present. **Security:** `X-Forwarded-For` is client-spoofable — only enable
`trustForwardedFor` behind a reverse proxy that **overwrites** (not merely appends to) the
header, otherwise an attacker can impersonate a whitelisted IP with a single forged header.

**`trustForwardedFor=false` alone is not sufficient behind Tomcat's `RemoteIpValve`**
(the Jahia EE image ships it enabled by default): when the immediate TCP peer falls within
its `internalProxies` range (the out-of-the-box regex is permissive — it matches typical
Docker/Kubernetes gateway and private-network addresses), that valve rewrites
`request.getRemoteAddr()` itself from `X-Forwarded-For` *before* this module ever sees the
request, making the "safe" default just as spoofable as `trustForwardedFor=true`
(GHSA-4v3g-mcmj-83fp). Unlike some reverse-proxy integrations, `RemoteIpValve` does **not**
preserve the pre-rewrite address anywhere the application can recover it afterwards, so this
module cannot "undo" the rewrite — instead it detects that the rewrite happened (via the
`org.apache.tomcat.request.forwarded` request attribute the valve sets) and, with
`trustForwardedFor=false`, refuses to treat that address as a verified socket peer: the
whitelist match **fails closed** (never matches) rather than trusting a value it cannot
verify. Operators who need the whitelist to work behind a real reverse proxy must both set
`trustForwardedFor=true` *and* lock `internalProxies`/`trustedProxies` down to that proxy's
actual address in `server.xml` — the shipped permissive default is what makes the bypass
possible in the first place.

The hard gate is **off by default**: enabling it with an empty whitelist locks everyone
(including platform administrators) out of `/cms/login` as soon as `enforcedFactors` lists a
factor — set the whitelist first, then flip `loginGate.enabled=true`.

#### Known limitation: the gate only acts while `enforcedFactors` is non-empty

`MfaLoginGateDecision.isGated()` returns `MfaGlobalPolicy.isEnforcementActive()`, and that
method is nothing more than `!enforcedFactors.isEmpty()`. When it answers `false`, **both**
access points that share it — the valve *and* the filter — let the request through untouched. With no globally enforced factor, `/cms/login` is
not gated at all.

That is worth spelling out for a deployment that uses the **per-site opt-in without global
enforcement**: `enforcedFactors` empty, `totp.enabled=true` on a site. Such a deployment does
get real MFA on the path it advertises — a user who enrolled is genuinely challenged when they
sign in through the MFA login UI, because the enforcement decider builds a challenge for any
user who *owns* the factor, enforced or not. But `/cms/login` remains a password-only door for
that same user: anyone holding their password can authenticate there and receive a full Jahia
session, with no second factor. And that session is **global**, not scoped to the site — the
same property that makes the gate platform-wide makes one un-gated password login enough to
reach every site.

**`loginGate.enabled=true` does not close this.** The switch is read as
`MfaLoginGateDecision.isHardGateEnabled()`, and the filter only consults it *after* `isGated()`
has already returned `true`; the valve never reads it at all. With `enforcedFactors` empty the
gate returns before that switch is ever reached, so setting it changes nothing. The same goes
for `loginGate.ipWhitelist` and the automatic/hard modes above — they only describe what happens
to a request the gate has already decided to block.

This is the gate's designed scope rather than an oversight: it was built as the counterpart of
global enforcement, and `/cms/login` is a platform-wide endpoint, so gating it off one site's
*optional* feature would refuse the endpoint for everyone on the strength of a setting that is
explicitly opt-in. It is a real exposure nonetheless, so choose deliberately:

- **If you want `/cms/login` protected, use global enforcement** — list the factor in
  `enforcedFactors` (PID `org.jahia.modules.mfa.extensions`). That is the switch that arms the
  gate. Per-site `<factor>.enabled` / `enabledGroups` keep their other effects (who is offered
  the factor for enrollment, who the login UI proposes it to), so this is not the same thing as
  making the factor mandatory for every user everywhere — read *Global enforcement* above for
  what enforcement does to users who own nothing yet (`graceDays`, inline enrollment).
- **If you want to keep the pure per-site opt-in, close the endpoint outside Jahia** — point
  users at the MFA login UI (`loginUrl`, global or per-site) and refuse `/cms/login` at the
  reverse proxy for everyone but your admin/VPN range. Do not rely on `loginGate.*` for this;
  with `enforcedFactors` empty those keys are inert.

#### Gating `Authorization: Basic`

`/cms/login` is not the only way a password authenticates without MFA. Jahia's
`HttpBasicAuthValve` — enabled by default and sitting at the head of the `authPipeline` — takes a
username/password from an `Authorization: Basic` header and never consults MFA factors either. So
while enforcement is active, `curl -u user:password https://…/modules/graphql` is the same
second-factor bypass, reachable on every endpoint.

`loginGate.gateBasicAuth` closes it: the valve refuses such a request with **403** before
authentication happens. It answers `403` and never a redirect — the caller is a non-interactive
client with no login page to follow.

**It is on by default** (since 0.3.0; it was opt-in in 0.2.0). A password is a single factor
whichever shape it arrives in, so leaving this open while enforcement is armed is the same bypass
the `/cms/login` block exists to close.

**The cost is real, and it is why the key exists at all.** Unlike the form-parameter shape, this one
is not tied to an endpoint — it is what *every* machine client sends. While a factor is
enforced, all of the following answer `403` platform-wide for Basic-auth callers:

- `/modules/api/provisioning` (including the configuration of this module)
- `/modules/graphql`, `/modules/tools/*`
- WebDAV, CI jobs, monitoring probes, custom integrations

Before you arm enforcement (`enforcedFactors`), which is what makes this gate bite:

1. **Migrate non-interactive callers to personal API tokens.** Jahia's `TokenAuthValve` is *not*
   gated — tokens carry their own policy. This is the supported path for scripts and integrations.
2. **Verify your escape hatch actually works.** `loginGate.ipWhitelist` is the only HTTP way back
   in, and it does not match in every topology: behind a reverse proxy — including Tomcat's
   `RemoteIpValve`, enabled by default on the Jahia EE image — the whitelist fails **closed** unless
   `loginGate.trustForwardedFor=true` as well (GHSA-4v3g-mcmj-83fp, above). Confirm a whitelisted
   client gets through *before* you arm the switch.
   Whitelist your **automation hosts** too, not just an admin VPN range: tooling authenticates far
   more often than people do, and often invisibly. This module's own Cypress harness is the worked
   example — `@jahia/cypress` writes a log marker through the provisioning API in a global
   `beforeEach`/`afterEach` around *every* test, with Basic auth, so an un-whitelisted runner fails
   in its hooks before a single assertion runs.
3. Know the fallback: if the whitelist cannot match, the only way to change the key is editing
   `<karaf.etc>/org.jahia.modules.mfa.extensions.cfg` on the server filesystem.

**Setting it to `false` re-opens the bypass.** That is a supported escape hatch — an operator with an
integration they cannot migrate yet needs one, and the emergency whitelist is not reachable in every
topology — but it should be temporary, and it is the only key on this PID that turns an MFA control
*off*. Prefer whitelisting the integration's address. The module logs a `WARN` naming the key on
every (re)configuration while it is `false`, so the posture cannot be forgotten silently.

Only a value that reads as `false` disarms it: absent, blank or unparseable all read as **on**, so a
typo cannot quietly disable the gate.

The switch is hot-reloaded (`@Modified`), so changing it takes effect without a restart. It is
intentionally **not** exposed in the *MFA Community* administration UI: a control that can remove
your own API access should be a deliberate, file-or-provisioning-level change. The first blocked
request after activation logs a `WARN` naming the switch and how to opt out; subsequent ones are
`DEBUG`, so an unauthenticated caller cannot flood the log.

> **Upgrading from 0.2.0.** The shipped `.cfg` carries the
> `# default configuration - won't be overridden` marker, so Jahia's extender does **not** rewrite
> your deployed `<karaf.etc>/org.jahia.modules.mfa.extensions.cfg`. An installation that already has
> `loginGate.gateBasicAuth=false` in that file — which is what 0.2.0 shipped — **keeps it, and stays
> exposed**. Upgrading the bundle is not enough: edit the deployed file and set the key to `true`,
> or delete the line.

Note this gate is user-agnostic: it runs before any identity exists, so it cannot honour the
per-site policy *groups* that scope enforcement to particular users. A policy targeting one group on
one site still refuses every Basic credential platform-wide.

Tunable security constants (`DRIFT_WINDOWS`, `TIME_STEP_SECONDS`, `DIGITS`, PBKDF2
iterations, ...) live in `TotpService` and `BackupCodes`. To change them, fork and rebuild.

## WebAuthn factor

The `mfa-factors-webauthn` bundle adds a phishing-resistant, origin-bound second factor:
passkeys, security keys (USB/NFC/BLE) and platform authenticators (Touch ID / Windows Hello).
Users register one or more authenticators from the dashboard (*Security keys & passkeys*);
at login the browser performs an assertion ceremony — the private key never leaves the device,
and the assertion is bound to the site's origin so it cannot be relayed by a phishing proxy.

A signed-in user gives their current password to register an authenticator. See
[Current password at a self-service enrollment](#current-password-at-a-self-service-enrollment).

It ships its own per-site administration page (*MFA Community → Security and passkeys*: enable /
groups, plus a server-administrator-only user reset; enforcement is global — see
`enforcedFactors`) mirroring TOTP, contributes
its registration report to the shared *Audit & reporting* page, and credentials are stored as
`upaWebauthn:credential` child nodes on the user. Clone detection is enforced via the
authenticator signature counter, persisted atomically on each assertion.

Configuration (Karaf PID `org.jahia.modules.webauthn`):

| Key | Default | Effect |
| --- | --- | --- |
| `rpId` | `localhost` | The WebAuthn **Relying Party ID** — a registrable suffix of the browsing origin's host (host only, no scheme/port), e.g. `example.com`. Credentials are scoped to it. |
| `rpName` | `Jahia` | Human-readable site name shown by the authenticator during registration. |
| `origins` | _(derived)_ | Comma-separated full allowed origins (`scheme://host[:port]`); indexed `origins.N=…` keys are accepted too. Any port is tolerated. Leave unset to derive **both** `https://<rpId>` and `http://<rpId>` (the http form only ever matters on localhost-style hosts — the one place browsers allow WebAuthn without TLS). |

> **WebAuthn requires a secure context.** Ceremonies run only over **HTTPS**, except on
> `http://localhost`. Set `rpId`/`origins` to match the host users actually browse (e.g.
> `rpId=example.com`, `origins=https://example.com`); a mismatch makes the browser refuse the
> ceremony with a `SecurityError` (the login UI shows *"Could not register your authenticator"*).
> Behind a reverse proxy, Tomcat must also see the real scheme/host (configure
> `RemoteIpValve`) so the server-side origin check agrees with the browser.

## GraphQL API

### TOTP mutations

All TOTP mutations are exposed under `Mutation.upa.mfaFactors.totp`:

| Mutation | Arguments | Returns |
| --- | --- | --- |
| `enroll` | `force: Boolean`, `currentCode: String`, `currentPassword: String` | `MfaTotpEnrollResult` (`secret`, `otpauthUri`, `issuer`, `accountName`) |
| `confirmEnroll` | `code: String!` | `MfaTotpConfirmEnrollResult` (`backupCodes: [String]`) |
| `prepare` | &mdash; | `MfaTotpPreparation` |
| `verify` | `code: String!` | `Result` |
| `regenerateBackupCodes` | `code: String!` | `MfaTotpBackupCodesResult` (`backupCodes: [String]`) |
| `disable` | `code: String!` | `Result` |
| `setSiteSettings` | `siteKey: String!`, `enabled: Boolean!`, `enabledGroups: [String]`, `loginUrl: String`, `logoutUrl: String` | `MfaTotpSiteSettingsResult` |
| `resetUserMfa` | `userId: String!`, `siteKey: String!` | `Boolean` — **server administrator only** (see *Lockout & recovery*) |

### TOTP queries

TOTP queries are exposed as a flat root field `Query.mfaTotp`:

| Query | Arguments | Returns |
| --- | --- | --- |
| `status` | &mdash; | `MfaTotpStatusResult` (`enrolled: Boolean`, `backupCodesRemaining: Int`) |
| `siteSettings` | `siteKey: String!` | `MfaTotpSiteSettingsResult` |
| `auditEvents` | `siteKey: String!`, `limit: Int` | `[MfaTotpAuditEvent]` |
| `enrollmentReport` | `siteKey: String!`, `limit: Int` | `MfaTotpEnrollmentReport` — platform-wide, **server administrator only** |

### WebAuthn mutations

WebAuthn mutations are exposed under `Mutation.upa.mfaFactors.webauthn`:

| Mutation | Arguments | Returns |
| --- | --- | --- |
| `prepare` | &mdash; | `MfaWebauthnPreparation` (assertion options JSON, skipped flag) |
| `verify` | `assertion: String!` | `Result` |
| `startRegistration` | `currentPassword: String` | `MfaWebauthnRegistrationOptionsResult` (creation options JSON) |
| `finishRegistration` | `response: String!`, `nickname: String` | `MfaWebauthnStatusResult` |
| `renameCredential` | `credentialId: String!`, `nickname: String!` | `Boolean` |
| `deleteCredential` | `credentialId: String!`, `currentPassword: String` | `Boolean` |
| `setSiteSettings` | `siteKey: String!`, `enabled: Boolean!`, `enabledGroups: [String]` | `MfaWebauthnSiteSettingsResult` |
| `resetUserWebauthn` | `userId: String!`, `siteKey: String!` | `Boolean` — **server administrator only** (see *Lockout & recovery*) |

`startRegistration` starts a registration that waits 5 minutes for its finish, as a TOTP
enrollment does. `finishRegistration` accepts it only for the user and the mode that started it:
signed in, or in the middle of a login. A finish uses it once, whatever the outcome. After a
finish that fails, the client calls `startRegistration` again. In the other cases the answer is
`factor.webauthn.no_registration_state`.

The registration waits in the HTTP session, so one finish per registration holds within the
session of one node. On a cluster, use sticky sessions, as Jahia recommends.

### WebAuthn queries

WebAuthn queries are exposed as a flat root field `Query.mfaWebauthn`:

| Query | Arguments | Returns |
| --- | --- | --- |
| `supported` | &mdash; | `Boolean` |
| `status` | &mdash; | `MfaWebauthnStatusResult` (credentials list) |
| `siteSettings` | `siteKey: String!` | `MfaWebauthnSiteSettingsResult` |
| `auditEvents` | `siteKey: String!`, `limit: Int` | `[MfaWebauthnAuditEvent]` |
| `enrollmentReport` | `siteKey: String!`, `limit: Int` | `MfaWebauthnEnrollmentReport` — platform-wide, **server administrator only** |

Example &mdash; enroll an authenticated user. The variable `currentPassword` holds the current
password of the user (see
[Current password at a self-service enrollment](#current-password-at-a-self-service-enrollment)):

```graphql
mutation Enroll($currentPassword: String) {
  upa {
    mfaFactors {
      totp {
        enroll(currentPassword: $currentPassword) {
          secret
          otpauthUri
          issuer
          accountName
        }
      }
    }
  }
}
```

Example &mdash; confirm enrollment with the first 6-digit code from the app:

```graphql
mutation {
  upa { mfaFactors { totp {
    confirmEnroll(code: "123456") { backupCodes }
  } } }
}
```

`enroll(force: true)` is gated: a non-root user must supply `currentCode`, a currently
valid TOTP for the existing secret, before the secret can be rotated. `root` can call it without a
`currentCode`, and the server then asks `root` for `currentPassword`.

### Current password at a self-service enrollment

A signed-in user must give their current password to start a self-service enrollment. The
password is the proof of identity of this operation.

The rule applies to three mutations, through the argument `currentPassword`:

| Mutation | When the server asks for `currentPassword` |
| --- | --- |
| `totp.enroll` | The user is signed in and has no TOTP factor. |
| `webauthn.startRegistration` | The user is signed in. |
| `webauthn.deleteCredential` | The user is signed in. |

A TOTP re-enrollment with a valid `currentCode` needs no password, because the code is the proof.

The removal of a passkey asks for the same proof as its registration.

Each mutation can answer with one of three error codes, where `<type>` is `totp` or `webauthn`:

| Error code | Meaning |
| --- | --- |
| `factor.<type>.password_required` | The call carried no password. The server counted no failure. |
| `factor.<type>.invalid_password` | The password is not the current one. The server counted one failure. |
| `factor.<type>.locked_out` | The user reached the lockout of the factor, or the server could not count the attempt. The server did not check the password. |

A wrong password counts in the lockout of the factor, which is 5 failures in 10 minutes for each
user. A right password does not clear this lockout.

The server counts each attempt before it checks the password, in the same step as the lockout
check. So concurrent requests of one user check at most 5 wrong passwords in the window, on one
server or across a cluster. A right password gives its count back. When the server cannot save
the count, it refuses the request with `locked_out` and stores nothing.

On one server, the counts of one user are taken one after the other. On a cluster, each count
first writes a new random value to a token property of the user's record (`upaTotp:attemptToken`
or `upaWebauthn:attemptToken`), then reads the count, then saves. When another server saved a count
in between, the repository refuses this save, and the server reads the new count and counts again.
The server creates the token alone, before the first count of the user.

The TOTP management mutations (`confirmEnroll`, `regenerateBackupCodes`, `disable`, and `enroll`
with `force`) count a code the same way. A code is counted only when the server compares it. A
right code whose result the server cannot save gives its count back, and the answer is
`factor.totp.internal_error`.

The server does not check a value of more than 1024 characters. It answers
`factor.<type>.invalid_password` and counts no failure.

A client cannot read the policy, so it uses this flow:

1. The client calls the mutation without `currentPassword`.
2. If the server answers `factor.<type>.password_required`, the client shows a password field.
3. The client calls the mutation again with `currentPassword`.
4. If the server answers `factor.<type>.invalid_password`, the client shows an error and keeps the
   password field.

The two dashboard pages and the self-service settings panel of `login-ui` use this flow. Each one
keeps the password in the state of its component only. It clears the password when the call
succeeds or when the user closes the prompt.

The enrollment in the middle of a login is unchanged and needs no password. The user gave the
password a moment before, in the same login, so the inline forms of the sign-in flow show no
second password field.

The policy key `enrollment.requireCurrentPassword` of the PID `org.jahia.modules.mfa.extensions`
controls the rule:

- The default value is `true`.
- Only the word `false` turns the check off. The server then logs a `WARN` when it loads the
  configuration.
- Use `false` only on a platform whose users have no password that Jahia can check, for example
  users who sign in through single sign-on only.
- With `false`, the three mutations ask for no proof. The signed-in session alone lets a user
  remove a passkey, as it lets the user register one.

## User flow

### Enrollment

1. Authenticated user calls `enroll` with their current password (see
   [Current password at a self-service enrollment](#current-password-at-a-self-service-enrollment)).
   The server generates a fresh 160-bit secret and
   returns it once, together with an `otpauth://` URI suitable for QR code rendering.
2. The UI renders the QR code **client-side** (no server round-trip carries the secret
   after this response). The user scans it with their authenticator app.
3. The user types the 6-digit code shown in the app. The UI calls `confirmEnroll(code)`.
4. The server verifies the code, persists the secret and a fresh set of hashed backup
   codes, and returns the plaintext backup codes **once**.

### Login

1. After password authentication succeeds, UPA asks for an additional factor.
2. The UI calls `prepare`, then `verify(code)` with the current TOTP code &mdash; or a
   backup code if the user has lost their device.
3. UPA's rate limiting and lockout apply on `verify`.

## Security properties

- HMAC-SHA1, 30-second step, 6 digits (RFC 6238).
- Verification accepts the current window and &plusmn;1 step (clock drift tolerance).
- Replay protection: the matched counter is persisted in JCR; a code cannot be reused,
  even within its own validity window.
- Backup codes: 10 single-use codes, generated with `SecureRandom`, shown once, stored as
  PBKDF2-HMAC-SHA256 hashes (120 000 iterations, per-code salt).
- All code comparisons use constant-time helpers (`MessageDigest.isEqual` /
  `TotpService.constantTimeEquals`).
- Secrets are generated with `SecureRandom`, never re-disclosed after `confirmEnroll`,
  and never logged.

## Security events for a SIEM

The factors post their events on the OSGi event bus. If the module
[Security Event Log](https://github.com/Jahia/security-event-log) is installed, it writes one JSON
line for each event. If it is not installed, the event bus drops the events, and the factors work as
before. There is nothing to configure.

The topic is `org/jahia/community/security/audit/` followed by the event type. The category of each
event is `mfa`, and the field `factor` is `totp` or `webauthn`.

| Event type | When | Outcome | Fields |
|------------|------|---------|--------|
| `MFA_CHECK_SUCCESS` | The factor accepted the user during a login. | `success` | `actor`, `site`, `sourceIp`, `method` (`totp` or `backupCode`, for TOTP only) |
| `MFA_CHECK_FAILURE` | The factor refused the user during a login. | `failure` | The same fields |
| `MFA_CHECK_REFUSED` | A code, a passkey or a password was not checked, because the user made too many attempts. | `denied` | `actor`, `sourceIp`, `reason` (`tooManyAttempts`) |
| `MFA_ENROLLMENT_REQUIRED` | A login stopped, because the user must first enroll a factor. | `denied` | `actor`, `site`, `sourceIp`, `reason` (`graceExpired` or `noGrace`) |
| `MFA_FACTOR_ENROLLED` | A user enrolled TOTP or registered a passkey. | `success` | `actor`, `target`, `sourceIp`, `duringLogin` |
| `MFA_FACTOR_REMOVED` | A user disabled TOTP or removed a passkey. | `success` | `actor`, `target`, `sourceIp` |
| `MFA_FACTOR_RESET` | An administrator removed the factor of a user. | `success` | `actor` (the administrator), `target` (the user), `site`, `sourceIp` |
| `MFA_BACKUP_CODES_CHANGED` | A user created new backup codes. | `success` | `actor`, `target`, `sourceIp` |
| `MFA_SITE_SETTINGS_CHANGED` | An administrator saved the settings of a factor for a site. | `success` | `actor`, `site`, `sourceIp`, `settings` |

- The field `sourceIp` is the address that the servlet container gives for the request.
- Each node posts `MFA_CHECK_REFUSED` and `MFA_ENROLLMENT_REQUIRED` at most one time per minute for
  each user and factor.
- `MFA_CHECK_FAILURE` covers logins. In the account settings, a wrong code or a wrong password posts
  nothing until the user reaches the limit of attempts. The next attempt posts `MFA_CHECK_REFUSED`.
- A step-up check for another module posts nothing: the module that asks for the check reports its
  result.
- When [Sudo](https://github.com/Jahia/jahia-sudo) lets an administrator act as another account, the
  `actor` is that account. The event `SUDO_ELEVATION_STARTED` of Sudo gives the real user.
- The email factor of UPA is not part of these modules, and it posts nothing.
- No event holds a code, a secret or the identifier of a passkey.

## Step-up verification for other modules

A module that needs a signed-in user to prove again that they hold their second factor, before a
sensitive action, can call the OSGi service `org.jahia.modules.upa.mfa.extensions.MfaStepUpVerifier`.
The TOTP bundle registers one, with the service property `factorType=totp`.

`verifyAndConsume(userId, code, enrolledBefore)` returns `true` only for a valid, unused TOTP code
of that global user, from a factor that was enrolled before the instant `enrolledBefore`. It is
outside the login flow: it opens no MFA session and gives no access by itself.

- The code goes through the same replay protection as a login: one JCR write of the matched
  counter per accepted code, and an accepted code is refused afterwards, at login too.
- Wrong codes share the throttle of the TOTP management mutations (5 failures in 10 minutes per
  user). The verifier counts each attempt before it reads the code, so concurrent calls check at
  most 5 wrong codes in the window. A refusal while throttled does not check the code, and
  neither does a call whose attempt the server cannot count.
- A backup code is never accepted.
- A factor that was enrolled at or after `enrolledBefore` is refused. Its code is not consumed,
  and no failure is counted.
- The caller must pass the user that it authenticated itself, and must not log the code.

The caller gives `enrolledBefore`, and the verifier accepts only a factor that was enrolled before
that instant. The caller passes the instant from which it stops trusting a new factor, for example
the start of the HTTP session.

The TOTP bundle records the date of each enrollment in the property `upaTotp:enrolledAt` of the
user. A factor that was enrolled before the bundle recorded this date has no date, and it counts
as the oldest.

## Backup codes

`confirmEnroll` and `regenerateBackupCodes` return ten one-shot codes. They are the only
recovery path if the user loses their authenticator device. The user must store them
securely; the server keeps only PBKDF2 hashes and cannot recover them. Consumption is
atomic (verify-and-remove in a single JCR transaction), so a backup code can never be
spent twice — not even by two simultaneous login attempts.

## Lockout & recovery

A user who has lost **both** their authenticator device and their backup codes cannot sign
in on an enforcing site. The recovery path is administrative:

1. A **server administrator** (root, or a user holding `administrationAccess` on the repository
   root) opens the site's *MFA Community → Two-factor authentication* administration page and uses
   **"Reset a user's MFA"** (GraphQL: `resetUserMfa(userId, siteKey)`). A confirmation step guards
   the action; it clears the user's secret, backup codes, grace tracking and any management lockout.
   The caller must also hold `siteAdminAccess` on the site named in the call, which frames and
   audits the operation.

   > **Server administration is required, and a site administrator alone can no longer reset
   > anyone.** The reset runs on a *system* session — no JCR ACL constrains the subject — so the
   > site named in the call must not be what authorizes it: any site administrator could otherwise
   > clear `root`'s second factor and turn a phished password into a platform takeover. Restricting
   > them to "their site's own users" (`/sites/<key>/users/…`) is not an option either: MFA state in
   > these modules is stored on users resolved in the **global** `/users/` tree, so a site-scoped
   > user cannot hold a factor here at all and that branch could only ever succeed silently on an
   > account it never touched. Site administrators must escalate an MFA reset to a server
   > administrator. The same reasoning applies to `resetUserWebauthn`.

   > **Enrollment reports are server-administrator-only** for the same reason
   > (`mfaTotp.enrollmentReport` / `mfaWebauthn.enrollmentReport`, the *Audit & reporting* page):
   > enrollment is a global property and the report scans the whole repository, so a site
   > administrator would otherwise obtain the MFA status of every account on the platform — a
   > ready-made list of the accounts still protected by a password alone. Per-site **audit events**
   > are unaffected and remain available to site administrators.
2. The reset is recorded in the audit log (`reset` event, with the acting admin in the
   detail field) and visible under *MFA Community → Audit & reporting*.
3. At next login the user enrolls again from scratch (new secret, new backup codes).

If codes from a healthy authenticator are rejected, check the device clock: the server
accepts ±1 time step (30 s) of drift around the current 30-second window.

## Accessibility (WCAG 2.2 AAA)

Every screen shipped by these modules (the sign-in flow, the dashboard pages and the
administration pages) targets WCAG 2.2 **AAA**:

- **Contrast (1.4.6, ≥7:1 normal / ≥4.5:1 large text)** — the shared palette is verified by
  computation: errors `#a00000` (8.42:1), success `#006600` (7.24:1), help text `#555`
  (7.46:1), actions/links `#00538b` (8.05:1, also the focus-ring color), base text `#131c21`
  (17.27:1). Input borders use `#767676` (4.54:1 — non-text boundaries, 1.4.11). Explicit
  `::placeholder` color avoids the under-contrast UA default.
- **Host-template independence** — the login UI renders as an island inside arbitrary site
  templates (some paint near-black backgrounds and force white headings). The flow owns its
  own white card surface (background, text color, heading/link overrides), so the ratios
  above hold regardless of the page hosting it.
- **Status messages (4.1.3)** — errors carry `role="alert"`, successes and loading states
  `role="status"`/`aria-live="polite"`, on every screen including the modals and the admin
  reset sections.
- **Labels & relationships** — every input has a programmatic name (`<label for>` or
  `aria-label`) and help text is attached via `aria-describedby`. The enrollment QR code has
  a `role="img"` text alternative plus the secret displayed as selectable text.
- **Keyboard & focus (2.1.3 / 2.4.7 / 2.4.13)** — everything operates with the keyboard
  alone; focus is visible everywhere (2px outline, 2px offset, 8:1 against the surface) and
  moved to the active field between steps. `prefers-reduced-motion` is honored (2.3.3).
- **Target size (2.5.5)** — buttons, standalone links and inputs reserve at least 44 CSS px.
- **Headings (2.4.10)** — every step of the sign-in flow opens with a heading.
- **Timing (2.2.3)** — the 30-second TOTP window, the emailed-code lifetime and the
  brute-force lockouts are *essential* security timings and rely on the corresponding WCAG
  exception; nothing else in the UI is timed and no content auto-updates or moves.

## Building

```bash
mvn clean install
```

Requires the `user-password-authentication-api` artifact in the local Maven repo (build
the parent UPA project first, or rely on the Jahia public Nexus snapshot).

## Running the tests

Unit tests:

```bash
mvn test
```

End-to-end Cypress tests:

```bash
cd tests
./ci.build.sh
./ci.startup.sh
docker cp "cypress:/home/jahians/results" .
```

## License

Apache License 2.0 &mdash; see [LICENSE](LICENSE).

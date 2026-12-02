# Decision log

Short records of choices that deviate from, or refine, the specification and the agreed
decisions. Newest first.

### D-035 — Address objects summarised into a network: exact, or wider within limits
Many hosts / networks of one segment listed one by one cost one ACE each and hide the segment.
`app/analysis/summarize.py`:
* `compact_rule_field` (no traffic change) — `compact_group`'s rewrite on the address objects
  listed directly in a rule's source / destination: covered objects go, touching ones merge.
* `summarize_network` (changes access) — objects in a rule field, or direct members of a
  network group, replaced by the network holding them although they do not fill it. The
  operator chose the bound: at least 3 objects filling at least 1/8 of the network (32 hosts of
  a /24, three /24s of a /22), never wider than /16 (IPv6 /48), and never when the asset table
  shows another system or tier among the added addresses. We added: a sparsely filled network
  may add at most 256 addresses (one /24) unless the objects fill half of it — 1/8 alone would
  turn three /24s into a /20; the smallest network holding the objects is the candidate (three
  consecutive hosts become a /30, not a /28); an object another one covers does not count; a
  group is widened only when every rule using it (directly or through parents) is an access /
  prefilter rule and no static route uses it (NAT / decryption scope never widens). Added
  addresses the asset table does not know are flagged (`summary_unclassified`).
An existing object with the network's value is reused, else one is created (naming convention).
Both kinds may come for one rule; they rewrite the same field, so staging holds the second.

### D-034 — At most 200 objects per rule field
The FMC accepts at most 200 objects per match criterion of a rule (source networks, destination
networks, ports, zones ...; objects and literals count, a group counts once — Cisco, "Guidelines
and limitations for access control rules"). `RULE_FIELD_MAX` in `app/enforce/plan.py`:
* every plan that would grow a rule field past it is blocked (`rule_field_limit`) — a merge,
  tightening to the networks behind a zone, splitting a group into its tiers;
* `merge_rules` splits a run of mergeable rules so each merged rule keeps at most 200 sources
  (adjacent rules with the same key: merging them in parts is as safe as merging them all);
* `use_dynamic_object` flags a rule side listing 160+ objects (80 % of the limit) with
  `dynamic_field_near_limit` and ranks it higher: one dynamic object frees that room.
A field already above the limit (an older FMC) may still shrink.

### D-033 — Asset discovery from cross-checked evidence, never from a site's names
The name-only bootstrap suggested one unconfirmed row per address (40,000 rows at a customer) and
knew nothing of segments. Discovery (`app/analysis/discovery.py`, `POST /api/assets/discover`)
infers **segments** with a role (DC servers, SDA / legacy users, SDA / legacy voice, network
devices, management, DMZ, outside), **domains** and **suggested assets** (systems, servers,
network devices, management, user populations per domain) by adding up independent evidence the
FMC already holds: FTD interfaces (the FTD is the gateway of each interface subnet) and routes
(segments behind a next hop; the default route's interface faces outside); generic words in
object / group / zone / interface / dynamic-object names; how rules use each address (client,
server, voice ports, SNMP / NETCONF, SGTs = ISE-managed); and consensus — a group or dynamic
object whose classified members mostly share a role lends it to the rest, so the dynamic object
that tracks the switches is recognised by its content, whatever it is called. Domains are learnt:
qualifiers recurring in user-object names across several populations, or realm prefixes of user
conditions. Systems are the smallest *used* group of servers, else the leading distinctive name
token (a family too large to be one system is split by its next token); the tier comes from the
tier zone the servers sit behind, else from the names. No customer name is in the code. Results
are stored unconfirmed with their evidence; a re-run replaces only unconfirmed suggestions (and
the old per-address rows). Bulk delete (`POST /api/assets/purge`, `scope` all / unassigned /
suggested) requires `confirm: "DELETE"`.

Domains (0.7.13): a learnt domain must be a short code (2-6 letters, no digits) that qualifies at
least three user / voice objects of two or more populations, in two or more networks, and sits
at the start or the end of the name in at least 75% of them (rare ones, under 5% of the largest,
are dropped). The operator's decisions outrank inference: confirmed / added domains are always
known; deleting a discovered domain marks it `rejected` (migration 0032) so it is never
suggested again; assigning a segment to a domain (e.g. `55.0.0.0/8 -> X`, the domain is created
if new) gives that domain to every suggested segment and asset inside it at once and decides it
in every later run (a narrower operator segment keeps its own domain; a range must lie wholly inside;
a domain code counts only at the start or the end of a name). `POST /api/asset-domains/purge` (`all` = fresh start, rejections included;
`suggested` = reject the pending ones) and `POST /api/asset-domains/confirm`.

Connectivity map: the map is built by the analysis from the assets confirmed at that time. The
analysis records a fingerprint of the effective asset table; the map endpoint returns
`assets_changed` when the table differs now, and the map page offers to rebuild (re-analyse).

### D-032 — Connect to the FMC by IP address: certificate pinning, verification never off
A hostname-verified connection needed the name `firepower`, an `extra_hosts` mapping and the FMC
certificate in the trust bundle. Now an admin can type the IP address: the UI fetches the
certificate the FMC presents (`POST /api/fmc/connections/certificate`, no credentials sent), shows
subject, issuer, validity and SHA-256 fingerprint, and the admin confirms it. The PEM is stored on
the connection (`fmc_connections.pinned_cert`). For a pinned connection the TLS context trusts
exactly that one certificate (partial chain, `CERT_REQUIRED`, TLS 1.2+) and does not check the
host name - the pin is the trust anchor, and an IP is not in a self-signed FMC certificate.
Verification is never disabled; there is no "insecure" option. A different certificate later
(renewal, replacement, interception) fails with `certificate_changed` and is never accepted
automatically: the admin must fetch and confirm again. Changing the host or port clears the pin.
Pin set / changed / removed are audited with the fingerprint. Connections without a pin keep the
CA-bundle + host-name verification unchanged.

### D-031 — Undo journal written before each write, idempotent undo
In the lab the FMC connection dropped after a write was sent: the FMC applied it, the client never
saw the answer, and the in-memory undo list could not be replayed once the FMC was reachable
again. The undo step is now saved in the database *before* the write, every undo step is
idempotent (restore by PUT, delete-by-name for creates, re-create only if the name is free), and
an interrupted rollback can be resumed by an approver. Retrying the write itself is only done when
the connection never opened; a request that may have reached the FMC is never repeated.

### D-030 — Flow view drawn in-house; theme stored per user
The connectivity flow (Sankey) view is ~250 lines of our own layout + SVG rather than d3-sankey:
one dependency less (supply chain), exact RTL mirroring, and colours straight from the CSS theme
tokens. The colour theme (system / light / dark) is a user preference on the server, like the
language — the UI never uses browser storage. Cytoscape nodes get an explicit width (its "label"
sizing is measured once and cached; a label measured before the font is ready stayed at width 0).

### D-029 — Runtime routes through the FMC device CLI, verified per device
The configuration API has no routing table; the read-only `operational/commands` endpoint runs
`show route` on the device (FMC 7.4.1+). Its text is parsed as data (every field validated).
Because FMC 10.0.1 is reported to return another device's answer to concurrent CLI requests,
the requests are sequential and an answer is kept only when its connected routes are exactly
interfaces of the device asked. Failures only mark the cluster (`unsupported` / `unavailable` /
`mismatch`) — the snapshot never fails for it. Only dynamic protocols are stored; connected and
static routes keep coming from the configuration.

### D-028 — Directory sign-in: own TACACS+ client, ldap3 for LDAP
TACACS+ (RFC 8907, PAP + authorization) is a small, well-specified protocol and the only
Python client is unmaintained since 2019, so the client is implemented here (~200 lines,
tested against a fake server). LDAP uses `ldap3` (pure Python, mature). Local accounts never
consult a directory (break-glass); directory accounts have no local password. When the
directory manages roles they are replaced at every sign-in and an account without a mapped
role is refused; otherwise roles stay local and an administrator pre-creates the account.

### D-027 — Inspection: IPS / file executable, decryption advisory
Attaching an intrusion or file policy to an access rule is a normal executable plan
(`set_inspection`, drift-checked on the fields it writes). Decryption rules are proposals only:
the internal CA and the decryption-rule API are outside what the system owns. The organisation
has one intrusion policy, one file policy and one decryption policy (no per-tier profiles): the
tier only decides whether a rule also needs a file policy and decryption. IPS and file policy are
two recommendations (`add_inspection`, `add_file_policy`) so each can be approved and run alone;
decryption is Decrypt-Resign on HTTPS only (known-key was dropped: it needs every server's key in
the FMC). An unset profile defaults to the policy most allow rules already carry. A rule given an
intrusion policy without a variable set gets the FMC's built-in `Default-Set`.

### D-026 — Assets with components
The asset table was flat (one row per network). Assets are now first-class: an asset is a whole
system, a single server, a single user or a user segment, carries the doctrine classification
(tier, user type, owner), and holds components — each with a name, address / subnet / range,
role, ports and notes. Components inherit the asset's classification; the analysis and the map
see one node per asset (`TIER|ASSET`). Migration 0008 groups existing confirmed entries by
(system, tier); stand-alone entries and unconfirmed suggestions keep working. The CSV format
gains two optional columns, `asset` and `asset_kind`.

### D-025 — Offline production fed from the registry
Production has no internet. A staging Linux with internet pulls the images published to Docker
Hub, verifies their commit label, re-tags them to local names and exports a bundle that also
carries the source at that commit and the Trivy DB. Compose uses `pull_policy: never` on every
service so nothing on the server can ever reach for a registry.

### D-024 — Rollback by recorded undo, not FMC rollback requests
Every write records the inverse operation (the full original object for a PUT, a DELETE for a
create, a re-create with mapped ids for a delete). On any failure the writer undoes in reverse
and redeploys. FMC `rollbackrequests` restores a whole previous deployment, which could also undo
changes made by others in the meantime; the recorded undo touches only what the batch changed.

### D-023 — Drift check instead of object versions
The FMC REST API (unlike FDM) does not expose a version for optimistic locking on every object.
Before each write the executor re-reads the object and compares the name and the identities of
exactly the fields / members it will change with the snapshot (`expect`). Any difference stops
the batch before that write.

### D-022 — Security exceptions to the 14-day release-age floor
Locks only accept releases older than 14 days (supply-chain protection). A fix for a known
vulnerability may be taken earlier, one package at a time, through
`scripts/lock-exceptions.txt` (package, cutoff, advisory, reason); the line is removed once the
release is older than 14 days. First use: certifi 2026.10.19 for GHSA-6q48-6c7w-9gw2 (the FMC
client verifies against the internal CA, not certifi's bundle, but the SCA gate stays strict).

### D-021 — FMC look with open assets only
The product owner wants the UI to look exactly like the current FMC. It is rebuilt with open
assets bundled into the web image: the Inter font (OFL-1.1), Phosphor icons (MIT) and our own
CSS reproducing the layout, spacing and colours (dark top bar, Monitor / Manage / Administration
sidebar with flyouts, summary dashboard with closable widgets and bar tables, policy editor).
Cisco's proprietary assets — logo, product name, stylesheets, fonts — are **not** copied: the
repository is public and the tool must not present itself as a Cisco product. The brand area shows
our own mark and name in the same position.

### D-020 — Production pulls images from Docker Hub (supersedes the air-gapped assumption)
Stated by the product owner on 2026-10-20: production is a Linux server with internet access in
another environment; images are published to Docker Hub and pulled there, code comes from Git.
`scripts/publish-images.*` (CI gate + Trivy scan + push) and `scripts/install-online.sh` (pull,
commit check, migrations, start) are the primary path; the offline bundle remains available.
The runtime still talks only to the FMC. Registry: one repository with a tag per component
(`haim1418/doctor-firewall:api-<ver>` ...); compose takes `DF_IMAGE_<COMPONENT>`, defaulting to
the local names.

### D-019 — Connectivity map from rules, not traffic
The spec's map shows source → destination with port, hits and rule score. Without flow data
(out of scope; the system talks only to the FMC) the map is built from the rules that can match:
nodes are asset-table systems, edges the permit rules between them, coloured by the doctrine
rules in [connectivity.md](connectivity.md). Hits are the rules' hit counts, not per-flow counts.

### D-018 — Cytoscape.js for graphs
The spec names Cytoscape.js or sigma.js. Cytoscape.js 3.34.3: MIT, no runtime dependencies, its
own TypeScript types, compound nodes for tier columns. Its one inline `<style>` is suppressed with
a placeholder element so the CSP stays `style-src 'self'`.

### D-017 — Naming convention: token semantics and a separate permission
The spec says the administrator defines the convention and the system derives names from the
asset table and the rule. The exact token set and its meaning are ours (see
[recommendations.md](recommendations.md#naming-convention)); unresolvable tokens produce no
proposal instead of a guess. Defining the convention is a new permission,
`conventions:manage`, held by `admin` only (admin still has no changeset or deploy rights).
Names longer than 64 characters are not proposed — the FMC limit per object type is *to verify*.

### D-016 — Decisions are kept per fingerprint, across snapshots
Recommendations are recomputed by every analysis. An operator's accept / dismiss is stored by a
fingerprint of the proposal (kind, targets, before / after content, without rule positions), so it
survives the next pull and lapses automatically when the rule, the object or the proposal changes.
Admin has no `changeset:write` and cannot decide (separation of duties).

### D-015 — Deploy cost = FMC write operations
The spec asks for the deploy cost of each recommendation without defining the unit. We count
FMC write operations (object / rule create, update or delete = 1 each); a rename is 1 because
references are by id. Phase 5 batches against the per-cluster deploy limit in the same unit —
*to verify* on the real FMC whether its change limit counts objects, rules or deploy items.

### D-014 — ACE count is an estimate (upper bound with Object Group Search)
Per rule, ACEs = product of the leaf counts of zones, networks and ports on both sides. This is
how the FMC flattens groups; with Object Group Search enabled on a device the real count is
lower. Platform limits are per cluster and default to an explicitly *unverified* value.

### D-013 — USERS classification in the asset table
The doctrine keeps user space outside the server tiers. Instead of forcing user networks into a
tier, the asset table has a `USERS` classification (with `user_type`: FIN / IT / General ...).
Tier-skip scoring applies only between server tiers.

### D-012 — Policy links discovered from `*PolicySetting`, not guessed
The access-policy field that references the decryption / identity policy is not documented for
the FMC 10.1 REST API. Instead of guessing a name, the adapter records every `*PolicySetting`
reference returned (documented: `prefilterPolicySetting`), and collects all decryption / identity
policies regardless. Confirm the field on the real FMC before relying on cluster linkage.

### D-011 — Dependency age floor for npm as well
New npm dependencies are pinned to the newest release at least 14 days old (same rule as the
Python lock's `--exclude-newer`), e.g. `@tanstack/react-virtual` 3.14.13.

### D-010 — Derived PostgreSQL image without gosu
The offline image gate found 25 fixable HIGH/CRITICAL issues in `gosu` (static Go binary,
old Go stdlib) in both the Debian and Alpine `postgres:16.15` images. We never need it:
`infra/docker/postgres.Dockerfile` removes it and starts as `postgres` directly, which also
lets the container run with `cap_drop: ALL` and a read-only root FS. The role bootstrap
script is baked into the image.

### D-009 — nginx 1.30.6 alpine-slim base
`nginx-unprivileged:1.28.2-alpine` had fixable HIGH/CRITICAL CVEs (nginx, pcre2, zlib,
libtiff). The current stable line on the `-slim` variant (no image-filter/njs modules) scans
clean.

### D-008 — PowerShell scripts delegate to the POSIX scripts
Every `scripts/*.ps1` runs the matching `*.sh` through Git for Windows' `bash.exe`. One
implementation means Windows and Linux execute identical logic and cannot drift; Git for
Windows is already required for development.

### D-007 — TypeScript 6.0 instead of 7.0
TypeScript 7 (native compiler) is not supported by `typescript-eslint` (peer range
`<6.1`), which provides the strict type-aware lint rules we gate on. Revisit when supported.

### D-006 — `eslint-plugin-react` dropped
It does not support ESLint 10. Its relevant security rule (`no-danger`) is replaced by a
`no-restricted-syntax` rule banning `dangerouslySetInnerHTML`; hooks rules come from
`eslint-plugin-react-hooks`.

### D-005 — `httpx2` as a test-only dependency
Starlette ≥ 1.x's `TestClient` uses `httpx2` (the httpx successor). It is only in
`requirements-dev.txt`; the runtime FMC client uses `httpx` with an explicit SSL context.

### D-004 — Own interval scheduler instead of `rq-scheduler` / `rq cron`
Agreed decision: RQ with periodic sync. `rq-scheduler` pulls an sdist-only dependency
(`crontab`, cannot be installed offline without a build toolchain) and `freezegun` at
runtime; RQ's built-in cron enqueues with the **pickle** serializer, which conflicts with
"no unsafe deserialization". `app/workers/scheduler.py` (~40 lines) claims each interval
slot with Redis `SET NX` and enqueues with RQ's JSON serializer. Workers execute only
allow-listed functions.

### D-003 — An `admin` role in addition to viewer / optimizer / approver
User, FMC-connection and settings management need an owner. `admin` deliberately does
**not** include changeset or deploy permissions: pushing to a firewall always requires the
explicit `approver` role. Users may hold several roles.

### D-002 — Server-side sessions instead of JWT
An opaque id in a `__Host-` HttpOnly cookie, state in Redis (stored under the id's hash),
CSRF token per session. Allows immediate revocation (logout, deactivation, password
change) and keeps tokens out of JavaScript.

### D-001 — Thread-safe singletons for engine / Redis / keyring
`functools.lru_cache` is not atomic; concurrent first calls created duplicate SQLAlchemy
engines whose connections leaked (found by the integration suite).
`app/core/singleton.py` initialises under a lock.

# Check catalog

One JSON file per domain: `{ "domain": "ca", "checks": [ ... ] }`. Checks are data; the engine (`Invoke-PostureChecks`)
evaluates them. A new check never needs a renderer change.

Every check carries, and the catalog test enforces:

| Field | Meaning |
|---|---|
| `id` | `XX-NNN`, unique across the catalog, for example `CA-003` |
| `domain` | Domain slug; the fact provider is `Get-Posture<Domain>Fact` |
| `title` | Short, as it appears in the scorecard |
| `severityDefault` | Critical, High, Medium, Low; a baseline may override |
| `license` | Tokens the tenant must have (any of): P1, P2, Intune, MDO2, MDE2, E5 ... Empty means no gate |
| `applicableWhen` | Profile keys with allowed values, for example `{ "platforms": ["macOS"] }`. Empty means always |
| `coveredBy` | Third-party categories that make the check "covered by vendor": `mfa:*`, `edr:*`, `mdm:jamf` |
| `thresholds` | Defaults the pass expression and the fact provider read; profile and baseline can override |
| `evidence` | Evidence files the facts come from |
| `pass` | Expression over `facts.*` and `thresholds.*`: comparisons, `&&`, `\|\|`, `!`, parentheses |
| `affected` | Optional: the fact that lists the affected objects, for example `facts.exclusionGroupsOverThreshold` |
| `gate` | Optional, Copilot readiness only: `{ "code": "C1", "hard": true }`. Hard gates must all pass before the readiness page shows anything but Blocked (spec 4.7) |
| `remediation` | What to do, in plain English: one string, or an array of steps in order when the fix is more than one action. The report numbers the steps; text outputs (CSV, CA document) join them |
| `userImpact` | What users notice when the fix lands: `level` (`none`, `low`, `medium`, `high`) and `text`, one sentence in the user's terms ("Users who sign in with SMS are asked to set up Authenticator"). Quick fixes (effort S) at none or low are the report's "Do today" list |
| `effort` | Optional: `S` (a setting, under an hour), `M` (a policy rollout with a pilot, days), `L` (a project: new licences, user change, weeks). Orders recommendations within a severity |
| `category` | Optional: `fix` (the default: a gap someone could exploit) or `improve` (hardening beyond the baseline). Improvements read as suggestions, not failures |
| `learn` | Microsoft Learn link |
| `deepLink` | Portal deep link, or null |
| `narrative` | Why it matters: two to four factual sentences |
| `frameworks` | Reference numbers only: `nist-csf-2`, `iso27001`, `cmmc`, `cisa-scuba`. Never framework text. No CIS: the benchmarks are licensed and Kainor is not a SecureSuite vendor |
| `attack` | Optional: the MITRE ATT&CK Enterprise technique ids the check helps stop or detect, for example `["T1078.004", "T1110.003"]`. Sub-techniques where one fits. Only a technique the check's failing state leaves open: fewer, true mappings |
| `noAttack` | Why the check names no technique, in a sentence: the user experience domain, housekeeping, a check on a whole queue or score, or a step that no technique of the pinned release describes (read the release, not `attack.json`, which holds only the techniques in use). In place of `attack`, never beside it. Every shipped check has one of the two, and the catalog test fails on one with neither or on a reason that points at a check without techniques; a custom check needs neither |
| `references` | Optional: other tools' ids for the same setting, by kind. `secureScore` lists the Microsoft Secure Score control ids the check overlaps, for example `{ "secureScore": ["BlockLegacyAuthentication"] }`; the report then shows, beside each of Microsoft's open actions, the check here that also judges it. Those ids are Microsoft's (the `id` of a control profile in Graph) and must be in `references/secure-score.json`, which a tenant's own list feeds; the catalog test fails on one that is not. `scuba` lists CISA SCuBA policy ids the check covers beyond the one in `frameworks.cisa-scuba`, which stays the policy the check is filed under in the crosswalk. `maester` lists the Maester test ids the check covers. `zeroTrust` lists the test ids of Microsoft's Zero Trust Assessment the check covers. Covering a policy means judging the same setting; the check's own bar can differ from the reference's, and a baseline can raise it |

`catalog.json` holds the catalog version recorded in every run (spec 12.7). `chains.json` holds the control chains
(below). `facts.json` holds a plain label for every fact a pass expression reads and every threshold, shown on the
report's finding cards beside the value ("Administrators without a phishing-resistant method: 2"); a new fact or
threshold needs a label there or the catalog test fails. `layers.json` holds the defence-in-depth sets the report draws as layered rings, each layer a list of catalog checks. `outcomes.json` holds the board-level outcomes (ransomware readiness, identity hygiene, ...), each scored over the checks it names. `attack.json` holds the name, tactics and link of every ATT&CK technique a check names; it is generated, never edited (below). `journeys.json` holds the user journeys the Domains view draws (below). None of these is a domain file.

## Journeys

`journeys.json` lists what a person goes through, step by step, each step a catalog check and a short label. The
report draws each journey as a strip in the Domains view, a step on when its check passes, off when it fails, and not
read yet when it could not be evaluated. A step naming a check the catalog lacks fails the load. Each journey has an
`id` (`JR-NNN`), a `name`, a `domain`, `why` (one sentence) and its `steps`.

## MITRE ATT&CK

## Projects: the remediation plan

`projects.json` groups the checks into projects, the pieces of work an administrator would plan ("Bring devices under
management"), and says what each waits on. `needs` names projects that have to be finished first, because this one
causes harm or cannot work without them; `after` names a recommended order. Each carries its reason in `why`, which
the report shows. `needs` also names what else the work waits on, one entry each: `license` (the tokens, any one of
them, with the `name` the report shows), `role`, `permission` or `service`. A licence belongs to the checks whose own
`license` is exactly its tokens, and a test fails when a check's licence is not named in its project, or when a
project names one that none of its checks requires. Any other entry may list `checks`, the ones it is for; the report
shows an entry, and holds the project back for it, only when one of those fails. Every built-in check belongs to exactly one project: the catalog refuses to load a check in two
projects or in none, so a new check has to be given a project and the plan leaves nothing out. Loops are refused too.

The report turns this into a plan for one tenant (`Get-PosturePlan`): the projects with something to fix, in columns
by the order they can start. A project that waits on one the run could not judge is not held back and is not treated
as ready either; it says which to check first.

## References: what the catalog is measured against

`references/` holds one file per public reference with every item of it, so coverage is a count and not a claim.
`references/cisa-scuba.json` has each policy of CISA's SCuBA baselines for the ScubaGear release in `version` (ids and
statements, public domain). An item is covered when a check names it, in `frameworks.cisa-scuba` or
`references.scuba`. Every other item sits under `notCovered` with a reason and a note: `planned` (a check is still to
be written), `noReadApi` (Microsoft offers no read-only way to see the setting) or `outOfScope` (not something this
report judges: it applies to other tenants or to a product the report does not cover, it is a figure to look at
with no pass or fail, or it asks for a convenience or a choice of the organisation's own and no setting makes the
tenant safer). The catalog test fails on an item with neither a check nor a reason, on one with both, and on a check
that names an id the reference no longer has, which is how a renumbered policy shows up.

`build.ps1 -Task ScubaData -ScubaBaselines <folder>` rewrites the items from the `PowerShell/ScubaGear/baselines`
folder of a ScubaGear release (github.com/cisagov/ScubaGear). To move releases, change `version` and `source` in the
file, run the task, then run the tests and work through what they name. A mail address inside a statement is written
as words, because the commit guard lets no real mail domain into the repository.

`references/maester.json` has the id and title of each Maester test (MIT licence) for the release in `version`, in the
families listed under `families`: a family is a folder of Maester's tests (`eidsca`, `orca`, `maester`, `xspm`, `ad`),
and one is added once its tests have been compared with the catalog. Most of its Active Directory tests read a count
or a list for a person to look at and judge nothing; those are out of scope. A check names the tests it covers in `references.maester`.
`build.ps1 -Task MaesterData -MaesterTests <tests folder of a Maester release>` rewrites the items. Maester's CISA
tests are the SCuBA policies, which have their own file, and its CIS tests are left out because CIS benchmark content
is licensed.

`references/zero-trust-assessment.json` has the id and title of each test of Microsoft's Zero Trust Assessment (MIT
licence) for the release in `version`. A check names the tests it covers in `references.zeroTrust`.
`build.ps1 -Task ZeroTrustData -ZeroTrustTests <src/powershell/tests of a release>` rewrites the items.

`references/secure-score.json` is the list of Microsoft Secure Score actions by id, with Microsoft's titles.
Microsoft publishes no such list: a tenant's own control profiles are the list, and each tenant has the actions for
its products. `build.ps1 -Task SecureScoreData -SecureScoreControls <def-06-secure-score-controls.json>` adds what a
run's list has (the id and the title only, never a score or a state) and removes nothing. The file is marked
`passThrough`: the report lists every open action from Microsoft's own evaluation whether a check names it or not, so
an action without a check needs no reason. What the test catches here is a check naming an id Microsoft does not
have.

`catalog.json` pins the ATT&CK release under `attack.version`. `build.ps1 -Task AttackData -AttackStix
<enterprise-attack-<version>.json>` reads MITRE's STIX bundle for that release (github.com/mitre-attack/attack-stix-data),
fails on any id a check names that the release lacks, has revoked (naming the replacement) or has deprecated, and
writes `attack.json` with the techniques in use and MITRE's copyright notice and licence, as MITRE's terms of use ask.
The catalog test fails when `attack.json` is not the pinned release or does not list exactly the techniques the checks
name, so a new mapping always goes through the task. MITRE ships in April and October: move the pin, run the task,
fix what it names. Nothing is fetched at run time.

## Points still to verify

Catalog text carries no `(verify)`: a customer reads it. What was not confirmed on a tenant, or in Microsoft's
documentation, is listed here.

- AZ-034: the property of an HTTP DDoS rule override that says whether the rule is on (verify). AZ-036, AZ-053: that the
  HTTP DDoS rule set and bot protection are Premium's on Front Door (verify). AZ-033, AZ-034: that Azure lists a policy
  on a listener or a path rule under those alone (verify). AZ-037: whether a category group other than allLogs holds
  the logs asked for (verify). AZ-046: that Sentinel lists a deleted
  watchlist (verify).
- AZ-027, AZ-059: the solutions' names as Sentinel lists them (verify). AZ-027: that the Defender portal installs the
  Microsoft Defender XDR solution by itself on every workspace it takes over (verify). AZ-057: that a workspace without Sentinel
  answers 404 to its onboarding state (verify). AZ-058: the categories' names, RiskyAgents and AgentRiskEvents, in a
  diagnostic setting (verify).
- CA-010: that Microsoft's Apple deployment guide sets Apple devices up in a policy of their own (verify).
- CL-010: that Get-CsExternalAccessPolicy returns CommunicationWithExternalOrgs on every policy, Microsoft's own named
  ones included (verify on a live run).
- CP-003: how SharePoint writes the Report Date of a site permissions report (verify against a real export).
- DEV-006: FileVault escrow in Intune's encryption report, for a collector of Intune reports (verify).
- DEV-011: the template display name the fact matches for Local admin password solution (verify).
- DEV-035: that WPA Enterprise in the Intune macOS profile covers WPA2 and WPA3 Enterprise (verify).
- DEV-036: the unfiltered beta enrollment configuration list, on a live tenant (verify).
- EM-008, EM-022: whether Secure Score counts a policy no enabled rule applies (verify). ORCA.103 does not: Maester
  3.0.0 makes it Informational (orcaClass.psm1:176), which the test passes.
- EM-041: Exchange Online returned no EnableInternalSenderNotifications on a live tenant (2026-12-10), so with no
  policy carrying it the check does not apply. That a policy with the notice on can carry it from an older
  configuration, and that Exchange Online then accepts -EnableInternalSenderNotifications and -MakeDefault and lets the
  old default policy be removed (verify).
- EP-037, EP-038: that Graph honours `$select` on security/alerts_v2, sends assignedTo and classification as null rather
  than leaving them out, and answers a tenant without Defender for Endpoint (verify on a live run).
- EP-052: what Defender for Identity records in remediationStatus when an account is contained by hand, and that v1.0
  sends evidence with `$select` (verify on a tenant with Defender for Identity).
- EP-054: that v1.0 honours `$select` and `$filter` inside `$expand=alerts` (verify).
- EP-055: that IsExcluded and IsTransient are filled for a discovered device, and as what (verify).
- EP-056, EP-057: the exposure graph queries, and which devices beside workstations and servers they name, such as a
  domain controller (verify on a tenant with Defender for Endpoint P2).
- GV-011: the connector names (verify).
- GV-018: that Synchronization.Read.All and Global Reader read the provisioning jobs, what Graph answers for an application
  that never had one, and that an unscoped mapping carries scope as null rather than leaving it out (verify).
- GV-022: the first thing to look at on a live run. Whether Graph answers a reader without the role to read sponsors
  with no sponsors instead of a refusal: every guest without one cannot be told from that (verify). And that it expands
  sponsors on a list of users, with $top=999 (verify).
- HY-035: that an account named ADToAADSyncServiceAccount is Entra cloud sync's, and who holds the second of the two
  directory synchronization roles (verify).
- HY-036: that Global Reader reads the sensors, and what Graph lists for a sensor of version 3 (verify on a tenant with
  Defender for Identity).
- ID-003: that PIM needs Entra ID P2 or Entra ID Governance (verify). ID-059: that the window of PIM's stale account
  alert is 1 to 365 days (verify).
- ID-071: whether a service principal that holds a role only through a group should count (verify).
- ID-073: that a log category for AD FS sends nothing in a tenant without it (verify).
- ID-045: where the certificate that verifies signed SAML requests is kept,
  since a Verify key on a service principal counts as a credential, and whether a managed identity's own certificate is
  among its keys (verify).
- ID-087: that a tenant whose subscriptions hold neither AAD_WRKLDID_P1 nor AAD_WRKLDID_P2 has no list of risky workload
  identities to read, since it is not asked for there, and that the first of the two is enough to read it (verify).
- NET-001 to NET-030: that an add-on licence (Entra Suite, and its step-up for Entra ID P2) is sold only under a part
  number of its own and always carries its service plans, so that a part number TenantKeep does not know is not Entra
  Suite where no subscription carries those plans (verify). Microsoft's licensing CSV of 2026-12-10 confirms part of
  it: the step-up (Microsoft_Entra_Suite_Step_Up_for_Microsoft_Entra_ID_P2) carries exactly Entra_Identity_Governance,
  Entra_Premium_Internet_Access, Entra_Premium_Private_Access and Verifiable_Credentials_Service_Request, the Internet
  Access and Private Access plans appear on that step-up and MICROSOFT_365_E7 only, and none of these plans has a _GOV
  form. It does not list the main Entra Suite part number, so licensing/bundle-list.json still takes that one's plans
  from the announcement, and it cannot show that no other part number carries them in a cloud the CSV does not cover.
- NET-002, NET-008, NET-009, NET-013, NET-014: Microsoft's helper Find-ZtProfilesLinkedToPolicy was not read, so the six
  Zero Trust Assessment items it decides (25408, 25409, 25411, 25413, 25415, 27000) rest on a strict reading of it
  (verify). NET-019: that Graph v1.0 leaves out continuousAccessEvaluation, and beta sends it (verify).
- NET-020, NET-021, NET-025: whether the "Enable access" box of a Private Access application is the accountEnabled
  these read, or only isAccessibleViaZTNAClient on the application (verify). NET-028 to NET-030: that Global Reader may
  read application segments, and their shape on a live tenant (verify).
- Secure Score chart: that Microsoft's averages are percentages (verify). hipaa.json: the crosswalk rows (verify).

## Control chains

`chains.json` lists controls that protect only together, for example Defender reporting device risk, compliance
acting on it and Conditional Access requiring compliance. Each chain has an `id` (`CH-NNN`), a `name`, `why` (two or
three sentences) and two or more `links`, each a `check` id from the catalog and its `role` in the chain. The report
shows one card per chain: it holds when every link passes (or is accepted or covered), breaks at its first failing
link, and is incomplete while a link could not be judged. A link to a check that is not in the catalog fails the
load, so a chain ships with its checks.

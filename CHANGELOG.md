# Changelog

One section per version. Work not yet released is summarised under an Unreleased heading until it is tagged; every
released section names the version, the date and what changed for the person running the module, and a version
that was never published says so in its heading. A release's notes on GitHub are its section up to the next
heading, which GitHub limits to 125,000 characters, so a version with more to say than that keeps its summary in
its section and its entries under a heading of their own after it. Dates in the entries are the day the work
landed on main.

## 0.5.0-alpha (2026-12-10)

The short version, for someone coming from 0.4.3-alpha.

- The catalog holds 582 checks in 16 domains (catalog 2026.12.1), where 0.4.3-alpha had 572. The ten new ones are
  EP-058 to EP-066 (app protection on iOS and Android) and EM-051 (Exchange application access policies). 241 Maester
  3.0.0 tests are covered, where 226 were.
- No permission was added to or taken off the TenantKeep app or the second app, so there is nothing new to approve.
  The new reads (Intune app protection settings, the security baselines made from templates, Exchange application
  access policies, the federated credentials of user-assigned managed identities) use permissions and roles the
  module already asks for.
- The Intune checks read whom each policy reaches from the kinds of targets it names. A policy assigned only to
  Configuration Manager collections gets no credit for a setting a check asks for, and a policy whose reach is not
  known gives the check no answer where the answer turns on it, naming the policy. Collect Intune again: evidence
  collected before 0.4.3 does not say whom a policy reaches.
- EP-008 reads every source of attack surface reduction rules that Intune merges, and a rule that two policies set
  differently is no longer judged at the stronger state. The ASR chart shows rules in warn, and rules whose state is
  not certain, apart from Block.
- ai-brief.md lists the checks with no answer by cause, with a question for each cause someone can settle, says the
  licence state once, and asks whether a profile answer is real or only the default. Its JSON block is schemaVersion 2.
- The copy made to share, the Copy for Support block and the diagnostics zip hide the folders above the run, the
  account and machine names, and SharePoint addresses in every cloud.
- A collection could end with a crash (exit code 134) or hang at exit, and a resume right after a killed run could be
  refused for up to ten minutes. All three are fixed.
- Messages that said `step(s)`, `scope(s)` and the like now say the singular or the plural. A script that matches
  "step(s) failed" or "missing scope(s)" needs to match the new wording.

Every change, entry by entry.

### Checks

- New checks EP-058 to EP-065: for each phone platform, whether an assigned app protection policy asks for a strong
  PIN (six digits or more, simple PINs blocked, five tries at most); keeps organization data in managed apps, with
  Save As, backups and on Android screen capture blocked, encrypted whenever the device is locked; sets minimum OS and
  app versions, checks access again within 12 hours offline and wipes after 90 days; and blocks or wipes above a Low
  device threat level. Filed under Maester's MT.1238 to MT.1250. Needs an Intune collection made with this version or
  later.
- New check EP-066, filed under Maester's MT.1251: an assigned Android app protection policy asks Google's Play
  Integrity check for basic integrity and device integrity, and blocks access or wipes the data when a phone fails.
  Maester passes basic integrity alone; EP-066 does not. Applies where the profile names Android.
- EP-061 and EP-065 also need a mobile threat defense connector that is in use, whose data app protection uses on
  the platform, and that Intune heard from lately: within 7 days, or within the tenant's own limit
  (partnerUnresponsivenessThresholdInDays, the days without a heartbeat after which Intune marks a partner
  unresponsive) where that is shorter. The affected row names the limit that applied. A connector that has gone quiet
  does not count, whatever state it still shows, and one that has never reported (a heartbeat Graph sends empty or
  dated in year 1) fails the check. One that does not say when it was heard from gives no answer, and the reason says
  what is missing.
- DEV-012 judges the heartbeat of Defender's connector the same way: against the shorter of 7 days and the tenant's
  own limit. A tenant whose limit is shorter than 7 days can move from pass to fail, and a connector that gives a
  heartbeat date but no count of days, which failed before, now has no answer.
- The Intune collector reads the app protection settings (`09-intune-app-protection-settings`), in reads of their own
  the device threat level (`09-intune-app-protection-threat`) and the device conditions, jailbreak and Play Integrity
  (`09-intune-app-protection-device-conditions`), all on beta under DeviceManagementApps.Read.All, already held. On
  each mobile threat defense connector it now also reads iosMobileApplicationManagementEnabled,
  androidMobileApplicationManagementEnabled and partnerUnresponsivenessThresholdInDays.
- EM-050 reads Exchange application access policies (`exo-08-app-access-policies`, from Get-ApplicationAccessPolicy,
  under roles the module already asks for). An app whose overlapping Microsoft Graph mail, calendar, contacts or
  mailbox settings grant a RestrictAccess policy limits to a group is no longer listed; one whose only policy denies it
  a group is still listed, and its detail names the group. `full_access_as_app` and a policy for every app (`*`) are
  not counted as limiting, and the detail says so, where it had said no policy limits the app. Without the policies,
  such a grant has no answer: an evidence folder collected with 0.4.3-alpha has no policy file, so collect Exchange
  again.
- New check EM-051, filed under Maester's MT.1058: every app with a Microsoft Graph mail, mailbox settings, calendar
  or contacts application permission in Entra is restricted by an Exchange application access policy for its own
  application id. A deny-only policy, a policy for every app, or a scope in Exchange RBAC for Applications alone does
  not take an app off the list, as in Maester; the detail of an app scoped by RBAC for Applications says Microsoft
  recommends that, and to remove the Entra permission.
- The Exchange collector writes an empty list of application access policies when Exchange answers that none exists
  (ManagementObjectNotFoundException, or, for an error with no type name, a message that an object couldn't be found),
  as Maester reads it, so EM-050 and EM-051 are judged in a tenant with no policy. Any other error still fails the
  step.
- ID-088 also judges the federated identity credentials of user-assigned managed identities. The Azure collector now
  reads them with the Reader role it already has: one request per identity on Microsoft.ManagedIdentity 2024-11-30,
  written to `az-25-managed-identity-federated-credentials`. A GitHub or GitLab subject that can be renamed fails on
  either kind of holder, and the item says which kind. An identity deleted after the list was read (404 not found) is
  counted as gone; any other failure fails the step once the others are written, so Run Health says why. The two kinds
  of holder are read alike: where one was not read (its file or summary not collected, its file read in part, or
  credentials that could not be read), a fail found in the other stands with a note, and otherwise the check has no
  answer. A fail found in a credential file read in part stands too. ID-088 also has no answer when every identity
  listed answered as gone, or when Azure was collected or tried on a profile that says `azure: none`. Collect Azure
  again for the new file.
- ID-060 has no answer, where it was judged, when the subscriptions show no Entra ID P1 and the profile records a
  licence that brings P1 (Business Premium, Entra Suite, a Microsoft 365 suite) as one the subscriptions it was made
  from could not show. Before, only P1 or P2 recorded that way did. Its reasons, and ai-brief.md, say "the profile
  cannot say whether it holds it", not "the profile does not list it", for such a licence and for what a hand-written
  `M365A5` or `M365G5` could bring. The licence gate already treated these as possibly held.

### Whom an Intune policy reaches

- An Intune assignment whose target does not say its kind, that has no target, or that has no id no longer counts
  as assigned: a policy with nothing else to go on has no assignment count, and the checks give no answer on it. An
  assignment that excludes a group now counts for nobody also when its kind is written without the leading `#`.
  Collect Intune again for the new count.
- The checks that read saved Intune settings count a setting only when the policy list says its policy is assigned:
  EP-016, EP-018 and EP-046 look the compliance policy up in `09-intune-compliance-policies.json`, and EP-014 and
  UX-017 look the update ring up in `09-intune-config-profiles-templates.json`. A setting of a policy the list leaves
  without a count, does not have, or that names no policy (evidence whose settings rows lack `PolicyId`) gives no
  answer instead of a pass, and the reason says which.
- The settings catalog checks judge each policy by itself, reading whom it reaches from the kinds of targets its row
  names rather than its count of assignments: EP-001 to EP-013, EP-015 to EP-017, EP-026 to EP-036, EP-047, EP-050,
  DEV-010, DEV-011, UX-001, UX-002 and UX-014 to UX-016. A policy whose row does not say whom it reaches no longer
  leaves all of them with no answer: a check passes when a policy known to reach somebody settles it, fails when it
  fails whether or not that policy reaches anybody, and otherwise has no answer and names the policy. Only the
  policies that bear on a check are named, and where several change the answer only together, all of them are.
- A policy assigned only to Configuration Manager collections gets no credit for a setting a check asks for, as
  Microsoft's Zero Trust test 41051 reads it, so a tenant can move from pass to fail; a setting in it that turns a
  protection off or sets it lower still counts. DEV-010 and DEV-011 no longer count such a policy as an endpoint
  security policy or a Windows LAPS policy present and assigned. UX-002 still counts Edge sign-in turned off from it,
  as before.
- `Targets` in the Intune policy lists reads an exclusion written without the leading `#` as `groupExcluded`, as the
  count already did. Evidence collected before 0.4.3 has no `Targets`, so these checks give it no pass; collect Intune
  again.
- The checks that weigh several settings of one policy together (EP-005, EP-026 to EP-029, EP-031) take each policy
  whose reach is not known in or out whole, trying the combinations of those policies, so a best case can no longer
  take one setting of a policy and leave out another of the same policy. EP-029 fails, where it had no answer, when
  every combination fails. Past ten such policies the bounds used before stand, which can only give fewer answers.
- The reason a check has no answer on a policy whose reach is not known names each policy with its own cause: Graph
  did not return its assignments, it comes from an older collection, it does not give its count of assignments as a
  number, its count disagrees with its targets, or it is assigned to a target of a kind the collector does not know.
  It says to collect Intune again only where that can change the answer; for a target of an unknown kind alone it
  says to check the policy's assignments in Intune.
- A policy whose reach is not known affects only the settings catalog checks, and an exception that covers every case
  still applies.
- DEV-009 and DEV-016 judge a platform restriction aimed only at Configuration Manager collections, on which they had
  no answer: it closes nothing, and the way in it opens counts, so one that blocks personal devices beside an open
  default fails. Microsoft documents assigning a platform restriction to groups or all users, never to a collection. A
  restriction whose reach is not known for another reason still has no answer, and the reason says what is not known:
  "a run before 0.4.1 did not read it" only for a row from such a run, and "collect Intune again" only where that can
  change the answer. Two restrictions with the same name, or with none, are told apart by their ids.
- The Intune collector asks Graph for every platform name of a settings catalog policy (the header
  `Prefer: include-unknown-enum-members`), so the newer ones (androidEnterprise, aosp, visionOS, tvOS) are not sent as
  `unknownFutureValue`. The endpoint checks know those names, so one Android Enterprise policy no longer leaves the
  Windows settings checks with no answer. A platform still not known gives them no answer, naming the policy; for
  `unknownFutureValue` the reason says to collect Intune again. Whether Graph honours the header on this endpoint is
  not yet seen live (verify).
- When `09-intune-config-profiles-settings-catalog.json` is missing, the endpoint checks say that file was not
  collected, where they said only that no Intune policy evidence was in the folder.

### Attack surface reduction rules (EP-008)

- EP-008 fails a rule of Microsoft's Standard Protection baseline (abuse of exploited vulnerable signed drivers,
  credential stealing from LSASS, persistence through WMI event subscription) that is in warn, which it accepted
  before; warn is still accepted for the other rules. Filed under Maester's MT.1178, which asks for those three in
  block or audit.
- A rule that assigned policies set to different states was judged at the strongest. Intune applies none of them on a
  device that gets both, so such a rule now fails when one of its states would fail on its own (off, warn on one of
  those three rules, audit beyond `maxAsrRulesAudit`) and otherwise leaves the check with no answer. A state set by a
  policy assigned only to Configuration Manager collections is merged too, as a conflict like any other. A tenant whose
  policies disagree on a rule can move from pass to fail or to no answer.
- EP-008 reads the rules of legacy Endpoint protection profiles (Microsoft Defender Exploit Guard) from the profile
  settings the Intune collector already saves, and the rules of the security baselines and endpoint security profiles
  made from templates, the older Defender for Endpoint baseline among them, from a new read. Intune merges both with
  the others: one that sets a rule off beside a policy that blocks it fails the check, and a baseline that blocks the
  only rule nothing else sets can make it pass. One whose rules were not read, or whose assignments are not known
  where the answer turns on them, leaves the check with no answer unless a rule fails on its own.
- A rule value TenantKeep does not read gives no answer, where it failed as not configured before, also when it
  stands beside a value that is read.
- The new read: `deviceManagement/templates` and `deviceManagement/intents`, with each intent's assignments and, where
  it may reach somebody, its settings, batched, on Graph beta under DeviceManagementConfiguration.Read.All, written to
  `09-intune-intents` and `09-intune-intent-settings`. Only the attack surface reduction settings are written. Evidence
  collected before this version has no `09-intune-intents.json`, so EP-008 has no answer on it unless a rule fails on
  its own; collect Intune again. The setting ids are taken from exported intents, not yet seen live (verify).
- The ASR chart draws a rule in warn as Warn, in its own segment, where it was counted under Block, and a rule whose
  state is not certain (policies that disagree, or a value TenantKeep does not read) as Not certain, never under
  Block. Its takeaway says how many only warn, which a user can click past. Facts from an earlier report keep the old
  drawing.

### Reports and the AI brief

- A new chart in report.html, App Protection by Platform: iOS and Android against the PIN, data protection,
  conditional launch, the device threat level, the mobile threat defense connector and, on Android, Play Integrity,
  each cell from the check that judges it (EP-058 to EP-066). A cell whose check has no answer is drawn as not read, a
  platform the profile does not name is left out, and the takeaway counts the cells that fall short and those not
  read.
- ai-brief.md ends its path with "No answer yet, and how to get one". The checks whose cause someone can look up in an
  admin center are listed once under that cause, each with its own reason: whom an Intune policy reaches, attack
  surface reduction rules set differently or to a value TenantKeep does not read, a mobile threat defense connector
  that does not say it is on and reporting, a Conditional Access policy or an Azure subscription in a state TenantKeep
  does not know. Each cause has a question for the customer and a rule for the reader; where a check's reason says to
  collect Intune again, both say that comes first. The rest are grouped by their reason.
- A failing check whose answer stands whatever the rows TenantKeep could not judge has a "Rows not judged" line of its
  own in ai-brief.md, never cut, and its affected count says it leaves those rows out.
- When the tenant's licences are not known, ai-brief.md says so once, under Licences ("Cannot say which checks
  apply", with the fix), and lists each check that waits with the licence it needs. The same part names the licences
  the profile lists that no subscription carries. Not collected also names the files left from an earlier attempt and
  the steps the run stopped in.
- ai-brief.md no longer takes a profile's `azure: none` as an answer, since it is also the profile's default: with no
  subscription listed, it asks whether that none is right, in one question with the Azure collection still to make,
  and says how many checks wait once. Every profile answer equal to what `New-PostureProfile` writes when nobody
  answers (platforms windows, identity cloud-only, phones mam, outside work governed, Copilot none, Azure none) has the
  basis "the profile's value, which is also its default before anyone is asked", never "said by the customer". A
  requirement several projects name says when the others need it for reasons of their own.
- The JSON block of ai-brief.md is `schemaVersion` 2: it adds the ids under each cause (`noAnswerCauses`) and the
  findings with rows not judged (`notJudged`). Nothing in version 1 changed.
- findings.json is `schemaVersion` 4: `generatedUtc` and `collectedUtc` are ISO 8601 UTC (`2026-11-20T15:00:00Z`),
  as findings.csv's "Checked" column is, where version 3 wrote them in US order with no zone. No key was added or
  removed. A tool of your own that parsed the old form can tell the two apart by the version. An earlier run's
  findings.json at version 3 is left as it is; the trend reads the earlier run's checks.json.
- The reasons of CP-017 and CP-007 say what is missing in plain words, where they pointed at internal references, and
  the reasons in the remediation plan for each project's prerequisites name what they are about.
- When the run plan skipped a collector but some of its files are in the evidence (a partial or hand-made run), the
  completion row in report.html, report.md and ai-brief.md says both, and which files, where it said only "Skipped
  when the run started". A check that one of two files would answer is no longer counted as waiting for the second
  when the first is there whole.

### The copy made to share, Copy for Support and the diagnostics zip

- The copy made to share writes the folders the run knows by what they are: the run's folder as `<run folder>` (a
  command to collect again reads `Resume-PostureRun -Path <run folder>`), the client folder as `<the client folder>`,
  and the folders above them, which can name your account, as `<a folder of this machine>`. Your home folder is
  written `~`. A run folder outside your home folder is no longer printed whole.
- The copy made to share keeps the module's own labels as they are (the baseline names in EP-001's rows, the attack
  surface reduction rule titles, the parts of Teams in EM-049), where they were replaced by placeholders that could
  match a policy of the tenant with the same name.
- In the copy made to share and the support text, every address is found before any name is taken out, so a tenant
  name inside one can no longer break it: a SharePoint address keeps none of its site path (`https://{name}.sharepoint.com/sites/...`
  could leave the site's name), in every cloud (`-df`, `-mil.us`, `.us`, `.cn`, `.de`), quoted with spaces or not,
  and a sign-in name keeps none of its own part. An `onmicrosoft` name keeps its cloud (`{tenant}.onmicrosoft.us`),
  21Vianet's `partner.onmschina.cn` included. Ids and IP addresses are taken out before names too, so a name equal to
  part of one cannot cut it; an Azure resource id is replaced whole.
- The diagnostics zip and the private Copy for Support block hide the folders above the run and the client folder
  the same way. A script outside the module and your home folder, or a data, log or settings file there, is written
  by its file name alone; a Graph or Azure path and a web address stay as they are.
- The transcript header in the diagnostics zip says `{user}`, `{machine}` and `{command}` for the account, the
  computer and the command line that started PowerShell, and those names, with the ones PowerShell runs as (and on a
  Mac its computer name, such as `Jane's MacBook Pro`), are written `{user}` and `{machine}` wherever they stand as
  words, in every file and in the Copy for Support blocks. A machine name that holds the tenant's name is taken whole.
- The copy made to share writes a script, or a data, log or settings file, outside the module and your home folder by
  its file name, as the support text does, in every part of the copy. A Graph path under a version or one of Graph's
  own camelCase names, an Azure path, a registry key, a path after `%VAR%` and a web address stay as they are; an
  unversioned path under an ordinary word such as `/reports/` is written by its file name. An Azure resource id with
  a spaced name part is replaced whole, while words after an id that are not part of it stay. Two keys that become
  the same after a path is shortened are both kept (`x.json`, `x.json (2)`). The catalog's own text is never changed.
- Dates and times written into the support text, the Run Health imports table, findings.json (`generatedUtc`,
  `collectedUtc`), the findings.csv "Checked" column and detail lines are ISO 8601 UTC (`2026-11-20T15:00:00Z`),
  where some came out in US order. `logs/imports.json` records the collection time the same way; a run folder holding
  the old form still reads. findings.json is schemaVersion 4 for it (see Reports and the AI brief); a tool of your
  own that parsed the old text form of those two fields needs the ISO form.

### Reliability

- A collection could end with PowerShell crashing (exit code 134) as the run lock's heartbeat was stopped from
  outside while it ran. The heartbeat now ends of its own accord when told to, and is never stopped from outside.
- PowerShell could hang at exit after a run that signed in through the token service. The service now ends within
  about a second of being let go, whether anyone connects or not. A service left behind after a sign-out is emptied of
  its refresh and access tokens at once, rather than keeping them until its next caller.
- A resume seconds after a killed run could be refused for up to ten minutes on macOS: the killed process is listed
  until its parent collects it, and its heartbeat was still fresh. A process in that state now counts as gone, on
  macOS and Linux. Reading a process's state no longer changes `$LASTEXITCODE` in your session.
- A resume without `-TeamsAppSignIn` no longer throws away the Teams app settings and app availability that an
  earlier attempt in the same run read with it. When a step fails only because this sign-in cannot reach its source,
  and reads nothing, the read made earlier in the run is kept: no failure is recorded, the console says so with the
  time of the kept read, and Run Health lists it under Kept From an Earlier Read with both times. CL-014 and CL-029
  keep their answers. A failure that can mean the tenant changed still replaces the earlier read: a permission
  refused, a read that failed part way, or a Conditional Access refusal of the Teams sign-in itself.

### Wording

- Every message, reason and report line that said `(s)` or `(ies)` now uses the singular or the plural to match its
  count, with the verb that agrees. A script that matches these messages needs the new wording, among them: "N
  step(s) failed; see ..." (now "1 step failed" or "N steps failed"), "N more step(s) failed since this collection
  began", "Graph session is missing scope(s): ..." (now "scope" or "scopes"), "N risk-relevant change(s)" and "N
  risk-relevant Conditional Access change(s) between ..." from `Compare-PostureCaSnapshot`, and "N step(s) could not
  be read".
- The same for the deploy scripts (the Conditional Access notification subject and card, the snapshot cycle, the
  runbooks, `Remove-PostureStaleGrant.ps1`, `Test-PostureReadOnly.ps1`, `deploy.ps1`), `build.ps1` and the weekly
  upkeep workflow's "could not check N sources". Pronouns after a count of one agree with it ("what kind of mailbox it
  is", "it is not fixed").
- Dates no longer follow the computer's calendar: on a culture with another calendar a year could be written as, for
  example, 2569. A run folder named that way by an earlier version sorts after the new ones until it is pruned.
- ID-016 prints a sign-in count that is not a number as it was read, where it stopped the provider, and its last
  sign-in time in ISO 8601 UTC, as do EP-020, ID-011, CL-007, HY-024 and HY-026 (HY-026 says when the evidence does
  not give the date).

### Conditional Access snapshot cycle

- When a comparison does not say how many risk-relevant changes it found, the notification says so ("could not tell
  how many risk-relevant changes there are") and is sent, instead of reading as no changes. The summary's
  `RiskRelevantCount` and `HasRiskRelevantChanges` are then empty, a run with `-FailOnRiskRelevantChange` fails with a
  message saying the count is not known, and the Automation runbook fails its job the same way.

### From the first live run

- NET-001 to NET-030 are not applicable when the subscriptions, read whole, show no Internet Access, Private Access or
  Entra Suite licence, where they had no answer. A part number the report does not know still leaves them with no
  answer when it may carry those plans. TenantKeep takes an add-on to be sold under its own part number with the plans
  that make it (verify).
- EM-041 is not applicable in Exchange Online: Microsoft documents the notice to internal senders for on-premises
  Exchange only, and Exchange Online's anti-malware policies do not carry it. A mix of policies with and without it
  still has no answer.
- EP-019 and EP-020 read Defender's sensor states whatever their case and spacing ("No sensor data"); an onboarded
  device with a state the report does not know counts as onboarded, and EP-020 then has no answer naming the state.
- AU-017 reads the password method, which Microsoft applies tenant-wide without group targets, as naming no group.
- PV-001, DEV-017 and ID-036 give reasons that say what can settle them instead of asking to collect again, which
  would not help. A profile's licences recorded as not known are settled by the run's own subscriptions when those
  were read whole, so PV-001 can now be judged where it had no answer.
- The sample report shows EM-041 not applicable, as a real tenant does.
- The Teams module's device code sign-in can work on macOS where the tenant allows it; many tenants block it.
- Defender for Business servers (part number `Defender_for_Business_servers`) is a licence the report knows, as an
  add-on that brings none of the licences the checks ask for. Microsoft's licensing list does not name it yet, so a
  tenant that held it had E3, E5 and the E5 suite names it did not hold marked not known (and Business Premium too,
  when the tenant did not hold that), and PV-001 and other checks had no answer. A move to a suite in the
  licence advice neither keeps nor replaces it. Its service plans are as the live tenant returned them (verify). The
  rest of the licensing data was checked against Microsoft's list of 2026-12-10 and nothing else changed.
- The Azure checks whose resource the subscriptions, read whole, show is not there are not applicable, where they had
  no answer and landed in Rows not judged: no SQL server (AZ-021), backup vault (AZ-026), Entra Domain Services
  (AZ-028), Standard or Premium firewall policy (AZ-031), Premium one (AZ-032), Application Gateway or Front Door WAF
  policy in use (AZ-033 to AZ-036), firewall, WAF, Front Door profile or protected address (AZ-037) or public IP
  address in use (AZ-038). So are the Sentinel configuration checks (AZ-027, AZ-039 to AZ-050, AZ-058, AZ-059) where no
  workspace is listed and Sentinel is on for none of the Log Analytics workspaces; OP-001 and AZ-057 still ask whether
  a SIEM receives the logs. A list that was not collected or was read in part, a policy that does not say its tier,
  kind or what it is attached to, a Sentinel onboarding state not read, or a profile that names Microsoft Sentinel
  still leaves no answer. AZ-004 fails where Defender CSPM is on no subscription and every one was read, as AZ-051
  does, instead of having no answer.

### Collectors, demo and upkeep

- The AD collector rounds every password and key age up to whole days, so an age a few hours past a check's limit is past it in the file, and writes no age instead of failing the step when the directory gives no date.
- When the subscriptions were not read, ai-brief.md reads the profile's licences the way the licence gate does: a
  suite name counts for what it brings, so a profile listing Microsoft 365 E5 lists Entra ID P1 and one listing
  Office 365 E5 lists an E5 plan.
- The demo tenant's risky users are all in a state the collector asks for (atRisk or confirmedCompromised); its
  remediated user was one a live run could not return.
- The demo tenant holds a settings catalog policy left from Configuration Manager days whose reach is not known, so
  the sample report shows an unknown-reach cause and a Rows not judged line; EP-009 has no answer there, where it
  passed.
- The weekly upkeep also compares the AuthType values the module tells a person's sign-in from an application's by
  with those of the Microsoft Graph SDK version the module is tested with, besides the newest, and reports a
  difference naming that version; a test holds the build dependencies' Graph SDK pin to the tested version.

## 0.4.3-alpha (2026-12-07)

The short version, for someone coming from 0.4.2-alpha.

- The catalog holds 572 checks in 16 domains (catalog 2026.12.0), where 0.4.2-alpha had 566. The six new ones are
  ID-088, GV-023, DEV-049, DEV-050, EM-050 and AZ-060, and the Maester reference moves to 3.0.0, with 226 of its tests
  covered.
- No permission was added to or taken off the TenantKeep app or the second app, so there is nothing new to approve.
  The new reads use permissions and roles the module already asks for. The BitLocker permissions are now spelled
  `BitlockerKey` as Microsoft writes them; Entra matches the names without regard to case (verify), so an approval
  already given stands.
- Every sign-in by a person refuses a token that carries a permission that can write and that the app's manifest
  does not name, before anything is read, and so does every cmdlet that reads Graph through a `Connect-MgGraph`
  session a person opened. A Graph Command Line Tools session that once ran a setup script with a write permission is
  refused until that consent is removed from the app, or the run signs in with `Connect-PostureSession`, whose `-AllowPermission` lets named permissions through.
- When the tenant's licences are not known, a check that needs a licence has no answer instead of being judged, and
  Run Health says so under "Licences not known". Name the licences with `New-PostureProfile -Licenses`, or collect
  again. Every fact provider now reads the licences where the engine does: the profile when it names some, else the
  subscriptions read whole.
- An Intune policy whose only assignments exclude a group no longer counts as assigned, and the Intune collector now
  keeps a setting that has no value. Evidence collected before keeps the old count, so collect Intune again.
- A copy of the module that differs from its signed manifest no longer loads. Each release also carries a software
  bill of materials and a build provenance attestation.
- A run can sign in through the organisation's own app registrations, made with
  `deploy/setup/New-PostureOwnApp.ps1`, for a policy that allows no third-party multi-tenant app.
- A value TenantKeep does not know, a list read that gets no list, and a row of a kind or state it does not know no
  longer pass a check: each has no answer, naming what was not known. Every score shows how many checks it judged.

Every change in 0.4.3-alpha, and why, follows entry by entry.

- Two new checks, each filed under the Maester 3.0.0 test it judges, so 226 Maester tests are covered. EM-050 fails an
  app limited to some mailboxes by Exchange RBAC for Applications (a role assignment to the app with a management scope,
  an administrative unit or a group) that also holds, for every mailbox, a permission in Entra that overlaps the scoped
  one (MT.1252): the same permission, one that includes it (Mail.ReadWrite beside a scoped Mail.Read) or, beyond
  Maester, one it includes (Mail.Read beside a scoped Mail.ReadWrite), on Microsoft Graph, or full_access_as_app on
  Office 365 Exchange Online, which overlaps every role. Maester takes off its list an app whose Entra grant an
  application access policy limits; EM-050 does not read those policies and lists it. AZ-060 fails a tenant whose
  Azure subscription policy lets subscriptions leave the tenant or be brought into it (MT.1227); a tenant that never
  saved the policy passes, as Microsoft's page on subscription policies says such a tenant blocks both since 1 May 2026.
  Two new reads under roles the module already asks for: `exo-08-app-role-assignments`
  (Get-ManagementRoleAssignment -RoleAssigneeType ServicePrincipal, the cmdlet the role assignment policies are read
  with) and `az-01-subscription-policy` (Microsoft.Subscription/policies/default, api-version 2021-10-01, which every
  user can read); neither is yet seen on a tenant. The note on MT.1229 says it stays planned while Maester fails a
  passcode asked at once, which no live reading of Graph changes. (2026-12-07)
- EM-050 says what it read: an app it lists holds the permission in Entra, for every mailbox unless an application
  access policy limits it, which the check does not read, and the remediation says to look for one first. Of Office 365
  Exchange Online's own permissions it counts only full_access_as_app: whether Exchange Online still honours Mail.Read
  and the like on that API for mailbox data is not yet seen, so an app holding one is no longer failed for it. The demo
  tenant (samples/demo/New-PostureDemoRun.ps1) is dated from the moment it is built unless -AsOf says otherwise, so the
  sample report shows the same findings whenever it is built; dated from 16 November 2026 it had lost OP-011's finding
  by December. The Maester reference notice lists every test with a violation fixture, 80 so far, and a test holds the
  list to the fixture folder. docs/footprint.md lists the two Entra reads added on 2026-12-07. (2026-12-07)
- Four new checks, three filed under the Maester 3.0.0 test each judges, so 224 Maester tests are covered: no GitHub
  or GitLab federated identity credential on an app registration that trusts a repository or project path someone can
  rename, rather than its numeric id (ID-088, MT.1226); no dynamic group whose rule processing failed (GV-023,
  MT.1265); every iPhone held by its compliance policy to the passcode of Microsoft's enhanced security level (level 2)
  for iOS compliance, six characters with simple ones blocked and the screen locked and the passcode asked within five
  minutes, Immediately included (DEV-049; Maester's MT.1229 allows fifteen minutes but fails Immediately, so it stays
  planned while Maester fails it); and every iPhone held to a minimum iOS version (DEV-050,
  MT.1230). Two new Entra reads under permissions the
  app already holds, both on Graph beta: `10-app-federated-credentials` (Application.Read.All) and
  `07-groups-dynamic-status` (Directory.Read.All, each dynamic group read by itself). The Intune collector now writes a
  compliance or profile setting that has no value whatever its name, so an unset passcode length fails DEV-049 rather
  than going unseen; in a collection made before, a policy with one unset has no answer. (2026-12-07)
- An Intune policy whose only assignments exclude a group no longer counts as assigned: it reaches nobody, as
  Maester 3.0.0 reads it. The collector counts as `Assignments` only the assignments that reach somebody, writes the
  kind of each target (`Targets`, with `groupExcluded` for an exclusion) in the compliance policy, template profile,
  Autopilot profile and feature update files as well as the settings catalog file, and saves the settings of such a
  policy with the unassigned ones, never as those of an assigned policy. A policy that includes one group and excludes
  another is still assigned. So EP-016, EP-018, DEV-027 and every check that asks for an assigned policy no longer pass
  on one that reaches nobody. The files that change are `09-intune-compliance-policies`,
  `09-intune-config-profiles-templates`, `09-intune-config-profiles-settings-catalog`, `09-autopilot-profiles`,
  `09-intune-feature-update-profiles` and `09-intune-enrollment-restrictions` (the count), and which policies
  `09-intune-policy-settings`, `09-intune-compliance-policy-settings`, `09-intune-config-profile-settings` and
  `09-intune-unassigned-policy-settings` hold. Evidence collected before keeps the old count. Maester MT.1214 and
  MT.1215 are covered by EP-016 again and MT.1228 by EP-018, each with a violation fixture: 221 Maester tests are
  covered. A profile names a suite exactly: `M365E5` (Microsoft 365 E5, or E7), `O365E5` (Office 365 E5), `M365A5`,
  `M365G5` and `DefenderSuite` (Microsoft Defender Suite), each bringing the features its suite has, and detection
  writes them in place of `E5`, which stands for both E5 suites. A check gated on E5 is judged for either. A
  hand-written `E5` is read as before. `M365A5` and `M365G5` have no entry in the licensing data the report holds: in a
  detected profile they stand beside the features the subscriptions show, and in one written by hand what they bring
  is not known, so they gate no check out and ID-060 asks for P1 to be listed rather than failing. Run Health names a suite name the profile lists that no enabled subscription carries. EM-005 takes Safe Documents as expected from `M365E5`, `M365A5`, `M365G5` or
  `DefenderSuite` in the profile when no subscription list was read whole, and no longer from `O365E5`. A profile made
  from subscriptions that cannot show a licence (Entra ID P1 carried only as `AAD_PREMIUM_GOV`, the suites of a part
  number the report does not know) records it under `licensesUnknown` with the names that leave it unknown, and the
  licence gate reads it as not known: the Conditional Access checks that need P1 are judged, or say why they are not,
  rather than read as not applicable. The Windows AD collector writes the krbtgt password age rounded up, so a password
  180 days and a few hours old fails HY-014, as it fails Maester's AD-KRBTGT-01. (2026-12-07)
- After a change of licence tier, the headline score card in report.html and report.md says so beside the change in
  score and points to the Trend view, and the score history and outcome sparklines mark where two runs in a row
  recorded different tiers, naming both, with a caption; the marks change no score. One helper now says which
  domains each tier assesses, and the weekly upkeep reports an AuthType value the newest Microsoft Graph SDK adds or
  removes from those the module tells a person's sign-in from an application's by. (2026-12-07)
- The Maester reference moves from 2.3.0 to 3.0.0: 653 tests in the same five families, the 36 new ones included,
  and 218 covered. EIDSCA.AP12 counts as covered by ID-030, and AD-PWDPOL-05, which now fails reversible
  encryption, by HY-025, each with a violation fixture. MT.1214 and MT.1215 are planned rather than covered, since
  Maester no longer counts a macOS policy assigned only to an excluded group and EP-016 does. AD-DCOMP-06 is out of
  scope, as 3.0.0 marks stale computers for investigation and never fails; HY-042 still judges them. The other new tests are
  planned, most as candidates for a check (agent blueprint creation, GitHub and GitLab federated credentials, the
  subscription policy, mobile compliance and app protection settings, baseline scopes, failed dynamic groups), or out
  of scope (Android device administrator policies, drift files, the report-only stage of Microsoft-managed policies).
  The reasons for the Defender Antivirus, Group Policy permission, KDS root key, password complexity and Android
  device administrator tests say what 3.0.0 does. `build.ps1 -Task MaesterData` finds a family one folder down (3.0 keeps xspm under maester) and
  reads every test from its MaesterTest attribute, so the hand list of four tests is gone. (2026-12-06)
- Run Health names the TenantKeep app only for a run that signed in through it: a failure now records the
  registration `Connect-PostureSession` used, and a run that used another one, without `Start-PostureRun` to record
  it as the organisation's own, is told to add the permission to "the app this run signed in with" and gets no link
  to approve the TenantKeep app. An application's own sign-in is told how to grant a managed identity and how to
  grant an app registration of the organisation's own, where it was sent to the managed identity script alone, and
  the completion table sends an app-only registration to its own consent. The notes in `requirements.json` speak of
  the app the run signs in with. The launchd sample stops at the start when `EMAIL_TO` and `EMAIL_FROM` are set and
  `SMTP_SERVER` is not, instead of failing at send time. `build.ps1 -Task GraphInventory` stops, naming the file and
  line, on three call forms it used to record without a word: a function parameter with a default and no
  `ValidateSet` passed as the version, a closure parameter a splat can carry, and an entry point called through a
  variable, `Get-Command` or the function drive. ID-024's Learn link points at Microsoft's current page on removing
  unused applications. (2026-12-06)
- ID-060 (security defaults where there is no Conditional Access) no longer fails a tenant whose subscriptions carry
  Entra ID P1 or P2 only under a plan name with a suffix, such as `AAD_PREMIUM_GOV` in a government cloud, even beside
  a subscription that does not say its state: the subscriptions cannot show whether the tenant has P1, so the check
  is not evaluated unless the profile lists P1. A profile without P1 does not settle it, since one made from those
  subscriptions leaves P1 out for the same reason. EM-005 expects Safe Documents only where the tenant holds it, as
  Microsoft's Safe Documents page says (updated 2026-12-05): the SAFEDOCS service plan, which comes with Microsoft 365
  E5, A5 and G5 and Microsoft Defender Suite. A subscription list read whole decides alone, whatever the profile
  lists, so a profile's E5 that is Office 365 E5 no longer fails it. A list not read whole can only confirm: the plan
  on a subscription that says it is active, or E5 in the profile, makes Safe Documents expected, and anything else
  leaves EM-005 without an answer on it, since the profile has no licence name for A5, G5 or Defender Suite. EM-005
  names `01-subscribed-skus.json` among its optional evidence. Defender for Endpoint P2 alone, in the subscriptions
  or as MDE2 in the profile, no longer makes Safe Documents off a failure. A test now covers PV-005 on a suffixed
  Endpoint DLP plan, and the email and endpoint providers' help says which licences they read. (2026-12-06)
- When the licence tier goes up, from the CA tier or no licence to Full, the report's Trend says so: the earlier
  score counted only the domains its tier assessed (Conditional Access), so the change in score includes the domains
  assessed for the first time. A failing check in those domains is no longer listed as started failing, since the
  earlier run never judged it. Both scores are as before. An earlier record that does not say its tier gets no note.
  Decided 2026-12-05. (2026-12-06)
- A Graph session someone opens with `Connect-MgGraph` as a person is held to the same rule as the module's own
  sign-in: when it carries a permission that can write (`Directory.ReadWrite.All`, `Mail.Send`), every cmdlet that
  reads Graph refuses it before anything is read, naming each permission and the app id, and says to remove that
  consent from the app or to sign in with `Connect-PostureSession`, which takes `-AllowPermission`. A
  `Connect-MgGraph` sign-in carries every permission the tenant granted the app it signed in through, so a session
  of the Microsoft Graph Command Line Tools that once ran a setup script with `Application.ReadWrite.All` is refused
  until that consent is removed (verify per SDK version). A session that lists no permissions is refused too. Until
  now such a session was used as it came. An application's own session (the scheduled run's managed identity) is not
  judged this way: its roles are what the customer granted it, `Mail.Send` among them when email alerts go through
  Graph. Nor is a token obtained elsewhere and passed with `Connect-MgGraph -AccessToken`, with or without a
  `Connect-PostureSession` sign-in open: the session does not say whether it is a person's or an application's, so
  check its permissions before a run, or sign in with `Connect-PostureSession`. Decided 2026-12-05. (2026-12-05)
- The BitLocker permissions are spelled as Microsoft's permissions reference writes them, `BitlockerKey.ReadBasic.All`
  and `BitlockerKey.Read.All`, in `app.json` and so on the consent link, in the managed identity's grant script, the
  collection's warning and the docs, which wrote `BitLockerKey`. Entra matches permission names without regard to
  case (verify), so a tenant that approved the app keeps its approval and has nothing to grant again or remove. A
  test now holds every Graph permission the manifests, `requirements.json`, the collection and the grant script name
  that the vendored permissions reference lists to the reference's spelling. Decided 2026-12-05. (2026-12-05)
- When the tenant's licences are not known, a check that needs a licence is not evaluated instead of being judged
  on its facts. The licences are not known when the profile names none and `01-subscribed-skus.json` was not
  collected, was read in part, or does not say every subscription's state and service plans. Until now every check
  was then judged, so a feature the tenant may not hold could read as a finding or a pass. The reason names the cause
  and the fix (name the licences in the profile with `New-PostureProfile -Licenses`, or collect again), Run Health
  says it once with the number of checks under "Licences not known", and the score counts these checks as not
  evaluated, so its coverage falls and it is labelled partial below 90%. A check that names no licence is judged as
  before, and a check a fact provider finds the tenant does not hold the feature for stays not applicable. 274 of the
  566 shipped checks name a licence. Decided 2026-12-04. A subscription list that was read and lists no subscription
  also leaves the licences unknown; the reason says so and sends the admin to the profile only, since collecting
  again reads the same empty list. With the licences unknown and every step read, Run Health no longer says there is
  nothing to collect again. (2026-12-04)
- `Export-PostureCaSnapshot` also reads the tenant's subscription list (Graph v1.0 `subscribedSkus`, covered by the
  Directory.Read.All it already needs) and writes `01-subscribed-skus.json` and `.csv` beside the Conditional Access
  files, as the Entra collector does. So `New-PostureCaDocument` without a profile, and a report on a snapshot alone,
  know the licences and judge the Conditional Access checks as before. A failed read leaves the file out, is named in
  errors.txt and sets `subscriptionsRead` to false in `metadata.json`; the snapshot is still complete, and
  `Compare-PostureCaSnapshot` does not read the file. A snapshot taken before this change says the licences are not
  known, and to take the snapshot again. An empty list is written as `[]` with a CSV of the header line alone. A
  snapshot on its own still lists the Entra collection under "To Complete This Assessment" and as not collected in
  Run Health: a file two collectors write (the catalog's completion entry names it under `shared`) does not show the
  Entra collector ran. (2026-12-05)
- The Global Secure Access collection reads its directory objects from Graph v1.0 instead of beta: the service
  principals of the forwarding profiles and of the Private Access applications, who is assigned to them, which of the
  groups assigned hold another group, and an application's object id. Microsoft's published v1.0 schema has each of
  them with every property the collection selects (checked 2026-12-04). What Global Secure Access itself answers, the
  session controls of a Conditional Access policy and what an application publishes stay on beta, the only version
  that has them. The files and what the checks read from them are unchanged. (2026-12-04)
- Run Health names the sign-in a refused step was made with when that sign-in's permission list could not be read:
  a managed identity with no Graph role yet, or a `Connect-MgGraph` session whose context lists nothing. Until now
  the run recorded nothing about the sign-in then, and the advice said the TenantKeep app needed the permission. A
  managed identity is now told to be granted the application permission
  (`deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture`) and its role sentence names the identity,
  a Graph session to connect again with the permission in `-Scopes`, and a run whose sign-in is not known (no Graph
  session when the step failed, or a run recorded before the sign-in was) is told what the sign-in needs without
  naming the TenantKeep app. A run signed in through the TenantKeep app, or through the organisation's own
  registration, is told as before. A missing permission is still recorded only when the list was read. (2026-12-04)
- The test that takes evidence away (`tests/EvidenceDegradation.Tests.ps1`) runs on a fixed sample of the evidence
  files by default: for each domain the file the most of its checks need (on a tie, the first by name in ordinal
  order), the two subscription lists and a list read a row at a time (on the demo tenant, which writes no CSV, that
  list is read through its JSON), 17 of 310 files on the test tenant, the same every run. It took about two minutes
  and now takes about forty seconds. `build.ps1 -Task Test -FullEvidence` takes every file; `TKP_EVIDENCE_FULL=1`
  does the same when the test file is run directly, since `build.ps1` sets the variable from the switch. CI's
  property-contract job and the release workflow run it over every file, so a release tag is gated by the whole
  test; the pre-push hook keeps the sample. Nothing changes in the module. (2026-12-04)
- Every folder the module creates for evidence, run output or client data is readable and writable by its owner
  only, from the moment it exists: `~/tenantkeep` and `clients/` when the module makes them, each client folder with
  its `imports/` and `hybrid/`, the output root, each run folder with its `evidence/`, `errors/`, `logs/`,
  `affected/` and `share/`, a report, findings or snapshot folder named with `-OutputPath` or `-OutputFolder` that did not exist yet,
  the temporary folders of the diagnostics zip, the PDF and an imported zip, and the scheduled posture run's work, evidence
  and client folders and the Conditional Access runbook's work folder. On macOS and Linux that is mode 700. On Windows it is an access list of the signed-in user,
  SYSTEM and Administrators with inheritance from the parent turned off, given in the call that creates the folder;
  if Windows refuses that call, the folder is created and its list set just after. Until now the module changed no
  permissions on Windows. A folder that was already there keeps its permissions, whoever made it, and nothing is ever
  loosened; until now an existing client folder was set to 700 on every run. A permission that cannot be set is one
  warning naming the folder, the command carries on, and a run lists the folders it could not protect when it started
  in `logs/run.json` under `unprotectedFolders`. `docs/evidence-handling.md` is new: what a run writes and how
  sensitive each part is, who can read it, recommended storage, retention with the commands to delete a run or a
  client, and the scheduled run's storage. (2026-12-04)
- The weekly upkeep can no longer report all clear when it checked nothing. Each source (the licensing review dates,
  Microsoft's licensing list, ATT&CK, the module versions, the Graph schema and the Learn links) now ends checked,
  failed with the reason, or skipped, and the report lists them. The issue closes only when every source was checked
  and nothing was found; a source that failed keeps it open, or opens it, and turns the run red. Until now a week
  where every download failed closed the issue, and a licensing rebuild that failed read as "no change".
  The upkeep also checks every Graph read the module makes against Microsoft's published schema (msgraph-metadata,
  v1.0 and beta): a path or property the schema lacks, anything it marks deprecated, with the dates, and a beta read
  that is now in v1.0. The reads come from `upkeep/graph-inventory.json`, generated from the module's code by
  `build.ps1 -Task GraphInventory` and held to the code by a test; a call the parser cannot follow
  must be listed with its reason in `upkeep/graph-inventory-rules.json`. Its first run finds three reads missing from
  the published beta schema: `networkAccess/deployments` (NET-023), `networkAccess/privateNetworks` (NET-022) and the
  `dynamicMembershipPriority` property of a group (all (verify) on a live tenant), and five beta reads of the Global
  Secure Access collector that v1.0 now has. Nothing changes in the module. (2026-12-04)
- The weekly upkeep watches four more sources. The cmdlets the collectors call from the service modules
  (`upkeep/cmdlet-inventory.json`, generated by `build.ps1 -Task CmdletInventory` from the module and the two Windows
  collectors, 107 today) are checked against what the newest version of each module exports on the PowerShell
  Gallery, the SharePoint collector's against Microsoft.Online.SharePoint.PowerShell; the 53 Exchange and Purview
  session cmdlets, which the Gallery does not list, are named as checked on a tenant only, and the 15 Active
  Directory and Group Policy cmdlets, which ship with Windows, as not checked. Every Microsoft Graph scope of the
  sign-in manifests, and every application permission `requirements.json` names, is checked against Microsoft's
  permissions reference; the other APIs' scopes are named as not checked. The
  SCuBA, Maester and Zero Trust Assessment pins are compared with each project's newest GitHub release, and the
  first run reports Maester 3.0.0 against the 2.3.0 pin. The api-versions the module pins on Azure
  (`upkeep/azure-inventory.json`, `build.ps1 -Task AzureInventory`) are looked up in azure-rest-api-specs. The Learn
  link check waits between links, honours Retry-After, calls a link gone only when both tries answer 404 or 410, and
  reports being rate limited as that, not as dead links. A run's `collection.json` now records the Azure api-versions it used
  (`azureApiVersions`, each provider namespace with its version) beside the Graph ones. (2026-12-04)
- After a licence lapses or the tier drops, earlier runs are scored over the domains the current tier assesses. A
  run below the full tier counts only its licensed domains, and an earlier full-tier run counted every domain, so the
  trend's score and domain deltas, the score history and the outcome lines moved because the scope changed. Below
  the full tier they now count the same domains in both runs, the checks outside them are no longer listed as fixes,
  failures or lost answers, and the Trend view in report.html and report.md says that the tier changed ("from Full to
  unlicensed"), or, when the earlier run's record does not say its tier, that its score was recounted. The full tier is
  unchanged. (2026-12-04)
- Each release now carries a software bill of materials and a build provenance attestation. The SBOM
  (`TenantKeep.Posture-<version>.cdx.json`, CycloneDX 1.6, written by `build.ps1 -Task Sbom`) is attached beside the
  zip and names the module with the zip's SHA-256 and its licence, the required and optional modules with the tested
  versions and the ranges accepted, the build modules at the versions the workflows pin, and the actions the release
  workflow runs at their commits. GitHub's build provenance attestation covers the zip and the SBOM, so
  `gh attestation verify <file> --repo Kainor-LLC/TenantKeep-Posture` says which workflow run built them. OpenSSF
  Scorecard now rates the repository each week and on every push to main, with its results published. The new
  `docs/supply-chain.md` lists every dependency and action with its pin, how updates are watched, how a release is
  built, signed, attested and approved, how to verify one, and the known limits; tests hold its tables to the real
  lists. (2026-12-04)
- Every score now shows its coverage beside it: the overall score and each domain's scorecard, in report.html,
  report.md, the AI brief, findings.json and the scheduled run's summary, as "455 of 566 checks judged (80%)". The
  score is a weighted pass rate over the checks judged, so losing evidence could raise it with nothing beside it to
  say so: in the demo with Azure, taking away the subscription list moved the score from 64 to 68. Coverage is the
  checks judged (pass, fail, accepted risk) out of those plus the checks not evaluated; not applicable and covered
  checks count in neither, and nor do checks outside the licensed tier. Below 90% a score is labelled partial, and
  the label names the first critical and high checks that could not be judged. The Trend view shows the coverage of
  both runs, and the outcome cards and the score history carry theirs. The score itself is worked out as before.
  findings.json is schemaVersion 3 (`summary.scoreCoverage` and each domain's `coverage` added; nothing in version 2
  changed). (2026-12-04)
- A list read that does not get a list stops with an error instead of reading as an empty list. Every pager (Graph,
  a next link inside a Graph batch, Azure Resource Manager, Fabric and Power Platform) now throws, naming the
  address, when a page has no `value` (an error body sent with 200, an endpoint that now answers with one object, an
  answer that is not JSON) or a `value` that is null or not a list. Until now such an answer was handed on as no
  rows: a streamed list was closed as complete and empty, and a check that passes on "none found" (risky users,
  risky workload identities, Intune lists) could pass. The step now fails with its cause and its checks have no
  answer. Reads of one object say so (`-Single`): the advanced hunting query, a directory object looked up by id, and
  four Azure reads (the root management group's settings, Sentinel's onboarding state and UEBA settings, a Log
  Analytics workspace). (2026-12-04)
- A list that would never end stops. Each pager throws, naming the address, at a next link it already followed or
  after 100 empty pages in a row that each carry a next link; Resource Graph does the same with a skip token it
  already followed. Until now a service that repeated its next link, or sent empty pages with fresh links, kept the
  read going until the process was stopped, writing the same rows again. (2026-12-04)
- A setting value TenantKeep does not know no longer passes. CL-014 and CL-029 passed on any org-wide app setting
  other than `All`; they now pass on `None` only, fail on `All`, and name any other value with no answer. The same
  holds for the SharePoint sharing level behind CL-001, CL-002, CL-021, CL-022 and CP-005 (any level other than
  Anyone passed the Anyone link checks, and with Graph's settings a level that was not returned at all passed CP-005),
  and for who may invite guests behind ID-020 and ID-072 (any value other than `everyone` passed ID-020). Rows of
  the org-wide app settings that are null no longer send CL-014 and CL-029 to the older permission policy. Five more
  counted only the values they knew to be bad and so passed on any other: a subscription state (OP-010), a
  cross-tenant access type or target (ID-013, ID-042), an Entra Domain Services security setting (AZ-028), a Defender
  sensor state (EP-020) and an Intune role's scope type (DEV-026). Each now has no answer for a value Microsoft does
  not document. The property contract test now changes each setting a check reads to a value Microsoft does not use
  and fails when a check that did not pass passes; the cases it still finds are listed in the test as owed a fix
  (most are rows left out of the set a check judges because their state or kind is not one the filter names, such
  as a Conditional Access policy whose state is unknown). (2026-12-04)
- A row whose kind or state TenantKeep does not know is no longer left out of what a check judges, where it could be
  the row that fails. A Conditional Access policy in a state other than enabled, disabled or report-only, and a
  subscription in a state other than Enabled, Warned, PastDue, Disabled or Deleted, are now judged in every state
  they could be in: an answer that holds whichever it is stands (a policy left disabled too long fails CA-014 whatever
  the odd policy is), and one that turns on it has no answer, naming the policy or subscription and its state. Until
  now such a row was skipped as if it were not in force, and CA-006, CA-008, CA-012, CA-014, CA-034, CA-039 and
  AZ-001 to AZ-011 could pass on it. The same rule for an Azure role assignment at a scope level or held by a kind
  of principal TenantKeep does not know, one at a subscription the subscription list does not name, or one whose
  role name was not found (AZ-011, AZ-012, AZ-014, AZ-015, AZ-018); for SMS, voice call or email codes in a state
  TenantKeep does not know, targeting something that is neither all users nor a group, or not listed beside a method
  it does not know (AU-001, AU-015); for a directory role held in a way, or by a kind of principal, it does not know
  (ID-002, ID-004, ID-071); and for Teams allowed domains that are neither AllowAllKnownDomains nor a list of domain
  names, or that are the name of a .NET type the collector could not flatten (CL-010). A check that fails on the
  other rows still fails, saying which rows were not judged, and an exception for the rows it lists does not accept
  it. A check with nothing to judge once the odd row is left out (AZ-051 with only a subscription in an unknown
  state) is not applicable only when it would have nothing to judge in every state as well. An insider
  risk policy now counts as on only when it says true (PV-007), and a Sentinel workspace whose answer does not say
  its retention is written with none, never 0 days (AZ-045). The property contract test lists no case still owed a
  fix. (2026-12-04)
- A flag that is neither true nor false is not known, never true. `[bool]` read the text "false", and any object,
  as true; the Entra collector's flags (the users' and groups' sync and role flags, the registration report's admin,
  MFA, passwordless and self-service flags behind the MFA tallies, and whether an account is enabled), the Exchange
  mailbox and protocol flags, AU-012, AU-014 and the cross-tenant inbound MFA trust now read them strictly
  (`ConvertTo-PostureBool`): a boolean, or the words true and false in any case, and anything else as unknown. AU-012
  and AU-014 name a value that is neither. A null Graph sends for the sync flag (users and groups) and for whether a
  group can hold a role is still false, which is what Microsoft says it means, so an ordinary group does not leave
  GV-006 without an answer. The Intune device, enrollment restriction and Enrollment Status Page flags are read the
  same strict way, and a null there, which no Microsoft page gives a meaning, is unknown instead of false; UX-003 has
  no answer when no page is known to show progress and one does not say. (2026-12-04)
- NET-022 and NET-023 say why they have no answer when Graph does not answer their reads. `networkAccess/privateNetworks`
  is not in Microsoft's published Graph beta schema and `networkAccess/deployments` is marked deprecated there, with
  no other read documented for either (checked 2026-12-04, verify on a tenant with Global Secure Access). The
  collector keeps Graph's reason in `gsa-03-settings.json` (`NotRead`), and the two checks name the address and
  point to the admin center. (2026-12-04)
- A release that differs from its signed manifest no longer loads. The module checks `integrity.json` at import
  before any of its other files are loaded, with code and keys held in `TenantKeep.Posture.psm1`, and a changed,
  added or removed file, a signature that fails or a manifest it cannot read stops `Import-Module` with the files
  named and the way back: reinstall from the PowerShell Gallery or the signed zip, or, for a copy changed on purpose,
  delete `integrity.json` so it runs as a development build. Until now a mismatch only labelled the report as a
  modified build. A source checkout, which has no manifest, loads as a development build as before. The
  `PSGetModuleInfo.xml` that `Install-Module` and `Install-PSResource` write at the module root is left out of the
  check: on macOS and Linux it is not a hidden file, so every Gallery install there read as a modified build. Hidden
  and dot-named files are now counted on every platform, apart from `.DS_Store`, `Thumbs.db` and `desktop.ini`, and
  the module never loads one as code or as a catalog file; until now a `Public/.x.ps1` on Windows was left out of the
  check and loaded all the same. A folder inside a signed copy that is a symbolic link or junction refuses the import,
  and so does a manifest entry holding a line break or other control character, a backslash, a leading slash or a
  `..` segment, or a hash that is not 64 hexadecimal characters. The check cannot see an edit to `TenantKeep.Posture.psm1` or to the manifest
  `TenantKeep.Posture.psd1`, which PowerShell reads first and which names the file to run; docs/licensing.md says
  what it does and does not catch.
  (2026-12-04)
- `deploy/setup/New-PostureOwnApp.ps1` registers the organisation's own app in its own tenant, for a policy that
  allows no third-party multi-tenant app: a single-tenant public client with the delegated permissions app.json lists
  (or app-services.json with `-Services`), the loopback redirect and no secret or certificate. It refuses, before it
  touches the tenant, a permission the module would refuse on a token, using the module's own rule. It grants admin
  consent through Graph when the session holds DelegatedPermissionGrant.ReadWrite.All, records `clientId` or
  `servicesClientId` in the profile with `-ProfilePath`, and shows what it would do under `-WhatIf`. Run again, it
  finds the registration by name, changes nothing when it already matches, adds what a newer manifest names and
  takes off what it no longer names, saying that consent already granted stays until `Remove-PostureStaleGrant.ps1`
  is run (for a permission app.json retired) or it is removed on the enterprise application's Permissions page (for
  any other). It names what it could not register rather than calling consent complete, says under `-WhatIf` that it
  would record the id rather than that the run signs in through it, and keeps a date-like text in the profile as it
  was. A run through the organisation's own registration compares its tokens with
  what the manifest names, and Run Health lists each permission missing with the collection steps that read with it
  and the fix. Every consent message and skip reason the run gives (Power BI and Power Platform not approved, Azure or
  Teams not approved, a read refused for a permission, the collection's warning about permissions an earlier
  approval lacks, the SharePoint tenant settings step refused for a permission added later) names the registration the run signed in through; until now they named the shipped app even when
  the run used the organisation's own. A token refused in the main window while the token service holds a copy of
  the session now ends the main sign-in and reports the refusal even when clearing the copy fails. The organisation's
  own registration involves no TenantKeep website: the script adds no web redirect (a rerun takes off the one to
  tenantkeep.app/consent/ its first version added, and says so), and where the session cannot grant consent it prints
  the Microsoft Entra admin center steps and the commands to run it again with DelegatedPermissionGrant.ReadWrite.All.
  Every message and report section about consent for an organisation's own registration (the sign-in refused for
  want of consent, the skip reasons, the advice for a refused read, the collection's warning, Run Health) gives those
  steps instead of a link, and the module makes no consent link for a client id its manifest does not name. The
  shipped apps' links are unchanged. (2026-12-04)
- A run can sign in through the organisation's own app registrations: `clientId` and `servicesClientId` in the
  profile (`New-PostureProfile -ClientId -ServicesClientId`), or `-ClientId` and `-ServicesClientId` on
  `Start-PostureRun` and `Resume-PostureRun`, which win over the profile. Until now `Start-PostureRun` always signed
  in again through the shipped TenantKeep app, so the guide's advice to run `Connect-PostureSession -ClientId` first
  did not take effect. The profile is read before the sign-in when `-Client` or `-TenantId` names the folder, the
  services sign-in and its consent check use the chosen id, a renewal mid-run signs in to the same app, and
  `Resume-PostureRun` uses the registrations the run recorded. run.json records which registration each sign-in went
  through, shipped or the organisation's own, and the report's Who Ran It table shows it. (2026-12-04)
- Every sign-in, through TenantKeep's apps or the organisation's own, refuses a token that carries a permission that
  can write. Each permission on each token must be a sign-in basic, one the governing manifest names for that API
  (app.json for the main sign-in, app-services.json for Azure, Teams and Power Platform, app-sharepoint.json for the
  SharePoint admin read), or read-only by its name. Anything else stops the sign-in before anything is read, with the
  permission, the app id and how to fix it, and the sign-in's refresh token is not kept. `-AllowPermission` on
  `Connect-PostureSession`, `Start-PostureRun` and `Resume-PostureRun` lets named permissions through, each spelled
  out; the run records the names given and the report lists them as "Permissions named with -AllowPermission". A token
  whose permissions cannot be read is refused too, and so is a token for the app itself rather than the signed-in
  admin, one that names no delegated permission. A refused sign-in leaves nothing behind: its refresh token and the
  access tokens it gave earlier in the run go, and a refusal in the thread that renews tokens for the second process
  ends the main sign-in in the main window as well. A permission is read-only by name only when no segment of it, the
  API name included, holds a word for a change (`ReadWrite.Read` is refused). The shipped manifests pass by
  construction, and one definition of "read-only by name" now serves the sign-ins and the manifest tests. (2026-12-04)
- `Install-PostureRequirement` installs the service modules the collectors need that are missing or older than the
  tested version, from the PowerShell Gallery for the current user only, at least the tested version and below its
  next major version, along with the modules each depends on at the version that module asks for. It asks before each
  install (`-Confirm:$false` for a script), reports a No as declined, `-WhatIf` lists what it would install with the
  version range, and `-Name` limits it to some modules. A module that fails does not stop the others, and the command
  ends with an error naming the ones that failed. Runs still never install anything: a missing module is skipped with
  the install line, as before. `Get-PostureRequirement`'s second example, which looked as if it installed but only
  printed the install lines, now points to the new command. (2026-12-04)
- On Windows, the run's journal no longer drops a line while the second collection process reads it. The two
  processes that collect into one run folder read the journal without the folder's lock, and the reader opened the
  file in a way Windows does not let another process write through, so a step or a file written at that moment
  could go unrecorded and a resume or the evidence readers would not know of it. Both sides now open the journal
  sharing reading and writing. macOS and Linux were not affected. (2026-12-03)
- `docs/accuracy.md` says, for each of the 566 checks, which automated test proves what: that it fails on a
  violation fixture and passes on the compliant base, that it has no answer when a file it needs is missing, that it
  never passes when a property it reads is missing, and what it answers when a file was read in part. It lists every check missing a kind of proof,
  and says that the score counts judged checks only and is read with the number scored. `build.ps1 -Task Accuracy`
  writes it from the catalog, the fixtures, PropertyContract's list and one evaluation of the made-up tenant
  EvidenceDegradation uses, by the rules those tests run on (`tests/Fixtures/AccuracyCoverage.ps1`, which the tests
  now share), and a test fails when the committed page is out of step. (2026-12-04)
- A date in a file the module reads and writes back keeps the text it had. `New-PostureProfile` and
  `Set-PostureAttestation` (profile.json), `Add-PostureException` and `Remove-PostureException` (exceptions.json) and a
  resumed run (run.json) read dates as dates and wrote them back in another form: an offset date such as
  `2026-11-15T02:03:22+02:00` came back in local time. The sign-in log read that carried on from its checkpoint
  without a page link asked Graph for sign-ins up to the oldest second in the culture's own date form
  (`11/20/2026 10:00:00`); it now sends the time as it was recorded. The reason EP-037 and EP-038 give when the alert
  summary was not collected says SecurityAlert.Read.All is approved on the sign-in's app registration, not on the
  TenantKeep app, since a run can sign in through the organisation's own. (2026-12-04)
- CA-031 and ID-060 say an empty subscription list as the engine does: `01-subscribed-skus.json` was read and lists
  no subscription, with no "collect Entra again", since collecting again reads the same list. ID-060 sends the admin
  to the profile; CA-031 says the profile has no licence name for Agent 365 and that a policy blocking every agent
  identity at high risk passes it whatever the licences. CA-040 reads the licences where the licence gate reads them
  (the profile when it names some, else the subscriptions read whole), so a tenant whose subscriptions carry
  Defender for Cloud Apps is judged on its policies instead of reading "not known". The Purview steps for
  sensitivity labels, label policies, DLP, retention, alert policies and role groups name Global Reader, as the
  least-privilege run of 2026-11-20 recorded in the collector's note; auto-labeling names it marked (verify).
  (2026-12-05)
- The fact providers that weigh a licence read it where the engine's licence gate reads it: the profile when it names
  some, else the subscriptions read whole. Until now they read the profile alone, so with no licences in the profile
  EM-005 passed with Safe Documents off on a tenant whose subscriptions carry Microsoft 365 E5, and PV-001 passed
  with no audit retention policy on one that holds Audit (Premium). From the subscriptions, Safe Documents is
  expected with Defender for Endpoint P2 (Office 365 E5 does not include it, verify), PV-001 asks for a retention
  policy with the Audit (Premium) plan, and PV-005 asks for devices with the Endpoint DLP plan. CP-002 is judged when
  the subscriptions carry Microsoft 365 Copilot, which brings SharePoint Advanced Management. When neither source
  says, or the subscriptions cannot show the licence (a plan under a name the report does not list), each of these
  is not evaluated instead of being read as not held. An empty eligible list is taken as the whole answer for want of
  Entra ID P2 only when the subscriptions were read whole. EM-043, EM-044 and EP-050 say an empty subscription list
  as the engine does: it was read and lists no subscription, with no "collect Entra again". EM-044 then takes
  Defender for Office 365 Plan 2 from the profile's licences, and EP-050 counts a profile that names the Intune
  Suite. (2026-12-05)
- The three slowest test files are split along their own blocks, so that the gate runs the parts at once. Run alone
  on the Mac they were measured on, `tests/ShareCopy.Tests.ps1` took about 285 seconds and is now four files
  (ShareCopy, ShareCopyForms, ShareCopyFormsSecond, ShareCopyLicences) of 70 to 95 seconds; `tests/AiBrief.Tests.ps1`
  took about 219 seconds and is now three (AiBrief, AiBriefPrerequisites, AiBriefQuestions) of 74 to 93 seconds; and
  the violation fixtures of `tests/References.Tests.ps1`, about 179 seconds with the rest of that file, run in
  `tests/ReferenceViolations.Tests.ps1`, `...Second` and `...Third`, every third case each, 53 to 85 seconds, which
  `docs/accuracy.md` now names. Each file makes its own runs from a shared setup in `tests/Fixtures/`. Every test is
  kept and asserts what it did; one is added, which fails when a part file of the violation cases is missing or
  doubled. Nothing changes in the module. (2026-12-06)

## 0.4.2-alpha (2026-12-02)

- On PowerShell 7.4, the oldest version the module supports, `Export-PostureDiagnostics` redacts the JSON logs in
  its zip field by field again, as it does on 7.5 and later. It read them with a ConvertFrom-Json parameter that
  only 7.5 has, so on 7.4 each log was redacted as plain text: the account, the client, the evidence folder and the
  tenant's name stayed in the zip unless their shape or the run's evidence gave them away, and the module's own
  values (an evidence file's name) could be redacted. The module now reads JSON with dates kept as written in the
  same way on every version, a test fails on the cmdlets and parameters of PowerShell's own modules that 7.4 does
  not have, and CI runs the suite on 7.4. (2026-12-02)
- Only 0.4.1-alpha has this fault, and only on PowerShell 7.4; earlier releases have no `Export-PostureDiagnostics`.
  A diagnostics zip made with 0.4.1-alpha on PowerShell 7.4 can hold names anywhere in its logs that the redaction
  should have taken out: if you sent one, treat it as naming the account, the client folder, the evidence folder and
  the tenant.

## 0.4.1-alpha (2026-12-02)

The short version, for someone coming from 0.3.0-alpha, the last release published. 0.4.0-alpha was never tagged,
so its changes first ship here too, and these bullets cover both. Its own short version is in CHANGELOG.md under
"0.4.0-alpha".

- The catalog holds 566 checks in 16 domains (catalog 2026.12.0), where 0.3.0-alpha had 204 in 13. User experience,
  network access and Power Platform are new domains. Every check names the MITRE ATT&CK techniques it helps stop or
  detect, or says why it names none.
- The consent changed. Azure, Teams and Power Platform are read through a second app with an approval of its own,
  because Microsoft offers no read-only permission for them. The TenantKeep app holds permissions that are
  read-only by name on every API: Exchange.Manage, AllSites.FullControl, Sites.Read.All, Reports.Read.All,
  Group.Read.All, Organization.Read.All and the Azure and Teams permissions are off it, and new read-only Graph
  permissions are on it. An admin approves the TenantKeep app again, and the second app for the first time; until
  then each read that needs a new permission has no answer and Run Health names the permission. The permissions an
  earlier version was granted, Exchange.Manage and AllSites.FullControl among them, stay granted until
  `deploy/setup/Remove-PostureStaleGrant.ps1` is run in the tenant; it removes only what app.json lists as
  retired. `Grant-ManagedIdentityGraphRole.ps1` needs `-TenantId`.
- A check is judged only on evidence it has. A missing evidence file, a property missing from a file that was
  read, a read that failed but left a file, and a refused Conditional Access read give a check no answer: it never
  passes and never fails on them, and says why.
- The report draws what it used to list: outcomes, charts, sign-in flows, a licence recommendation, an inventory,
  and a card for each failed check. Every report also writes ai-brief.md, a brief an AI can plan from, and the copy
  made to share with `-Redact` holds no name the run knows the customer's objects by.
- A run that stops carries on: after a failed step, after a sign-in that ended, and in Azure Automation after the
  three-hour limit. The two Windows collectors ship with the module.
- The Graph, Azure Resource Manager and Power Platform request functions refuse anything but a read before it is
  sent.
- A CISA SCuBA policy or a Maester test counts as covered only when the checks filed under it fail once it is
  broken. A test breaks every covered SCuBA policy in made-up evidence and fails if a check still passes; it does
  the same for the covered Maester tests that have such evidence so far, and the rest get theirs in later releases.
- The faults 0.4.0-alpha listed as known are fixed, except two: a Resource Graph answer is still gathered whole
  before it is saved, and PnP still hands the SharePoint site list over at once (the module writes its rows one at
  a time). The per-user MFA read holds no member list and carries on where it stopped, and the Windows SharePoint
  collector, `Get-SpoBaseline.ps1`, writes its site list a row at a time.
- Run twice on a live tenant, Business Premium with the Defender Suite; the entry "What the first live run of 0.4.1
  showed" says what both runs found. A check that needs a licence the tenant does not hold is now not applicable,
  where it was not evaluated.
- Not seen on a live tenant, and tested only against sample and made-up evidence: the reads that need Microsoft 365
  E5, Purview's among them, which 0.4.0-alpha already listed as not seen live and which no live run since has had
  the licence for. The same is likely of risky workload identities (ID-087, which needs Workload ID Premium),
  Global Secure Access, guest sponsors (GV-022) and Copilot readiness, but not confirmed (verify): the entries for
  the first three say their reads were not seen live, Copilot readiness has no such entry, and the two live runs
  do not say either way.

Every change since 0.4.0-alpha, and why, is in CHANGELOG.md under "Entry by entry: 0.4.1-alpha", which is too long
for a release page.

## Entry by entry: 0.4.1-alpha (the changes since 0.4.0-alpha)

- The Graph and Azure Resource Manager request functions refuse anything but a read, before it is sent
  (2026-11-24). Every request the module sent through them was already a read, but the functions themselves took
  what a caller asked: Graph's a POST to any address and a page link to any host, Azure's any method. A Graph
  request is now a GET or one of three POSTs that are reads (a batch in which every request is a GET to an address
  relative to it, an advanced hunting query, a lookup by id), and an Azure request a GET or the Cost Management
  query. Each goes only to `https://graph.microsoft.com/` or `https://management.azure.com/`, the links to further
  pages and the saved link a stopped read carries on from included. The Power Platform function, which took a POST
  to any of its addresses, takes only the settings listing. One list of those POSTs serves the functions and the
  count of a run's requests in Run Health, and tests call the functions with writes and fail unless each is refused.
  This is the item about the two functions under Known in 0.4.0-alpha.
- The TenantKeep app no longer asks for Group.Read.All or Organization.Read.All, and the cleanup script removes only
  what the app retired, after asking (2026-11-24). Nothing the run reads needs the two: Directory.Read.All reads the
  groups, their members and the organisation, and company branding is read with User.Read (verify).
  Application.Read.All stays, because a blueprint's federated credentials take no other read (verify). The consent
  link names two fewer permissions. A tenant that approved the earlier link holds everything the new one names, so
  nothing breaks and nothing needs approving again; the two stay granted until an admin removes them. app.json now
  lists every permission ever taken off the app under `retired`, with the date, and
  `deploy/setup/Remove-PostureStaleGrant.ps1` removes those and nothing else. It used to remove every permission its
  own copy of app.json did not name, so a copy from an older release could take away one that a newer release, or
  TenantKeep On-Call, had added. It now lists every change first, asks once before the first (a script passes
  `-Confirm:$false`), reads each grant again just before changing it, and finds nothing to do when run again. The
  scheduled run's identity gets OrganizationalBranding.Read.All in place of Organization.Read.All, and no longer
  Group.Read.All; an identity set up earlier keeps both until an admin removes them. `Grant-ManagedIdentityGraphRole.ps1`
  takes a mandatory `-TenantId` and refuses a Graph session in any other tenant, so a saved command line needs
  `-TenantId <tenant id>` added (docs/scheduling.md shows the line). The Conditional Access snapshot, the collection
  and Start-PostureRun no longer require Group.Read.All of a sign-in, and the SharePoint app that
  `New-PostureSharePointApp.ps1` registers no longer asks for it.
- The release workflow keeps the tag out of its scripts (2026-11-24). The tag name, and the name typed into a manual
  run, were pasted into the text of the scripts, so a tag with a quote in it would have run as script in a job that
  can publish. They now reach a script only through an environment variable, after a first step has checked that
  the name is a release tag (`v0.4.1`, `v0.4.0-alpha`) and stopped the run on anything else. The OpenID Connect token
  goes to the package job alone, every action in the three workflows runs at a pinned commit with its version beside
  it (Dependabot proposes the updates), and the build modules are installed at exact versions from one list in the
  release and CI workflows; CI's Monday run still installs the newest, to show when the list can move. The notes
  step stops the run, before the suite and the draft, when the notes are over GitHub's 125,000 characters, and says
  the length. Nothing in the module changes.
- The token service no longer drops a request sent straight after another (2026-11-25). On macOS and Linux, when
  the Exchange collection's own process asked the main process for a token the moment its last answer arrived, the
  connection could be closed before it was read, and the request failed with "Broken pipe" or no answer. The service
  now opens the pipe for the next request before it closes the one it has answered, so a request that arrives early
  waits its turn. What the service accepts and answers is unchanged.
- The commit guards close five ways past them (2026-11-25). A file in UTF-16, which Windows PowerShell 5.1 writes by
  default, was taken for binary and only its name was checked; one that starts with a UTF-16 byte order mark is now
  read as UTF-16 text, and every other file is read as before. The author and committer are scanned, in the commit
  message hook for the commit being made and before a push for every commit about to leave. Before a push, a binary
  file's name is held to the local deny list as well as to the file name rules. A staged file that git takes for a
  rename is scanned by its new name and content. And a listed id is also refused by its first eight characters and a
  hyphen, the start of an example made from it, and written without hyphens. The example tenant id in
  `New-PostureClientApp.ps1`'s help is all zeros now. Nothing the guards refused before passes now, and nothing in
  the module changes.
- The report handed to a customer carries no markup from the tenant and no home folder, and a licence cannot be read
  with its fields shifted (2026-11-25). report.md wrote names, descriptions and error messages as they came, so a
  display name holding a script or image tag stayed a tag for a viewer or converter that passes HTML through (pandoc,
  some wikis); it now writes `<`, `>` and `&` as entities, and placeholders such as `_dmarc.<domain>` in the
  remediation steps, which such a viewer dropped, now show. Both reports write the operator's home folder as `~` in
  the paths and commands they show, and the commands still run as shown; a folder whose name only starts with the
  same letters is left as it is. The diagnostics zip and the report's Copy for Support blocks, text made to be sent
  on, still take the home folder out wherever it appears, and now also where a log writes it with doubled
  backslashes or in another case on Windows. A licence signs its fields one per line, and a line break inside a field could let
  a ca licence with the right lines in its customer name be read as full: the issuing script refuses a line break in
  any field and the module refuses a licence that has one. Inside the module the licence check now needs the tenant
  the licence must name, or to be told the licence is only being shown (`Get-PostureLicense` without a tenant,
  `Initialize-PostureClient` without `-TenantId`). The tier was already granted only against the tenant in the
  evidence, and that is unchanged.
- A Conditional Access read that fails is no longer written as an empty list (2026-11-25). A refused policies read
  wrote `[]` to `policies.json`, so the nightly cycle compared it as every policy removed and sent that as
  risk-relevant changes, and the CA checks judged a tenant with no policies. The snapshot now writes a file only when
  its read succeeded, leaves out `resolved-names.json` and `group-scope.json` when the policies were not read, and
  counts a read that failed as null in `metadata.json`. For a snapshot with a file missing, `ca-snapshot-cycle.ps1`
  writes no document and compares nothing; it sends a notice that the snapshot could not be read to the Teams and
  email that are set up, with or without `-EmailAlways`, and fails the job with `-FailOnRiskRelevantChange`. Its
  result names the missing files in `NotRead`, and `HasRiskRelevantChanges` and `RiskRelevantCount` are null. A later
  run is compared with the newest run that read the whole snapshot: the cycle skips the others, and the Automation
  runbook downloads that run and fails the job when a run could not be read whole. Neither `-KeepRuns` nor the
  runbook's `TENANTKEEP_KEEP_RUNS` deletes that run while the runs after it could not be read. A second export into
  the same folder removes the file an earlier one left there for a read that fails this time. A brand.json that names
  no client labels the cycle's email with the tenant id, where it used to stop the cycle. The report leaves out the
  Conditional Access pages for such a folder, and the CA checks say which file is missing.
- A read that failed is never judged as an answer, and a file a step wrote before it failed is never judged whole
  (2026-11-26, catalog 2026.12.0). A step that reads what an earlier step returned is not attempted when that step
  failed: when the Azure subscription list is refused, the seven per-subscription steps no longer each finish over
  no subscriptions and save an empty file, and the same holds for the Intune policy settings, Windows Hello, the PIM
  role policies, the federation settings, the network diagnostic settings, and the Conditional Access names and
  group counts, which a snapshot now leaves out when its locations, strengths or contexts were not read. Run Health
  lists them as not attempted because a step they read from failed, with what was missing, and the journal records
  them so. A file written by a step that then failed (the settings of the policies that could be read, the plans of
  the subscriptions that answered) is read in part: every check that needs it has no answer, with the step's message,
  unless the check says its findings stand on part of the data (`evidencePartial: "findingsStand"`, on eight
  checks), and then a gap it finds still fails it and finding none is no answer. EP-002 to EP-017 and EP-026 to
  EP-031 no longer say a setting is in no assigned policy when some policies' settings were refused. The users step
  writes no administrator list when the roles were not read, and no plan counts without the licences. A
  Conditional Access exclusion group whose members could not be read is unknown to CA-001 and CA-007, never under
  the threshold, and the diff lists it as not compared instead of as a membership change. A run collected into an
  existing folder takes the Conditional Access snapshot again when a file of it is missing, and the report's
  Conditional Access page names the missing file instead of saying there is no snapshot. `tests/FailedReads.Tests.ps1`
  refuses the reads of every step of nine collectors and marks each demo file as read in part, and fails on any of
  this.
- A property that is not in a file that was collected no longer reads as a setting that is off, a count of zero or
  empty text (2026-11-27, catalog 2026.12.0). The evidence contract held for a missing file and not one level down:
  a file that lacked a property was judged on the default, so ID-020 and ID-021 passed without the guest settings,
  EM-019 without the audit switch, CL-002 and the other SharePoint checks without the sharing level, and ID-008
  failed without the consent policies; about forty checks in all, in both directions. Every fact provider now reads
  each row property through `Get-PostureValue` and the typed reads beside it, which give no value for a property
  that is not there, and a fact judged on one is unknown: the check is not evaluated, names the fact, and says the
  value is not known from the files that were read. A gap seen in the rows that carry the property still fails, judged on
  part of the data. Where a property's absence or empty value has a meaning of its own (an account that never synced,
  a guest who never signed in, a Conditional Access policy part that is not set up), the read says so. The Exchange
  collector leaves out of a row a property the cmdlet did not return, instead of writing it empty, and the mailbox
  and protocol lists no longer write a value they did not get as false; the PIM role policies no longer write a rule
  Graph did not return as "not required". One row without a name no longer takes every email check to "Fact
  provider failed". `tests/PropertyContract.Tests.ps1` changes and then removes each property every provider reads
  on the demo tenant, and removes every property none reads through the helper, and fails on any of this; it also
  fails on a provider that reads by index a property named in the demo's evidence or the sample Conditional Access
  snapshot, or by member access one the collectors write with a capital (member access by Graph's camel-case names
  is held only where the demo's data reaches it). Its first part runs
  under `build.ps1 -Task Test` and in a CI job of its own; `-SkipPropertyContract` leaves it out, as CI's test
  matrix does.
- The collectors for Entra, Intune, Defender, Azure, agents, Global Secure Access, Power BI, Power Platform, Teams
  and SharePoint leave out of a row a property Microsoft did not return, instead of writing it as null, and an empty
  cell in a CSV is no value (2026-11-28). The JSON files now tell "not sent" from "sent empty": a property returned
  as null is still written as null. A CSV keeps every column on every row and writes a property that was not
  returned as an empty cell, as it writes null; the readers that take the long lists a row at a time from their CSV
  (users, guests, groups, devices, mailboxes, sites, risky users) read an empty cell as no value, so a check that
  needs it has no answer, where before an empty cell counted as a value. Where Microsoft's empty value is an answer
  of its own, the read says so and keeps it: an account with no email address, a group that never synced, a device
  Entra does not know. Three exceptions are written as null on purpose: an advanced hunting row's cell, which the
  query names; an Azure diagnostic setting's destination that is not set; and a security contact's addresses and
  switch. DEV-020 no longer counts a computer from Active Directory whose row does not say whether it is a server, a
  domain controller or still in use as a workstation in use (a computer that never reported an operating system
  is still not one), EP-020 no longer counts an onboarded device that does not say how its sensor is as healthy, and
  UX-009 no longer counts a user whose row does not say its email address as one that matches. The admins table
  reads every row property through the helper, since a role held by a group or a service principal now has a row
  without a sign-in name, and ID-003 takes a service principal, which has no sync flag in Graph, as never synced. A run collected before this release reads as it did, except that an
  empty cell in one of those CSVs is now no value. `tests/PropertyContract.Tests.ps1` gives every list a reader
  takes from its CSV a CSV of the demo's rows, and removes each property it reads both as an empty cell and as a
  column the file does not have; each collector's test checks a row written from an answer that lacked a property.
- A collector that stops at a fixed number says so, and the checks judge what it read as part of the data
  (2026-11-28, catalog 2026.12.0). AZ-027 and AZ-039 to AZ-050 judged the first 50 Microsoft Sentinel workspaces as
  if they were all there are, NET-020, NET-021 and NET-025 the first 500 Private Access applications, and AZ-037
  passed on the first 200 network resources with a note. Every such cap now goes through one helper that writes how
  many were read, how many there are and whether some were left out into a summary beside the list
  (`az-15-sentinel-summary`, `az-22-sentinel-settings-summary`, `gsa-07-private-apps-summary`, and the existing
  `az-20-network-diagnostics-summary`). A gap among those read fails and says "judged on 50 of 63"; a check that one
  workspace can answer passes on it and says the same; otherwise the check has no answer. The private applications
  are now all listed, from the one paged read the collector already made, and only the lookup of who is assigned
  stops at 500, so NET-021 and NET-025 judge every application and NET-020 has no answer for the ones not looked up.
  A file from an earlier run with exactly 50 workspaces or 500 applications is taken as one that may have stopped
  there; one with fewer reads as before. The sign-in summary says, under `Coverage`, how much each capped tally and
  list holds (accounts per report-only policy, the 50 spray addresses listed, the legacy users listed), and each
  report-only policy says when its account count reached the ceiling; ID-016 counts every legacy user, not only the
  500 listed. The Defender device summaries say the 7 days they cover (`WindowDays`), and EP-019 names it for each
  device without a record. `tests/Caps.Tests.ps1` scans the collectors and the readers they use and fails on any
  cap outside the helper (a `Select-Object -First`, a fixed `$top`, a `take` or `top` in a query, a fixed
  `ago()` window, a ceiling not recorded), with each page size and each list kept only for display allowed by name
  and reason.
- Twelve checks and one collector step that gave a wrong answer on a case of their own now give the right one, or
  none (2026-11-28, catalog 2026.12.0). A refused read of classic administrators is a refusal, where a subscription
  id or Azure's text holding the digits 404 made it "none left": the Azure request function now carries the status
  and Azure's error code on its error, and the step tests those. EM-001 and EM-002 do not count a preset rule with an
  exception as covering everyone. CA-030 and CA-031 count a policy only when it covers all agent identities, the
  approved ones left out at most, not one that names a few. AZ-015 has no answer when the user, group or service
  principal list is missing or read in part and Azure names no principal Unknown. AZ-044 reads the diagnostic
  setting on Sentinel's own resource only, and asks for every health and audit category (verify the names). NET-002
  counts web filtering policies linked to a profile that applies. AZ-007 matches a lock's scope up to a slash, so a
  lock on resource group app no longer covers app2. AZ-035 and AZ-036 ask of Front Door only what its tier offers:
  no default rule set on Standard, no HTTP DDoS rule set at all, and AZ-036's remediation asks for the JavaScript
  challenge and CAPTCHA rules it checks for (verify on a tenant with Front Door). AU-008 has no answer without the
  role files, or with one read in part, when everyone it saw is fine, and ID-051 when a file of who holds a role was
  read in part and it saw no agent there. Without the role files the Entra collector writes no list of
  administrators and no count of phishable ones (`05-auth-registration-admins` is written from the role holders
  only), and the report's attack path chart leaves out the administrators' step.
- Nineteen checks that judged less than their title, or passed on "none", now judge what they say (2026-11-28).
  DEV-001, DEV-003, DEV-004, DEV-014 and AU-007 compare with a target the organisation chooses, and their defaults
  of 0 or 100 passed every tenant: they now have no default, and say "No target set" with the key to add under
  thresholds in profile.json (docs/profile.md) until the profile or a baseline sets one. UX-017 with no Windows
  update ring, and UX-018 with no app protection policy for phones, are not applicable rather than passing. ID-028
  counts the refusal of new secrets only when it has no date, so it covers the applications that already exist.
  ID-029 holds certificates to 180 days, as ID-044 does, where it allowed a year; the CISA SCuBA baseline keeps
  CISA's 365. AU-013 asks for a list of keys
  allowed, not refused. CA-010 counts an enforced token protection policy, not one in report-only. CA-027 counts a
  policy that blocks every location but the named ones, not a block on one place. CA-029 counts the app protection
  grant when it is required, not offered beside MFA or another control that lets any app in. AZ-023 and AZ-025
  count a budget only when one of its alerts is on and goes to someone; the Azure collector now counts those
  (`BudgetsWithAlert`, verify the shape on a tenant with budgets). EM-016 counts a forward to a recipient as
  external only when the recipient is not one of the organisation's mailboxes (matched by sign-in name or directory
  id, never by display name), and names the ones it cannot place rather than counting them. ID-045 and ID-046 leave out a SAML application's token signing certificate and count a
  certificate an application signs in with, which was left out with it; the Entra collector now tells the two apart
  (`SigningCredentials`, verify on a tenant with SAML applications). AZ-047 looks for hunting bookmarks: saved
  hunting queries alone have no answer, since the installed solutions add their own. The attack path chart counts
  the phishable administrators among the role holders only, as AU-008 does, and has no count from an older summary
  written without the role files. Evidence collected before keeps working: what it cannot settle has no answer.
- EM-021 reads the trusted ARC sealers from `Get-ArcConfig`, where Microsoft documents them (2026-11-28). It read
  `ArcTrustedSealers` from the organisation configuration, which may not carry the property at all (verify), and then
  counted no sealer, so a tenant with a partner connector could fail whatever it trusted. The Exchange collector
  writes `exo-01-arc-config` from one more Get cmdlet, with the same read-only roles (verify: not yet seen run under
  Global Reader). A run without that file, collected before or with the step failed, is judged on the organisation
  configuration when it holds the property, and says so; when it does not, a tenant with a partner connector has no
  answer, and the reason names both causes and points to Run Health.
- EM-008 is titled "Automatic external forwarding set to Off", which is what it asks (2026-11-28). Off passes; On
  and Automatic fail as before, and an Automatic policy's row says why: Microsoft says Automatic can still allow
  forwarding in an organisation that used it before 2021, and advises On or Off. A policy whose mode is empty or not
  one of the three has no answer where it failed.
- Run Health no longer claims more than the run knows (2026-11-28). "Microsoft refuses this read without it,
  whatever role the account holds" is said only for the steps requirements.json lists, with the reason, as having no
  broader permission, and only for the TenantKeep app or the managed identity; any other missing permission is one
  "this read can need", followed by the role to grant. "A permission is not what is missing" is now "the sign-in
  carries what this step's list names". A scheduled run's refused company branding read names
  OrganizationalBranding.Read.All, not User.Read. Providers can give a plain reason for a pass or a fail that Run
  Health does not list as judged on part of the data: EM-008 says why Automatic fails, EM-021's older-run fallback
  and the Standard tier note on AZ-033 and AZ-035 move there, and ID-016 says when the account count hit its ceiling.
  An empty AutoForwardingMode gets the ordinary no-value reason.
- The words cost, cheap, price, free and their kind are gone from the report (2026-11-28). The Secure Score table
  heads Microsoft's `implementationCost` (Low, Moderate, High) Effort; nineteen checks, the Power BI licence advice,
  the requirements Run Health quotes and the trial notice are reworded, and the seat table heads the seats nobody
  holds Unassigned. Microsoft's own names stay as Microsoft writes them, and `tests/CatalogWording.Tests.ps1` fails
  on one of those words anywhere else in the catalog, the report's text, the fact providers or requirements.json.
  The seat chart still says which seats are paid for, and the budget checks still name spend. A pass that carries a
  reason (EM-021 judged on an older run's organisation configuration, AZ-033 and AZ-035 on the Standard tier) is
  listed under Run Health in the page and in report.md, which show a pass by title only. For an application's own
  sign-in, which may be the customer's app, Run Health says a refused read needs only the permission when the run
  recorded that the sign-in carries no ReadWrite form of it, and otherwise says the next run tries the step again
  and names the role to give the identity.
- A CISA SCuBA policy counts as covered only when every check filed under it fails once the policy is broken
  (2026-11-28). `tests/References.Tests.ps1` breaks each of the 96 covered policies in the demo tenant's evidence,
  one fixture each under `tests/Fixtures/reference-violations/cisa-scuba/`, and fails on a covered policy without one
  or on a check that still passes; Maester tests take the same test as their fixtures are added. Where the data is
  collected the SCuBA baseline now holds the check to the policy through a threshold, and the standard baseline stays
  where it was (but for a sharing level that SharePoint does not use, which now has no answer): SMS, voice and email
  one-time passcodes off for every group (AU-001), Hybrid Identity Administrator held to phishing-resistant MFA
  (CA-003), a block at high user risk and at high sign-in risk (CA-004), a managed device for every app on every
  platform (CA-005), existing guests at most for SharePoint and OneDrive (CL-001, CL-016), an allow list of domains
  (CL-004), callers by phone held to the lobby (CL-013), .exe, .cmd and .vbe in the attachment filter (EM-023),
  eligible administrators judged for accounts synced from AD (ID-003), no user consent (ID-008, verify), only Guest
  Inviters inviting (ID-020), 12 months of audit retention whatever the licence (PV-001) and the alert on a malicious
  link click (PV-012, verify). Two new checks read data already collected: phishing-resistant MFA for all users
  (CA-032, MS.AAD.3.1) and automatic forwarding by remote domain (EM-040, MS.EXO.1.1, from `exo-06-remote-domains`,
  which no check read before). ID-015, ID-016, AU-003, AU-006, AU-008 and EM-008 judged only part of the policy they
  were filed under and leave the SCuBA baseline; each of those policies is judged by another check.
  MS.SECURITYSUITE.3.1 is planned until the sensitive information types in DLP rules are collected. This is the SCuBA
  item under Known in 0.4.0-alpha. A tenant on the SCuBA baseline can start failing where it passed; catalog
  2026.12.0 lists each check.
- A Maester test counts as covered only when the checks filed under it fail with it (2026-11-28). The sixteen tests
  the second review found weak, and ORCA.107, were each checked against the test; the six kept covered are broken on
  purpose in the demo tenant's evidence. Two checks now hold the test's bar: CA-001 asks for both legacy client types,
  Exchange ActiveSync and Other clients, to be blocked for all users and all cloud apps (MT.1009, MT.1010), and EM-007
  for high-confidence phish to be sent to quarantine as well as held for an admin to release (ORCA.104). ID-029 and
  EM-007 already failed with MT.1002 and ORCA.107. Those five, and ORCA.124 below, have a violation fixture under
  `tests/Fixtures/reference-violations/maester/`, and the other covered Maester tests get theirs over the next
  releases. Twelve are planned, each with a note saying what the check does not judge: MT.1005, MT.1011, MT.1014,
  MT.1027, MT.1028, MT.1050, MT.1051, EIDSCA.AP04, AP07, AS04 and AV01, and MT.1176. ORCA.124 stays with EM-037:
  Maester's check passes Dynamic Delivery as EM-037 does, and fails an action such as Allow, as EM-037 does. EM-037
  judges the built-in protection policy only when it is the one policy there is, which matches ORCA as long as
  Microsoft keeps that policy at Block (verify). CP-001 is titled "Audit log on, so Copilot interactions are
  recorded", which is what it judges; it read no retention for Copilot. EM-005 lists each Safe Links, Safe Attachments
  or Safe Documents setting that is off. Maester coverage goes from 221 to 209 of 613. A tenant can start failing
  CA-001 or EM-007 under every baseline; catalog 2026.12.0 lists each check.
- CA-031, risky AI agents blocked, is filed under CISA's MS.AAD.9.1, and the reference lists the four Maester tests
  whose ids are built at run time (2026-11-28). CA-031 now joins the CISA SCuBA baseline, where a tenant with agent
  identities and no enabled policy blocking all of them at high risk fails it; SCuBA coverage goes to 97 of 109, the
  new policy broken on purpose like the others. `build.ps1 -Task MaesterData` adds MT.1024, MT.1033, MT.1034 and
  MT.1059 from a short list, and stops if a release no longer tags one. MT.1059 is covered by HY-034, which fails an
  open Defender for Identity health issue as Maester does; the other three are planned, each with a note. Maester
  coverage goes to 210 of 617. The Active Directory tests that read a figure stay out of scope: Maester's test passes
  whenever it can read the figure, so no check can fail with it. Where a hybrid check judges the figure, 17 tests
  (HY-016 for the machine account quota and HY-025 for the password policy among them), the note now names it. The
  Copilot Studio tests say what they wait for, the agents' records in each environment's Dataverse, which Posture does
  not read (verify). EM-005 names which of email, Teams and Office apps no policy turns Safe Links on for. Seven Group
  Policy permission tests (AD-GPOREP-03 to 09) are planned and AD-GPOL-04 out of scope as tidiness, since Maester
  fails them on any count above zero; the notes on MT.1011, MT.1014, MT.1028, MT.1050 and MT.1051 now say what
  Maester's code asks.
- The docs say what the module does where they had fallen behind (2026-11-28). The guide no longer calls the first
  sign-in the only one and names the others; the footprint and the security review add the Teams module's own
  sign-in, and the footprint lists every Graph role the scheduled run's identity is granted by its name, three of them
  (OnPremDirectorySynchronization.Read.All, NetworkAccess.Read.All, BackupRestore-Configuration.Read.All) for the
  first time. The Purview role group is something an admin makes from the commands the setup script prints, not
  something the script makes. The architecture page says Global Reader covers Exchange. The security review asks
  for Reader and Security Reader on Azure, as the grant script and the guide do, and says plainly that the sessions
  are read-only by what the module calls, so the account should hold a reader role. The report keeps one setting in
  the browser, the executive view; diagnostics take names out by pattern and are to be read before sending.
  `baselines/README.md` counts 84 checks mapped to CISA SCuBA. The run preview counts the user list at 500 users a
  page, the size Graph returns with sign-in activity, so a large tenant's estimate is about a quarter of what it said.
  A test now holds the layout in the conventions, the footprint's role list and the SCuBA count to the repository.
- The licence advisor follows Microsoft's pages of 2026-11-28 on five of the six points a review found (2026-11-28);
  the sixth, which licences Copilot brings SharePoint Advanced Management on, is open (verify): two of Microsoft's
  pages disagree on Business Premium, and until that is settled any Copilot licence still counts. The Defender Suite and
  the Purview Suite are offered on Office 365 E3 only beside Enterprise Mobility + Security E3, never on Office 365
  E3 alone. Agent 365 is offered only on Microsoft 365 E5, Business Premium, or the Defender Suite and Purview Suite
  together, the prerequisite Microsoft announced for it in July 2026 (verify: two of Microsoft's pages say otherwise).
  The suites sold without Teams are recognised: Microsoft 365 E3, E5 and Business Premium and Office 365 E3, each in
  its worldwide and its EEA version, and Office 365 E5 in its EEA version only (verify whether Microsoft's licensing
  list has a worldwide one). A tenant on one gets the E3, E5 or Business Premium licence token, is told what to add
  to its own suite, and is the only kind of tenant offered a move to another suite without Teams, and then only to
  one of its own region: the EEA and worldwide versions of a suite are one product, so a tenant on an EEA suite is
  never offered a worldwide suite without Teams, or the reverse (verify that Microsoft sells each version only in
  its own region). The note a licence carries in the data for whoever keeps it is no longer printed beside the
  licence in the report, its page data or findings.json; the report used to show it after "verify:". The 300-seat
  limit is written down as one limit across Microsoft's Business plans together. The Copilot Studio trial carries
  its new name in the seat count, and Communications Credits, which come with a purchase of credits, are no longer
  left out of it. In the data, a base an add-on needs can now be two licences together, which both advisors read.
- Two collections can no longer write into one run folder at the same time (2026-11-28). A second one, such as
  `Resume-PostureRun` started in another window on a run that only looked stuck, could delete the list the first
  was writing and leave its own half-written list under the final name. Start-PostureRun, Resume-PostureRun,
  Invoke-PostureCollection, Export-PostureCaSnapshot and Import-PostureEvidence now hold a lock in the run's `logs/`
  (process, machine, start time, the run's second process and a heartbeat refreshed every minute) and refuse while
  another process holds it and is alive, naming that process. A lock whose processes have ended, or from another
  machine with no heartbeat for ten minutes, is taken over with a warning, and `-Force` collects anyway, except on
  Import-PostureEvidence, whose `-Force` is about the files and never takes a live run's lock. A run that fails while
  its second process is collecting stops that process before it lets go of the lock. A run folder with no lock
  collects as before.
- The service principal and app registration lists are read a row at a time, and the service principals once per
  evaluation (2026-11-28). Four readers parsed `10-service-principals.json` whole, each on its own, and a file over
  8 MB was parsed again for each; the identity, operations and chart code did the same with
  `10-app-registrations.json`. One pass over the JSON now makes a summary that the identity, email, governance and
  operations checks share, holding a service principal's row only when a check names it. AZ-002 and AZ-008 index the
  policy assignments by scope once, and ID-024 each holder's Graph permissions. No result changes, with one
  narrowing: a service principal whose credential count is not a number leaves ID-045 and ID-046 with no answer, as
  before, and no longer stops the other identity checks with it. The test that holds the module to this reads every
  file as a syntax tree, follows a file name through variables, loops and the module's own readers, covers the
  collectors, and lists the service principal, app registration, app sign-in, delegated grant and Intune app lists
  beside the sixteen it had.
- The summary of the service principals that the checks share keeps, of each application a check looks at by itself,
  only the properties those checks read: about 1 KB in place of 4 KB, for as long as an evaluation runs. The identity
  checks ask for it once. No check's answer changes.
- The per-user MFA read holds no member list and carries on where it stopped (2026-11-28). It kept an id and a name
  for every member while it ran, copied the list twice more to draw a sample, and with `-FullPerUserMfa` a failure
  late in a large tenant read everyone again. It now reads the user list from disk a row at a time, draws the sample
  as positions among the members from a saved seed, and saves a cursor after every batch, so a run collected again
  asks again only about the batch that was cut off, and writes each account once; a cursor from another user list,
  or none, starts over as before. Every Resource Graph query that can run past one page ends in an `order by` on a
  key that tells its rows apart, so that a page read by position repeats and misses no row, as far as Resource
  Graph keeps that order from one request to the next (verify). `docs/collection.md` names the lists that still
  start over after a stop.
- `deploy/setup/New-PostureSharePointApp.ps1` no longer prints an adminconsent address when consent is left to do
  (2026-11-28). That address names no permission, so it approves whatever the registration lists, and it fails for
  this app (AADSTS500113). The script now names the permissions to approve and the two ways to approve them: a rerun
  with a Graph session that grants them, or the registration's API permissions page in Entra, after removing any
  other permission there (verify the portal path). What the script grants is unchanged.
- The Windows collectors write what they read on Windows PowerShell 5.1, and the SharePoint one reads each site on
  its own (2026-11-28). `Get-ADBaseline.ps1` handed its CSV rows to `Export-Csv` as dictionaries, which 5.1 writes as
  the dictionary's own properties (Count, Keys, Values) instead of its fields (verify on the Windows runner, whose
  test now runs the writer under 5.1); the module reads `ad-06-computers.csv`, so DEV-020 had no answer from such a
  file. Rows are now objects with the same columns, the same as PowerShell 7 wrote, and both collectors write
  errors.txt as UTF-8 instead of the system code page. `Get-SpoBaseline.ps1` took each site's sharing level,
  sensitivity label and custom script setting from the site list, which Microsoft says leaves them at a default
  value: a site open to Anyone links could count as not shared and a labeled one as unlabeled, so CP-007 could pass
  and PV-004 fail on values the list never carried. It now reads each site with `Get-SPOSite -Identity`, one request per site, and
  `-SkipSiteDetails` leaves that out; then, or when a site cannot be read, the three columns are empty and the
  anonymous sharing and labeled counts unknown, and CP-007 and PV-004 have no answer. The site list goes to disk a
  row at a time instead of being held whole.
- Two new checks for CISA's privileged role policies, from the role files every Entra collection already saves
  (2026-11-28). ID-057 fails when Global Administrators outnumber the people who hold a narrower privileged role and
  not Global Administrator, every person who holds a role counted, eligible and through a group included, and no
  application (MS.AAD.7.2); with no Global Administrator among the role holders read, it has no answer. ID-058 fails
  an active assignment to a privileged role with no start time, which is how an assignment made outside PIM reads
  (MS.AAD.7.5, verify on a live tenant that Graph sends no start time there); a run that read plain role assignments
  because PIM was refused has no answer. The CISA SCuBA baseline counts CISA's eight highly privileged roles for
  both, the standard baseline the catalog's privileged roles. SCuBA coverage goes to 99 of 109, each new policy
  broken on purpose like the others.
- A new check for CISA's DLP policy, MS.SECURITYSUITE.3.1 (2026-11-28): PV-014 fails when credit card numbers, ITINs
  or Social Security numbers are not each looked for by a DLP rule that blocks, in a policy that is on and enforced.
  The Purview collector now saves which sensitive information types each DLP rule looks for, from the
  `Get-DlpComplianceRule` response it already read, so no permission is added; a collection from before has no answer
  until Purview is collected again. Under the CISA SCuBA baseline CA-031 asks for the risky agent policy in every
  tenant that holds Agent 365 or Microsoft 365 E7, agents or none, and is not applicable without one, as ScubaGear
  does; the standard baseline is unchanged. MS.TEAMS.5.1 stays out of the coverage: ScubaGear fails Microsoft apps
  left on by default while CISA's instructions say to leave them on, and its note now says so. SCuBA coverage goes to
  100 of 109 (99 since 2026-11-30: MS.AAD.7.1 is planned).
- Four new checks for Maester tests, from what every Entra collection already saves, with no new request or
  permission (2026-11-28). ID-059 fails when someone who holds a privileged role, eligible or through a group
  included, has not signed in within 90 days (MT.1029; Maester reads PIM's alert, which needs a permission the app
  does not hold, so this reads the last sign-ins instead; the break-glass accounts are left out). ID-060 fails
  security defaults that are off in a tenant whose subscriptions hold no Entra ID P1, and is not applicable where
  they do (MT.1021). CA-033 fails an enabled policy for all cloud apps that leaves in a user who holds a directory
  synchronization role, active or eligible, and is not applicable when no user holds one (MT.1020). CA-034 fails each user, group, role, app, workload identity, location or platform
  an enabled policy excludes and no enabled policy includes; unlike Maester's MT.1036 it does not ask for a fallback
  for the directory synchronization role, which CA-033 asks to be left out. MT.1030, MT.1063, MT.1077 and MT.1078
  stay planned, each note saying what is not read. Maester coverage goes to 214 of 617, each new test broken on
  purpose in the demo tenant's evidence. A tenant can start failing the four; catalog 2026.12.0 lists them.
- The rest of the Maester tests the second review took for collected stay planned, and their notes now say what is
  not read (2026-11-28): the custom Safe Links, Safe Attachments and anti-phishing rules and the built-in
  protection rule (ORCA.226, 227, 230, 239), the device registration policy (MT.1070, MT.1090, MT.1091), whether a
  group is management-restricted where a restricted management unit exists (MT.1035), the Windows data processor setting and the MDM authority (MT.1099,
  MT.1105), the Exposure Management tables (MT.1080, MT.1085 to MT.1089) and the app retention policies for Copilot
  (MT.1176). Each needs a request or a property no collector reads, so no check is added. ID-060 no longer takes E3
  or E5 alone in a profile written by hand for Entra ID P1, since each also names an Office 365 suite without it:
  with the subscriptions not read whole it has no answer, whatever the profile says its licences came from. CA-033 has no answer when the eligible role assignments may
  be incomplete (PIM refused, a summary that does not say it read PIM, or the list read in part), unless a policy
  leaves in a sync account that was read.
- `Initialize-PostureClient -TenantId` takes a domain with a licence, and a failed step's message no longer keeps
  part of the home folder (2026-11-29). With a licence, a domain such as contoso.onmicrosoft.com was compared with the tenant id
  the licence names and refused; now it is matched to the id through the session's sign-in where there is one
  (nothing is asked of Microsoft), and otherwise the folder is for the licence's tenant, with a warning. A folder
  whose profile names the tenant by id is no longer refused for its domain, and the profile records a tenant id
  only, never a domain, since Start-PostureRun compares it with the id it signs in to. A failed step's message is
  cut at 600 characters, and a cut inside the home folder, or just after it, left a path the report could not write
  as `~`, naming the operator's account in errors.txt, Run Health and the blocks for support; the cut now moves to
  where the home folder starts.
- The Markdown files show the tenant's text as text (2026-11-29). A policy, group or display name holding Markdown
  became a link, an image, struck-through text or code when report.md, ca-document.md or ca-changes.md was opened in
  a viewer that renders Markdown, and an image there is fetched from someone else's site as soon as the file is
  opened. All three now write every value through one encoder, which escapes Markdown's own characters, writes <, >
  and & as entities and keeps a bare address from becoming a link; the Learn and portal links the module writes stay
  links. ca-document.md and ca-changes.md had escaped nothing but the table separator: a deleted group, written
  `<deleted group ...>`, vanished as a tag in viewers that pass HTML through, and the snapshot folder was shown with
  the operator's home folder in it, which is now `~`. What each file says is unchanged.
- A scheduled run says what it did with the Conditional Access snapshot (2026-11-29). The run's journal recorded the
  snapshot as finished whatever it read, so a posture job that carried on in a run never took again a snapshot whose
  policies read failed or that was read in part; it is now finished only when it was read whole, and the posture
  runbook no longer keeps a snapshot because policies.json is there. The snapshot's steps and failures are recorded
  under its own name, ConditionalAccess, where they had none, or the name of the collector an earlier collection in
  the same session ran last. The nightly cycle no longer stops on the first run with `-KeepRuns`, when it finds a
  single run. With `-FailOnRiskRelevantChange` a night that could not read the policies, or whose snapshot could not
  start because the sign-in failed, still fails the job, now with "Nothing was read tonight" and never as a
  risk-relevant change; the Automation runbook says the same. A night that read the policies and found no change
  ends normally, as before.
- Run Health no longer says a run stopped because its Conditional Access snapshot was read in part, and the command
  it offers for that works (2026-11-29). A snapshot that ran to its end with a read refused, a group's members say,
  was listed with the domains whose process stopped, and its checks were said to be not evaluated when they were;
  its failed reads are now listed with the other failures. `Resume-PostureRun` takes the snapshot again when one of
  them can be fixed by a second attempt, or when the process stopped in it, with no other domain collected, where it
  answered "Nothing to collect again". Start-PostureRun into an existing run takes a snapshot again whenever its
  journal says it was read in part, not only when a file is missing. In the nightly cycle, a snapshot that stopped
  part way now says it did not finish, not that it did not start, and starts with "Nothing was read tonight" only
  when the policies were not read. A sign-in to Graph that fails in the Automation runbook, or in the GitHub
  Action's sign-in step, fails the job with "Nothing was read tonight: the sign-in to Microsoft Graph failed" and
  the sign-in's own error in brackets, where it failed with that error alone.
- The GitHub Action sample runs `actions/checkout` at a pinned commit, v7.0.1, the one this repository's workflows
  run, where it took whatever the v4 tag pointed to (2026-11-29). A test holds the sample to the same pinning as the
  workflows. The commit guards close six more ways past them, and nothing they refused before passes now. A file
  in UTF-16 without a byte order mark, or in UTF-32, is read as text instead of being passed over as binary. A file
  that changed type, a symlink that became a file or the reverse, is scanned; a symlink is read as the path it
  points to. Before a push, an annotated tag's name, tagger and message are scanned, also when its commit is already
  on the remote; a commit or tag message is scanned whole, a line that starts with # too; and a file is read as git
  holds it, not through a diff driver's conversion. An author, committer or tagger whose name carries the allow
  marker is no longer let through by it, and the guard offers the marker only for a finding it would let through.
- A Microsoft Zero Trust Assessment test counts as covered only when no tenant fails it and passes the checks filed
  under it (2026-11-29). Each of the 202 tests a check named was read against release 3.1.0, a result Microsoft
  reports as Investigate not counted as a fail. Eleven are placeholders that Microsoft always skips, two never fail
  (they report Investigate instead), and 119 ask for more than their check judges; each is now not covered, with a
  note saying what the check judges and what the test asks. The 37 placeholders and the four tests that never fail
  are filed as judging nothing. The notes on the tests no check covers say what each test reads and, where TenantKeep
  collects it, in which file; a test holds every file a note calls collected to a name a collector or the
  Conditional Access snapshot writes. 39 of the 70 still covered are broken on purpose in the demo tenant's evidence
  under `tests/Fixtures/reference-violations/zero-trust-assessment/`; the other 31, the Azure, Global Secure Access,
  Defender for Identity and Workload ID ones the demo has no evidence for, are on a written list in the test until
  each has one. No check judges anything differently, and the list of test ids read from the release is unchanged.
- The SharePoint chart of sites by sharing level no longer says "0 site(s) allow Anyone links" when the sites'
  sharing level was not read (2026-11-29). After `Get-SpoBaseline.ps1 -SkipSiteDetails` it says the number is not
  known, and when some sites could not be read it gives the count as a floor and says how many were not read; the
  label grid says those sites are left out. RUN-ME.txt for the SharePoint collector now says the default order (the
  site list, then each site on its own) before the two switches, with a line for what each leaves out.
- The DLP rules table (`pv-02-dlp-rules.csv`) shows each rule's sensitive information types as names and ids, and
  PV-014 reads a type an advanced rule lists straight under its condition (2026-11-29). The CSV column held a .NET
  type name; the JSON PV-014 reads is unchanged. An advanced rule's types were read only from inside a group, so a
  type listed without one was missed and PV-014 could fail a rule that blocks it (verify which shapes Microsoft
  sends). The note for MS.TEAMS.5.1 now says it is out of scope until the publisher decides between ScubaGear's
  reading and CISA's instructions.
- Four things a live run on 2026-11-29 showed. ID-003 no longer has no answer on a cloud-only
  tenant: when an administrator's role rows do not say whether the account is synced (Graph sends
  `onPremisesSyncEnabled` only when asked for by name, and the role assignments do not ask), the answer comes from
  the administrator's row in `06-users-admins`, whose users read does ask; a flag Graph sent empty still reads as not
  synced, and one sent nowhere still has no answer. The Intune compliance defaults (DEV-017) are read from
  `deviceManagement` as a whole on v1.0, since asked with `$select=settings` the tenant sent no settings (verify that
  the whole object carries them); when Microsoft sends none, DEV-017 says so. AU-004 says when Microsoft returned no
  migration state for the authentication methods policy, instead of suggesting the run is old, and its remediation
  says the legacy policies stopped managing methods on 30 September 2025. After a run under another `-OutRoot`, the
  console prints `Resume-PostureRun -Path '<run folder>'`, since `-Client` looks only under the client's own root and
  threw "No run to resume".
- The Conditional Access document and change report in HTML show a snapshot folder under the home folder as ~, as
  their Markdown files and the posture report already do, so the page no longer names the operator's account
  (2026-11-29). The SharePoint chart of sites by sharing level labels the sites whose sharing level was not read
  "Not read", the words its takeaway uses, in place of "Not reported".
- In every evidence CSV the module's writers write, a list cell holds its values joined by "; " (2026-11-29). A list
  with two values or more came out as `System.Object[]`, for example who a DLP rule notifies in `pv-02-dlp-rules.csv`
  and the locations in `pv-02-dlp-policies.csv`; a streamed list joined them with a space. A list of dictionaries is
  written as "key=value" pairs, or through a converter named for its column, which is how the DLP rules table writes
  its sensitive information types. The Purview collector's own CSV writer is gone, so its CSVs go through
  `Write-PostureEvidence` or the stream writer like the rest. The Entra SKU CSV and the two Windows collectors keep
  their own writers for now. The JSON is unchanged, and no check reads a list cell from a CSV.
- Eight Microsoft Graph reads are on the TenantKeep app (2026-11-29), each read-only by its name, for the collector
  steps of later releases: SecurityAlert.Read.All (Defender alerts), DirectoryRecommendations.Read.All (directory
  recommendations), RoleManagementAlert.Read.Directory (PIM alerts), Synchronization.Read.All (provisioning),
  TeamworkAppSettings.Read.All (Teams app settings), SecurityIdentitiesSensors.Read.All (Defender for Identity
  sensors), IdentityRiskyServicePrincipal.Read.All (risky service principals) and
  CustomSecAttributeAssignment.Read.All (custom security attributes). A tenant that approved the app before then holds none of them and must approve it
  again; the run will give the link once a release adds a collector step that reads with one of them, and until the
  tenant approves, the checks they feed will give no answer and Run Health will name the missing permission.
  Reports.Read.All and ReportSettings.Read.All (usage reports and report settings) were on the app for a day with
  them and are retired again (2026-11-30), so `deploy/setup/Remove-PostureStaleGrant.ps1` removes them where a
  tenant approved them. The managed identity's grant script adds the application roles of seven of
  them when run again with `-IncludePosture`. TeamworkAppSettings.Read.All exists as an application permission, but
  `GET /teamwork/teamsAppSettings` does not accept it, so the scheduled run's identity is not granted it and does not
  read the Teams app settings. `docs/footprint.md` lists each one and what it is read for.
- Six more Zero Trust Assessment tests on sensitivity labels are covered, from what a Purview and a SharePoint
  collection already save (2026-11-29, catalog 2026.12.0). PV-004 counts a container label only when its scope holds
  both sites and Microsoft 365 groups (35012), so a tenant whose only container label is for sites or groups alone
  can start failing. Five new checks: no more than 25 labels published to everyone, each counted once (PV-015,
  35015), a label made mandatory in an enabled policy, email that Outlook is told to exempt not counted (PV-016,
  35016), a default label (PV-017, 35017), a reason asked for before a label is lowered (PV-018, 35018), and
  sensitivity labels on for files in SharePoint and OneDrive (PV-019, 35005), which needs the SharePoint admin read.
  The label policy checks read the policy's settings as the collector saves them, and a collection from before
  those were saved has no answer. 35028, email retention, stays planned: Microsoft's test fails an Exchange policy
  on an adaptive scope, which PV-006 counts, so the choice is the publisher's. Zero Trust Assessment coverage goes
  from 70 to 76 of 364, each new test broken on purpose in the demo tenant's evidence.
- Six new device checks from what an Intune collection already saves, each filed under the Zero Trust Assessment
  test it judges, which takes Zero Trust coverage from 76 to 82 tests (2026-11-29, catalog 2026.12.0). For each
  platform the profile names, an assigned compliance policy of that platform's own kind: Windows 10 and later
  (DEV-028, 24541), macOS (DEV-029, 24542), iOS and iPadOS (DEV-030, 24543), and personally owned Android work
  profiles where personal devices enrol in Intune (DEV-032, 24547). DEV-027 asks this only for platforms Intune
  already has devices of; Microsoft asks it either way. An assigned enrollment notification (DEV-036, 24572), read
  from the beta enrollment configuration list unfiltered, which nobody has seen from a live tenant yet (verify),
  and the Defender for Endpoint connector enabled with Android on (DEV-037, 24871). A tenant whose profile names a
  platform gets new findings where the policy is missing. A policy row with no type, or a missing row, gives no
  answer rather than a fail. Fully managed Android compliance (24545) and the Wi-Fi tests for iOS, Android and
  macOS (24839, 24840, 24870) stay planned: Microsoft documents those policy and profile types on beta only, and the
  collector lists policies and profiles on v1.0, so a tenant that has them might not show them (verify). Their notes
  say so; DEV-031 and DEV-033 to DEV-035 are kept free for them.
- Maester and SCuBA items refiled from what their code does (2026-11-29). Nineteen Maester tests leave the planned
  list. Ten never fail in Maester 2.3.0: AD-GPOREP-01 to 09 look for the Group Policy reports as a property of a
  dictionary that holds them as a key, so they count none and pass, and MT.1196 returns true whatever it finds.
  ORCA.230, 231 and 232 are broken: they pass a domain with one rule or none, and fail any domain with two or more
  rules, whatever the policies say, because that branch scores at an `ORCAConfigLevel` the enum lacks and throws.
  ORCA.226 and 227 share that fault, and their notes now say so. EIDSCA.ST09 asks for the open value. MT.1179,
  MT.1180, MT.1217 and MT.1176 fail tenants without Windows devices, Mac enrolment or Copilot, where the report's
  checks are not applicable by design. All of these are out of scope, and MT.1190 is no read API: Microsoft lists
  only Directory.ReadWrite.All for a connector group. MT.1058, ORCA.226 and ORCA.227 stay planned, their notes saying
  what the planned checks accept that Maester does not. The fifteen notes that said "already collected" were checked
  against the collectors and now name the files; MT.1061's was wrong (the device registration policy is not read) and
  MT.1058's said the wrong data. In SCuBA, MS.AAD.2.2 is out of scope (no API for the alert's recipients), and the
  notes for MS.AAD.8.3 and MS.POWERPLATFORM.4.1 say what each read needs and why it was not added. The ScubaGear
  check of the MS.SECURITYSUITE.3.1 fixture now fails if it counted no rule, where before it passed with nothing to
  show.
- The demo tenant has a hybrid half (2026-11-29). `samples/demo/New-PostureDemoRun.ps1 -Hybrid` writes Fernquill
  synced from a made-up Active Directory domain, corp.fernquill.example: every JSON file the Windows AD collector
  writes, with its names and columns, the import record Run Health lists, the workforce synced, a profile that says
  the tenant syncs, and an empty Defender for Identity health list. The hybrid checks are judged on it, all but
  HY-004 (Connect Health is read by the Azure collector, which the demo does not run) and HY-028 (no Seamless SSO),
  with a few real gaps; every check outside the hybrid domain answers as it does in the cloud-only demo, but the six
  the identity model turns on. Both halves' sync features carry
  `allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled`, off. The Maester violation fixtures now start from the
  hybrid half (`"demo": "hybrid"` in their base.json), so the Active Directory items can have fixtures, and the
  evidence contract test runs on it, which holds the hybrid provider and the AD files to the contract as well. No
  check, mapping or coverage count changes; the cloud-only demo, the published sample report, gains only that
  property and answers every check as before.
- Five more Zero Trust Assessment tests on authentication methods are covered, and three stay planned with notes
  that say what Microsoft's test reads (2026-11-29, catalog 2026.12.0). AU-002 counts the app name and the location as
  shown to everyone only when each setting targets all users and leaves nobody out (21802): a target or an
  exclusion there with no id fails, and one the policy does not carry has no answer. AU-003 counts passkeys only when the
  method names someone it is for (21839). AU-010 counts Report suspicious activity only when it targets all users,
  so a setting on with no target fails (21841; verify that Entra keeps that state). Two new checks: SMS and voice
  call off for everyone, the migration group AU-001 allows included (AU-015, 21804), and passkeys with passwordless
  sign-in in Microsoft Authenticator, not push alone (AU-016, 21889). A tenant can start failing AU-002, AU-003 and
  AU-010. Left planned, each a reading of Microsoft's that would fail a setup the checks call sound, so the choice
  is the publisher's: 21782 (an administrator who signs in with a certificate), 21845 (a Temporary Access Pass
  scoped to the groups that onboard people, or registration protected by a compliant device) and 21835 (break-glass
  accounts held to a phishing-resistant policy of their own, which also reads each account's own methods). Zero
  Trust Assessment coverage goes from 82 to 87 of 364, each new test broken on purpose in the demo tenant's evidence.
- Two new Azure checks on the Defender plans (2026-11-29, catalog 2026.12.0), each filed under the Zero Trust
  Assessment test it judges. Defender CSPM on every enabled subscription (AZ-051, 61004), where AZ-004 asks for it
  on one, and Defender for AI Services on every subscription that holds an Azure OpenAI or AI Services account
  (AZ-052, 61022), not applicable where none does. Other kinds of Azure AI account, such as Speech or Translator, are
  not counted, as in Microsoft's test. The Azure collector now counts the AI accounts of each subscription by kind
  (`az-06-ai-accounts-by-kind`, one Resource Graph query with the Reader role it already uses, never a row per
  account); a collection from before it has no answer on AZ-052. Both checks judge the subscriptions whose details
  were read: one that was not read is never counted as missing a plan, and a gap among those read fails and says
  how many were judged. Microsoft's test for 61022 also counts subscriptions that are not Enabled (Warned,
  PastDue), whose plans the collector does not read: AZ-052 judges the Enabled ones, and when a subscription that
  is not Enabled, or that the subscription list does not name, holds an Azure OpenAI or AI Services account it has
  no answer and names that subscription and its state, unless it found a gap on an Enabled one. A tenant with
  Azure evidence can start failing either check. Neither is broken on purpose in a fixture yet, since the demo
  tenant has no Azure evidence, so both join the list of tests owed one. 50001, every Defender for Cloud
  recommendation, stays planned with its reason. Zero Trust Assessment coverage goes from 87 to 89 of 364.
- The Entra collector reads which directory roles Entra marks as privileged, and the role checks count them
  (2026-11-29). A new step, Role privilege, reads the role definitions' isPrivileged flag from beta (v1.0 refused it
  in `$select` on 2026-10-13; whether it still does is not known, as its page now lists the property) under
  RoleManagement.Read.Directory, which the app already holds, into `04-role-privilege`. A role counts as privileged
  when Entra marks it or when it is on the catalog's sixteen, so Exchange, SharePoint and Billing Administrator, which
  Entra does not mark, stay in. ID-002, ID-026, ID-027 and ID-059 now judge every such role (ID-002 all but Global
  Reader and Security Reader, further down): a permanent holder of one can fail ID-002 where it passed, and ID-027
  fails a privileged role whose PIM policy did not come back. A role the file does not classify is unknown, never "not
  privileged": a finding stands with a note, and none found has no answer. A run from before the file judges the
  sixteen and says in a note that the roles Entra marks were not read; there ID-002, ID-027 and ID-059, and ID-062 for
  a guest in a role off the list, have no answer unless they find a gap, since a role Entra marks could be held
  unseen. ID-002 no longer names Maester's MT.1025 and MT.1031, which judge Maester's own Control Plane
  classification, about thirty of whose roles (Groups Administrator, License Administrator among them) are neither
  marked by Entra nor on the list; both are planned, and Maester coverage goes from 214 to 212 of 617. ID-057 and
  ID-058 keep their lists. Two new checks: ID-061, Global Administrators are fewer than half of the people in
  privileged roles (Zero Trust Assessment 21813, which fails at half), and ID-062, no guest holds a privileged role
  (22128). With 21820 on ID-027, three more Zero Trust Assessment tests are covered, 92 of 364 in all, up from 89. The
  notes on 21771, 21783, 21825 and 21830 now say they need only a check; 21814, 21815, 21816, 21818 and 21836 stay
  planned, each note saying what is still missing.
- Six endpoint items of the Zero Trust Assessment are covered from what an Intune collection already saves, which
  takes Zero Trust coverage from 92 to 98 tests (2026-11-29). Three checks ask for more. The Windows firewall check
  (EP-003, 24540) and the Defender Antivirus check (EP-005, 24575) want an assigned endpoint security policy of that
  kind for Windows, the antivirus one managed through Defender for Endpoint, as the BitLocker check already did, so a
  tenant that sets the same settings in a security baseline or a plain settings catalog policy alone now fails them.
  The Platform SSO check (EP-017, 24568) wants Microsoft's Company Portal extension on an assigned macOS policy. Four
  checks are new: local group membership set by an assigned Windows policy (EP-032, 24564), an assigned update policy
  for iOS and iPadOS (EP-033, 24554), either the update profile or the declarative software update settings in the
  settings catalog, an assigned endpoint security antivirus policy for Macs (EP-035, 24784), and an assigned update
  policy for macOS (EP-034, 24690), either the macOS update profile, read from the template profiles on Graph beta
  since this version, or the declarative software update settings; the next entry says how it judges each. A tenant
  whose profile names the platform gets new findings where the policy is missing. Three more stay planned: 24560
  asks for automatic account management in the LAPS policy, which earlier Windows does not support (verify); 41049
  fails a tenant for an unassigned policy, whose settings the collector does not save; and 41051 needs the
  assignment targets of each policy, of which the collector saves only the count.
- The Intune compliance policies and template profiles are read on Graph beta, and five more Zero Trust Assessment
  tests are covered (2026-11-29, catalog 2026.12.0). Microsoft documents several kinds in those two lists on beta
  only: compliance for fully managed Android, the Wi-Fi profiles for iOS, macOS and fully managed Android, and the
  macOS update profile. The reads keep their paging, their step names and what each row holds; beta adds properties
  the rows already leave out, and the run records beta among its Graph versions as before. Each list now has a
  summary beside it (`09-intune-compliance-policies-summary`, `09-intune-config-profiles-templates-summary`) saying
  which version read it. Four new checks: a compliance policy for fully managed Android assigned (DEV-031, 24545),
  and an Enterprise Wi-Fi profile assigned for iOS (DEV-033, 24839), fully managed Android (DEV-034, 24840) and macOS
  (DEV-035, 24870), each judged where the profile names the platform. As Microsoft's tests do, iOS counts WPA or
  WPA2 Enterprise and the other two WPA Enterprise only. EP-034, a macOS update policy assigned (24690), passes on
  an assigned macOS update profile or an assigned declarative software update policy, and fails when both lists
  were read whole and neither is there; an assigned update profile passes it without the settings catalog values.
  A run collected on v1.0, before these reads, still reads: a kind found there counts, and none found has no
  answer, since v1.0 may leave the kind out. A tenant with Android, iOS or Macs in its profile and no such profile
  assigned starts failing the new checks. Collected again, the kinds only beta lists can move older checks too: a
  fully managed Android policy can end a DEV-027 fail, can add Android to the platforms DEV-015 asks for a device
  risk level, and can answer EP-018's rooted-device question for Android. The inventory's compliance policies and
  configuration profiles, and the profile settings file, gain the rows of those kinds. The profile and compliance
  settings files write every flag and number, and leave out a text value when the setting is preSharedKey or its
  name holds key, password, passcode, secret, exit code, token, certificate, payload, xml, blob or license, or when
  the value is longer than 64 characters or holds anything but letters, digits, space and `_ . : @ -`. So a Wi-Fi
  pre-shared key, a kiosk exit code, a VPN shared secret or EAP XML, a custom profile's payload, an edition upgrade
  licence and a Defender onboarding blob are not written, while passwordMinimumLength, preSharedKeyIsSet and
  wiFiSecurityType are. No check reads a setting left out. Microsoft documents the Wi-Fi kinds that carry a
  pre-shared key, Windows included, on beta only, so the v1.0 read of earlier releases is not known to have written
  one (verify); for the other kinds named here, some of which v1.0 documents, 0.4.0-alpha and earlier may have
  written the value where Graph returned it (verify), and no longer do. Zero Trust Assessment coverage goes from 98
  to 103 of 364, each new test broken on purpose in the demo tenant's evidence.
- Fixed: the settings catalog values (`09-intune-policy-settings`) no longer hold a secret setting's value
  (2026-11-29). In 0.4.0-alpha and earlier the collector wrote the value of every setting it read, so a secret
  setting (a `deviceManagementConfigurationSecretSettingValue`) was written as Graph returned it: the plaintext when
  its state is notEncrypted, a token when it is encryptedValueToken, where Graph returned either (verify). Such a
  setting is now written with no value and `Secret` true, in a single value and in a list alike; every other row
  has `Secret` false. No check reads a secret setting's value.
- Four new email checks for Maester tests (2026-11-29). EM-041 fails an anti-malware policy that tells internal
  senders their message held malware (ORCA.110); every policy is judged, as the rules that say which apply are not
  read. Microsoft documents that setting for on-premises Exchange only and the Defender portal has no switch for
  it, so the remediation says what to try, how to replace the default policy with a new one made the default
  (`-MakeDefault`), and when to ask Microsoft support (verify on a tenant that has it on). EM-042 fails modern
  authentication off for Exchange Online (MT.1044). EM-043 fails delicensing resiliency off, read from the
  organisation configuration, which now asks for `DelayedDelicensingEnabledState`, and is not applicable at 5,000
  Exchange licences or fewer, counted from the subscriptions as Maester counts them (MT.1083). EM-044 follows
  Maester's two readings of MT.1074: where the subscriptions hold Defender for Office 365 Plan 2, a new advanced
  hunting read on EmailEvents (`def-07-onmicrosoft-outbound`, ThreatHunting.Read.All, already held) fails a day in
  the last 14 on which an onmicrosoft.com domain sent 100 messages or more; elsewhere it fails a mailbox whose
  primary address is on such a domain, which the mailbox list now carries and counts in a new
  `exo-09-mailboxes-summary`. A subscription row that does not say its state, plans or seats leaves EM-043 and
  EM-044 with no answer. A Mailboxes step an older version finished is read again on a resume, not kept, so the
  summary is written. No new permission. MT.1058 stays planned (decision M7). Maester coverage goes from 212 to 216
  of 617. A tenant can start failing the four. The demo's Microsoft 365 E5 subscription now lists its Exchange,
  Defender for Office 365 Plan 2 and Entra ID P2 service plans, and its outbound mail has no heavy day: it passes
  EM-041, EM-042 and EM-044, and EM-043 does not apply to its 400 licences.
- EP-014 also fails on a Windows feature update profile past its end of support, assigned or not (2026-11-30,
  catalog 2026.12.0), as Maester's MT.1102 does. It is judged against the time of the evaluation from the
  `EndOfSupportDate` every Intune collection already saves (Graph beta, where Microsoft documents the profiles), and
  names each such profile. A profile that does not say its date, or says one that cannot be read, gives no answer
  unless another is known to be past support. The title, remediation and narrative say so. A tenant that keeps an
  old profile goes from pass to fail. MT.1102 is covered only where the profile names Windows: EP-014 is gated on
  that platform, while Maester judges the profiles in any tenant. EP-014 also counts another MDM named in the
  profile as covering it (`coveredBy mdm:*`), and then does not judge Intune's profiles, which Maester still does.
  MT.1179 and MT.1180 (App Control for Business) stay out of scope, as decided on 2026-11-29: Maester fails them in
  a tenant with no Windows devices, where a Windows check is not applicable. Maester coverage goes from 216 to 217
  of 617, the new test broken on purpose in the demo tenant's evidence.
- ID-059 no longer names Maester's MT.1029, which is planned again (2026-11-30). Maester reads PIM's alert on stale
  accounts in privileged roles, whose window the tenant sets from 1 to 365 days (verify), while ID-059 counts a
  holder as stale after 90 days without a sign-in, so a tenant with a shorter window can fail Maester's test and
  pass ID-059. ID-059 judges as before. Maester coverage goes from 217 to 216 of 617.
- Fixed: a settings catalog row whose policy id is empty no longer matches a policy whose id is empty too
  (2026-11-30). EP-017, EP-033 and EP-034 read such a row as one that does not name its policy, so none found
  there is no answer rather than a pass or a fail.
- Four new Intune reads and four new checks, three of them for Maester tests (2026-11-30, catalog 2026.12.0). The
  Intune collector reads the managed Google Play binding (`09-android-enterprise`), the Company Portal branding
  profiles (`09-intune-branding`) and each Apple enrollment token's profiles (`09-apple-ade-profiles`) on Graph beta,
  where Microsoft documents them, and the tenant's MDM authority (`09-intune-mdm-authority`) on v1.0, where Intune
  documents it (verify on a live tenant; Maester reads it on beta), in one request under the tenant id the collection
  signed in to; given no tenant id, that step reads nothing and says why, and DEV-039 has no answer. Each is a read
  under a permission the app already holds, in a step of its own. A managed Google Play binding is taken as not set up
  only when Intune answers 404. None writes a secret: not the binding's enrolment tokens, QR codes or owner, not the
  logos or contact details, and not a Mac profile's administrator name or password, which Graph returns with the
  profile; only flags are written. DEV-038 fails a managed Google Play binding that is not bound and validated, whose
  last app sync failed, or that last synced more than a day before the read, and is not applicable where Android
  Enterprise is not bound (MT.1095). DEV-039 fails an MDM authority other than Intune (MT.1105). UX-025 fails a
  default Company Portal branding profile with neither the organisation name nor a privacy statement link, when it is
  the only profile (MT.1101). DEV-038, DEV-039 and UX-025 count another MDM named in the profile as covering them
  (`coveredBy mdm:*`), as EP-014 does, and DEV-040 another MDM or another Mac MDM (`macMdm:*`); then Intune's settings
  are not judged, while Maester still judges them. DEV-040 fails a tenant with Macs whose Automated Device Enrollment
  profiles include none that creates a local administrator with a password rotation period; Maester's MT.1217 stays
  out of scope, since it also fails a tenant without Macs. MT.1099 stays planned: Maester also fails a tenant that has
  not stated it owns Windows Enterprise E3 or E5 or a licence like them, which a Business Premium tenant cannot
  truthfully state. A tenant with Intune can start failing the four. Maester coverage goes from 216 to 219 of 617,
  each new test broken on purpose in the demo tenant's evidence.
- Four more Zero Trust Assessment tests on Conditional Access are covered, and six stay planned with notes that say
  what Microsoft's test reads (2026-11-29, catalog 2026.12.0). CA-010 is retitled Token protection required for all
  users on Windows and counts only a policy in the shape of Microsoft's Windows deployment guide, the Windows platform
  alone, mobile apps and desktop clients alone, and Exchange Online and SharePoint Online among the resources (21786,
  21941). It asks that policy of all users, which is TenantKeep's own bar: the guide starts with a pilot group, which
  CA-010 reports as a gap until the policy covers everyone. When none counts, the other token protection policies are
  listed with what each lacks, a policy for Apple devices alone left out. CA-018 counts a block on authentication
  transfer only for all users and all resources (21828). A new check, CA-035, asks for a compliant or hybrid joined
  device required of all users for all resources on Android, iOS, macOS and Windows (21892), and names the policies
  that ask for one and fall short. A tenant can start failing CA-010 and CA-018. Left planned, each a reading of
  Microsoft's that would fail a tenant whose setup does what the check asks, so the choice is the publisher's: 21784
  (a break-glass account left out by name), 21796 (the two legacy client types blocked in two policies), 21824 (a
  guest policy with no sign-in frequency beside one that has it), 24824 (a hybrid joined device, or platforms given as
  all), 24827 (app protection with no platform condition) and 35001, which despite its title fails every policy for
  all resources that does not leave out the Rights Management service, against CA-034. Zero Trust Assessment coverage
  goes from 103 to 107 of 364, each new test broken on purpose in the demo tenant's evidence.
- New: EM-045, nobody is left out of the built-in protection policy (2026-11-30, catalog 2026.12.0). The Exchange
  collector reads the built-in protection preset's one rule (`Get-ATPBuiltInProtectionRule`, saved as
  `exo-04-builtin-protection-rule`), with its state and its three exception lists only. It is expected to be readable
  under Global Reader, the Exchange role the run already uses, where the tenant has Defender for Office 365 (verify
  both on a live tenant). EM-045 fails on any recipient, group or domain the rule leaves out, as Maester's ORCA.239
  does. It has no answer where the rule was not read, where the read found no rule (Microsoft documents the rule as
  always there with Defender for Office 365, where Maester passes an empty read), or where the rule does not carry a
  list and the lists it carries leave nobody out. A tenant with Defender for Office 365 that excepts anyone from
  built-in protection can start failing. ORCA.226 and ORCA.227 stay planned (decision M8: EM-002's reading of a preset
  rule with no domains is kept), and MT.1041 stays planned: the role assignment policies are not read yet. Maester
  coverage goes from 219 to 220 of 617, the new test broken on purpose in the demo tenant's evidence.
- A new check for Maester's ORCA.242 (2026-11-30, catalog 2026.12.0). PV-020 fails when one of the fourteen built-in
  alert policies ORCA.242 names is turned off, such as the alerts on a click on a malicious link, a message a user
  reported, or malware removed after delivery. Microsoft lists ten of the fourteen as starting an automated
  investigation in Defender for Office 365 Plan 2; the other four start none, and still tell someone that something is
  wrong. On a tenant without Plan 2 none of the fourteen starts an investigation. As in Maester, only
  built-in policies are judged, and an alert the tenant does not have is not. It reads the alert policies the Purview
  collector already saves (`pv-07-alert-policies`); a tenant with one of those alerts off can start failing. MT.1037
  stays planned: Maester fails a tenant that lets colleagues give each other control of a shared screen, Microsoft's
  default, where CL-023 holds only outside participants to that. MT.1176 stays out of scope, as decided on 2026-11-29.
  Maester coverage goes from 220 to 221 of 617, the new test broken on purpose in the demo tenant's evidence.
- Guest access, outbound access, Global Administrators and the Azure AD PowerShell module are judged as Microsoft's
  Zero Trust Assessment judges them (2026-11-30). ID-021 now asks for the most restricted guest access, so Microsoft's
  default, limited access, fails it under the standard baseline; under the CISA SCuBA baseline limited access still
  passes, as MS.AAD.8.1 allows (a new threshold, guestAccess). ID-022 now asks that the outbound default blocks B2B
  collaboration and B2B direct connect for all users and all applications: a default open to a group or to some
  applications, or one that leaves B2B direct connect open, fails where it passed. Two new checks: ID-063, no more
  than eight Global Administrators, counting the eligible ones, the people and service principals in a group that
  holds the role, and service principals (21812), and ID-064, the enterprise app of the retired Azure AD PowerShell
  module turned off or limited to those assigned, where a tenant with no such app fails (21844). A new Entra step,
  Role group service principals, reads the service principals among the members of each group that holds a role, under
  Directory.Read.All, which the app already holds, into `04-role-holders-service-principals`; on a collection from
  before it, or where it was refused, ID-063 has no answer unless the count is already over eight, and a service
  principal row that does not say its role or its id is a gap. With 21790 on ID-022 and 21792 on ID-021, four more
  Zero Trust Assessment tests are covered, from 107 to 111 of 364. 21850 stays planned: Microsoft's test fails a
  tenant that never changed the smart lockout defaults, which already lock out after ten tries.
- A new check for App Control for Business, and EP-030 asks more of local admin merge (2026-11-30, catalog
  2026.12.0). EP-036 fails a tenant with Windows devices unless an assigned App Control for Business policy for
  Windows chooses one way of building it and enforces it: the built-in controls set to Enabled, or XML for a base
  policy without the Audit Mode option. A policy in audit only mode, a managed installer policy alone and a
  supplemental policy alone do not count, and a policy whose mode cannot be read (XML not saved or not readable)
  gives no answer when nothing else is enforced. The XML is the tenant's own text, so it is read with limits (no DTD,
  4 MB, 64 levels deep) and anything beyond them, or an Option whose text holds another element, is no answer, never
  a crashed run. It is filed under the Zero Trust Assessment's 41052 and 51018, which takes Zero Trust coverage from
  111 to 113 of 364; it is read from the settings an Intune collection already saves. The setting ids are those
  Microsoft's tests match (verify on a live policy). Most tenants with Windows devices start failing EP-036, a Medium
  finding. EP-030 also fails when an assigned Windows policy sets Disable Local Admin Merge to No, though another
  sets it to Yes, and names each such policy. Two items stay planned: 41119 also fails an unassigned policy that
  carries the setting, which the collector does not save; and 51015 asks each multi-admin approval policy for its
  approver groups, which the collection reads from the list, where Microsoft's test says it can be left out (verify).
- Two checks on the owners of applications (2026-11-30). A new Entra step, App registration owners, reads each
  registration with its owners (`$expand=owners`, under Application.Read.All, which the app already holds) into
  `10-app-registration-owners`, so a refusal leaves the registrations and their checks as they were. Graph sends at
  most 20 owners of each; a registration with 20 is marked. A registration Graph sent without owners keeps the owner
  columns in the CSV, empty, and leaves them out of the JSON row. ID-070 (High) fails an owner with no MFA method
  registered, looked up in the registration report, and sets aside an owner the report does not list, as Maester's
  MT.1063 does; a registration with 20 owners, or with a user owner who came without a sign-in name, can fail it but
  never pass it. ID-071 (High) fails an application that holds a directory role and has an owner, on its app
  registration or its enterprise application: any role, held, eligible or activated, a stricter bar than Maester's
  MT.1078, which counts the roles Defender XDR classes as privileged. The service principal list now leaves out the
  owner count when Graph sent no owners, rather than writing 0. Maester coverage goes from 221 to 223 of 617, each of
  the two with a violation fixture. MT.1197 (memberOf rules) stays planned: Microsoft's replacement for the retired
  preview keeps the same rule syntax, so Maester's test fails a group already moved to it. In the demo, Drawing Vault
  Sync's role assignment now names its own service principal, and the tenant fails ID-071.
- app.json lists the redirect address of the new TenantKeep On-Call app (2026-11-30). On-Call has a new bundle id, so
  `msauth.com.kainor.tenantkeep.oncall://auth` joins the two addresses already there, which stay.
  `deploy/setup/New-PostureClientApp.ps1` replaces the shared registration's whole list of public client redirect
  addresses with what app.json names, so a setup run without this one would leave the new app unable to sign in. The
  address itself changes no permission and needs no new approval; the ten reads added on 2026-11-29 (above) still do.
- Two new checks and three mappings for Maester's authentication and guest tests (2026-11-30, catalog 2026.12.0).
  ID-072 fails a tenant where anyone but administrators and the Guest Inviter role can invite guests, whatever the
  baseline, as EIDSCA.AP04 does; ID-020 keeps its own reading (decision M1). Microsoft's default lets everyone invite,
  so most tenants fail it, as do those that let members invite. AU-017 fails a group that an authentication method
  names in its targets and that no longer exists, as MT.1067 does. Maester reads the beta policy, which lists methods
  the v1.0 one does not (QR code, hardware OATH tokens), so the Entra collector now keeps each method's include
  targets (method, id and target type, no names) from the beta policy it already reads for system-preferred MFA, in
  `02-auth-system-preferred` as `MethodTargets`; no new request and no new permission. On a run made before this, or
  where Graph sent the beta policy with its methods null or empty, AU-017 fails a missing group the v1.0 policy names
  and otherwise has no answer. A target that does not say its id, or says it empty, a method whose targets Graph did
  not send or sent null, a null in the list of targets or of methods, and targets saved as null leave it with no
  answer; a target that is not a group is looked up all the same, as Maester does. AU-015, SMS and voice call off for
  everyone, is now filed under EIDSCA.AS04 and EIDSCA.AV01, which it fails whenever SMS or voice call is on; ID-021
  under EIDSCA.AP07 (decision M2). Maester coverage goes from 223 to 228 of 617, each of the five with a violation
  fixture. The demo writes the beta method targets and passes AU-017; it lets only administrators and Guest Inviters
  invite and passes ID-072.
- The device registration policy is read, and four new checks judge it, three of them for Maester tests (2026-11-30,
  catalog 2026.12.0). The Entra collector reads policies/deviceRegistrationPolicy on v1.0, where Microsoft documents
  it, into `02-device-registration-policy`, in a step of its own under Policy.Read.All, which the app already holds.
  An application cannot read it with Policy.Read.All, only with Policy.Read.DeviceConfiguration (verify), so
  `Grant-ManagedIdentityGraphRole.ps1 -IncludePosture` now grants that read-only role to the scheduled run's identity;
  the TenantKeep app does not ask for it. An identity set up earlier must have the script run again; until then that
  step fails alone in a scheduled run and the four checks have no answer. DEV-041 fails a tenant where anyone may join
  a device to Entra, Microsoft's default (MT.1070). DEV-042 fails a tenant that adds Global Administrators as local
  administrators of devices as they join, Microsoft's default (MT.1090). DEV-043 fails a tenant that makes everyone
  who joins a device its local administrator, Microsoft's default, and passes Selected and None. CA-036 fails a tenant
  whose device setting requires MFA to register or join while an enabled Conditional Access policy targets Register or
  join devices, which Microsoft says keeps the policy from being enforced properly (MT.1061). A tenant on Microsoft's
  defaults starts failing DEV-041, DEV-042 and DEV-043. MT.1091 stays planned: Maester passes only None, and DEV-043
  also passes Selected. Maester coverage goes from 228 to 231 of 617, each new test broken on purpose in the demo
  tenant's evidence. Zero Trust's 21837 and 21953 read the same policy and stay planned, their notes now saying it is
  collected.
- ID-071 fails an application whose service principal is known to have an owner, also when the owners of its app
  registration were not read (2026-11-30); it had no answer there. With no known owner it still has none.
- Defender checks and the customer's other products (2026-11-30). Four more Defender checks are covered when
  the profile says another product does the same job. The profile's `thirdParty` gains `cspm`, a cloud security posture
  product (Wiz, Prisma Cloud, CrowdStrike Falcon Cloud Security, SentinelOne Singularity Cloud), which covers Defender
  CSPM (AZ-004 and AZ-051, which stays Medium). An endpoint product alone covers neither, and a posture product does not
  cover the Defender plans that protect workloads (AZ-003, AZ-052). A profile written before this answer existed is
  judged as before, and New-PostureProfile adds it at none. An endpoint product now covers the antivirus policy for
  Macs (EP-035), and an email security product the exceptions to built-in protection (EM-045). The Maester and Zero
  Trust references say what a covered test promises where its check is covered by a vendor or does not apply.
- ID-064, the retired Azure AD PowerShell module, has no answer where its enterprise app is on and requires assignment
  (2026-11-30). It passed there with a note. Only those assigned can sign in, and who they are is not read, so the
  reason says to check who is assigned or turn the app off; Microsoft's Zero Trust Assessment marks its test 21844
  Investigate there. An app that is off still passes, and one open to everyone, or none at all, still fails.
  ID-002 no longer counts a permanent Global Reader or Security Reader, told by the role's template id, so a custom
  role of either name still counts. Its result names the accounts as a heads-up instead, whether it passes or fails,
  since Microsoft lets both roles read BitLocker recovery keys. A reader's name with no id has no answer where it could
  change the result. ID-002 also goes from no answer to a pass where nothing else is wrong and all that was unknown was
  a reader role: a group that holds one and whose members were not read, or a row that assigns one and is incomplete,
  or one Entra's role list does not classify. The heads-up says what was not read, and names the files. ID-002 takes a
  new title, and stays filed under CISA's MS.AAD.7.4, whose eight highly privileged roles do not include either; ID-026,
  ID-027, ID-059, ID-061 and ID-062 judge both roles as before.
- EM-008, AZ-035 and UX-025 judge what their titles say (2026-11-30). The Exchange collector reads the outbound spam
  rules (Get-HostedOutboundSpamFilterRule, saved as `exo-04-outbound-spam-rules`, under the role it already uses), and
  EM-008 counts the policies in use: the default always, a custom one when an enabled rule applies it, so a tenant whose
  only forwarding policy covers nobody passes and the result names that policy. A custom policy set to On still fails
  however few senders it covers, and the remediation now says so and asks for a recorded exception where it used to
  allow the policy. A run without the rules has no answer only where they could change it. A default policy that
  forwards fails even when another policy does not say its mode. AZ-035 has no answer, with the reason, for a Front
  Door policy on the Standard tier, which cannot run the default rules, unless something else is wrong. UX-025 fails
  two or more Company Portal branding profiles that are all blank, which passed, and still fails everything Maester's
  MT.1101 does; a profile that did not send a property is unknown, not blank. EM-008 has no answer where an enabled
  rule names a policy that was not read and a custom policy that forwards has no rule of its own. This replaces what is
  said above of EM-008 (On and Automatic failing in any policy, 2026-11-28) and of AZ-035 (a Standard policy passing
  without the default rules, with a note that says so). Secure Score may still count a policy that EM-008 leaves out
  (verify).
- Every "collect again" the module writes is a command that can be run as it stands: it names the run's folder
  (`Resume-PostureRun -Path '<run>' -Collector Entra`). Check reasons, Run Health's advice, the report's note on an
  incomplete Conditional Access snapshot, the run folder's README and the console said `Resume-PostureRun
  -Collector Entra` or only `Resume-PostureRun`, and someone reading a saved report could not tell which run that
  finds. One function words the command; a fact provider writes `{run}` and the evaluation fills in the folder the
  checks were judged on. A test fails on any string in the module that says Resume-PostureRun without `-Path` or
  `-Client`. The folder is quoted whatever its name holds, typographic quotes included, and `findings.json` and
  `share/findings.json` write the home folder as `~` as the page and the Markdown do, also where a quote in it is
  doubled for the command. A run's records keep `{run}` for the folder, so a report made after the run is moved or
  copied names where it is now; text made for support names no folder. Where a check's reason or Microsoft's error text
  holds a name that reads like the command, it is left as it is, and so is what follows a quote that is not closed. The
  Conditional Access document's page and a run's README write the home folder as `~` in the command too. What a check
  decides is unchanged.
- AU-003 and AU-016 have no answer where a method's list of targets is null, or holds a null and no other target settles
  it (2026-11-30). They read the null as naming nobody and failed.
- Eight checks answered on data they did not have, most of them found by a wider property test (2026-11-30). DEV-020
  passed a hybrid tenant whose AD collector was not run: it now has no answer there, naming `ad-06-computers`, and a
  fail found without the list stands and says so. A Windows device in use whose join type Entra did not send was taken
  for one that is not hybrid joined; DEV-020 now has no answer unless it is the same either way. DEV-003 (with a target
  set) and DEV-005 left a device without a join type out of their counts, and are held to the same for one in use; one
  not in use is left out of both shares (Autopilot's pre-registered devices carry no trustType, verify). ID-061 failed a
  tenant when a role on the catalog's list came without Entra's privileged flag, or when a group whose members were not
  read holds a role without one; it has no answer where the holders could take the share under the limit. AZ-047 failed
  a Sentinel workspace with no bookmark whose saved hunting queries were not counted, and has no answer now. ID-060 was
  not applicable when the subscription that brings Entra ID P1 did not say its state, and has no answer now. CA-006 and
  CA-014 passed over a report-only or disabled policy whose modifiedDateTime is null, which is how Microsoft sends one
  nobody changed since it was created (verify that a later read keeps it): they count it from its creation date, as the
  Conditional Access document's health flags do. Where the date is not there they have no answer, unless the policy was
  created within the limit or another one fails. The test (PropertyContract) used to stop at
  the first value that moved a check; it now tries them all and records every check that moves, and lets Conditional
  Access answer without a property only under a policy's conditions, grant controls and session controls.
- DEV-010 and EP-001 where the profile names another endpoint detection product (2026-11-30). DEV-010 asks for the disk
  encryption and firewall policies only: the others configure Defender, and Microsoft says the attack surface reduction
  rules need Defender Antivirus in active mode. EP-001 asks for the Windows and Edge baselines only, and is retitled.
  Each result says what was left out and for which product; a tenant that names none is judged as before.
- The framework crosswalk counts pass, covered by another product, accepted and fail apart (2026-11-30). Covered and
  accepted checks used to be in its pass count and chart. The Copilot readiness sentence counts them apart too, with
  the same readiness, and the remediation plan and ATT&CK Coverage say "done or covered". The score does not move.
- The licensing page says "free" for a licence nobody pays for, where it said "given away" (2026-11-30).
- The sample report's profile sets the targets of AU-007, DEV-001, DEV-003 and DEV-004, so they have answers
  (2026-11-30).
- A report whose licence recommendation was chosen with a price file says so in one line when a goal ticked in the
  page makes it work out the recommendation again, which the page does without prices (2026-11-30).
- A tenant on a Microsoft suite without Teams is told first of what covers its goals without moving it to a suite with
  Teams, with a price file too (2026-11-30).
- report.md writes the catalog's commands and patterns, and the commands that complete an assessment, as code, as they
  are typed (2026-11-30). A check lists them in the optional field `code`. Text is still escaped.
- Initialize-PostureClient refuses a licence beside a domain that no sign-in says is the licence's tenant, and says
  what to do (2026-11-30). It used to warn and take the licence's tenant.
- ID-026, ID-027 and ID-058 are judged with Entra ID Governance or the Entra Suite as well as P2 (2026-11-30). Microsoft
  includes PIM in both, and sells both on Entra ID P1 or P2.
- findings.json lists the passing checks that carry a reason (2026-11-30): `passedWithReason`, in the share copy too,
  with each check's id, title and reason, such as ID-002's heads-up on permanent readers. It is empty when there are
  none. No count, score or other key changes; `schemaVersion` goes from 1 to 2.
- Small fixes (2026-11-30). EM-022 counts the outbound spam policies in use, as EM-008 does, so a tenant whose only
  policy that just alerts covers nobody passes, and the result names that policy. A Front Door policy on the Standard
  tier no longer passes AZ-036, nor fails it for want of a challenge: Microsoft offers bot protection and the JavaScript
  and CAPTCHA challenges on Premium only, so it fails without a rate limit rule and otherwise has no answer. AU-017
  fails on a group known to be gone also when another method came without its targets. The catalog's text, the
  baselines, check reasons and chart captions no longer say "(verify)" to a customer; what is still to verify is in
  checks/README.md. The way back that Export-PostureCollector writes, and the start of the Exchange process, quote a
  folder with a typographic quote in its name. The GitHub Action sample leaves checks.json, which names the runner's folder, out of the repository; a copy of
  the sample made earlier needs its Commit step replaced. DEV-003's result says how many devices it left out because
  they are not in use and do not say how they are joined.
- A run and its report take less time where the folder they are in, or one above it, holds many files (2026-11-30).
  Every evidence read asks where the run's parts are, and every journal line takes the run's lock; both looked at
  folders with a PowerShell command that, on the Mac it was measured on, reads the folder's contents each time, and the
  folders above it (verify on Windows). They now ask the file system directly. What is read, written and answered is
  the same; a run folder at the root of the file system is still refused, now with a message that says so. The long
  test files are shorter with it, two of them read the check catalog once, and the evidence contract runs in two files.
- Two more Zero Trust Assessment tests are covered from what a run already collects (2026-11-30). Two new checks: ID-073
  (Low, with Entra ID P1) lists the Entra log categories, of the fifteen Microsoft asks for, that no diagnostic setting
  exports (21860), and HY-035 (Medium) fails a tenant that syncs with Entra Connect while an enabled user account holds
  a directory synchronization role, where current versions sign in as an application (24570). With one object whose
  owners or sponsors were not read and none found without, ID-047 and ID-048 have no answer where they passed. Most
  tenants that export logs fail ID-073 (verify). 24570 is broken on purpose in the demo tenant's evidence, and 21860 is
  on the list of tests owed a fixture, since the demo has no Azure. The notes on fourteen tests that stay planned now say
  why.
- Seven more Zero Trust Assessment tests on Azure web application firewalls and Microsoft Sentinel are covered
  (2026-11-30, catalog 2026.12.0). AZ-034 and AZ-036 now fail a WAF policy in use that is off or in Detection, which
  AZ-033 and AZ-035 already did for their own settings: such a policy stops no bots or floods. AZ-034 also fails a
  policy with every rule of the HTTP DDoS rule set turned off, and counts those with a single rule off as a heads-up
  (26882, 27015, 27016, 27017), and
  AZ-036 covers rate limiting on Front Door (27018): a Standard policy that is off, in Detection or without a rate limit
  rule fails, and otherwise has no answer, as before. The HTTP DDoS rule set is now generally available on Front Door
  Premium, so AZ-036 asks it of Premium policies and of no other tier; an earlier entry here said Front Door does not
  offer it. Both now fail on a gap they see where another property is missing, which had no answer. AZ-046 leaves out a
  watchlist marked deleted (41208; verify that Sentinel lists one). A new check, AZ-053, fails a Front Door Premium
  profile with no WAF policy attached that is Premium, on, in Prevention and running bot protection (26884); a profile
  in a tenant with no WAF policy at all fails too, where AZ-036 has nothing to judge. The Azure collector reads the Front
  Door profiles (`az-23-front-door-profiles`, one Resource Graph query with the Reader role it already uses) and adds to
  the WAF rows how many HTTP DDoS rules are turned off and which profiles a policy is attached to, and to a Sentinel
  workspace's row its watchlists not marked deleted; older evidence without them has no answer where they decide. 25550,
  TLS inspection on Azure Firewall, stays planned: Microsoft's test fails a policy that inherits the rule from its parent
  policy. Read from Microsoft's pages and tested on made-up evidence only (verify on a tenant with these resources). The
  seven join the list of tests owed a fixture. Zero Trust Assessment coverage goes from 113 to 122 of 364, and the
  catalog from 480 to 483 checks.
- Eight new checks and a stricter one cover nine more tests of Microsoft's Zero Trust Assessment, which takes coverage
  from 122 to 131 of 364 and the catalog from 483 to 491 checks (2026-11-30, catalog 2026.12.0). ID-074: every app
  registration other organisations can use has the app instance property lock on (21777). ID-075: guest self-service
  sign-up is off (21823). ID-076: no guest owns an app registration or an enterprise application (21868). ID-077: every
  Application Proxy application asks for an Entra sign-in first (25401). DEV-044: a person can add at most 20 devices to
  Entra (21837). DEV-045: Windows LAPS is on in Entra (21953). DEV-046: Windows automatic enrolment in Intune reaches
  someone (24546). GV-013: an access package policy guests can ask through has an expiration or a repeating review
  (21929). ID-012 also fails a guest whose last successful sign-in is older than 90 days, however recent the last
  attempt (21858); on an earlier collection a tenant that passed has no answer. A guest with no sign-in on record is
  judged by the day the account was made, so one invited recently no longer fails, and the summary of the user list
  counts inactive guests the same way. Microsoft's defaults fail DEV-044 (50 devices) and DEV-045 (off).
  The Entra collector has four new reads, under permissions the app already holds: the authentication flows policy
  and the access package policies (v1.0), and the automatic enrolment scopes and the Application Proxy settings
  (beta). The existing reads keep four more things: the property lock, the owners' ids on app registrations, the same
  on service principals, and each user's last successful sign-in, so a user list collected before is read again. Every
  other new answer needs a new Entra collection; DEV-044 and DEV-045 read a policy that was already collected. Only a
  signed-in person can read the automatic enrolment scopes: in a scheduled run the step is refused, Run Health says
  there is nothing to grant, and DEV-046 has no answer. The two beta reads and the access package policies have not been
  seen live (verify).
- Twelve more of Microsoft's Zero Trust Assessment tests are covered, all of Global Secure Access, which takes coverage
  from 131 to 143 of 364 (2026-11-30), tested on synthetic evidence only (verify). Eleven checks ask for more. NET-002
  also asks that the Internet profile reaches someone. A security profile other than the baseline applies only when an
  enabled Conditional Access policy hands it out with that session control on (NET-002, NET-005, NET-006, NET-008,
  NET-009, NET-013, NET-014); the security profile's own list, which may hold policies that are off, was counted before.
  Microsoft's 'All websites' policy does not count as web filtering (NET-002, NET-007). NET-008 takes a category as open
  where a policy that lets it through comes before the block on a profile that applies. NET-015 asks for a firewall rule
  that is on, NET-017 for a default that blocks all users and all applications, and NET-018 for a policy that blocks
  every location but the compliant network. A tenant can start failing each of these; a tenant without the licence, or
  with another product named under swg, sees no change. A state, a name or a list that is not in the evidence of these
  reads is unknown now, where it read as off or empty. Six of the tests (25408, 25409, 25411, 25413, 25415, 27000) turn
  on Microsoft's helper Find-ZtProfilesLinkedToPolicy, which was not read; they rest on a strict reading of it (verify).
  Two new reads, GET on Graph beta, only where the tenant holds Internet Access or Private Access: the Conditional
  Access policies' session controls that v1.0 does not carry (`gsa-08-conditional-access`, Policy.Read.All), and the
  cloud firewall policies with their rules counted (`gsa-09-cloud-firewall`, NetworkAccess.Read.All). No new permission.
  25376 stays planned: the report of Microsoft 365 traffic takes NetworkAccessPolicy.Read.All, which the app does not
  hold.
- NET-019 no longer passes a tenant whose Conditional Access turns continuous access evaluation off (2026-11-30). It
  read the mode from the policy snapshot, which is read at Graph v1.0, where Microsoft does not list it (verify), so it
  saw no policy and passed. The mode is now kept in `gsa-08-conditional-access`, from beta, and NET-019 needs that file:
  a run made before it has no answer, and a tenant with such a policy starts failing. Zero Trust Assessment 25371, which
  NET-019 covers, now has a fixture in the tests.
- AZ-053 says that no WAF policy is attached among those read in the subscriptions, since a policy in a subscription the
  run did not read could be (2026-11-30).
- Five more Zero Trust Assessment tests are covered, on open Defender alerts, Defender for Identity sensors and sign-in
  risk (2026-11-30, catalog 2026.12.0). The Defender collector reads the open alerts of every Defender service
  (`security/alerts_v2`, v1.0, SecurityAlert.Read.All) and saves counts in `def-08-alerts-summary`: no title, person,
  device or file is asked for or saved. EP-038 (High) fails while a high-severity alert over 24 hours old is still new
  or assigned to nobody (41121), and EP-037 (Medium) while a Defender for Endpoint investigation has waited for
  approval, failed or stopped part way for over 24 hours (41062). Both hours are Microsoft's, weekends included. On a
  tenant that syncs from a domain, the Entra collector reads the Defender for Identity sensors
  (`security/identities/sensors`, v1.0, SecurityIdentitiesSensors.Read.All, `13-mdi-sensors`). HY-036 (High) fails a
  sensor that is not running, current and healthy, or a tenant with none on a domain controller (41002, 41003); where no
  sensor is listed it has no answer, and a server is named only as an affected row. Both permissions have been on the
  TenantKeep app since 2026-11-29, so a tenant that approved the app earlier is given the link to approve it again, and
  until then the three have no answer. CA-004 counts a sign-in risk policy only when it is for all users and acts on
  high risk (21799): a tenant whose only one is for some people, or on medium or low risk, starts failing. Where the
  authentication methods policy has no method on, only a block counts; where that policy was not read, a pass on an MFA
  policy says so. 41004, 41011 and 41012 stay planned: each fails a tenant short of full points on one of Microsoft's
  Secure Score controls, which the report shows and does not grade on. The notes on 41019, 41022 and 41081 say why they
  stay planned. 21799, 41062 and 41121 are broken on purpose in the demo tenant's evidence; 41002 and 41003 join the
  list of tests owed a fixture. None of it has been seen on a live tenant (verify). Zero Trust Assessment coverage goes
  from 143 to 148 of 364, and the catalog from 491 to 494 checks.
- Ten more tests of Microsoft's Zero Trust Assessment are covered, on Exchange, SharePoint, Purview and Intune
  (2026-11-30, catalog 2026.12.0). Six new checks. EM-046: every allow entry an administrator made in the Tenant
  Allow/Block List has an end date or a note (41040). PV-021: Azure Rights Management and internal licensing are on
  (35024, 35025). PV-022: PDF files in SharePoint and OneDrive can be labelled, which is off by default and then fails
  (35006). PV-023: document libraries may have a default label (35008). EP-039 and EP-040: on each phone platform, an
  assigned app protection policy blocks or wipes when the person can no longer sign in, and one checks access again
  within 30 minutes behind a PIN or work credentials (51013, 51019). Three stricter ones. EM-023 also fails an
  anti-malware policy with zero-hour auto purge off, which EM-006 already did, and a gap it sees fails where another
  setting is missing (41029). PV-003 asks for an auto-labeling policy in enforcement on SharePoint or OneDrive, so a
  tenant whose only one is for mail starts failing (35021). DEV-040 also asks that a device is assigned to the Mac
  profile that rotates the administrator's password; a tenant that passed can fail, and has no answer on an earlier
  collection (24561); where the new read failed, the reason says how. Four new reads, under the permissions and roles
  already used: the allow entries (`exo-14-allow-block-list`, never the note, and a URL without its query or fragment)
  and the two licensing switches (`exo-15-irm-configuration`) from Exchange, and from Graph beta whether a device is
  assigned to a Mac profile (`09-apple-ade-profile-devices`, no serial number) and the app protection access settings
  (`09-intune-app-protection-access`). The SharePoint admin read, the Windows collector's included, keeps two more
  tenant settings. Read from Microsoft's pages and tests, and tested on made-up evidence only (verify on a tenant). Zero
  Trust Assessment coverage goes from 148 to 158 of 364, and the catalog from 494 to 500 checks.
- A new check, and answers that changed (2026-11-30, catalog 2026.12.0). ID-080 (High) fails an application or managed
  identity that holds a privileged role for good, directly or through a group; Microsoft's own service principals and
  the directory synchronization roles are left out. ID-007 lists applications with Global Administrator and ID-051
  agents, so the same one can appear in two findings, and fixing it clears both. It needs a collection made with this
  version where a group holds a privileged role. AZ-034 fails the HTTP DDoS rule set only with
  every rule off, as Microsoft's 27015; a single rule off is a heads-up. Reports.Read.All and ReportSettings.Read.All
  are off the TenantKeep app and the managed identity's grant script, and on the retired list: nothing reads with them.
  Three reference items are planned again, because a check passes a tenant the reference fails: Maester's MT.1036
  (CA-034 leaves out the directory synchronization roles; Maester's Test-MtCaGap counts them), CISA's MS.AAD.7.1
  (ScubaGear counts eligible Global Administrators; ID-001 leaves the CISA SCuBA baseline) and Zero Trust 21829 (HY-003
  is not applicable to a cloud-only tenant). Coverage goes from 231 to 230 of 617, from 100 to 99 of 109 and from 158 to
  157 of 364, and the catalog from 500 to 501 checks. The commit-message guard scans lines that start with # as well, so
  a message git would strip is still refused when it holds a secret.
- Seven more of Maester's tests are covered, which takes Maester coverage from 230 to 237 of 617, and seven checks join
  the catalog, from 501 to 508 (2026-11-30, catalog 2026.12.0). CA-037: the fourteen administrator roles are held to a
  compliant or hybrid joined device for every app, by one policy or by several that cover Android, iOS, macOS and
  Windows (MT.1014). CA-039: each group a Conditional Access policy that is on or in report-only names is
  role-assignable or in a restricted management administrative unit (MT.1035). DEV-047: the same for each group that
  holds an Intune role (MT.1103). ID-078 and ID-079: no application holds, for itself or for a signed-in user, one of
  the permissions with a direct (eight, MT.1050) or indirect (twenty, MT.1051) path to Global Administrator; ID-011 is
  unchanged. ID-043 and ID-040 already failed every tenant that MT.1027 and MT.1185 fail, and now name them. Most
  tenants use ordinary groups in their policies, and many granted an administrator's script a write permission once:
  they fail CA-039 and ID-079. Two checks are under no public reference. CA-038: legacy authentication is blocked for
  everyone but the break-glass accounts, where CA-001 allows small exclusion groups; it is not applicable where CA-001
  fails. MT.1033 stays planned, as Maester can fail a sound tenant: it does not recognise every emergency account.
  GV-014: no dynamic group is left on the memberOf preview Microsoft ended on November 3, 2026; a group without a
  priority, or with an empty one, has no answer, because Microsoft's reference for a group does not document the
  property. MT.1197 stays planned, as Maester also fails a group that was moved to the replacement.
  There are three new reads, under Directory.Read.All, which the app already holds, twenty groups to a request: whether
  each group Conditional Access names (`07-ca-groups`) or that holds an Intune role (`09-intune-role-groups`) is
  protected (v1.0), and the priority of each dynamic group with a memberOf rule (`07-groups-memberof`, beta). CA-039,
  DEV-047 and GV-014 need a new collection, and a group whose read was refused has no answer unless another fails. The
  three reads have not been seen live (verify).
- A check whose file only a collection writes (CA-036 and CA-039 among them) no longer advises Resume-PostureRun for a
  Conditional Access snapshot alone, whose folder that command refuses: it says a collection run is needed (2026-11-30).
- Ten more Maester tests and CISA's MS.SECURITYSUITE.2.3 are covered, each by a check of its own (2026-11-30, catalog
  2026.12.0), which takes Maester from 237 to 247 of 617, SCuBA from 99 to 100 of 109 and the
  catalog from 508 to 519 checks. In Active Directory: Seamless
  SSO off (HY-037, MT.1084), SMB 1 off and signing on and required on every domain controller (HY-040, AD-DC-02; HY-041,
  AD-DC-04), no enabled computer unused for 180 days (HY-042, AD-DCOMP-06) and krbtgt with its standard flags (HY-043,
  AD-KRBTGT-03). In Entra: krbtgt_AzureAD not synced (HY-038, MT.1147) and the bypass for onPremisesObjectIdentifier
  updates off (HY-039, MT.1183). In Exchange: no installing Outlook add-ins from the default role assignment policy
  (EM-047, MT.1041), which every organisation on Exchange's own default fails, and impersonation protection for partner
  domains (EM-048). In Azure: permission to create a management group (AZ-054, MT.1064) and the Intune audit log sent
  somewhere (DEV-048, MT.1100), which a SIEM reading it through Microsoft Graph does not pass. HY-028 stays, and its
  remediation now begins with whether you keep Seamless SSO. The profile has a new key, `partnerDomains`
  (New-PostureProfile -PartnerDomains, and one question in the wizard): EM-048 is judged on the domains it names and has
  no answer without any; a profile written before loads as it did. New reads, with no new permission: one Graph query of
  synced users named krbtgt (`01-krbtgt-azuread-synced`), Get-AntiPhishRule (`exo-04-antiphish-rules`),
  Get-RoleAssignmentPolicy and Get-ManagementRoleAssignment (`exo-08-role-assignment-policies`), the root management
  group's settings (`az-01-management-group-settings`) and the Intune diagnostic settings
  (`az-24-intune-diagnostic-settings`). Get-ADBaseline.ps1 also reads the krbtgt flags, and each domain controller's SMB
  settings over WinRM (`ad-02-dc-smb`), which takes an administrator of the domain controllers (verify); one that does
  not answer leaves the two SMB checks without an answer, and the rest is read without that right. It looks for
  AZUREADSSOACC and AzureADKerberos by a filter now, and says so in `ad-10-entra-accounts` (LookedUpBy): asked by name, a
  read that failed was written as the account not being there. So HY-037 takes no account as an answer only from this
  collector, and HY-028 no longer says Seamless SSO is not deployed on an older file. Evidence made before has no answer
  for what it does not carry. A copy made to share (-Redact) replaces the partner domains, which the appendix lists in
  the private one; the CSV of affected objects beside the report (affected/) is not redacted, as before, and the guide
  now says so. On a root management group whose settings answer 404, Maester fails MT.1064 and AZ-054 gives no
  answer (verify what that means). None of the new reads has been seen live, and the Windows ones not on Windows
  PowerShell 5.1 (verify).
- Ten more of Maester's tests are covered, which takes Maester coverage from 247 to 257 of 617, and ten checks join the
  catalog, from 519 to 529 (2026-11-30, catalog 2026.12.0). GV-015: no access package, catalog or approver names a
  deleted group (MT.1107). GV-016: the approvers of an access package policy can answer (MT.1109). GV-017: no catalog
  holds a resource none of its packages hands out (MT.1110). NET-026 and NET-027: no group assigned to a traffic
  forwarding profile (MT.1189) or a Private Access application (MT.1192) holds another group. EP-041: no device reached
  from the internet has a vulnerability likely to be exploited (MT.1087). EP-042: devices with critical credentials have
  Credential Guard (MT.1089). EP-043: no critical asset classification waits for a decision (MT.1085). ID-081: PIM's
  alert for administrators who do not use their privileged roles names nobody, in any role (MT.1030). ID-082: no enabled
  account is linked to a person whose main account is disabled, administrator or not (MT.1112). Each has no answer
  without a new collection.
  The new reads are the PIM alert (`04-pim-alerts`, Graph beta, RoleManagementAlert.Read.Directory, on the app since
  2026-11-29), the approvers (`gov-02-package-approvers`) and resources (`gov-02-catalog-resources`) of access packages,
  who is assigned in Global Secure Access, read for its groups and kept as a count, and four advanced hunting queries
  (`def-08` to `def-11`), asked only where the subscriptions hold Defender for Endpoint P2 or Defender for Identity.
  A tenant that approved the app before 2026-11-29 approves it again for the PIM alert. Quick
  Access is now also found by its own tag, so a tenant where it lacks the other one has one more application in NET-020,
  NET-021 and NET-025. None of the reads has been seen live (verify). MT.1080, MT.1086 and MT.1088 stay planned: their
  queries are not made.
- ID-080 has no answer, unless another application fails it, where a privileged role is held for good by a kind of
  principal the run does not know, or one whose kind is empty (2026-11-30). Such a row was passed over, so the check
  could pass on it.
- Azure, Active Directory and Private Access checks read what they say they read (2026-11-30). Trusts are judged by
  their attributes: a forest trust as it is made passes HY-027 and one set to let SID history through fails, where it
  was the other way round. The privileged groups are looked up by SID, so a translated or renamed group no longer
  looks empty (HY-010 to HY-012). Delete locks come from Resource Manager, as Resource Graph lists none (AZ-007), and
  so do the role assignments above the subscriptions (AZ-011 to AZ-015), without which nothing found is no answer. A
  trust of a kind the version does not know has no answer, and neither does AZ-007 where every vault is in a
  subscription that is not enabled. A setting a storage account, a vault or a SQL server never made reads as Azure's
  documented default (AZ-019 to AZ-021), and one subscription that refuses the SQL server read costs its own servers
  only. A NAT gateway's public IP is not unused (AZ-010), every rule of a network security group is read and `::/0`
  counts as the internet (AZ-024), and a partner's group is not called deleted (AZ-015). Conditional Access counts for
  Azure management (AZ-022) and Private Access (NET-021, NET-025) only when the policy asks everyone at every sign-in;
  MFA or a managed device, Microsoft's own template, counts where MFA is asked, and anything weaker does not. A policy
  for nobody does not count, an authentication strength that does not say what it satisfies is no answer, and
  neither is a policy that picks its applications by a filter on attributes, which are not read. Maester's MT.1056 and
  MT.1188 are planned and a Secure Score action is no longer filed under AZ-022, as no check holds them, which takes
  Maester coverage from 257 to 255 of 617. Two new reads, role assignments and locks for each subscription, and one for SQL servers,
  all covered by Reader (verify live).
- Mail checks no longer ask a tenant for settings it should not have, and no longer pass ones they should not
  (2026-11-30). EM-011 and EM-021 took every partner connector for a mail gateway: a tenant with its MX at Microsoft
  365 and a connector that requires TLS from its bank was told to turn on Enhanced Filtering there and to trust an ARC
  sealer, both of which do harm. They now ask only where an MX record points to another mail system, EM-011 of the
  connector that takes mail for every sender, with Enhanced Filtering on for everyone and not as a test. An MX host in
  a sovereign Microsoft cloud (GCC High, DoD or 21Vianet) counts as Microsoft 365 there and in EM-026, and the
  appendix calls it and `mx.microsoft` Exchange Online Protection. EM-010 accepts a sender address range or Exchange's
  own Authentication-Results header as a scope, and no header a sender can write. EM-007 counts notifications on the
  quarantine policies in use, EM-020 only campaigns that ran, and EM-026 no longer takes a connector for
  `*.partner.example` as one for every sender. Two Secure Score actions moved from EM-004 to EM-036, which reads the
  action. The connector's test mode and the header conditions of mail flow rules are new in the collection.
  ORCA.118.2, ORCA.233, ORCA.233.1 and MT.1043 are planned again: what the checks ask is what Microsoft documents,
  which is not what those tests ask.
- Defender Antivirus checks judge every assigned policy (2026-11-30). EP-005, EP-007, EP-026 to EP-029 and EP-031 were
  met by one policy, so a pilot policy with everything on hid another that turned real-time protection off for the
  rest. One assigned Windows policy that turns a setting off, or sets it lower than the check asks, now fails it and
  is named. A policy that leaves the setting out turns nothing off and does not. Maester fails that too, so the 19
  tests concerned (MT.1148 to MT.1154, MT.1156, MT.1158, MT.1160 to MT.1168 and MT.1171) are planned again.
- Device checks read the setting they name (2026-11-30). DEV-009 judges the platform restriction that governs
  everyone, by priority and by whom it is assigned to, where an iOS restriction for one group passed it, and DEV-016
  asks for the Android work profile as well as device administrator; a platform blocked altogether counts as closed,
  and two restrictions of the same priority that disagree are no answer. DEV-015 reads Defender's own risk level on
  macOS, iOS and Android, not the mobile threat defence partner's, and accepts Clear and Low alone. DEV-012 asks for
  Defender's own connector, enabled and heard from within a week; DEV-008 also for VPP tokens that sync. DEV-002 no
  longer passes on an Intune cleanup rule, which removes nothing from Entra. EP-012 finds the tenant-wide Windows
  Hello setting, which it looked for under a wrong type name (the test fixture had the same name). EP-004 accepts the
  strongest action after use. MT.1097, MT.1098 and MT.1216 are planned again, which with the others takes Maester
  coverage from 255 to 229 of 617.
- Missing devices and platforms are no answer (2026-11-30). EP-018 is split: it judges iOS, and the new EP-046
  Android, each where the profile names the platform, which takes the catalog from 529 to 530 checks; with no platform
  named these two, EP-039 and EP-040 have no answer, where they passed. EP-020, EP-021 and EP-024 have none where no
  device is onboarded, reports an antivirus mode or was assessed. EP-020 no longer promises devices silent for more
  than seven days, which the list it reads does not hold.
- ID-080 knows an agent's user account, which is a user account and ID-051's to judge, so it no longer leaves the
  check without an answer (2026-12-01).
- The Conditional Access checks count a policy only for whom, what and when it applies to (2026-11-30). A policy on
  risk, one platform or one location, or one that left out guests or Exchange Online, passed "MFA required for all
  users" (CA-002, CA-032); it no longer does. Policies that share out the device platforms or the client apps count
  together, with a block on the rest, and what they leave open is named. A block that leaves out any location, the
  trusted networks included, is not counted there, nor by CA-001, CA-018 or CA-021; CA-016 still counts one, as
  Microsoft's page allows device code from a specific network location. The Directory Synchronization Accounts role,
  which Microsoft's template leaves out, is no longer an exclusion too many. CA-003 holds administrators to the same.
  CA-004 asks both risk policies for all users, all resources, the high level and one risk each, and counts Require
  risk remediation, which Microsoft now recommends. CA-005, and CA-017 under CISA, no longer count a device offered
  beside MFA. CA-009 asks its two session controls of every administrator role, on all resources, within a day. CA-001,
  CA-016, CA-018, CA-021, CA-022, CA-025 and CA-029 no longer count a policy for a pilot, one app, some guests or some
  clients. UX-007 no longer fails the policy for unmanaged devices that CA-022 asks for. A Conditional Access block
  closes a command-line tool only when it applies to every sign-in (ID-023, EM-025). The CISA SCuBA baseline lets only
  the break-glass accounts out of the policies it judges (`policyExclusions`), and takes a group for theirs only when
  it has ten members at most. Five Maester tests that these checks do not hold are planned again (MT.1012, MT.1013,
  MT.1018, MT.1186, MT.1191), so Maester coverage goes from 229 to 224 of 617, and five that they do hold got a violation
  fixture. CISA's MS.AAD.3.9 is planned too, 100 to 99 of 109: ScubaGear fails a policy that blocks device code flow
  together with authentication transfer. No new permission and no new read.
- Emergency accounts are held to Microsoft's current guidance (2026-11-30): its page on them, dated 2026-06-04. ID-005
  passed on one account and advised a long password stored offline. It now asks for two or more, cloud-only and
  enabled, each a permanent Global Administrator with a passkey or certificate registered: MFA is mandatory for
  Microsoft's admin portals, so a password alone locks the account out. What the run did not read, such as the
  registered methods without Entra ID P1, is no answer. CA-012 asks for the accounts to be left out of every enabled
  policy that blocks or restricts sign-in and applies to them, not only the blocks, and for each account the profile
  names; where it is not known whether a group or role holds them, there is no answer. An account left out through a
  group counts when the snapshot shows the group holds it: a group of those accounts alone is known by the hash of its
  members, so nothing new is read or stored. CA-003 and CA-012 no longer advise a policy of their own for these
  accounts, and CA-034 no longer asks for one. CA-038 takes such a group for a break-glass group too.
- ID-006, ID-008, GV-001 and GV-006 read a setup as it is (2026-11-30). ID-008 failed a tenant that had turned user
  consent off the way Microsoft's page says to, because the list still held the consent policies for resources people
  own; it now reads the entries about people's own consent. A wider policy beside the low-impact one fails, and so, as
  before, does letting Microsoft manage the setting, which allows consent to unverified publishers within Microsoft's
  list. ID-006 failed a role that asks for a Conditional Access authentication context, which Microsoft recommends over
  plain MFA on activation; the collection reads the rule, and the policies say what the context asks. A policy that is
  off or report-only leaves the activation without MFA and fails; one that is not for all users, or leaves out more
  than the break-glass accounts, is no answer, as who is eligible is not matched to it. GV-001 takes a non-interactive
  sign-in for use, but not an attempt that failed, where the run holds the last successful sign-ins, and GV-006 leaves
  out a group that is only eligible for a role.
- Identity, authentication and governance checks that passed what they had not seen, or too little (2026-11-30). ID-007
  counts a service principal that holds Global Administrator through a group. ID-011 reads the application permissions
  on Exchange Online and SharePoint Online, which a new read under Application.Read.All collects
  (`10-exchange-sharepoint-app-permissions`), each judged by that API's own names, and its title says it fails on any.
  Graph's Sites.Manage.All joins its list, beside SharePoint's, and Exchange.ManageAsApp, which opens nothing without a
  role beside it, is off it. ID-017 has no answer on a root domain whose password period was never set, which it passed
  and Microsoft's page gives 90 days (verify what Graph sends). ID-051 counts every role Entra marks privileged. AU-006's share is rounded
  down, so 9,996 of 10,000 is not 100. GV-001 counts the accounts that never signed in, and the share is of the enabled
  members. GV-006 judges each group that gives people a role, not one of many. And no answer in place of a pass:
  AU-008, ID-051, ID-059 and ID-062 where who is eligible for a role was not read, AU-008 where an administrator has no
  row in the registration report, and AU-009 where some of its reads failed.
- Seven Maester tests go back to planned, each with a note saying what the check filed under it does not judge
  (2026-11-30): MT.1081 (ID-003), MT.1204 (ID-047), MT.1223 (ID-052), MT.1210 (ID-051), EIDSCA.AP09 and EIDSCA.CP03
  (ID-035), and EIDSCA.CP04 (ID-009). Maester coverage goes from 224 to 217 of 617.
- A chart draws what nobody read as not read (2026-11-30). A number the evidence did not carry was drawn as 0, and
  several unknowns took the colour of an answer: every guest read as never signed in where sign-in activity was not
  collected, a DNS lookup that failed showed as a missing SPF, DMARC or MTA-STS record and counted as a gap, a krbtgt
  age nobody read showed as 0 days in green, and a device that does not report its disk, its antivirus mode or its
  state was red. Each is now grey and dashed or hatched, says so in words, and is left out of the total, which says
  that too. Ages count from the collection, so a report built a month later says the same. The compliance figure is
  one number everywhere, over the devices with a known state. The limits on the key ages are the ones HY-014 and
  HY-028 judged by. The Privileged Roles card counts privileged roles only, and the inventory's role table says which
  are. The sharing headline and the External Exposure view are filled from the sites that were read. Sensitivity
  labels and subscriptions are named where a tenant has more than one (they showed as ids), and a copy made to share
  hides both. A Global Secure Access profile that does not say its state leaves NET-001 to NET-003 without an answer,
  the users moved from AD to Entra are written by the collector, which counted them and dropped the count (collect
  Entra again), and a vulnerability query that returned nothing is not a count of 0. Charts keep their colours on
  paper, with their numbers in words, and a dark screen prints as the light page. Device Ownership, DLP Policies by
  Mode and the second copies of four charts on Overview and Domains are gone. Sign-ins Through Conditional Access is
  now on Domains alone, so Executive Mode, which shows no domain charts, no longer has it.
- Collaboration answers the contradiction audit corrected (2026-12-01, catalog 2026.12.0). CL-004, CL-006 and CL-026
  pass a tenant with sharing outside the organisation off, which they failed for a domain list, a guest expiry and a
  limit on resharing it has no use for. CL-010 has no answer where the organisation has an allow list and an external
  access policy lets in other domains for whoever it is assigned to, which is not read; nor where the policies were
  not collected. CL-013 is titled for what it judges, anonymous participants and uninvited outsiders, says that guests
  skip the lobby under Microsoft's default, and passes trusted organisations skipping it, as in Microsoft's baseline
  for meetings, only where external access is off or an allow list (no answer where that is not known). It no longer
  counts as Secure Score's meeting_autoadmitusers_v1 and meeting_restrictanonymousjoin_v1 or Maester's MT.1045 and
  MT.1046, which ask for more; the two Maester tests are planned. CL-019 needs Entra ID P1, as the setting does.
  CL-028 says live events were retired on June 30, 2026.
- HY-020 has no answer, where it failed, when too few computers keep their Windows LAPS password in Active Directory
  and Entra ID takes LAPS passwords too, since the check's own advice, Intune, can keep them there (2026-12-01). It
  still fails where Entra ID takes none. Maester's AD-SCH-05, which asks for the schema of the LAPS Microsoft has
  replaced, goes back to planned; with MT.1045 and MT.1046, Maester coverage goes from 217 to 214 of 617.
- Copilot and operations checks say and judge the same thing (2026-12-01, catalog 2026.12.0). CP-003 and CP-017 date
  the oversharing baseline by the Report Date inside the site permissions report of the SharePoint sites, where any
  CSV, XLSX or JSON file copied in that day passed; a date that can be read two ways, or lies ahead, is no answer.
  CP-008, which never had an answer, passes for 90 days from a date recorded with `Set-PostureAttestation -Key
  restrictedDiscoveryReviewedUtc`. OP-001 is titled for the profile answer it reads, and OP-007 for the service it
  looks for; HY-004 and OP-007 say that one missing service fails both. The expiry calendar (OP-006) dates an
  application by the next of its credentials to end, which the Entra collector now writes (`NextExpiry`,
  `LatestExpiry`), where a secret that lapsed years ago beside a valid one was an outage to come.
- The HIPAA and NIST 800-171 baselines no longer promise severity lifts they did not make, nor does the profile's
  question on frameworks, which says where the crosswalk comes from (2026-12-01). Neither framework ranks what it asks
  for. Each CMMC practice has one id, the Level 2 one: the 44 checks filed as L1 are filed as L2, CP.L2-3.8.9, which
  does not exist, is MP.L2-3.8.9 (AZ-007, OP-002), and the AD Recycle Bin (HY-023) is under incident response,
  IR.L2-3.6.1. The crosswalk's "Contingency planning" group is gone, and its "Security assessment" group is there, for
  seven checks (CA.L2-3.12.1 and 3.12.3) it left out.
- Three more tests of Microsoft's Zero Trust Assessment are covered, all of Purview, and one check is built beside a
  fourth (2026-12-01, catalog 2026.12.0). PV-025 asks for an insider risk policy that is on and feeds Adaptive
  Protection (35038), PV-026 for a communication compliance policy that is on, reads Copilot and has a review mailbox
  (35039), and PV-027 for an enforced DLP policy with a rule that works in the browser (35041). PV-024 asks for an
  enforced DLP rule that follows the insider risk level of the person; it is not filed under 35032, which fails a rule
  made with that condition outside the advanced editor. All four are Low, are gated on the licence that brings the
  feature, and say who does not need it: a tenant that holds the licence and has not set the feature up fails a check
  it did not have. The Purview collector reads the communication compliance rules as well
  (`pv-04-communication-compliance-rules`, `Get-SupervisoryReviewRule`), of which it saves whether each reads Copilot
  and never its conditions. On a run made before this version PV-026 has no answer, and PV-024 and PV-025 have one, a
  fail, only where no DLP rule or no insider risk policy is on; PV-027 reads what was already collected. Nothing of it
  has been seen on a live tenant (verify). 35009, 35033, 35034, 35035 and 35036 stay planned, each note saying why.
  Zero Trust Assessment coverage goes from 157 to 160 of 364, and the catalog from 530 to 534 checks.
- The break-glass accounts' test and the stale administrators follow the rest of the catalog (2026-12-01). OP-003 asks
  for a test within 90 days, where it took 180, as Microsoft's emergency access page (2026-06-04) asks and as ID-005
  and CA-012 already advise: a tenant whose last test is between 91 and 180 days old starts failing, unless its
  profile sets `breakGlassTestMaxDays`. ID-059 no longer takes an attempt that failed for use: the last sign-in that
  succeeded counts, and a privileged role holder with attempts alone in the window starts failing. It has no answer
  where no success is on record for any administrator, nor, unless a stale holder is found, on a run made before the
  list held the last success, where it now says to collect Entra again with this version.
- A break-glass test dated in the future no longer passes OP-003, which has no answer and says so (2026-12-01).
  New-PostureProfile refuses such a date, as Set-PostureAttestation does, and its questions leave it blank.
- What Private Access applications publish is read and judged (2026-12-01). NET-028 asks that no application publishes
  a broad or risky destination: a wildcard, a top-level DNS suffix, a range wider than /16, or a name with no domain.
  NET-029 asks that one besides Quick Access publishes one application's addresses and ports, and NET-030 that Remote
  Desktop to a destination published with Kerberos and LDAP asks for phishing-resistant sign-in; where those ports are
  only inside a longer run of ports there is no answer. The application segments are a new read under
  Application.Read.All, and only counts are saved, no host name or address. A read that is refused is named in
  errors.txt and leaves the three without an answer, unless what was read already fails NET-028 or NET-029 (verify
  live whether Global Reader may read them). Who is assigned to Quick Access is looked up first. A refused lookup of
  who a Private Access application or a forwarding profile is assigned to, or of what an assigned group holds, is named
  in errors.txt, where none of them was (NET-016, NET-020, NET-026, NET-027). The catalog goes from 534 to 537
  checks and Maester coverage from 214 to 215 of 617 (MT.1193). Twelve Zero Trust Assessment tests on Global Secure
  Access stay planned, with the reason for each. A tenant without Global Secure Access is not judged.
- Azure network checks are stricter (2026-12-01). A new check, AZ-056 (Low), fails a WAF policy attached to nothing
  that is off or not in Prevention mode, and a gateway policy attached only to a listener or a path rule counts as in
  use in AZ-033 and AZ-034. A Front Door policy on the Standard tier fails AZ-035 and AZ-036, where it had no answer,
  because the tier cannot run the default rules, bot protection or the challenges; AZ-036 also fails a Premium policy
  with rules 500100 and 500110 of the HTTP DDoS rule set both off. AZ-037 asks a Front Door profile with a WAF policy
  for the firewall's log, and a DDoS-protected address for the attack notifications and the flow logs; an address with
  protection of its own that is attached to nothing is read too. A new check, AZ-055 (Low), asks that protected
  addresses send their metrics; where no gap is seen and it is not known whether an address inherits protection from
  its network, neither it nor AZ-037 has an answer. AZ-036, AZ-037, AZ-055 and AZ-056 need a new Azure collection. No new permission. Zero
  Trust 26885, 26889, 27019, 27020 and 27024 are covered, from 160 to 165 of 364, and the catalog goes from 537 to 539
  checks. 25533 (it fails addresses Azure cannot protect), 26883 (it fails a default rule set tuned by turning off one
  rule), 26886 (it asks for a log Microsoft is retiring) and 25541 and 25543 (each asks what two checks answer between
  them) stay planned. Read from Microsoft's pages and tested on made-up evidence only (verify on a tenant).
- A copy made to share holds no name the run knows the customer's objects by (2026-12-01). With `-Redact`, names of
  affected objects, addresses and partner domains were replaced, but a name of one or two characters, one that
  happened to be in the catalog's text, and one inside a sentence (a group in a reason, a policy in a detail, the
  inventory's policies and profiles) came through. The copy is now made from what the run knows: a field that holds a
  name is replaced whole, and every sentence is searched for every name in the run's evidence, however short, with
  ids, Azure paths, security ids and the client folder found too. The catalog's text stays as it is; a word of a
  sentence that is also a name is hidden. Who accepted a risk, and why, is left out. A name with no letter in it, such
  as 0042-01, is hidden too unless it reads as a date, a count or part of something longer. A Defender for Cloud
  recommendation is hidden unless Azure calls it Microsoft's own, which this version collects. The Copy for Support
  blocks and the diagnostics zip lose the same names, and the zip's logs are cleaned field by field. What it cannot
  know, such as a name a service wrote into an error, is in the guide. The private report and every check's answer are
  as before, apart from those blocks.
- Five new Intune checks and two stricter ones (2026-12-01, catalog 2026.12.0), from Microsoft's Zero Trust
  Assessment. EP-051 (High): work apps on phones block or wipe on a jailbroken or rooted device, and on Android ask
  for a certified one (51014). EP-047 (Medium): an assigned account protection policy has Windows LAPS manage the
  account itself, where a Windows device runs Windows 11 24H2 or later (24560). Low, each saying who does not need it:
  EP-048, device control and removable storage policies reach somebody (41051); EP-049, every policy with Disable
  Local Admin Merge sets it and is assigned (41119); EP-050, elevation settings and rules are assigned where a
  subscription includes Endpoint Privilege Management (51001). Stricter: DEV-025 asks that an approval policy names an
  approver group, so a tenant whose policies name none starts failing (51015); UX-025 asks that the default Company
  Portal profile has the organisation name, a support phone number and a support email address, so a tenant with only
  a name or a privacy link starts failing (24823). On an earlier collection DEV-025 has no answer where there are
  policies, and UX-025 none where it passed. Five stay planned, with notes that say why: scope tags (24555), Endpoint
  analytics (24576), Intune terms and conditions (24794), the Defender interface (41049) and Windows diagnostic data
  (MT.1099). New reads, under permissions already used: each approval policy, what each app protection policy does on
  a jailbroken or rooted device (`09-intune-app-protection-device-conditions`), and the settings of unassigned
  settings catalog policies (`09-intune-unassigned-policy-settings`), of which only the device control, removable
  storage and Disable Local Admin Merge settings are saved, and only the last with its value. The catalog policies say
  what kind of target they reach, never which group. Read from Microsoft's pages and tests, and tested on made-up
  evidence only (verify on a tenant). Zero Trust Assessment coverage goes from 165 to 172 of 364.
- What becomes of what Defender finds is judged sooner, and three of Microsoft's Zero Trust Assessment tests and one
  of Maester's are covered by it (2026-12-01): Zero Trust from 172 to 175 of 364, Maester from 215 to 216 of 617, and
  six checks join the catalog. EP-052 (High): no alert of Defender for Identity that marks an account as compromised
  is left open with no remediation recorded (41019). It has no grace period, and says how many are over a day old.
  EP-053 (Low): Defender for Identity alerts are classified, where it raised five or more in 30 days (41022). EP-054
  (Medium): no open mail incident without an owner goes 24 hours without a change (41041). EP-056 (Medium): no device
  leads to both an account of the highest criticality and an ordinary one (MT.1086). Two checks are filed under no
  test, because the test fails tenants that did nothing wrong: EP-055 (Low), discovered devices that can be onboarded,
  leaves out the excluded and transient ones 41045 counts, and EP-057 (Medium), devices with critical credentials and
  no TPM, leaves out the Macs MT.1088 counts. 41061 and MT.1111 stay planned. The reads need no new permission, keep
  counts and never a person's name, and are asked only of a tenant that holds the product; each check has no answer
  until Defender is collected again.
- Exchange and Teams are held to more of what Microsoft and Maester test (2026-12-01). EM-034 takes a preset whose
  rule names every accepted domain as covering everyone, where no other anti-spam policy is judged, as before, and
  asks for the rest of the Standard column: high-confidence phishing in a quarantine only an administrator releases
  from, zero-hour auto purge, and empty allowed lists. EM-037, retitled, asks for Block and such a quarantine in every
  Safe Attachments policy, the built-in one included: Dynamic Delivery, a quarantine policy that lets people act and a
  changed built-in policy move from pass to fail. Microsoft's 41031 and 41034 fail sound tenants beside these, so both
  stay planned. New: EM-049, every part of Teams protection (41114, Medium, Defender for Office 365); CL-030, control
  of a shared screen for colleagues too (Maester MT.1037, Low, Microsoft's default fails). The Exchange collector
  reads the Teams protection policy's switch (`Get-TeamsProtectionPolicy`, saved as `exo-05-teams-protection`, under
  the role it already uses; not seen on a tenant yet, verify). 35007, 35026, 35027 and 35029 stay planned, and their
  notes say why. The Zero Trust Assessment count goes from 175 to 176 of 364 and Maester's from 216 to 217 of 617.
- Microsoft Sentinel and the logs behind it (2026-12-01, catalog 2026.12.0). Three new checks. AZ-057 (Medium) fails
  Log Analytics workspaces with Sentinel on none of them in a tenant whose profile says no SIEM is in place; it has no
  answer where the profile does not say, or names a Sentinel this sign-in cannot see (61002). Two are Low: AZ-058,
  both agent risk logs reach one Sentinel workspace, asked of a tenant with agent identities (61016); and AZ-059, the
  Purview Information Protection solution, asked of a tenant with sensitivity labels (61018). Where the profile names
  another SIEM and no Sentinel workspace is listed, AZ-027, AZ-039 to AZ-050 and the three do not apply, where the
  first two had no answer; a workspace that is there is judged. An answer to the SIEM question that names no product
  (n/a, unknown, not sure, tbd, a dash, or nothing) is no answer for OP-001 and the Sentinel checks, and "no" is none:
  OP-001 passed the words and failed the empty answer. AZ-027 also asks for the Defender XDR solution, which the
  Defender portal installs by itself (verify): a tenant with the connectors alone can start failing (61024). NET-024
  asks for the connection events and the generative AI insights too, and AZ-045 holds the Global Secure Access tables
  to the same retention as the other security tables: tenants can start failing both. The Sentinel step also counts
  the Log Analytics workspaces and, where it lists no Sentinel, asks each whether Sentinel is on, under the Reader
  role already used; it saves each Sentinel workspace's resource id, which a copy made to share hides whole. Read
  from Microsoft's pages, and tested on made-up evidence only (verify on a tenant). Eight tests stay planned, each
  with a note saying what it fails that is sound, or what is not read: 25419, 25420, 41201, 41203, 41214, 61017, 61021
  and 61023. Zero Trust Assessment coverage goes from 176 to 180 of 364, and the catalog from 552 to 555 checks.
- An answer to the profile's SIEM question that names no product (no, n/a, unknown, not sure, tbd, a dash) no longer
  reads as a product in the checks a SIEM covers (2026-12-01): ID-014, EP-025, EP-038, EP-053 and EP-054 are judged
  where the first three said "Covered by n/a". Such a tenant can start failing them.
- OP-009 takes a day of Secure Score history without its score or a maximum above zero for unread, never for a score
  of zero or a day that was not there (2026-12-01). The check has no answer where the newest day is one, where a day
  does not say its date, or where an earlier one could have been the best; a fall seen in the days that were read
  still fails, and says how many those are.
- A copy made to share hides whole the resource id of the event hub a log is sent to and of a policy assignment's
  definition (2026-12-01).
- A copy made to share hides a name without a letter after the word port where it has a hyphen (port 0042-01); port 22
  stays (2026-12-01). The guide says what keeps a number after a word such as group or device.
- Conditional Access held to Microsoft's current pages, second look (2026-12-01). CA-004, CA-009, CA-022 and CA-025 no
  longer count a risk policy or a session limit that leaves out a location, a trusted one included. CA-016 counts a
  block on device code sign-in that leaves out a location only in the case Microsoft's page gives, Android devices in
  a named IP network beside a block on every other platform; a block that leaves out the trusted locations now fails.
  CA-001 lists no policy when it passes. CA-036 now asks that Conditional Access itself asks for MFA to register or
  join a device, for all users, as Microsoft's page does: a tenant that asks through the device setting alone, or not
  at all, fails, where it passed. CA-029 says why it still fails app protection offered beside the approved client app
  grant: Microsoft's page (2026-05-29) says policies with that grant are still enforced. CA-019 says the same and no
  longer asks for an edit Microsoft does not allow: since June 30, 2026 such a policy can be turned off or deleted,
  and not changed, so it asks for a new policy with the app protection grant before the old one goes. New: CA-040 (Low),
  for tenants that hold Defender for Cloud Apps, asks for a session control that does more than watch. The catalog goes
  from 555 to 556 checks and Zero Trust Assessment coverage from 180 to 182 of 364 (21872, 41080). Eleven more of its
  tests and two of Maester's were read again and stay planned, with the reason in the notes. No new permission and no
  new read.
- Roles, PIM and accounts, held to a stricter bar (2026-12-01). ID-001 counts everyone eligible for Global
  Administrator or in a group that holds it, service principals included, and passes at most four, as Microsoft asks
  for fewer than five, with two people holding it for good; it fails tenants it passed, and the CISA SCuBA baseline
  allows eight. ID-003 counts a synced account that is only eligible for a role in every baseline. ID-006 fails an
  approval of Global Administrator that names no approver. ID-047 also fails an agent left disabled. ID-062 also fails
  a guest in one of the 67 Control Plane roles, known by their ids. HY-003 is judged in every tenant, so a cloud-only
  one with a federated domain moves from not applicable to fail. New: ID-083 (Low, no PIM notification about a
  privileged role goes to nobody), ID-084 (Medium, PIM's alert for stale accounts, leaving out a break-glass account
  that signed in within 90 days; filed under no reference) and ID-085 (High, PIM's alert for roles assigned outside
  PIM). The new reads are the two PIM alerts (`04-pim-alert-stale`, `04-pim-alert-outside`, Graph beta, under
  RoleManagementAlert.Read.Directory, which the app already asks for), and `04-pim-role-policies` carries the number
  of approvers and the six other notification rules; a run made before has no answer there. ID-001 and ID-003 have no
  answer where they passed when who is eligible was not read. A summary of the role holders that is missing, or does
  not carry its lists, no longer reads as every group read, for each check on role holders. ID-081, ID-084 and ID-085
  have no answer from an alert that never ran, or that is active and names nobody. Whether ScubaGear counts service
  principals was not checked (verify); ID-001's limit counts them. Not seen on a live tenant with Entra ID P2
  (verify). Coverage goes from 99 to 100 of CISA's 109 (MS.AAD.7.1), from 217 to 220 of Maester's 617 (MT.1025,
  MT.1031, MT.1081) and from 182 to 187 of Microsoft's 364 (21814, 21817, 21818, 21829, 61014), and the catalog from
  556 to 559 checks. 21771, 21811, 21816, 21836, 21955, MT.1028 and MT.1029 stay planned, and their notes say why.
- Applications: owners, redirect addresses and single sign-on (2026-12-01). ID-071 fails an owner of an application
  that holds a directory role who is not assigned that role, where any owner failed it: Microsoft's page on
  application owners asks for at least two where possible, so owners who are assigned the role pass, and one who is
  only eligible fails, because owning the application uses the role without activating it. It leaves Maester's
  MT.1078, which fails any owner. A tenant whose owners are all assigned the role moves from fail to pass, and
  evidence that does not name the owners, or say whose members were read where a group holds a role, has no answer.
  GV-010 asks for two owners, where it asked for one (minimumApplicationOwners in the profile). ID-024 also counts
  application permissions on Exchange Online and SharePoint Online. ID-045 and ID-046 no longer count a SAML token
  encryption key (usage Encrypt) as a credential. New: GV-018, an application with single sign-on open to every
  account (Zero Trust 21869), and ID-086, an app registration with a redirect address that has a wildcard, uses plain
  http or is on a URL shortener. One new read under a permission the app already has, Synchronization.Read.All (step
  Application provisioning), not seen live yet (verify). Zero Trust goes from 187 to 188 of 364, Maester from 220 to
  219 of 617, and the catalog from 559 to 561 checks.
- Three more reference tests are covered, two of Microsoft's Zero Trust Assessment and one of Maester, and three
  checks are built beside others (2026-12-01, catalog 2026.12.0). GV-019: no access package policy lets everyone
  outside in, whether or not anyone can ask through it now (21875). GV-022: every guest has a sponsor (21877, Low): it
  fails most tenants with guests older than the feature or made by SharePoint sharing. DEV-043 takes None only
  (MT.1091): a tenant on Selected, where the people chosen become local administrators of the computers they join,
  goes from pass to fail. Filed under none: GV-020, a policy that reaches guests asks for approval (Microsoft's 21879
  reads beta properties from v1.0 and so fails nobody, verify); GV-021 (Low), policies for people inside end access by
  an expiration or a repeating review, automatic assignment left out, because Microsoft offers no expiration on it and
  its 21878 fails it; and ID-087, no application Entra ID Protection flags is left without a decision for a week,
  counted from the last change of its risk, or confirmed as compromised and still on, which fails at once (Workload ID
  Premium). A tenant with the policies GV-019 to GV-021 look for, or with such an application, fails a check it did
  not have. Two new reads, with no new permission: the guests with a count of their sponsors (`06-guest-sponsors`,
  User.Read.All) and the risky service principals (`11-risky-workload-identities`,
  IdentityRiskyServicePrincipal.Read.All, on the app since 2026-11-29; asked for only where a subscription holds
  Workload ID, or does not say what it includes, and not attempted where the subscriptions were not read, so a tenant without it has no failed read in Run Health). The access package policies also say whether
  they ask for approval and whether they assign automatically. On a run made before this version GV-022 and ID-087
  have no answer, nor GV-020 and GV-021 where a policy turns on the new fields. None of it has been seen on a live
  tenant (verify). 21861, 21862, 21863, 21866, 21878, 21879, 22124, 22659, MT.1024 and MT.1108 stay planned, each note
  saying why. Zero Trust Assessment coverage goes from 188 to 190 of 364, Maester from 219 to 220 of 617, and the
  catalog from 561 to 566.
- CA-019 passes the step Microsoft documents away from the approved client app grant (2026-12-01). Microsoft's page
  (Migrate approved client app, 2026-05-29) moves policies that use only that grant to "Require approved client app or
  Require app protection policy". A policy that offers app protection as one of its choices no longer counts; one that
  needs the old grant, alone, together with another control, or as a choice without app protection, still fails. With
  both controls and no grant operator in the snapshot there is no answer, unless another policy fails. CA-029 is
  unchanged and still fails app protection that is one choice beside the old grant, so one policy is no longer the
  same finding twice. Maester fails the step, so MT.1072 is planned, with a note that names CA-029: coverage goes from
  220 to 219 of 617.
- Who is eligible for a role when PIM was refused is settled by the run's subscriptions in a tenant with more than one
  (2026-12-01). The list was read as one object, so a tenant with several subscriptions and no licences in the profile
  had no answer to ID-003 and the other checks that ask, or one that did not name the licence. The other places that
  pipe a list reader are written the safe way, and a test fails on the pattern anywhere in the module.
- The report has four new charts, and several of the others say more (2026-12-01). Report-Only Policies shows what
  turning each report-only Conditional Access policy on would have done to the sign-ins read, and to how many people.
  Privileged Access takes the place of Privileged Roles: for each privileged role held, by whose word it is privileged,
  how many people hold it for good and how many only when they need it, and what activating it asks for, with Global
  Administrators' share against ID-061's limit. Sign-ins to Look At First counts legacy protocol attempts, risky
  sign-ins, administrators let in with a single factor and addresses that look like a password spray. Secure Score Over
  90 Days draws a point a day with Microsoft's averages. A count nobody read says not read or at least, never zero; a
  chart whose file is missing is named under the charts with the file; report.md has the tables; in a copy
  made to share, these two charts hide the names of the policies and of the roles the tenant made. The other charts: accepted risks and checks another
  product covers are counted apart from passes, the crosswalk shows counts in place of shares, Windows builds are
  grouped by release, the lowest Defender for Cloud scores come first, incidents show the high-severity ones beside the
  rest, critical vulnerabilities list the ten on the most devices, a step of a normal sign-in is not drawn as a
  failure, the score over time marks a change of check catalog, part days are named, the attack surface rules say when
  another product covers them, and the tiles for groups and app registrations are gone.
- Five more charts (2026-12-01). Intune Coverage by Platform shows, for each platform, the devices, how many are
  compliant, and whether there is a compliance policy, a device risk level, enterprise Wi-Fi, update policies and a
  block on personal enrolment. Defender Plans Against What They Protect counts each Defender for Cloud plan on, off
  with something to protect, off with nothing to protect or not read, with the ten subscriptions that have the most
  gaps. Data Protection by Workload shows DLP, automatic labelling and retention for Exchange, SharePoint, OneDrive,
  Teams and devices (how Purview returns a policy's locations is (verify) on a tenant). What Lapses Next puts the
  next 180 days on a strip: federation certificates, Apple's certificate and tokens, subscriptions, Message Center
  dates, and application secrets and SAML certificates by month. Where This Run Stands shows, for CISA SCuBA, Maester
  and Microsoft's Zero Trust Assessment, how many items pass, fail, have no answer or have no check here; it is not
  the reference's own result. The months come from two small summaries the Entra collector now writes from the pages
  it already reads, so What Lapses Next has them after a new Entra collection; no new request and no new permission.
  report.md has the tables. In a copy made to share, Defender Plans hides the subscription names, and What Lapses Next
  the federated domains and the Apple tokens' names.
- An application Graph sends without its secrets or certificates is not read, never one with none (2026-12-01). The
  collector leaves out of its row what rests on them and counts it in the two summaries What Lapses Next reads, whose
  counts then say at least. OP-006 has no answer where nothing it read is near its date and such a registration, or a
  SAML application without its keys, is in the list, and says at least this many where something is. ID-044 counted such a
  registration as one with no certificate and could pass on it: it has no answer, or a finding that says what was not
  read. ID-010, ID-043, ID-045 and ID-046 have no answer on such a list.
- Every check names the MITRE ATT&CK techniques it helps stop or detect, or says why it names none (2026-12-01). 157
  checks did neither: 28 now name techniques and 129 carry the reason (`noAttack`, a sentence in the catalog; a check
  has one of the two, never both, and the catalog test fails on a shipped one with neither). Techniques come
  from the whole of release 20.1, which stays the pin, and a reason that says no technique fits is about the whole
  release too. Six are new to `attack.json`: T1052.001 and T1091 (EP-048), T1219.002 (CL-023 and CL-030), T1498
  (AZ-038), T1499.002 (AZ-034 and AZ-036) and T1666 (AZ-054). Five existing mappings are corrected: AZ-038 named T1190
  for floods, CL-023 named T1213.005 for control of a shared screen, and AZ-034, AZ-036 and AZ-053 named password
  spraying (T1110.003) for password stuffing, which is T1110.004; the first two now name the flood too. The
  ATT&CK Coverage view lists every check under its technique. It listed the first eight and gave the rest as a count,
  so a check under a technique with many was not there by name; the rest are now in a fold. The 28 count toward their
  techniques, so a tenant where one fails can see a technique turn into a gap. No check's answer, severity or score
  changes.
- The remediation plan says what else a project waits on, and holds it back only for the checks that wait (2026-12-01).
  Each project names the licence its checks are gated on, and the role, permission or service their remediation asks
  for; the page, report.md and findings.json (`requires`) show the ones the failing checks of the run need. A wait on
  another project may be for some checks only, so a risky application no longer waits for MFA. Two projects are new,
  Privileged accounts on their own devices and Incidents and alerts worked, with checks that sat under Defender for
  Endpoint and waited there for devices to be enrolled, and ID-082 (accounts left when somebody leaves) is with joiners,
  movers and leavers. The descriptions name what the checks added since 0.4.0-alpha ask for. A test fails when a check
  needs a licence its project does not name.
- A brief an AI can plan from (2026-12-01). Every report now writes ai-brief.md, and share/ai-brief.md with `-Redact`
  (`-Format Brief`, part of the default): one Markdown file with instructions to the AI, the questions to confirm
  (every prerequisite the run could not settle, profile answers left empty or at odds with the evidence, reads that
  failed, assumptions the plan makes), the environment as known, the target by domain, the remediation plan with
  everything each project needs, and the ids as a small JSON block. The module sends it nowhere (docs/guide.md, section
  8d). A role counts as held only when an enabled account has it, and a subscription whose list of plans is empty
  brings nothing; both are questions otherwise, with the reason. Fixed with it: the goals in profile.json were not
  read, so the licence recommendation always used the core goals; a goal the report does not know is left out, and the
  report says so. A copy made with `-Redact` hides the part number of a licence the report does not know, which a
  check's reason, the Licensing view and the expiry calendar named, and keeps one it knows whole. The demo's subscriptions list the plans they bring.
- One bad value in the list of service principals no longer stops a whole domain (2026-12-01). A SAML certificate date
  that is not a date, or an owner count that is not a number, stopped every governance check, and the date every
  operations check; it now leaves GV-008 or GV-010 with no answer, and the expiry calendar (OP-006) says what it lacks.
  And EM-043 and EM-044 have no answer where a subscription lists a service plan without its id, which read as a plan
  that is neither Exchange nor Defender for Office 365 Plan 2.
- The commit guards no longer take four of Microsoft's JSON annotations for a mail domain (2026-12-01): `nextLink`,
  `deltaLink`, `count` and `bind`, each written after `@odata.` in exactly that case and with nothing more to the name.
  Every other domain is judged as before, an address beside one of the four included; `odata.id` stays refused, since
  it could be a real domain. Nothing in the module changes.
- What the first live run of 0.4.1 showed (2026-12-01):
  - A check that needs a licence the tenant does not hold is not applicable, with the same "Requires ..." reason,
    where it was not evaluated; it counts in no score, as before. The tenant's licences are the profile's list, or,
    without one, what the subscriptions carry when `01-subscribed-skus.json` was read whole. Unknown licences gate
    nothing, and neither does a licence the subscriptions cannot show: SAM, which has no known service plan, or a
    suite (E3, E5, Business Premium, Entra Suite) while an enabled subscription is one the report does not know, or
    a feature whose service plan a subscription carries under its name with a suffix the report does not list. The
    government plans Microsoft lists for Intune, Defender for Office 365 Plans 1 and 2, Information Protection and
    eDiscovery Premium (INTUNE_A_GOV, ATP_ENTERPRISE_GOV, THREAT_INTELLIGENCE_GOV, RMS_S_PREMIUM_GOV,
    EQUIVIO_ANALYTICS_GOV) are read as those features (verify against Microsoft's service plan reference). Run Health names a licence the profile lists that no enabled subscription carries, with what they do
    carry; a licence a suite carries counts, whatever a suspended subscription beside it says, and one the
    subscriptions cannot show is never named.
  - The PIM alert checks (ID-081, ID-084, ID-085) are not applicable where no enabled subscription carries Entra ID P2
    or Entra ID Governance, whatever the profile lists, instead of asking for a scan the tenant cannot run. Where a
    subscription that could carry them does not say its state or its plans, they have no answer.
  - The Defender for Identity alerts are asked for with `$filter` and `$top` only, as Microsoft's page documents the
    list (verify): the run had 500 eight times on the request with `$select` and the evidence in it. A server error
    that outlasts the retries now says "Microsoft's service failed (500) on each of N tries" and reads in Run Health as
    a service error to collect again. An advanced hunting query the service refuses (400) says why in words: a table
    or column the tenant's advanced hunting does not have, or the query as written, with Microsoft's own message.
    Why the query for devices exposed to the internet was refused on that tenant is not known yet (verify on the
    next live run, which now records Microsoft's reason).
  - The progress line says "Microsoft asked to slow down" only for 429, 503 or an answer with Retry-After; a 500, 502
    or 504 reads "Microsoft's service failed (500), trying again". The same for Azure, Power BI and Power Platform.
  - The copy made to share hides the tenant id and every id the redaction key holds wherever it stands, the links to
    Microsoft's Defender portal in the Secure Score table (`&tid=`) included.
  - The copy made to share keeps Microsoft's values: every property of the Graph documents the Entra collector saves
    whole is listed as a name or not (a value such as `notRequired` was hidden as a policy name), and a value a check
    prints from a known set (`required or notRequired`, `all, selected or none`) is never hidden.
  - "To complete this assessment" says the Azure checks wait on the profile, which says `azure: none`, and how to
    change it, where it said the domain was skipped as not applicable.
  - The second live run (2026-12-01) found why the query for devices exposed to the internet was refused: the
    tenant's DeviceTvmSoftwareVulnerabilitiesKB has no EpssScore column (Business Premium with the Defender Suite;
    which plan brings it is not known, verify). The step now asks advanced hunting for the columns it reads first,
    and where one is missing saves which and sends no query. EP-041 then has no answer and says which column the
    tenant lacks; it is not a failed step, and an empty list read without the column never passes.
  - The same fault one level down: EP-041, EP-042, EP-056 and EP-057 read keys inside NodeProperties, a dynamic
    column of ExposureGraphNodes whose keys getschema cannot list (the exposure score and the high-risk vulnerability
    insights of a device, whether its Credential Guard is misconfigured, the criticality level of a user). A key
    Microsoft does not send reads as nothing, a filter on it keeps no row, and the check passed on an empty answer.
    Each step now also counts the nodes of each kind its query reads and how many carry each key, and writes the
    counts beside the rows (`NodeKeys`). An empty answer from a graph that has such nodes and none carrying a key, or
    from a file without the counts (any run before this one), now has no answer and names the key. A graph with no
    node of the kind still passes, as before, and a device found still fails. Which keys Microsoft sends on which plan
    was not seen on a live tenant (verify). EP-043 (critical assets waiting for approval) is unchanged: the key it
    reads is the finding itself, so no count can tell a key not sent from nothing waiting.
  - A refused Graph request says Microsoft's reason where the response held one after a header of JSON
    (x-ms-ags-diagnostic) or in `innerError` or `details`: the same run read "Microsoft gave no reason" for a 400 whose
    reason the Defender portal showed. Where the SDK places the headers on a live 400 was not seen (verify).
  - EP-052 is not applicable on a tenant the profile calls cloud-only where nothing collected shows an on-premises
    Active Directory (the directory, read whole, says it does not sync; no Defender for Identity sensor; no AD
    collection) and Defender for Identity raised no alert in 30 days. Defender for Identity watches on-premises Active
    Directory. A hybrid profile, one that does not say, a directory not read or read in part, or any of those signs
    leaves the check as it was.
- CI runs the analyzer and the suite on PowerShell 7.4, the oldest release the module supports (2026-12-02). The
  manifest asks for 7.4, but every CI runner and every local run had a newer pwsh. A new job downloads 7.4.22,
  stops unless the archive's SHA-256 is the one pinned from the release notes, confirms that the steps after it run
  that version, and runs the same build as the test matrix. Raising the manifest's minimum fails a test until the job
  moves with it. Nothing in the module changes.

## 0.4.0-alpha (2026-11-24, never published; its changes first ship in 0.4.1-alpha)

The short version, for someone coming from 0.3.0-alpha. The entries under it say what changed and why.

- The catalog went from 204 checks in 13 domains to 424 in 16 (catalog 2026.11.3). User experience and network
  access are new domains, and Azure, email, devices, identity and hybrid each have more checks.
- The report draws what it used to list: outcomes, charts, sign-in flows, a licence recommendation, an inventory, and a
  card for each failed check that says what was found and what users will notice when it is fixed.
- A check is judged only on evidence it has. A check whose evidence file is missing has no answer; it never passes
  and never fails. Not yet held to this, among others: a property missing from a file that was read, and a read that
  failed but still left a file (see Known in this release).
- The report holds no long list in memory, measured on a made-up tenant of 300,000 users. Collection is not yet held
  to the same: for example, the per-user MFA read keeps a member list, PnP returns the SharePoint site list whole,
  and a Resource Graph answer is held whole (see Known in this release).
- A run that stops carries on: after a failed step, after a sign-in that ended, and in Azure Automation after the
  three-hour limit.
- Evidence collected elsewhere has one way in. The two Windows collectors ship with the module, and "To complete
  this assessment" in the report says who has to run what and where to bring it.
- The consent changed. Two permissions are gone, eight read-only ones are new, and the scheduled run no longer holds
  full control of SharePoint unless asked. An admin consents again once; until then each new read says which
  permission it lacks.
- Azure, Teams and Power Platform are read through a second app with an approval of its own, because Microsoft
  offers no read-only permission for those three. The TenantKeep app now holds read-only permissions on every API.
  A tenant that approved an earlier version removes the older grants with one script.
- Run against a live tenant with a normal sign-in and through the scheduled run. Not yet seen live: the five new
  reads through the scheduled run's identity (Azure keeps its old token for up to a day; a run without them says
  which permission it lacks), the reads that need Microsoft 365 E5, the two that need a tenant that syncs from
  Active Directory or federates a domain (Defender for Identity health, a federated domain's certificate), and the
  Windows AD collector's changes on a real domain.

Known in this release, found by the second pre-release review and to be fixed in 0.4.1:

- The CISA SCuBA baseline is a crosswalk from CISA's policy ids to TenantKeep checks, not a ScubaGear result. At
  least these fifteen policies are marked covered by a check that holds a lighter bar than the policy, so the
  crosswalk can show a pass where ScubaGear shows a fail: MS.AAD.1.1, 2.1, 2.3, 3.1, 3.5, 3.6, 3.7 and 8.2,
  MS.EXO.1.1, MS.SECURITYSUITE.1.1, 3.1 and 5.2, and MS.SHAREPOINT.1.1, 1.2 and 1.3.
- A property missing from an evidence file that was read can be judged as if it held the usual value, so about 35
  checks can pass or fail on something Microsoft did not return. As far as we have seen, Microsoft returns these
  properties today; the case is a changed API or a renamed field.
- A read that fails can still leave a file that is judged. When the Conditional Access policies cannot be read, the
  snapshot saves an empty list: the Conditional Access checks pass or fail as if the tenant had no policies, and a
  comparison with the night before reports every enabled policy as deleted. A partly refused read of the Intune
  settings is judged as complete, and a refused read of Azure's classic administrators is saved as none when the
  refusal's message holds the digits 404, as a subscription id can.
- The Graph wrapper takes a POST to any address, and the function that sends Azure Resource Manager requests takes
  any method. What the module sends through them is reads: through the wrapper, its POSTs are batches of GETs,
  advanced hunting queries and lookups by id; through the Azure function, every request is a GET but the Cost
  Management query. The tests do not yet hold this. They read the source a line at a time, so they miss a method
  passed in a table of parameters, the form the Azure function is called with, and they do not check where a marked
  POST goes. The TenantKeep app's sign-in holds read permissions only, so Graph refuses a write made with it; a
  scheduled run's identity, a Connect-MgGraph session and the Azure sign-in can hold more. 0.4.1 will make both
  functions refuse anything but those reads.
- Collection holds lists with a row per user: the per-user MFA read keeps each member's id and name while it
  runs, and with -FullPerUserMfa a failure late in a large tenant reads it again from the start. Other lists are held
  whole while they are collected: PnP hands over the SharePoint site list at once, and a Resource Graph answer is
  gathered whole before it is saved.

What changed:

- ID-015 counts a high-risk user an administrator confirmed as compromised (2026-11-24). It counted only users still
  at risk, so a tenant whose high-risk users had all been confirmed as compromised, and then left that way, passed
  "No high-risk users left unaddressed". The affected list says which users were confirmed.
- The product docs and Start-PostureRun's help say what reaches outside the customer's environment (2026-11-24),
  where they said nothing travels back: the confirmation page an app approval lands on receives the tenant id and
  the approved permissions, the trial link carries the tenant id, and the mail checks' DNS lookups go to the
  machine's resolver. The security review says what the read-only tests do not yet catch.
- The crosswalk view says it is not the framework's own assessment (2026-11-24), and the SCuBA baseline's
  description no longer says severities are raised, which they are not.

- A refused read says whether a permission or a role is missing (2026-11-23). Microsoft answers "forbidden" for
  both, and Run Health gave both pieces of advice at once: on a live run a Global Administrator was told to get a
  reader role for the BitLocker step, in a tenant that had approved the app before that step's permission was
  added to it. Approving the app again cleared it there. The run now records which of a step's permissions the
  sign-in did not carry. When one is missing the row reads "Needs a permission", says a Global Administrator
  approves the app again, and links to where. For a managed identity it names the grant script, and for a
  Connect-MgGraph session the scopes to connect with. When the sign-in carries them all, the row says a
  permission is not what is missing and names the roles. A run whose sign-in could not be read says what it
  said before.
- The managed devices flow chart draws in the same order every time (2026-11-24). Its tallies were kept in a table
  whose order changes from one PowerShell process to the next, so the same evidence drew its bands and listed
  its rows differently on each render. The largest flow comes first, and equal ones go by name.
- Run Health says how to read the two Teams app settings (2026-11-24). A run that was not started with
  -TeamsAppSignIn cannot make those two reads, and their rows said "Nothing to grant, and collecting again says
  the same", with the switch named only in the folded message: on a live run that read as a fault nobody had
  fixed. The rows now read "Needs the Teams sign-in" and give the command, Resume-PostureRun -Collector Teams
  -TeamsAppSignIn, and the page no longer says that none of its rows is fixed by collecting again. A run that
  asked for the sign-in and was refused by the tenant's Conditional Access says what it said before.
- The inventory's Device Management Partners lists the partners a tenant has set up (2026-11-23). Intune answers
  with every partner it can connect to, used or not: a tenant with none showed 28 rows, each with the state
  unknown and a last heartbeat of 01/01/0001. Those are left out and counted in one line, a heartbeat that never
  came reads "never", and a date reads as a date.

- Twelve checks on AI agents (2026-11-23, catalog 2026.11.3), read with three new permissions, all read-only by
  name: AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All and AgentIdentityBlueprintPrincipal.Read.All.
  Microsoft lists agent identities, their blueprints and the blueprints' service principals only with these. An
  admin approves the TenantKeep app again once; until then the three lists are named in Run Health with the
  permission each lacks, and the checks have no answer.
  - Collected (`10-agent-*`): for each agent identity, blueprint and blueprint service principal, whether it is
    enabled and how many owners and sponsors it has, never who they are; for each blueprint, what its credentials
    and redirect addresses look like and whether it passes on everything it holds; the agents' user accounts; and
    the Conditional Access policies that name agents, read from the beta form of a policy because the v1.0
    snapshot does not carry those conditions. No secret, certificate, address or filter rule is saved.
  - Every agent and blueprint has an owner (ID-047) and a sponsor (ID-048). No disabled agent is left behind
    (ID-049) and none has lost its blueprint or its agent (ID-050). No agent holds a privileged directory role,
    assigned, eligible or through a group (ID-051), or a high-privilege Microsoft Graph application permission
    (ID-052). Blueprints pass on only the permissions they name (ID-053), require assignment where they expose
    roles (ID-054), have no wildcard or plain-http redirect address (ID-055), and keep credentials current, few
    and short-lived (ID-056). Conditional Access blocks agents that are not approved (CA-030) and agents at high
    risk (CA-031); both pass in a tenant with no agents.
  - A part Graph refuses is left empty and named, and its check has no answer: the owners, the sponsors, or what a
    blueprint passes on. A tenant where the agent list itself was refused is not failed for lacking a policy.
  - From Maester's agent tests and Microsoft's Zero Trust Assessment. Left for later, with the reason in the
    reference map: unused agents (how an agent appears in the sign-in report is not yet seen live), custom
    security attributes on agents (a further permission), and the agent registry.
  - Not yet seen live: every one of these reads. (verify) that Graph answers `$expand=sponsors` on the three
    lists, and whether Global Reader may list agents or the role Microsoft names, Agent ID Administrator, is
    needed. The scheduled run reads with the permissions alone.
- Three things a live run showed (2026-11-23).
  - The Azure step "Network diagnostic settings" was answered BadRequest: Resource Graph refused its query, which
    computed a column named kind and filtered on it. The query now only lists firewalls, gateways and CDN profiles,
    and the collector decides which count.
  - A person who signed in through the TenantKeep app and lacked a permission was told to grant it to "the
    identity" with the scheduled run's script. The Graph SDK reports that sign-in as a token it was handed, and
    everything but its own delegated sign-in was read as an application. The advice now says to approve the app
    again, and names the identity only for a scheduled run.
  - A tenant that approved the app before a permission was added had no way to get the link again. The collection
    now prints it once, after the permissions it found missing.
  - An administrator who had just been given the free Microsoft Fabric licence was still refused by Power BI, and
    all the run could say was that the account had no licence. Power BI's refusal, `UserNotLicensed`, does not say
    whether the account has no licence or has one Power BI has not taken up yet (verify: which of the two it was is
    not confirmed yet). The run now reads the licences Entra shows on the account that signed in
    (`me/licenseDetails`, its own and nobody else's) and says which it is: no licence with Power BI in it, one with
    Power BI switched off or not ready, or one that is in place, where the thing to do is sign in to the Power BI
    portal once and collect again. Microsoft gives no time for a new licence to be taken up.

- The report's Checks Explorer keeps a check id on one line (2026-11-23). In a window narrower than about 1,300
  pixels the id broke at its hyphen, AU- over 001.
- A wide table no longer pushes the page sideways in a narrow window (2026-11-23). Below 760 pixels wide, which is
  the report in half a laptop screen, a table wider than the window scrolls inside its own box. Before, seven of
  the fifteen views scrolled the whole page sideways there. The report is made for a desktop or laptop screen;
  wider windows and print are unchanged.
- A report opened at a view's link, `report.html#ca`, starts at the top of that view (2026-11-23). It used to start
  at the section and slide up. The demo build now takes a picture of eleven views, not six.
- The licence recommendation knows Microsoft's 2026 licences (2026-11-23), from Microsoft's service plan list as
  downloaded that day and its announcements.
  - Microsoft 365 E7 and Agent 365 are licences it can recommend. E7 is E5 with Microsoft 365 Copilot, Microsoft
    Entra Suite and Agent 365, and a check that asks for E5 is met by it.
  - Microsoft 365 E5 includes Endpoint Privilege Management, Enterprise App Management and Cloud PKI since 1 July
    2026, and E3 includes Intune Plan 2, Remote Help and Advanced Analytics. An E5 tenant that ticked "elevation on
    request" was told to add the Intune Suite it already had. Microsoft's list does not show these plans on the
    suites themselves yet, so the data says where each comes from and is marked to be checked on a tenant.
  - Two goals to tick: Copilot in the apps people work in, and AI agents registered, governed and watched.
  - A suite that would bring a product nobody asked for is passed over when something else does the job. Without
    this, E7 covering everything meant an E3 tenant with two gaps was told to move to E7. E7 is recommended when
    each product it adds is wanted or already held.
  - The Entra Suite add-on made for tenants with Entra ID P2 is offered only where P2 is held or comes with the
    same recommendation; an E3 tenant was offered it.
  - Beside the recommended combination the Licensing view lists up to two others that cover the same goals, under
    "Other Ways to Cover the Same Goals": E7 beside E5 with its add-ons, a suite beside the add-ons that do the
    same. The report does not say which is the better buy; the reader takes them to a partner and compares. They
    are in the order the rules give, never by price, also when a price file chose the recommendation. A move that
    would take away something the tenant has, or to a suite that closes none of the gaps, is not listed. They are
    in report.md and findings.json too.
- The Trend view counts from the day the earlier evidence was collected (2026-11-23). It used to say "since" the
  time the earlier run was last evaluated, so an old report built again today made the trend start today. Each run's
  record now carries its collection time. The demo build takes a picture of the Trend view from an earlier run of
  the same made-up tenant, which is built for that picture alone.
- The guide has pictures and the footprint page has diagrams (2026-11-23). `docs/guide.md` shows eleven views of the
  report at the steps that produce them, each from the sample report of a made-up tenant. `docs/footprint.md` opens
  with what runs where and as whom, drawn: a run on your machine, the scheduled run, the sign-in apps, what Kainor
  holds, and the on-premises collector. The pictures are served from the website, so on GitHub they appear once the
  site carries them.
- The licensing view counts the seats someone paid for (2026-11-23). Licences Microsoft gives away, such as the
  million free Fabric seats most tenants hold, were counted among the paid seats nobody uses, which made that number
  a million. They are now left out of the count and its bars, and kept in the table, marked. A licence is shown by
  its name with its part number beside it. The list is `licensing/free-licences.json`, and a licence holding a
  million seats or more is treated the same whether or not it is listed.
- In a narrow window a table's columns keep a width their words can be read at (2026-11-23), and the severity pill
  in Do Today keeps its own height beside a title that wraps.
- Your Administrators (2026-11-23): a group or an application that holds a role no longer has an empty grey chip
  under its name where a person has a sign-in name, and a last sign-in date stays on one line.

- Two checks on devices that reach your data (2026-11-23, catalog 2026.11.3), from evidence already collected.
  - Every platform with managed devices has a compliance policy that is assigned (DEV-027). A policy assigned to
    nobody does not count, an iPad counts as iOS, and a platform with no devices needs no policy.
  - Phones reach your data only through protected apps (CA-029): an enabled Conditional Access policy that requires
    an app protection policy on iOS and on Android, in one policy or two.
  - OP-006 already warned about Apple enrolment tokens within 30 days of expiry and is now credited with Maester's
    test of the same thing. Zero Trust Assessment coverage goes to 199 of 364, Maester to 207 of 613.
- Seven checks on application credentials and access (2026-11-23, catalog 2026.11.3), with no new permission.
  - App registrations: any that still sign in with a client secret (ID-043), and any with a certificate valid for
    longer than 180 days from start to end (ID-044, the limit is a threshold).
  - Service principals: a secret or certificate added to the service principal itself, where nobody looks (ID-045,
    a SAML signing certificate is not counted), and a credential added to a Microsoft application, which has no
    routine reason and is a known way of keeping access (ID-046).
  - Enterprise applications published by another organisation that every account can sign in to because they ask
    for no assignment (GV-012).
  - Tenant restrictions block other organisations by default (ID-042), and a named location is marked trusted
    (CA-028).
  - The Entra collection saves three more fields for these: the longest validity of an app registration's
    certificates, and how many secrets and non-signing certificates sit on each service principal. ID-044, ID-045
    and ID-046 say "collect again" for evidence from before.
  - Six Zero Trust Assessment tests and three Maester tests are covered by these: Zero Trust Assessment 195 of 364,
    Maester 204 of 613.
- Six checks on the rest of the Defender Antivirus policy (2026-11-23, catalog 2026.11.3), from Maester's tests of
  it and from the Intune policy settings the run already collects. EP-005 asked for real-time, cloud, PUA, sample
  submission and a schedule. These ask for the remainder, each as "an assigned policy sets this", because a setting
  left at its default is one a local administrator can change.
  - What is scanned: archives, mail, scripts, removable drives and network files (EP-026, which lists the ones no
    policy turns on), and behaviour monitoring with scanning in both directions (EP-027).
  - Cloud protection: block level High or above and an extended timeout of 30 seconds or more (EP-028).
  - Upkeep: signatures checked before a scan and updated every four hours or fewer (EP-029), quarantined malware
    kept 30 days or more, or until removed (EP-031). The numbers are thresholds.
  - Exclusions come from policy alone: local admin merge is off (EP-030).
  - Thirteen Maester tests are covered by these. Five more are marked out of scope with the reason: mapped drive
    scanning, processor load, quick scan time and the two catch-up scans are performance and scheduling choices,
    and neither value makes a device safer. Maester coverage goes from 188 to 201 of 613.
- Six checks from settings the run already collects (2026-11-23, catalog 2026.11.3): no new read, no new
  permission.
  - Passkeys: people may add one themselves (AU-012), and key restrictions are enforced and name at least one kind
    of key (AU-013). Both are judged only where passkeys are on. How many kinds of key are named is kept, not which.
  - Microsoft Authenticator one-time codes are off (AU-014), with no answer where the policy does not say.
  - Guests sign in again within a day (CA-025): an enabled policy that reaches guests, by name or through all
    users, with a sign-in frequency inside the threshold, 24 hours unless the baseline says otherwise.
  - Workload identities: a policy that blocks the ones Microsoft rates risky (CA-026) and one that holds them to
    named locations (CA-027). Both need the Workload Identities licence and say so without it.
  - Five Maester tests and three Zero Trust Assessment tests are covered by these: Maester 188 of 613, Zero Trust
    Assessment 189 of 364.
- Twenty-one checks on Global Secure Access (2026-11-23, catalog 2026.11.3), from Microsoft's Zero Trust Assessment
  and two of Maester's tests. The
  network domain had four: which traffic profiles are on, whether a filtering policy exists, and signaling. These ask
  whether what was set up reaches anyone and what it does.
  - A policy counts only when it applies. A security profile applies when it is on and is either the baseline
    profile or handed out by a Conditional Access policy; a link counts when it is on. Web filtering (NET-005),
    TLS inspection (NET-009), file and prompt policies (NET-013, NET-014) and the cloud firewall for branch
    offices (NET-015) are each judged that way, and NET-005 lists profiles that hold policies and reach nobody.
    Threat intelligence (NET-012) is asked of the baseline profile itself, since it is the floor for everyone.
  - What filtering blocks: Criminal activity, Hacking and Illegal software, by a policy that applies (NET-008). The
    baseline profile, which is the only one Copilot Studio agents use (NET-007). A profile handed out by Conditional
    Access (NET-006).
  - TLS inspection upkeep: a certificate that is expired or within 90 days of it (NET-010), and bypass rules of
    your own that nobody has changed for 90 days (NET-011). Both periods are thresholds.
  - Who it reaches: forwarding profiles that are on with nobody assigned (NET-016), Private Access applications
    with nobody assigned (NET-020), and Private Access applications no Conditional Access policy asks multifactor
    authentication (NET-021) or a managed device (NET-025) for.
  - What Conditional Access is told: universal tenant restrictions, tagging and a default that blocks (NET-017), a
    policy that names the compliant network (NET-018), and no policy that turns continuous access evaluation off
    (NET-019).
  - Running it: a private network for Intelligent Local Access (NET-022), deployments that did not fail (NET-023),
    and the network access logs sent to a workspace (NET-024, from the Azure collector's read of the Entra
    diagnostic settings).
  - Four new evidence files, `gsa-04` to `gsa-07`, and more in `gsa-01` and `gsa-03`, all with the permission
    already held (NetworkAccess.Read.All). Saved: names, states, kinds, counts. Not saved: host names in a rule, who
    is assigned to anything, a certificate. The collection moved into a file of its own with a test against a
    stand-in Graph.
  - Not read, and said so in the reference map: private network connectors and connector groups (four tests).
    Microsoft Graph lists them only with Directory.ReadWrite.All, a write permission, and the app this report signs
    in to holds read-only permissions only. The TLS inspection failure rate needs a query of the traffic logs, which
    the report never reads.
  - Zero Trust Assessment coverage goes from 161 to 186 of 364 tests, and two Maester tests are covered. Not yet
    seen live: every one of these reads.
    They are Graph beta, written from Microsoft's documentation and its own assessment tool, and have not been run
    against a tenant that holds Internet Access or Private Access. A read that fails leaves its setting empty and
    the check without an answer.
- Twelve checks on how Microsoft Sentinel is set up (2026-11-23, catalog 2026.11.3), from Microsoft's Zero Trust
  Assessment. Until now the catalog asked one thing of Sentinel: whether it receives Entra, Microsoft 365 and Defender
  XDR (AZ-027). These ask what a workspace does with what arrives.
  - Detect: a detection rule turned on beyond Fusion (AZ-039), threat intelligence indicators (AZ-043), behaviour
    analytics on with a data source in every workspace (AZ-042), and the tables detection reads kept on the
    Analytics plan (AZ-050).
  - Respond: an automation rule that is on and not expired (AZ-040), and one that runs a playbook, with every
    playbook a rule runs turned on (AZ-041).
  - Keep and watch: 90 days to hand and a year in total on the security tables, with both figures as thresholds
    (AZ-045), and Sentinel's own health and audit events (AZ-044).
  - Use: a watchlist (AZ-046), saved hunting queries or bookmarks (AZ-047), a workbook (AZ-048) and a data collection
    rule (AZ-049) for every workspace.
  - One new evidence file, `az-22-sentinel-settings`: a row per workspace with counts and the names of settings,
    never a rule's query, an indicator or a watchlist's contents. Read with the Reader role the Azure collector
    already uses. A part that cannot be read is named in the row, and the checks that need it have no answer for
    that workspace instead of reading it as zero.
  - Following the reference, some checks ask it of one workspace (a team often has one that matters and others for
    testing) and some of every workspace; each check says which.
  - A new project in the remediation plan, Microsoft Sentinel that detects and responds, after the one that
    connects the logs.
  - Zero Trust Assessment coverage goes from 149 to 161 of 364 tests. Not yet seen live: the property paths of
    these reads, and where the health diagnostic setting sits (the collector looks on Sentinel's own health
    resource and on the workspace).
- The TenantKeep app is read-only on every API, and a second app reads Azure, Teams and Power Platform
  (2026-11-23). Three APIs offer no read-only permission, only one to act as the signed-in administrator: Azure
  Service Management, the Teams admin API and the Power Platform admin API. Until now the TenantKeep app held those
  beside its Graph reads, with the module's request entry points as the limit. That was not enough for an app that
  is shared with TenantKeep On-Call and described as holding read permissions only: a refresh token for an app can
  be redeemed for any API an organisation granted that app, so one broader permission anywhere on it reaches every
  tenant that approved it. What changed:
  - `app.json` names Microsoft Graph and Power BI (Tenant.Read.All, optional) and nothing else. The test that
    guards it has no exceptions left: every scope is a sign-in basic or read-only by its name, on every API.
  - `app-services.json` is a second registration, TenantKeep Posture for Azure, Teams and Power Platform, which
    Posture alone signs in to. It holds the three permissions (Power Platform's optional, from a link of its own)
    and the Graph sign-in scopes, with no Graph read. `deploy/setup/New-PostureClientApp.ps1 -AppJsonPath
    TenantKeep.Posture/app-services.json` registers it.
  - `Connect-PostureSession -Services` is the second sign-in, as the same account in the same tenant, with its
    refresh token held apart from the main one. `Start-PostureRun` makes it by itself when a run reads one of the
    three. Graph is asked first whether the organisation has the app, so a tenant that never approved it sees no
    second browser window: the three are skipped with the link, and the rest of the run is the same. An organisation
    that approved the app without one of the APIs gets the link for that one.
  - A sign-in that ends during a long run is renewed for the app it belongs to. When the second app's sign-in is
    the one that ended, Azure, Teams and Power Platform stop and everything else carries on.
  - `deploy/setup/Remove-PostureStaleGrant.ps1`, for a tenant that approved an earlier version: it removes every
    delegated permission the TenantKeep app holds there that its published manifest no longer names, keeps every
    one it does name, and says when the tenant is clean. `-WhatIf` only lists. Taking a permission off a
    registration does not take it away from an organisation that had approved it, so this has to be run in each
    such tenant, by its own administrator.
  - The note on the shared registration was 1,090 characters and Entra accepts 1,024, so the first live update
    was refused whole and changed nothing (2026-11-23). The note is shorter, `New-PostureClientApp.ps1` now says so
    before it asks Graph for anything, and a test holds all three manifests to the limit.
  - Seen live 2026-11-23: the second sign-in works, and Azure and Power Platform read through it. The Teams module
    refused a Graph token of one app beside a Teams token of the other ("ApplicationIds must match in the provided
    token"), so it is now handed two tokens of the second app. That app's Graph token carries the sign-in and
    nothing else, is kept apart from the run's own, and no Graph read goes through it. Not yet seen live: Teams
    read with that pair.
- Six checks on Azure network security (2026-11-23, catalog 2026.11.3), from Microsoft's Zero Trust Assessment,
  read through Resource Graph with the Azure permission already held. Azure Firewall denies what threat
  intelligence and intrusion detection flag (AZ-031) and, on Premium, inspects encrypted traffic (AZ-032).
  Application Gateway WAF policies in use block, read request bodies and run the default rules (AZ-033) and defend
  against bots and floods (AZ-034); the same two for Front Door WAF (AZ-035, AZ-036). A policy attached to nothing
  is not judged, a tenant with none of the resource gets no answer with the reason, and what is saved is flags and
  counts, not the rules. Eighteen more of the assessment's tests now name a check. They need an Azure collection
  made with this version.
- Two more Azure network checks (2026-11-23). Firewalls, web application firewalls, Front Door profiles and
  DDoS-protected addresses keep their logs: one of each resource's diagnostic settings sends a log category
  somewhere (AZ-037). Public IP addresses in use have DDoS protection, their own or their virtual network's
  (AZ-038); the network is worked out from what the address is attached to, and an address that cannot be placed
  is unknown, not unprotected. One Zero Trust Assessment test is marked as having no read: routing through the
  firewall is answered only by a long-running POST per network interface, which the module does not send.
- A Power BI refusal for a missing licence now gets advice that names the licence alone (2026-11-23, from the
  first live run): a Global Administrator was being told to get the Fabric Administrator role as well.
- A sixteenth domain, Power Platform and Power BI (2026-11-23, catalog 2026.11.3), with fifteen checks and two new
  collectors. It is optional, and each product is approved from a link of its own: Power BI's permission on the
  TenantKeep app, Power Platform's on the second app (the entry above). A tenant that has not approved one is told
  so, with the link, while the rest of the run is unchanged.
  - Power BI (`-Collector PowerBI`, BI-001 to BI-008): Publish to web, guest access, inviting outside users,
    service principals and their profiles, resource key authentication, R and Python visuals, sensitivity labels.
    One read of the Fabric admin API with Tenant.Read.All, which is read-only by name. The account needs Fabric
    Administrator and a Power BI or Fabric licence (the free one counts); an account without one is answered
    `UserNotLicensed`, and the run says what to do about it.
  - Power Platform (`-Collector PowerPlatform`, PP-001 to PP-007): who may create environments, trial environments
    and Power Pages sites, sharing apps with Everyone, DLP policies on the default and on every other environment,
    tenant isolation. The settings are on Power Platform's older admin API, which has no read-only permission and
    no read-only role, so the second app holds its one permission and the module keeps the run to reads: three
    GETs and the one POST Microsoft made the way to list tenant settings, from a single file with a test of its
    own. For the same reason a scheduled run does not read Power Platform.
  - Seventeen policies of CISA's SCuBA baselines for the two products are now accounted for: fifteen by a check,
    one out of scope with the reason, one planned. SCuBA coverage goes from 82 to 97 of 109 policies.
  - `deploy/setup/New-PostureClientApp.ps1` registers each API on its app and prints the link for it. Nothing a
    tenant approved for Microsoft Graph is asked for again.
  - A scheduled run can read Power BI, and it is opt-in: `deploy.ps1 -IncludePowerBI` sets one variable,
    `Grant-ManagedIdentityGraphRole.ps1 -IncludePowerBI` puts the identity in a security group and grants it
    nothing, and a Fabric administrator names that group in the tenant setting for read-only admin APIs.
- Ten more checks, seven of them on Conditional Access (2026-11-23, catalog 2026.11.3), all from evidence already
  collected. Authentication transfer is blocked (CA-018). No policy asks for the retired approved client app grant
  (CA-019). User risk and sign-in risk sit in separate policies, since a policy with both applies only when both
  are met (CA-020). Unknown device platforms are blocked (CA-021). Unmanaged devices get a browser session that
  ends (CA-022). Office 365 limits what an unmanaged device can do (CA-023). Every enabled policy targets something
  (CA-024). The MSOnline PowerShell module is blocked (ID-040). People do not read their own BitLocker keys by
  self-service (ID-041). Passkeys must prove what kind of key they are (AU-011). Each is a Maester or Zero Trust
  Assessment test that had no check.
- Six more checks on mail protection (2026-11-23, catalog 2026.11.3), from the settings Microsoft's ORCA tool tests
  and Maester carries, all in the Exchange evidence already collected. Anti-spam policies quarantine what Microsoft
  recommends: bulk threshold, actions for spam, bulk, high-confidence spam and phishing, quarantine kept 30 days,
  safety tips, the advanced spam filter options off (EM-034). Spoofed mail is marked and moved out of the inbox
  (EM-035). Impersonation detections are quarantined, with no trusted senders or domains (EM-036). Safe Attachments
  holds back what it cannot clear, and Safe Documents allows no click-through (EM-037). No mail flow rule sets the
  header that skips Safe Attachments or Safe Links (EM-038; needs an Exchange collection made with this version,
  which saves the header a rule sets). No individual senders on the anti-spam allowed list (EM-039). A policy is
  judged only when it can apply: where a preset security policy covers everyone, the default and custom policies
  reach nobody and are left alone, and a preset policy's own values are never second-guessed. EM-030 now also
  fails a Safe Links policy that leaves mail between colleagues unchecked. 26 more Maester tests and 10 more Secure
  Score actions now name a check.
- Eleven more checks from settings the run already collects (2026-11-23, catalog 2026.11.3), each one a Maester
  or Zero Trust Assessment test that had no check. Several have no switch in any admin center, and the
  remediation gives the Microsoft Graph PowerShell line. Entra: only administrators can create tenants (ID-030)
  and security groups (ID-031); creating Microsoft 365 groups is limited to the people you choose (ID-032); nobody
  gets an account with an email address alone (ID-033); administrators cannot reset their own password by
  self-service (ID-034); risky consent requests go to an administrator (ID-035); group owners cannot consent to
  apps for their groups (ID-036); admin consent requests reach a reviewer and expire (ID-037); smart lockout stops
  guessing within ten tries (ID-038); guests cannot own Microsoft 365 groups (ID-039). Sign-in: people can report
  an MFA prompt they did not start (AU-010), which needs an Entra collection made with this version. Where a tenant
  never changed a group of directory settings, Microsoft's default is the answer when it is documented (smart
  lockout, group creation, guest owners) and the check has no answer when it is not (group owner consent).
- AU-002 now asks for what its title always said (2026-11-23): Authenticator shows the app name and the sign-in
  location, each to everyone and not to a pilot group. A tenant that shows the app name only moves from pass to
  fail; the catalog's change list says so, so the trend does not call it a new failure.
- Twelve more checks (2026-11-23, catalog 2026.11.3), from the SCuBA policies that were still open and the Maester
  and Zero Trust Assessment tests beside them. Purview: at least one DLP policy blocks, not only reports (PV-010); a
  DLP policy that blocks tells the person why (PV-011); the six built-in alert policies for a hijacked mailbox or
  connector are on (PV-012) and are emailed to someone (PV-013). Teams: meeting recording is off unless a policy
  grants it (CL-027); live events are not always recorded (CL-028); custom apps are off unless approved one by one
  (CL-029). Conditional Access: registering a sign-in method is protected (CA-017). Entra: handing out a
  privileged role alerts someone (ID-026), and so does activating one (ID-027); new client secrets are refused on
  applications (ID-028); application secrets and certificates have a maximum lifetime (ID-029). Two reads are new,
  both on permissions the app already holds: the tenant's app management policy
  (`policies/defaultAppManagementPolicy`) and the Teams global live events policy. The role settings were already
  read; the saved row now says, for each of the three alerts, whether the default recipients get it and how many
  further addresses do, as counts and never the addresses. PV-013, CL-028 and ID-026 to ID-029 need a collection
  made with this version. Under the CISA SCuBA baseline three of the checks are held to CISA's stricter reading
  through thresholds: a managed device to register a sign-in method, and an address beyond the default recipients
  for the role alerts. Two SCuBA policies are marked out of scope with the reason (MS.TEAMS.1.4, a convenience, and
  5.1, whose instruction is to leave Microsoft apps on). SCuBA coverage goes from 68 to 82 of 109 policies.
- Thirteen more checks from settings the run already collects (2026-11-23, catalog 2026.11.3), each one a policy of
  CISA's SCuBA baselines, a Maester test or a Secure Score action that had no check. Identity: only administrators
  can register applications (ID-025). Email: no sender domains on the anti-spam allowed list (EM-029); Safe Links
  checks links first, records clicks and allows no click-through (EM-030); the connection filter's safe list is off
  (EM-031); the anti-phishing safety tips are on (EM-032); contacts and calendar detail are not shared with every
  outside domain (EM-033). Collaboration: Teams channels do not accept email (CL-020); Anyone links give view access
  only (CL-021); a one-time code sign-in is repeated within 30 days (CL-022); outside participants cannot take
  control in a meeting (CL-023); people who dial in wait in the lobby (CL-024); SharePoint refuses legacy
  authentication (CL-025); guests cannot share items they do not own (CL-026). Each has no answer, not a pass,
  when its setting was not in what was read. EM-030 and EM-032 count as covered where the profile names a
  third-party email gateway, like the Defender for Office 365 checks beside them. CL-022 needs a SharePoint
  collection made with this version: the collectors now save the two settings it reads. SCuBA coverage goes from
  55 to 68 of 109 policies.
- New check PV-009 (2026-11-23, catalog 2026.11.3): an email takes the sensitivity label of its attachment. A file
  labelled Confidential that is attached to an unlabelled message otherwise leaves with no label and no encryption.
  The check passes when an enabled label policy has the setting, applied automatically or as a recommendation, which
  is what Microsoft's Zero Trust Assessment asks for (its test 35014). The Purview collection now saves each label
  policy's settings; a run collected before that has no answer for this check and says to collect Purview again.
  The setting's name in the saved file is as Microsoft documents it (verify on the first live Purview collection).
- The catalog is measured against Microsoft's Zero Trust Assessment (2026-11-22).
  `checks/references/zero-trust-assessment.json` lists the 364 tests of release 3.1.0. 110 are covered by a check and
  251 are planned, each with a note: the largest groups are Global Secure Access detail, Azure network security,
  Microsoft Sentinel configuration and settings in policies the run already collects. Three are out of scope (a
  licence held, and Security Copilot capacity). `build.ps1 -Task ZeroTrustData` rewrites the list from a release.
- The catalog is measured against Maester (2026-11-22). `checks/references/maester.json` lists the 613 tests of
  Maester 2.3.0 in five families: its own tests (220), the Entra ID configuration tests (EIDSCA, 44), the Defender
  for Office 365 ones (ORCA, 67), exposure management (12) and Active Directory (270). 116 are covered by a check and
  197 are planned, most of them single settings in policies the run already collects. 300 are out of scope: 47 are
  Azure DevOps, and 253 are Active Directory tests that read a count or a list for a person to look at and judge
  nothing, or that watch replication health. `build.ps1 -Task MaesterData` rewrites the list from a Maester release.
  Maester's CISA tests are the SCuBA policies above, and its CIS tests are left out because CIS benchmark content is
  licensed.
- One app for everything TenantKeep reads (2026-11-22). The sign-in app is now named TenantKeep and is shared with
  the TenantKeep On-Call app for what that reads; the client id is unchanged, and so is every consent already given.
  `app.json` lists what Posture asks for under `resources` and what On-Call asks for under `sharedWith`. Nothing on
  the app can write: every write lives in a separate On-Call app, and a test fails if a scope that could is added
  here. (On 2026-11-23 that was made true of every API, not only Graph: see the entry on the second app.) Two things changed in the sign-in because the app is shared. The link an unapproved tenant is given now names
  Posture's permissions one by one (the older link approved everything registered, which would now include On-Call's
  reads, a LAPS password and a BitLocker key among them). And the browser step asks only to sign the admin in; what
  the organisation approved is fetched with the refresh token, which can show no prompt. In a tenant that uses both
  products a token for either carries what was approved for both; Microsoft issues one set of permissions per app.
  `New-PostureClientApp.ps1` finds the registration by its client id, so the new name renames it. Run live on
  2026-11-22: the registration was updated, and Microsoft showed the approval screen for the one link that names the
  permissions of all three APIs.
- A remediation plan (2026-11-22). Recommendations gains a flow chart under the Roadmap lanes. The lanes still sort
  findings by risk; the plan says what has to happen first. The checks are grouped into 42 projects, every check in
  exactly one (`checks/projects.json`), each naming what it needs first and what it is better after, with the
  reason. For a run, the projects with something to fix sit in columns by the order they can start: the first column
  can run side by side, and an arrow leads to each project that waits. A project waiting on something the run could
  not judge is told to check it first. Highest Risk Only dims the rest. The same plan is in words under the chart, in
  `report.md` and in `findings.json` (`plan`).
- The catalog is measured against CISA's SCuBA baselines, policy by policy (2026-11-22). A new file,
  `checks/references/cisa-scuba.json`, lists all 109 policies of ScubaGear v2.0.0. 55 are covered by a check; 53 are
  planned, each with a note on what it needs (17 of them Power BI and Power Platform, which need permissions the app
  does not hold yet); one applies to US federal agencies only. A test fails when a policy has neither a check nor a
  reason, or when a check names an id CISA no longer has. That found 13 checks filed under ids CISA has renumbered or
  moved (the Defender for Office 365 policies went from MS.EXO to MS.SECURITYSUITE); they now carry the current ones,
  and CL-013 is filed under the lobby policy it judges, not the one about requesting control. A check can name
  further policies in `references.scuba`. `build.ps1 -Task ScubaData` rewrites the list from a ScubaGear release.
- Every open Secure Score action, by product (2026-11-22). Under Top Secure Score Improvements in Operations, a list
  that opens shows every action Microsoft still scores as open in the tenant, under the product it belongs to, with
  the points to earn and Microsoft's link. The last column opens the check in this report that judges the same
  setting, with its answer; the rest are marked Microsoft's only. It reads what a run already collects. A new
  collection also saves each action's product (`Service` in `def-06-secure-score-controls`); older evidence falls
  back to the category. Checks name the actions they overlap in a new optional catalog field,
  `references.secureScore`: 62 checks name 103 of Microsoft's actions. Microsoft publishes no list of the ids, so
  `checks/references/secure-score.json` keeps the 461 a tenant's own control list showed, and a test fails when a
  check names one that is not there. `build.ps1 -Task SecureScoreData` adds the actions of another run's list (ids
  and titles only). An action no check names still reaches the report from Microsoft's own evaluation.
- The licensing advisor recommends one combination (2026-11-22), in place of a list of options to compare: licences
  to add, or a suite to move to with the add-ons it still needs. Each licence comes with the goals it covers, what it
  brings and what needs it first; a move says what it takes the place of and what stays. The search no longer stops
  at three add-ons, brings what an add-on needs first (ID Governance needs Entra ID P1), and never takes away a goal
  the tenant meets today. Licences held today where one includes all of another are listed. `findings.json` carries
  `licensing.advice.recommended` in place of `options`.
- `New-PostureReport -PriceFile`, or `TENANTKEEP_PRICE_FILE` (2026-11-22): a licence price file of your own lets the
  advisor choose between combinations that all work by the lowest total for a user. The module ships and fetches no
  prices, and nothing of the file reaches a report: no amount, total or comparison, in the page's data either. The
  console and `logs/licensing-basis.json` say which file was used, what it assumes and whether it is more than 35
  days old. Without a file, or when one licence in the comparison has no figure, the choice is on function alone.
  Guide, section 8e.
- Executive Mode is a short view (2026-11-22): the Overview, Recommendations and the domain scorecards, without the
  technical detail. It used to hide two tabs and some columns, and read like the full report. A link to a view it
  does not have lands on the Overview. `-Template Executive` opens the page that way; the button switches.
- `Start-PostureRun -TeamsAppSignIn` (2026-11-22) reads the two Teams app settings the one sign-in cannot: the
  org-wide app settings and each app's availability, which CL-014 goes by. The Teams module reads them with a token
  no permission of the TenantKeep Posture app provides, so with the switch it signs in by itself, with a device
  code, when the run reaches Teams. The session must be the run's tenant and account. Without the switch the two
  steps say "Not readable with this sign-in" and name the switch.
- The Teams module's own sign-in when Conditional Access refuses it (2026-11-22, from the first live run): a tenant
  that blocks device code sign-in answered AADSTS53003, and the run then advised entering the code again and would
  have asked a second time for the second read. Now it says once that the tenant's policy refused the sign-in, as a
  read this sign-in cannot make with nothing to collect again, and puts the run's own Teams session back. On Windows
  the switch signs in through a browser window instead of a device code (not yet run live); elsewhere the Teams
  module offers only the code.
- A logo on the report and an icon on its browser tab (2026-11-22). The TenantKeep mark by default. In a licensed
  tier the organisation's own logo and icon take its place, read from its Entra company branding when the branding
  has them (`01-company-branding-logos`; pictures only, by their first bytes, and never above half a megabyte). A
  logo named in brand.json still wins, and `preparedBy.icon` is new there for the tab. A copy made with `-Redact`
  never carries the organisation's logo, and a report prepared under another name shows no TenantKeep mark.
- The second process names the step it is on from its first step. The line under the run's progress bar said
  "starting" for as long as the first step took, which for Purview is the longest one.
- The ATT&CK view has a section for each tactic, folded until asked for, with its techniques across the page. A
  column for each tactic left the short ones beside the long ones with holes under them. A tactic's bar above
  opens its section, and the tactics sit beside their donut.
- Microsoft 365 Backup (OP-008) has an answer where no Azure subscription pays for it. Backup is paid for through
  Azure and no other way, and the run already reads which subscriptions pay for Microsoft 365 services: when every
  subscription answered and none was billed for Backup in the last 30 days, the check fails saying so (and that a
  subscription the account cannot see is not counted), and Graph is not asked. A tenant without Backup had an
  error row for a read Microsoft refuses and a check with no answer.
- The charts sit in even rows (2026-11-22). Cards were pinned to the top of rows as tall as their tallest card, so
  a short card beside a tall one left a hole under it. The cards of a row now share a height, with "View the
  checks" along the bottom edge. The three layered-ring cards have a row of their own on the Overview, "Defence in
  Depth", with the rings above their list: beside it, every layer wrapped to three lines and the card stood twice
  as tall as its neighbours. A donut's legend stays beside it and wraps its own words. The opening cards and the
  six outcomes fill their rows.
- The Domains tab opens on the scorecards. The charts follow, a section for each domain, folded until asked for,
  with one button to open or fold them all. Printing opens them.
- Run Health lists every source an assessment can draw on and where the run stands with each: collected, not
  collected, or not needed here, with the kind of tenant that would need it. "To Complete This Assessment" speaks
  only when a check waits for something, so a run that lacked nothing explained nothing, and a reader could not
  tell "not needed for this tenant" from "nobody told me" about the Active Directory read or the SharePoint site
  permissions report. The rows are data, in the completion block of the catalog.
- Four fixes from the first run of this version against a live tenant (2026-11-21):
  - Azure Lighthouse delegations (AZ-030) were asked of a Resource Graph table that does not exist, and Azure
    answered Bad Request. The table is `managedservicesresources`.
  - Microsoft 365 Backup (OP-008) told a Global Administrator to grant a role they held and collect again. Microsoft
    refuses the read to this sign-in even with the permission consented, in a tenant without the service at least;
    it documents these reads for backup controller applications. With the permission on the sign-in the step now
    says "Not readable with this sign-in", with nothing to grant, and OP-008 says the same. Where the policies can
    be read and only the service's status is refused (it is behind `BackupRestore-Control.Read.All`, which the
    module does not ask for), the status is recorded as not read: a workload without an active policy still fails
    the check, and three active policies with an unknown status have no answer.
  - The two Teams reads for app centric management cannot be made with the one sign-in: the Teams module wants a
    token the sign-in does not carry. Run Health now says "Not readable with this sign-in" with nothing to grant,
    and CL-014 has no answer from such a run. It used to fall back to the old app permission policy, which a tenant
    moved to app centric management no longer goes by.
  - `Start-PostureRun -Client contoso` means the client named contoso under `~/tenantkeep/clients`, as it does on
    `Resume-PostureRun`. It was a path and nothing else, so a bare name started a second client folder in whatever
    directory the admin was in, without the licence of the real one. A folder that exists where you are, and
    anything written as a path, is still that folder.
- The second process no longer writes over the progress display (2026-11-21). Exchange and Purview collect in a
  process of their own, and it listed its files on the console the main process was drawing its progress on: lines
  ran into each other and the bar looked stuck. It is quiet now, and the main process says how many files it wrote
  when it ends.
- The per-user MFA count moves with every batch. It was redrawn every 500 accounts, so a sample of 1,000 stood at
  "20 of 1,004" for most of the step.
- The closing lines of a run, and Run Health in the report, offer `Resume-PostureRun` only when collecting again
  can change something. With nothing but missing licences and reads Microsoft does not give the sign-in, they say
  so.
- Five new read permissions on the consent, and what they read (2026-11-21, catalog 2026.11.2). All are read-only
  delegated scopes on Microsoft Graph, added together so a tenant consents again once. A tenant on the earlier
  consent keeps working: the five reads fail with the permission named, and the report's "To complete this
  assessment" says to consent again.
  - `DeviceManagementRBAC.Read.All`: Intune's own role assignments, scope tags and multi-admin approval. DEV-025,
    a multi-admin approval policy exists; DEV-026, no role that can change things is assigned over every device
    and user.
  - `SecurityIdentitiesHealth.Read.All`: Defender for Identity health issues, read on tenants that sync from a
    domain. HY-034, none is open.
  - `ServiceHealth.Read.All` and `ServiceMessage.Read.All`: what Microsoft has open for the tenant, listed in Run
    Health and judged by no check; and the Message Center posts with a date to act by. OP-011, none is inside the
    warning window.
  - `Domain-InternalFederation.Read.All`: for each federated domain, when its token-signing certificate runs out.
    On the expiry calendar (OP-006); the certificate itself is never kept. This is the narrower of the two
    permissions that read it (`Domain.Read.All` is the other).
- The managed identity's grant script lists the same five as application roles.
- `build.ps1 -Task AttackData` writes `attack.json` with the same line endings on Windows as elsewhere, and four
  tests no longer depend on how the platform ends a line (the first Windows CI run of them failed on that alone).
- `deploy/automation/deploy.ps1` stopped right after the template deployment whenever the Azure CLI had something to
  say first ("A new Bicep release is available"): the notice was read as part of the JSON. The CLI's warnings and
  notices are now shown and kept out of what is parsed, there and in the four other places that read its output
  (the Purview setup script, the release setup script, licence signing and the integrity manifest). A deployment
  that stopped this way had applied the template and nothing after it; running the script again finishes it.
- A run made of several collections into one folder (the scheduled run, a resumed run) no longer repeats one
  collection's news under the next. A missing scope is warned about only when a collector in that call reads with
  it, and the closing line counts the steps that failed since that collection began and is left out when none did.
  The first scheduled run after new roles were granted printed eight scope warnings and "7 step(s) failed" under
  "collect (Exchange)", none of them Exchange's.
- The sign-in line `deploy.ps1` prints before the grant script now carries `RoleManagement.ReadWrite.Directory` when
  the deployment includes posture. The grant script refuses without it, so a first deployment that followed the
  printed line was turned away. The grant script's last line now says what the scheduling guide says: Azure keeps a
  managed identity's token for up to a day, so a job started sooner may run without the new roles.
- `build.ps1 -Task AttackData` prints each mapping to fix on a line of its own before it fails. The weekly upkeep
  report read them out of the error text, which PowerShell wraps to the console's width, so a long one arrived cut
  (and a test of it failed on Windows, where the console is 120 columns wide).
- A calendar with nothing near its date has no answer when a federated domain's signing certificate could not be
  read.

- Ten new checks from reads that need no new permission (2026-11-21, catalog 2026.11.1).
  - OP-009: Secure Score against its best day in the 90 Microsoft keeps, as a share of the maximum. A fall of more
    than five points means something was undone.
  - OP-010: subscriptions in their grace period, suspended or locked out.
  - DEV-024: Intune certificate connectors that Intune calls inactive, or that had been silent for more than three
    days when they were read.
  - ID-024: applications that hold Graph application permissions and have not signed in for 90 days. Applications
    made in that time are left out, and a holder the run cannot find is never counted as in use.
  - AZ-029: the share of the resources Azure Policy evaluated that break no policy, with the assignments most
    resources break.
  - AZ-030: Azure Lighthouse delegations that give another tenant more than read access, or whose roles could not
    be read.
  - EM-028: whether Exchange Online rejects Direct Send. No answer where the environment does not have the setting.
  - CL-017, CL-018, CL-019: how long a deleted user's OneDrive is kept, OneDrive sync limited to the organisation's
    own domain-joined computers (hybrid tenants), and idle browser sessions signed out. All three from the Graph
    read of the SharePoint settings the run already makes.
- The expiry calendar (OP-006) gains Apple Automated Device Enrollment tokens, trial subscriptions and
  subscriptions in their grace period. A paid subscription in good standing is not on it: its date is its next
  renewal.
- New evidence: `01-subscriptions`, `10-app-signin-activity`, `09-apple-ade-tokens`, `09-certificate-connectors`,
  `def-06-secure-score-history`, `az-03-policy-compliance`, `az-03-policy-noncompliant-assignments`,
  `az-17-lighthouse-delegations`; `exo-01-orgconfig` gains `RejectDirectSend`. The demo tenant has the Microsoft 365
  ones.

- "To complete this assessment" (2026-11-21). A run that lacked a piece said so check by check, in forty reasons
  that each named a script path. The report's overview now opens with one row for each missing piece (the Active
  Directory read, the SharePoint admin read, the site permissions report, a domain that was skipped, steps that
  failed and the permissions the sign-in lacks): how many checks wait for it, who can add it, where, the command
  with this run's paths in it, and the command that brings the result back. The run prints the same rows when it
  ends. The rows are data in checks/catalog.json (`completion`), so a new check adds no code to the report.
- A site permissions report saved straight into the client folder's `imports/` is filed by the next run, with
  the checks `Import-PostureSharingReport` makes. A CSV of something else there is left alone.
- A run says how big the tenant is before it collects: users, devices and groups from three small reads, and for
  a large tenant how many requests the long lists are, that per-user MFA is read as a sample, that OneDrive
  sites are not listed, and that the run can be stopped and resumed.
- Run and client folders are the owner's alone on macOS and Linux (mode 700). They were created readable by every
  account on the machine. docs/footprint.md says what is in them and what Windows does.

- `Export-PostureCollector` (2026-11-21). The two scripts that run on a Windows machine, the Active Directory read
  and the SharePoint admin read on Microsoft's own shell, lived in the repository and had to be found there. They
  now ship inside the module, and `Export-PostureCollector -Kind ActiveDirectory|SharePoint -Run <run>` writes one
  to a folder with a RUN-ME.txt: who runs it, where, the exact command with the run's tenant filled in, and the
  command that brings the result back.
- One way in for evidence collected elsewhere. `Start-PostureRun` and the Automation runbook copied the client
  folder's `hybrid/ad-*` files into a run as they were; they now go through `Import-PostureEvidence`, with its
  check of every file against the collector's bundle.json. A folder that fails is not used, and Run Health says why.
- Active Directory evidence is checked against the tenant. Nothing tied an AD read to a tenant, so a consultant
  with twenty client folders could put one client's domain controllers into another client's report. One of the
  forest's UPN suffixes must now be a domain the run's tenant has verified (or sit under or over one); a forest
  that shares none is refused unless `-Force`. The record of each import says how the check went.
- `Import-PostureEvidence` rebuilds the report of a run that has one (`-NoReport` leaves it), files an Active
  Directory read for later runs with `-Client`, and takes a run kept in one folder.
- The hybrid scorecard says when Active Directory was read, and how long before the rest of the run.
- The hints on checks that need a Windows collector name the two commands, not a path in the repository.

- The Automation runbook carries on instead of starting over (2026-11-21). Azure Automation stops a sandbox job
  after three hours and starts it again from the top; the runbook began every job with an empty folder and
  uploaded nothing until the end, so a tenant that needed more than three hours never finished. The run is now
  copied to the customer's container as it goes (each evidence file when its step closes, with the journal), and
  a job that finds a run from the last day with a journal and no report downloads it and continues: finished
  domains are left alone, finished long lists are kept. New on `Invoke-PostureCollection`: `-StepCompleted`, a
  block called with the files each step closed (the module does nothing with them itself), and `-SkipFinished`.
- The runbook uploads the run's subfolders. `affected/<check>.csv`, which the report points to for the full
  lists, never reached the container.
- The scheduled run reads SharePoint settings through Graph, and no longer holds full control of every site by
  default. `Grant-ManagedIdentityGraphRole.ps1 -IncludePosture` grants `SharePointTenantSettings.Read.All`, whose
  absence failed that read on every scheduled run, and grants nothing on SharePoint Online.
  `Sites.FullControl.All`, a standing permission to read and change every file in every site, is granted only
  with `-IncludeSharePointAdminRead`, for the site list, and the script says what it is. An identity that already
  holds it keeps it until an admin removes it. A refused SharePoint read no longer costs the Teams read.
- A large tenant can run the posture runbook on a Hybrid Runbook Worker: `deploy.ps1 -HybridWorkerGroup` and
  `-HybridWorkerPrincipalId`. docs/scheduling.md says when (20,000 users until measured) and what the worker's
  identity needs.
- The runbook sends its Key Vault token only to an Azure Key Vault secret address. It went to whatever URL the
  `TENANTKEEP_PURVIEW_CERT` variable held.
- A report over 2 MB is not attached to the runbook's email, which would not have been sent; the message says
  where the report is.

- A run that outlives its sign-in (2026-11-21). An admin account often has a Conditional Access sign-in frequency
  of a few hours. Past it every renewal is refused, and every remaining step failed one by one, each with its own
  line. Now, when a renewal is refused because the sign-in has ended (`invalid_grant` or `interaction_required`:
  AADSTS70043, 70044, 700082, 50173) and someone is at the console, the run pauses, asks the same account to sign
  in again and repeats the request it was making. The new sign-in must be the same account in the same tenant, at
  most three times in a run, and the second process's renewals get the new sign-in too. With no one to ask, or
  when no one signs in within fifteen minutes, the run stops once: the steps that depend on the sign-in are not
  attempted and send nothing, each domain gets one line with how many were left, the domain is not recorded as
  finished, and `Resume-PostureRun` carries on after a new sign-in. Exchange and Purview, which sign in through
  the Exchange module, are not touched by this.
- The run says beforehand which sign-in frequency applies. From the Conditional Access snapshot: the shortest
  frequency among the enabled policies that cover the account (by id, by "All users", or by a role in its token)
  and Microsoft Graph, and what will happen when the run outlasts it. A policy that depends on a group is reported
  as "may", since group membership is not read for this.
- A bare 401 is an ended sign-in. It was classed as a missing role and Run Health advised granting one. A 401 is
  the service not accepting the token; 403 is the answer that means a role is missing.
- A domain started again that did not finish is not finished. `Resume-PostureRun` and Run Health took a domain as
  finished when an earlier attempt had put it in collection.json, even when a later attempt at it died or stopped
  part way after its failures had been cleared for the retry. The journal's last word on a domain now decides.
- Run Health lists the steps that were not attempted because the sign-in had ended.

- The long lists are not read twice (2026-11-21). Collecting a domain again in the same run, after a failure or a
  process that stopped, read every list again: the users, registration, groups and devices of a large tenant are
  hours. A list that finished in this run less than a day ago is now kept (users, registration, per-user MFA,
  groups, Entra devices, Intune devices, Defender devices and antivirus state, mailboxes, CAS mailboxes,
  SharePoint sites), as long as every file it wrote is still there at the length it was and what it depends on
  is unchanged (who holds a role, `-StaleDays`, `-IncludeOneDriveSites`). The console says "kept, read <time>".
- A Graph list that stops part way carries on from where it stopped. Users, registration, groups, Entra devices
  and Intune devices save a cursor every ten pages (`logs/cursor-<list>.json`: the next page link, how far each
  file had got, the step's counts). When the read fails, what was read stays in the `.part` files, which no
  reader opens; the next attempt cuts the files back to the cursor, puts the counts back and asks for the next
  page. A cursor is used for a day, only for the same request and the same inputs; when Graph no longer accepts
  the link, that list alone starts over. A sign-in that ends in page 2,400 of the users no longer costs 2,400
  pages.
- Per-user MFA and PIM for Groups read the members and the role-assignable groups from the lists on disk, not
  from memory. When the list was never collected, the step now fails and says so; it used to write a summary of
  zero members, or zero role-assignable groups, which read as an answer.

- A run that stops part way is resumed where it stopped (2026-11-21). The record of what a run collected,
  collection.json, was written once, at the very end. A run whose process died in its last domain after hours of
  collection left no record, and `Resume-PostureRun` collected every domain again. The run now keeps a journal
  (`logs/journal.jsonl`: each step as it starts, finishes or fails, each file as it is written, each domain as it
  finishes), and collection.json is rewritten after every domain. Resume reads both and collects only what did
  not finish.
- A file left from an earlier attempt is not read. When a step ran again and failed (a role taken away, a licence
  that lapsed), the file its earlier attempt wrote was still in the folder and was judged as today's evidence. The
  journal now says which attempt wrote each file: a file whose step ran again and did not write it is treated as
  not collected, by every reader, and the checks that need it say not evaluated and why. A file a step wrote
  before it failed in the same attempt is still read. A run folder with no journal is read as before.
- Run Health says where a collection stopped and what was judged on part of the data. New lists: the domains that
  did not finish with the command that collects only those, the steps that started and never finished, files left
  from an earlier attempt, writes that were cut short (`.part` files, never read), and every check whose answer
  came from part of the data (a sample, a list with a ceiling, some subscriptions) with how much was read. A
  result carries that sentence as `judgedOnPart`. The overview says when the collection stopped before the end.
- ID-012 names the file it lacks: the users list when the guests cannot be read, not the users summary.

- The Windows AD collector on a large domain (2026-11-21). It read every user and every computer into a variable,
  gigabytes in Windows PowerShell on a domain of hundreds of thousands, and ran one Group Policy report per GPO,
  hours with thousands of them. Users and computers now go through the pipeline and are counted as they arrive.
  GPO links come from one query for `gPLink`, and stored passwords from one pass over the preference files in
  SYSVOL. When SYSVOL cannot be read, HY-030 has no answer; it used to read as "no stored passwords".
- A forest read on one domain says so. The collector reads one domain for each run and the report judged the
  forest on it without a word. The checks on a domain's accounts, groups, policies and computers now keep a
  finding with "Judged on the domain X, one of N in the forest" and have no answer where nothing was found.
  Reading every domain in one run is not built. bundle.json gains the forest, its domains and its UPN suffixes.
- The sign-in read keeps no list of who failed from where (2026-11-21). To spot a password spray the collector
  remembered, for each address, every account that failed from it, up to 1,000 accounts for each of 20,000
  addresses, and wrote that to its checkpoint on disk every ten pages (276 MB at the ceilings). An account is now
  remembered by a keyed hash wherever the question is only how many different accounts: per address, per
  report-only policy, and for the legacy total. The names are in neither the tallies nor the checkpoint, an
  address keeps 200 accounts at most (`AccountsFailedOrMore` says when it met that), and the accounts listed for
  legacy sign-ins are bounded. A checkpoint from before this change is converted before the read carries on.
- A restart of the sign-in read counts no record twice. The ids at the oldest second were kept for the last page
  only; when more than one page shared that second, a restart counted the earlier pages' records again.
- The sign-in summary says what it counts (`Scope`): interactive user sign-ins.
- Azure: every subscription, and a refusal costs one subscription (2026-11-21). The per-subscription reads
  (Defender plans, security contacts, activity log export, classic administrators, budgets, pay-as-you-go spend)
  stopped at the first 200 subscriptions, and one subscription that refused a read failed the whole step, so a
  tenant with one locked-down subscription had no Defender plans for any. Every enabled subscription is read now;
  a refusal is recorded against that subscription (`DetailError` in `az-01-subscriptions`), the others are
  written, and the checks judge the subscriptions that answered and say how many did not. Throttling is waited
  out, after Retry-After when Azure sends one. Budgets are read once. Resource Graph is paged by position when it
  gives no page token, and an answer it marks as cut short is an error.
- Intune and Defender collection without holding the long lists (2026-11-21). Autopilot devices, Intune apps and
  active incidents are written as their pages arrive; BitLocker keys are counted per device as they page (only
  how many a device has was ever kept); the ninety-day incident trend is counted as it pages. The settings of
  assigned settings catalog policies are read twenty policies to a request, and one policy that is refused no
  longer costs the others. Intune apps are read with only the properties that are written.
- A Defender device list larger than one query returns. A shard that comes back with fewer rows than it has is
  read again in sixteen parts, so a fleet up to sixteen times larger than before is listed whole. Past that the
  list is still marked cut short and the checks on it have no answer.
- The Entra collector holds none of its long lists (2026-11-21). App registrations, service principals, delegated
  grants, risk detections and ownerless groups are written as their pages arrive. Risky users are the users at
  risk now: the list used to be everyone who ever had a risk, dismissed and remediated included. PIM for Groups
  is read twenty groups to a request.
- A fallback only for the reason it exists. Two reads fall back to a lesser one: users without sign-in activity,
  and plain role assignments without PIM. They did so on any error, so a timeout wrote the roles with no eligible
  assignments and the checks read a tenant with none. They now fall back on a refusal or a missing licence and
  fail the step, with its cause, on anything else.
- Per-user MFA on a large tenant is a sample, and says so (2026-11-21). Above 5,000 members the collector reads
  every administrator and 1,000 other members at random. When one of them had per-user MFA it then read everyone,
  a request per account, with no checkpoint: hours on a tenant of hundreds of thousands. The sample is now the
  answer either way, AU-009 says what it judged ("3 of the 1,012 accounts sampled have per-user MFA; the tenant
  has 80,000 members"), and `-FullPerUserMfa` reads everyone when the full list is wanted. The rows are written
  as each batch answers.
- Exchange Online PowerShell access without the whole directory. The setting is on for everyone by default, so
  the list was a row per user. The collector now skips it when the Exchange Online PowerShell app is closed to
  everyone but assigned people (EM-025 passes on that alone), and otherwise counts everyone and keeps the first
  500 accounts that are people and, when the role holders are in the run folder, not administrators.
- SharePoint: the site list is the sites, not the OneDrives (2026-11-21). Both SharePoint collectors listed every
  OneDrive, one per user, and no check reads them: on a large tenant that was most of the collector's time and
  the largest file in the run. They are left out now; `-IncludeOneDriveSites` lists them all the same, and the
  summary says whether they were listed (`OneDrivesIncluded`; `OneDrives` is empty when they were not).
- Conditional Access group scope without holding the members. The member hash is fed one id at a time, and gives
  the same hash as before. A group over 50,000 members is counted in one request and not hashed (it was a page
  per 999 members on every snapshot); the diff compares such a group by its count, and `-HashLargeGroups` hashes
  it all the same.
- The named locations table in the CA document shows the type of each location and its IP ranges. Both columns
  were empty for IP locations: the value reader could not read a key with a dot in it (`@odata.type`).
- Tables with one row. A Markdown table built from a single row came apart into one row per cell: the named
  locations of a tenant with one location, a single health flag, a single drifted group, a domain with one check.
  The first row of the two appendix tables ran its cells together. All fixed, in the CA document, the CA diff
  and report.md.
- Measured at 300,000 users (2026-11-21). On the made-up tenant the review used (300,000 users, 300,000
  OneDrives, 50,000 devices, 50,000 groups, 1.1 GB of evidence) the report now peaks at 524 MB and takes 114
  seconds. It peaked at 10.2 GB before the large lists were read a row at a time.
- Faster lookups (2026-11-21). The Azure checks asked each list again for every subscription: 197.7 seconds on a
  made-up tenant of 1,500 subscriptions. The lists are indexed by subscription once, and the same tenant takes
  1.6 seconds. Finding a handful of rows in a large list (the principals behind Azure role assignments, the
  accounts behind shared mailboxes) reads the CSV's fields without building an object for every row, about two
  and a half times as fast.
- The report costs the same memory on a large tenant as on a small one (2026-11-21). Every list with a row per
  user, device, group, mailbox or site was loaded whole somewhere after collection, and kept in a cache: the
  report peaked at 10 GB on a made-up tenant of 300,000 users. Each of those reads is now a pass over the CSV a
  row at a time, or a summary the collector counted while it wrote the list (`05-auth-registration-summary`
  gains `Tally`, `07-groups-summary` is new, the Defender device lists are written as their shards arrive). At
  20,000 users the report now peaks where the demo does (368 MB against 373 MB; it was 709 MB), and no fact
  provider keeps more than 7 MB (the worst kept 70 MB). The scale test's budgets were tightened to hold that, the
  evidence cache no longer keeps a file over 8 MB, and a test reads the source and fails the build on a
  whole-file read of one of these lists.
- More true counts. The lists of devices not onboarded to Defender, unhealthy sensors, antivirus not active,
  inactive guests, unaddressed high-risk users, legacy protocol mailboxes and per-user MFA accounts keep the
  first 500 rows; the count beside each is of all of them.
- Dates in CSV evidence no longer shift with the machine's time zone (2026-11-21). The CSV twin of a list carried
  dates as plain text with no zone, and the reader took them for local time: the same folder read six hours off
  in Chicago and eleven in Sydney, which moved the dates shown in affected lists. The CSV now carries ISO 8601 in
  UTC, as the JSON always did, and text with no zone is read as UTC, which also corrects the files already on disk.
- A scale test on every build. The made-up demo tenant is grown to 20,000 users with the module's own writers,
  the report runs on both in a fresh process, and the difference in peak memory is held to a budget; a second
  pass holds what each fact provider leaves in memory to a budget of its own. The budgets start at today's
  numbers (the report peaks 335 MB higher at 20,000 users than on the demo) and come down as the whole-file reads
  are removed.
- No more "Parameter 'NoTypeInformation' is obsolete" warnings on PowerShell 7.7.
- Catalog 2026.11.0, and a trend that knows the catalog changed (2026-11-21). The first report after this update
  compared with one from before it would have shown checks "started failing" or "resolved" that moved only
  because the check changed. `checks/catalog.json` now records, per version, the checks whose meaning changed and
  why. When the two runs were judged with different catalogs the trend says so, says the two scores are not
  measured the same way, and lists those results under "Changed with the catalog" with the reason, apart from
  new failures and fixes.
- A check that could be judged before and has no answer now is listed under "No answer in this run". It used to
  count as resolved when it had been failing.
- Everyone who holds a role is counted (2026-11-21). A role assigned to a group names the group, not its people,
  and the report took the group for one administrator: its members were not held to a phishing-resistant method
  (AU-008), not counted as Global Administrators (ID-001), and not in the admins table; an administrator who was
  only eligible was not counted by AU-008 either. The Entra collector now reads the members of every group that
  holds a role, and who PIM for Groups lets join it, into `04-role-holders`: one row per person and role, held
  directly, as eligible, through a group, or as eligible through a group. The registration and users files, the
  sign-in tallies, AU-008, ID-001 to ID-004, EM-025 and the admins table all read that list. Expect ID-001,
  ID-002, ID-004 and AU-008 to move on a tenant that assigns roles to groups: the numbers are people now.
- A group nobody opened is not "no one". When the members of a group that holds a role could not be read, or the
  run is from before they were, the checks that count administrators say so: a gap they saw is still a finding,
  with "Judged on the role holders that were read" as its reason; with none seen there is no answer, and the
  count of Global Administrators stays out of the headline.
- The authentication methods policy without its methods is no answer. A `02-authentication-methods-policy` file
  with no method configurations used to stop every authentication check with an error; AU-001 to AU-005 now say
  the policy was not read whole.
- The demo tenant has a group that holds a role, an administrator who is only eligible and one who can join the
  admin group through PIM for Groups. A generated person no longer shares a sign-in name with a named administrator.
- No finding from a cap (2026-11-21). Three reads stop short on a large tenant, and what they did not read used
  to count against the tenant. The Azure collector reads Defender plans, security contacts, activity log exports,
  classic administrators and budgets on the first 200 subscriptions; the other subscriptions were reported as
  having no contact, no export and no plan (1,300 false flags on a made-up tenant of 1,500). `az-01-subscriptions`
  now says which were read (`DetailRead`), the checks judge those only, a gap among them is a finding whose reason
  says "Judged on 200 of N subscriptions", and with no gap among them the check has no answer. The Defender device
  lists ask each shard how many rows it has before reading it; a shard that returns fewer marks the summary
  `Truncated`, and EP-019, EP-020 and EP-021 then have no answer instead of counting devices over a short list.
  PIM for Groups reads every role-assignable group (the first 100 before) and records how many it read.
- A check that lists the first 500 affected objects now counts all of them. The count on the page, in
  `checks.json` and in the exports was the length of the list, so 12,000 mismatched sign-in names read as 500.
  `affectedCount` is the true number, `affectedListed` how many the run holds, and the page says "The run lists
  500 at most for this check" instead of promising every one in the CSV. An exception that covers every listed
  object no longer turns the check into an accepted risk while unlisted objects remain. The number of synced
  groups that access depends on (HY-032) was itself capped at 500 and is now counted in full.
- No answer for what was not read (2026-11-21). Where a provider could not read a file it used to carry on with
  "off", "none" or zero; it now says unknown, and the check is judged only when the rest decides it. This covers
  the device cleanup rule (DEV-002), feature update profiles (EP-014), quarantine notifications (EM-007), the
  Exchange PowerShell app and its users (EM-025), label policies (CP-006), Apple VPP tokens (DEV-008), the mail
  gateway (EM-026), Windows Hello (EP-012), password writeback (UX-015), Teams guest governance (CL-012), jailbreak
  detection (EP-018), synced subscription owners (AZ-011) and the admin tools when the Conditional Access snapshot
  is missing (ID-023). Removing one evidence file at a time from the demo run used to flip five passes to fails;
  a test now does that for every file on every build and allows none.
- One missing file no longer takes a whole domain down. The authentication checks stopped with an error without
  the role assignments, identity without the eligible assignments, endpoint without the compliance policy
  settings; each now evaluates what it can. An incomplete Conditional Access snapshot names the files that are
  missing, and no reason carries the run folder's path any more.
- A DNS lookup that fails is not a record that is missing. The mail DNS step records the lookups that got no
  answer (`LookupFailed` in `dns-01-mail-records`), and the DMARC, SPF, MTA-STS and gateway checks read those
  as unknown: a gap that was seen still fails, and with none seen and some domains unanswered the check waits
  for the next collection. A timeout used to read as "no DMARC record".
- A rate over nothing is not a rate: BitLocker escrow with no Windows devices, the join type mix with no devices
  and self-service password reset with no members read "not evaluated" with the reason, where they passed at
  100 percent or 0. The demo tenant wrote join types the collector never writes, so its BitLocker check had been
  passing on zero devices; it is judged on the real fleet now.
- A check is judged only on evidence it has (2026-11-21). The engine now holds every check to its evidence list:
  a file the check needs that is not in the run folder makes it "not evaluated" and names the file, before
  anything is compared. A check can mark a file as one it can do without (`evidenceOptional`) or name
  alternatives where one is enough (`evidenceAnyOf`: the SharePoint settings from the admin read or from Graph, a
  slim file or the full list it replaced). Inside a pass expression a value that could not be read is unknown, a third answer beside true and false,
  where `!facts.x` on a missing value used to pass: "no stale devices, or a cleanup rule" passes on a tenant with
  no stale devices even when the rule could not be read, and has no answer, naming the rule, when there are stale
  devices. The evidence lists of 59 checks were corrected against what the providers read. Custom
  checks follow the same rule: name in `evidence` only files the check needs, or list the others as optional.
- A sign-in under the user name "Count" or "Keys" no longer stops the sign-in log read (2026-11-21). A failed
  sign-in is logged under whatever name was typed, and the tallies are kept per name; PowerShell answers `.Count`
  and `.Keys` on such a table with the entry of that name, so one attempt from anywhere on the internet made the
  step throw, or hid a password spray from the list of addresses. The tallies and the `-Redact` name map now
  read those members through their methods.
- Evidence is written whole or not at all (2026-11-21). Every evidence file is written as `<name>.json.part` and
  `<name>.csv.part` and takes its name only when it is complete. A run that is killed while a list is being
  written (the laptop sleeps, the process runs out of memory, an Automation job hits its time limit) used to
  leave a cut-off CSV that the device, mailbox and site checks read as the whole list; now those checks read
  "not collected" and name the file. A second attempt at a list no longer leaves the first attempt's file behind
  when it fails. `profile.json` and `checks.json` go through a temporary file too, so a stop mid-write cannot
  leave half a profile for the next run.
- Names from the tenant can no longer act in a spreadsheet or break the page (2026-11-21). A guest chooses their
  own display name, so an affected list can carry `=HYPERLINK(...)`: in `affected/<check>.csv`, `findings.csv`,
  the redaction key and the page's own CSV export, a cell that starts with `=`, `+`, `-`, `@`, a tab or a
  carriage return now gets a leading apostrophe, which a spreadsheet shows as plain text. `Export-PostureFindings
  -PassThru` returns the rows unchanged. The JSON the report page embeds is written with angle brackets and
  ampersands escaped, so a name such as `<!--<script` cannot swallow the rest of the page.
- Two permissions fewer on the consent screen (2026-11-21): `Sites.Read.All` ("read items in all site collections")
  and `Reports.Read.All` are gone from the TenantKeep Posture app's manifest and from the managed identity grant
  script. No collector ever called an API that needs them. A tenant that already consented keeps working; the
  two stay in its consent record until an admin consents again or removes them. A test now fails when the
  manifest asks for a Graph permission no collector or step uses, and requirements.json names only permissions
  the app carries, so Run Health never tells an admin to grant one that the consent cannot give.
- Commit guards for company information (2026-11-21): the scan that stops credentials now also refuses anything
  named in the developer's local notes or client folders (a deny list built when the hook runs, never stored, a
  hit reported by file and line without its text) and any mail domain or Microsoft tenant name that is not a
  reserved example name. The same rules run on the commit message and, before a push, on every commit about to
  leave, so a commit made with `--no-verify` is caught while it is still local. CI applies the allow list to the
  whole tree. A test fixture carried the client id of a SharePoint app in the publisher's own tenant; it is a
  made-up id now.
- The weekly upkeep watches for beta Graph APIs a check waits on (2026-11-21): it reads Graph's published v1.0
  schema, which needs no sign-in, and files a finding when a listed type arrives. First on the list:
  copilotPolicySetting for CP-015, so the Copilot settings check can read what the API covers once it leaves beta.
- System-preferred MFA is read again (2026-11-21): Graph answered 400 to the `$select` on the beta authentication
  methods policy (seen on Kainor), so the step reads the whole policy and keeps the one setting.
- Teams apps under app centric management (2026-11-21): the Teams collector reads the org-wide app settings
  (`Get-M365UnifiedTenantSettings`, `teams-app-settings`) and every app's availability and block state
  (`Get-AllM365TeamsApps`, `teams-app-availability`). CL-014 now judges the org-wide default for third-party apps,
  names the setting when it fails and counts the catalog by availability; the app permission policy decides only on a
  tenant Microsoft has not moved yet, or evidence from before this read. The Teams entry point accepts those two
  read cmdlets by exact name and still refuses everything else.
- Six checks checked against Microsoft Learn (2026-11-21), their "(verify)" tags gone from what customers read:
  SharePoint Advanced Management comes with Copilot licences (CP-002); app centric management replaces Teams app
  permission policies on tenants Microsoft has moved since April 2025 (CL-014); the Intune label is Windows Backup and
  Restore, Show restore page (UX-004); users can move their source of authority to Entra like groups, with the sync
  client versions that allow it (HY-033); Copilot settings have only a beta read API so far (CP-015). CP-013 now
  recognises the Copilot DLP location by its location id or the CopilotExperiences enforcement plane, which the
  Purview collector now keeps, instead of any policy on the Applications workload.
- AZ-026, AZ-027 and AZ-028 no longer pass on nothing (2026-11-21): a subscription without backup vaults, a Sentinel
  workspace or Entra Domain Services now reads as not evaluated with the reason, as AZ-021 does for SQL. Found on the
  first live Azure run.
- `Start-PostureRun -Name` works (2026-11-21): a loop over the SharePoint and Teams sign-ins reused `$name`, which
  PowerShell treats as the same variable as `-Name`, so every run folder was called "Teams" (then "Teams-2"). A test
  now fails on any function that loops over a variable named like one of its own parameters.
- Sessions pinned to the run's tenant (2026-11-21): `Invoke-PostureCollection` uses an Exchange, Purview or Azure
  session only when it is in the Graph session's tenant, so a context saved from another tenant (Az keeps one between
  sessions) is skipped with the command to fix it instead of being read into the wrong run. The module's own Azure
  sign-in now stays in the process (`Connect-AzAccount -Scope Process`): it no longer saves its token in the Az
  context file or replaces the admin's default context.
- A sample report from a made-up tenant (2026-11-21): `samples/demo/New-PostureDemoRun.ps1` writes a complete run for
  Fernquill Engineering, an invented 400-person cloud-only E5 organisation (reserved example domains, a seeded
  generator, the anonymized Conditional Access sample), with its client profile and one accepted risk.
  `build.ps1 -Task Demo` renders its report and the website's screenshots with headless Edge or Chrome; public
  screenshots come from here and nowhere else. A new test runs every fact provider over it, so a provider that stops
  on a missing field fails the build.
- The security review no longer says releases are Authenticode-signed (2026-11-21): they carry the signed integrity
  manifest, and Authenticode follows once the signing account is validated; until then the zip is named unsigned.
- Flow charts size their label columns from the longest label (2026-11-21): a label such as "Passkey, key or Windows
  Hello 348" was cut off at the right edge.
- Weekly upkeep (2026-11-20): `build.ps1 -Task Upkeep` reports what has gone stale in the shipped data (Microsoft's
  licensing list against bundles.json, a newer ATT&CK release or a withdrawn mapped technique, newer versions of the
  modules the collectors were tested with, catalog Learn links that no longer answer, licensing files past their review
  date), and `.github/workflows/upkeep.yml` files it as one issue every Monday, closing it when nothing is stale. It
  runs on GitHub only; the module never calls out. The first run found seven moved Learn pages (AZ-020, CL-007, CL-011,
  CP-018, EM-011, EM-015, HY-004, OP-006, OP-007), now pointing at their current pages; EM-011 now links Enhanced
  Filtering for Connectors, the page it was always about.
- Tiers enforced across the whole report (2026-11-20): without the full tier, the charts, headline figures,
  administrators table, Copilot and licensing pages and the non-CA inventory no longer render from the evidence; only
  the Conditional Access domain is shown, as docs/licensing.md says. Before, the checks were limited but the
  evidence-driven views were not.
- More of the report drawn (2026-11-20): the Domains view gains User Experience (three journeys, a new laptop,
  signing in, and mail, each step backed by its check, from the new checks/journeys.json), Network Access (the Global
  Secure Access traffic profiles) and Hybrid (privileged group sizes, key ages and the AD weaknesses attackers look
  for first).
- Azure and Secure Score (2026-11-20): AZ-024 no SSH, RDP or WinRM open to the internet, AZ-025 a budget on every
  subscription, AZ-026 backup vaults with soft delete and immutability, AZ-027 Sentinel receiving Entra, Microsoft 365
  and Defender XDR, AZ-028 Entra Domain Services without NTLMv1, TLS 1.0 or RC4. The Operations view gains Secure Score
  by Category and the top ten improvement actions with Microsoft's links; a new Azure area shows the Defender for Cloud
  secure score per subscription, open recommendations by severity and the top recommendations.
- Fourteen more user experience checks (2026-11-20), each an improvement that leads with what people gain:
  phone sign-in with Authenticator (UX-011), the strongest method offered first (UX-012), the Authenticator
  registration campaign (UX-013), Windows sign-in without a password option (UX-014), password reset from the Windows
  sign-in screen with writeback for synced users (UX-015), the Enterprise SSO plug-in on Apple devices (UX-016), a
  day's grace before update restarts (UX-017), Face ID or a fingerprint for work apps on phones (UX-018), group-based
  licensing (UX-019), profiles with job title and department (UX-020), Outlook's External tag instead of subject tags
  (UX-021), MailTips for outside and large audiences (UX-022), a one-click Report button (UX-023) and auto-expanding
  archives (UX-024). The mail ones a third-party gateway provides are covered by the email vendor.
- A third-party email gateway (2026-11-20): EM-026 mail arrives only through the gateway (with MX pointing elsewhere or
  an email vendor in the profile, a partner connector must accept mail only from the gateway, or attackers deliver
  straight to Exchange Online); EM-027 Safe Attachments and Safe Links for SharePoint, OneDrive, Teams and Office apps,
  judged apart from mail since a mail gateway does not reach files. A new profile vendor, thirdParty.training
  (KnowBe4, Proofpoint Security Awareness), covers the attack simulation check.
- Command-line access (2026-11-20): ID-023 Microsoft's admin command-line tools (Graph PowerShell, Graph Explorer,
  Azure CLI and PowerShell, the Exchange, SharePoint and Teams shells) open only to an assigned group or blocked by
  Conditional Access for everyone else; CA-016 device code sign-in blocked; EM-025 Exchange Online PowerShell only for
  administrators, read by the Exchange collector. Each says plainly that hiding the Entra admin center stops neither
  PowerShell nor Graph.
- Users and groups managed in AD or in Entra (2026-11-20): HY-032 flags groups synced from AD that a live Conditional
  Access policy uses (exclusions above all) or that assign licences, since whoever can edit them in AD decides cloud
  access; HY-033 (improvement) measures how many groups from AD have had their source of authority switched to Entra,
  with the features and user experience that brings. The Entra collector records where each user and group is
  managed, read-only; the Identity view gains Who Manages Users and Groups.
- Macs on Jamf or another Mac MDM (2026-11-20): the Intune collector reads the partners connected to Intune (Partner
  compliance management and the older device management partners). DEV-022 asks that the Mac MDM report compliance to
  Intune, live and recent; DEV-023 that its Macs show as compliant in Entra. A new profile vendor, thirdParty.macMdm,
  covers only the macOS checks (FileVault, macOS hardening, Platform SSO) and is discovered from a connected partner.
  The profile wizard names each vendor category in plain words. The Devices view gains Macs on a Partner MDM, and the
  Inventory lists the partners.
- Who manages the Windows fleet (2026-11-20): DEV-019 no Windows devices on Configuration Manager alone, DEV-020
  hybrid-joined Windows devices in use managed by Intune and not by Group Policy alone (5% allowed by default),
  DEV-021 co-management workloads moved to Intune. Each says what people notice and how to move. The Intune collector
  reads which workloads Intune holds on co-managed devices; the Devices view gains Windows Devices by Who Manages Them
  and Co-management Workloads. With the AD collector's files, DEV-020 also counts workstations in AD that Entra does not
  know at all (matched by name; servers and domain controllers left out).
- Logs to send for support (2026-11-20): each failed step now records the request it was making, where in the module
  it stopped, and the module, PowerShell and OS versions. Run Health has a Copy for Support button per failure and
  for all of them, with names, addresses and ids taken out. Export-PostureDiagnostics zips a run's logs, redacted the
  same way and without any evidence, into the run's share/ folder.
- For a cautious security team (2026-11-20): every request a run sends is counted in logs/calls.json and shown in
  Run Health under What This Run Did, with a verdict that every call was a read. deploy/verify/Test-PostureReadOnly.ps1
  checks the tenant's own audit logs (unified audit log, Entra directory audits and sign-ins) for anything the run
  account changed during the run, without loading the module. docs/security-review.md answers the usual questions:
  what is read and as whom, where results go, how read-only is enforced, how to check a run, and how to set up the
  account that runs it.
- SharePoint without full control by default (2026-11-20): the main app no longer asks for SharePoint
  AllSites.FullControl. The SharePoint checks read Graph's SharePoint settings (read-only) and say exactly which
  settings need the SharePoint admin read. That read now has its own app, TenantKeep Posture for SharePoint, never
  consented for the organisation: deploy/setup/Grant-PostureSharePointAccess.ps1 grants it to named admins, requires
  assignment and turns it off between runs. Start-PostureRun checks through Graph that the app is granted to the admin
  before opening a second sign-in (Connect-PostureSession -SharePoint by hand). Tenants that consented to the main app
  before keep that old SharePoint grant until an admin removes it.
- Split collection (2026-11-20): collectors/windows/Get-SpoBaseline.ps1 does the SharePoint admin read on Microsoft's
  own SharePoint Online Management Shell, with no third-party app, on Windows (a cloud PC works). Import-PostureEvidence
  brings its folder, the AD collector's folder or another machine's SharePoint-only run into a run: every file checked
  against the collector's bundle.json, the tenant checked, only evidence files copied, and the import listed in Run
  Health. Both Windows collectors now write bundle.json.
- HY-026 agrees with HY-031 (2026-11-20): people exempt from password expiry fail only while the domain still
  expires passwords; once Maximum password age is 0 (the NIST stance HY-031 asks for) the check passes. Before, a
  domain that followed HY-031 kept failing HY-026.
- MITRE ATT&CK (2026-11-20): 177 checks name the ATT&CK Enterprise techniques they help stop or detect (82
  techniques, release 20.1, pinned in checks/catalog.json). A new ATT&CK Coverage view shows, under each tactic, which
  techniques have a failing check, an accepted risk, passing checks or no evaluated check; cards carry the technique
  ids, and findings.csv (an ATT&CK column), findings.json and report.md list them. `build.ps1 -Task AttackData` checks
  every id against MITRE's release and fails on revoked or deprecated ones. Links inside a view (a quick win's chip, a
  tactic) now open the view that holds them instead of a blank page.
- Microsoft 365 pay-as-you-go and Backup (2026-11-20): with the Azure collector, the subscriptions that pay for
  Microsoft 365 pay-as-you-go services over the last 30 days and their budgets (AZ-023 asks for a budget alert), and
  Microsoft 365 Backup's status and protection policies (OP-008: on and protecting SharePoint, OneDrive and Exchange,
  covered by another backup product named in the profile). Cost Management's query is a read sent as a POST; one
  function makes it and refuses any other path. New permission BackupRestore-Configuration.Read.All (rerun the app
  setup and consent).
- Network access domain (2026-11-20): Global Secure Access checks: NET-001 Microsoft traffic forwarded, NET-002
  internet traffic filtered, NET-003 private apps through Private Access, NET-004 Conditional Access sees the original
  source address. Licensed by Internet Access, Private Access or Entra Suite; covered by another secure web gateway or
  ZTNA product named in the profile. Read only where the tenant holds one of those licences, with the new
  NetworkAccess.Read.All permission: rerun deploy/setup/New-PostureClientApp.ps1 and consent again to add it.
- Group Policy analytics (2026-11-20): the Intune collector reads the GPOs imported into Group Policy analytics
  (counts and percentages only); DEV-018 asks hybrid tenants to analyse Group Policy for the move to Intune, and
  the Inventory lists each GPO with the share of its settings MDM supports.
- Gap checks (2026-11-20): EM-022 a mailbox sending spam is stopped, EM-023 the common attachment filter on in every
  anti-malware policy, EM-024 partner connectors restricted to the partner, CL-016 OneDrive without Anyone links,
  DEV-016 personal phones and Macs enrol only when the BYOD stance allows it, DEV-017 devices with no compliance
  policy count as noncompliant (the Intune collector reads the tenant compliance settings). The email facts no
  longer fail as a whole on a connector row without the Enhanced Filtering properties.
- Passwords to NIST and guest settings (2026-11-20): ID-017 cloud passwords do not expire on a schedule, ID-018 a
  custom banned password list in use, ID-019 Password Protection enforced on-premises (hybrid), ID-020 guests cannot
  invite guests, ID-021 guest access limited, ID-022 outbound guest access to other tenants reviewed, HY-031 domain
  passwords do not expire on a schedule. The Entra collector reads the directory settings, keeping the banned
  password list as a count only.
- User experience domain (2026-11-20): ten improvement checks on how smoothly people work, each with what users
  notice: OneDrive signs people in and moves their folders silently, Edge sign-in not turned off, the Enrollment
  Status Page shows progress, Windows settings backup and restore, Autopilot device naming, a branded sign-in page,
  sign-in frequency no shorter than a day for everyone (admin roles and risk policies excepted), self-service
  password reset for members, sign-in name matching email, and display names written First Last. A User Experience
  outcome joins the overview. The Entra collector reads company branding, each user's mail and name parts and each
  domain's password expiry; the Intune collector reads Autopilot profiles, the Enrollment Status Page and restore
  state. The domain list now lives in checks/catalog.json.
- What To Add recomputes in the page (2026-11-20): tick goals or say another product covers a category (EDR, email,
  web gateway, private access, device management) and the options redraw; nothing is saved. The page runs the same
  search as the module (templates/licensing.js, kept equal by a test that runs it under node). Add-ons sold only on
  a base licence (the business suites on Business Premium, the Purview Suite on E3) are offered only with it.
- Licensing options side by side (2026-11-20): for the chosen goals, What To Add now lists options: the fewest add-ons,
  the add-ons that bring nothing another vendor already covers, and suite upgrades with the add-ons they still need
  (for example Microsoft 365 E5 with ID Governance). Each says what it adds, what is already covered by the
  customer's other products (from the profile's third-party controls) and what else it includes (Power BI Pro,
  Teams Phone). A feature a vendor covers counts as covered for the goals. Still no prices.
- Licensing data, wider (2026-11-20): Power BI Pro, Teams Phone, Audio Conferencing and Windows Enterprise are known as
  value a bundle brings (never a goal); the suites carry their current names (Microsoft Purview Suite, was E5
  Compliance; Microsoft Defender Suite, was E5 Security); the Purview Suite for Business and the Defender and Purview
  Suites for Business join the advisor (SKU ids verify). The profile's third-party controls gain swg and ztna.
- Fixes (2026-11-20): OP-005 compared Secure Score points with Microsoft's averages, which are percentages, so it
  passed almost always; it now compares the tenant's percentage (verify the units against Graph). The sign-in read
  compared timestamps as culture text, which keyed days month first and could misorder a restart across a year end;
  it now uses ISO 8601.
- Outcomes and exposure (2026-11-20): the overview shows five outcomes (ransomware readiness, identity hygiene, data
  exposure, email defence, Copilot readiness), each a score over the checks checks/outcomes.json names, with a
  sparkline across earlier runs and the failing checks. The Domains view adds Defender incidents per week (a new
  90-day weekly tally, counts only, def-05-incidents-weekly.json), sensitivity against exposure (sites by label and
  sharing level) and the most exposed sites from an imported SharePoint Advanced Management report; -Redact replaces
  those site names.
- More charts (2026-11-20): the Domains view adds privileged roles (permanent, activated, eligible), guests by last
  sign-in, risky users, sign-ins by day, country and error (in words), Windows builds, disk encryption, last
  check-in, attack surface reduction rules by mode, critical vulnerabilities, an email authentication grid per domain
  (DKIM, SPF, DMARC, MTA-STS), sites by sharing level, DLP policies by mode and Secure Score against Microsoft's
  averages. The Crosswalk opens with coverage per framework group. The Inventory's mail table gains MTA-STS.
- The story of a run (2026-11-20): the overview opens with the score as a ring (change since the last run, the
  target, and where the top five fixes would take it), the score over time across earlier runs of the tenant, open
  findings by severity, the attack path from phishable members to phishable administrators, and accepted risks by
  expiry. Recommendations adds Quick Wins (open findings by effort against what users will notice) and a Roadmap
  in 30, 60 and 90 day lanes.
- Goals in the profile (2026-11-20): `New-PostureProfile -Goal` (tab-completed from licensing/goals.json) and a question
  in the questionnaire; the licensing advisor works from them, else from the core goals.
- Licensing view and advisor (2026-11-20): the Licensing view opens with What To Add: for the profile's goals, or
  the core goals, whether the licences held cover them, else the fewest add-ons and the one bundle that would, for
  the licensed seat count, with no prices. Then seats assigned per SKU, every feature owned, partly assigned (bought
  but switched on for fewer users than hold a licence, from the new 06-users-license-plans.json) or not owned, the
  goals with what each still needs, and the checks waiting on a licence. report.md and findings.json carry it.
- Licensing data (2026-11-20): licensing/features.json maps every licensed feature to the service plans that grant it,
  from Microsoft's service plan list; bundles.json (built by `build.ps1 -Task LicensingData`) lists what each SKU
  carries; goals.json the goals the advisor works from. Licence detection reads them, which fixes plan names that
  did not exist: Defender for Endpoint Plan 1 inside E3 and Business Premium, Copilot, ID Governance. Suspended and
  deleted subscriptions no longer count. GV-005 (lifecycle workflows) needs ID Governance, from Entra Suite or alone.
- Defence in depth (2026-11-20): checks/layers.json stacks catalog checks into layers; the overview draws email
  protection, Conditional Access coverage and Copilot data readiness as layered rings, each layer holds, partly or
  missing with n of m checks beside it.
- Charts (2026-11-20): the overview opens with header tiles (members, groups, apps, devices, managed, sign-ins), a
  passed-of-evaluated bar per domain that opens its checks, and charts: how members sign in (a flow from members to
  phishing-resistant, phishable or no MFA, to method), sign-ins through Conditional Access to MFA, device
  compliance, administrators by sign-in strength, check results. The Domains view adds sign-ins by device trust,
  managed devices by platform, join type and compliance, ownership and Defender Antivirus mode. Each chart has a
  one-line takeaway, a table and a link into its checks. Administrators count as phishing-resistant on the same
  device-bound methods AU-008 asks for; a synced passkey is shown on its own.
- Sign-in flows (2026-11-20): the sign-in read also tallies successful sign-ins by Conditional Access applied and MFA
  (CaByMfa) and by device trust, managed and compliant, managed only or unmanaged (DeviceTrust, from deviceDetail),
  in 06-signins-summary.json. No new permission.
- User impact (2026-11-20): every check says what users notice when the fix lands (none, low, medium or high, and a
  sentence). Cards, the drawer, report.md and findings.json show it; Recommendations opens with Do today, up to ten
  quick fixes users will barely notice. The unused `impact` field is retired in its favour.
- Plain labels on the finding cards (2026-11-20): every value a check judged reads in words ("Sharing level below
  Anyone: no"), from checks/facts.json, in report.html, report.md and findings.json (found: label and value).
- Catalog filled (2026-11-20): every check has an effort (115 quick fixes, 73 planned changes, 19 projects) and a
  category (41 improvements); 84 have their fix as numbered steps, in the order to do them.
- Inventory view (2026-11-20): what the tenant has, as tables from evidence already collected: mail domains with
  DKIM, SPF, DMARC and MX; transport rules; mail connectors; devices by platform and compliance; compliance
  policies, configuration profiles and endpoint security policies with assignment counts; privileged roles held
  permanently, activated or eligible; Conditional Access policies by state. Each table names its evidence files;
  report.md carries the first 50 rows of each. Recommendations moves next to the overview in the navigation.
- Control chains (2026-11-20): checks/chains.json names controls that only protect together; the Recommendations
  view opens with one card per chain, the first failing link marked as the one to fix. Three chains: a device under
  attack loses access, a risky sign-in is challenged, Copilot cannot surface what was overshared. New check DEV-015:
  compliance policies require a Defender device risk level; the Intune collector now reads that setting.
- Recommendations as finding cards (2026-11-20): one card per failed check with what was found in this tenant (the
  values the check judged, beside its thresholds), why it matters, the affected objects, numbered steps, portal and
  Learn links and frameworks; quick fixes first within a priority; improvements marked as such; what already
  passes listed per domain. checks.json records each check's observed values; findings.json and report.md carry
  steps, effort, category and the values, in the same order.
- Catalog fields (2026-11-20): a check's remediation can be a list of steps; optional `effort` (S, M, L)
  and `category` (fix, improve). `Get-PostureCheckCatalog` shows effort and category, and with `-Full` the steps.
- Output for tools and AI (2026-11-20): findings.json beside the report, a summary then every failing check ranked
  with why, how to fix, links, licence and affected samples, explained in its own "about" field; report.md opens with
  the ranked list; report.html embeds the same JSON. `-Redact` writes share/ copies with people, addresses and
  affected names replaced by placeholders, the key in logs/redaction-key.csv.
- Run folders (2026-11-20): `Start-PostureRun -Name "<name>"` names the run (default: date and time). report.html,
  report.md, findings.csv and README.txt sit at the top; evidence/, affected/, errors/ and logs/ hold the rest.
  Runs are found by their run.json, so any name works; older one-folder runs keep working everywhere.
- Report (2026-11-20): the overview's recommendations are a card per priority with one finding per line; a
  Licensing view lists every licence the tenant holds with purchased, assigned and free seats; the Crosswalk link
  explains how to get one instead of falling back to the overview; the appendix says who ran the assessment, with
  their directory roles and the role check per domain (recorded in run.json).
- Simpler resume (2026-11-20): `Resume-PostureRun` with no arguments resumes the newest run, `-Client <name>` the
  newest of one client; the domains to collect again come from the run's own plan. A cmdlet the account's roles or
  the tenant's licences do not expose is a new cause, unavailable, which a resume leaves alone.
- Fixes from the first Kainor run: a failed collector no longer stops the others; the sign-in log reads Graph beta
  (authenticationRequirement is beta-only); a query Graph rejects outright is not retried.
- Exchange signs in like Purview (2026-11-20): through the Exchange module's own Microsoft app, so the TenantKeep
  Posture app no longer asks for Exchange.Manage ("Manage Exchange configuration" on the consent screen). One
  sign-in in the Exchange module covers Exchange and Purview, at the start of the run, and the module renews its own
  tokens on long runs. Rerun deploy/setup/New-PostureClientApp.ps1 to take the permission off the registration;
  existing consents keep it until the enterprise application's permission is removed or consent is given again.
- Graph read of the SharePoint tenant settings (2026-11-20), written beside the PnP one as
  spo-tenant-settings-graph.json to see whether Global Reader is enough. Adds the delegated scope
  SharePointTenantSettings.Read.All to the TenantKeep Posture app: tenants consent again to pick it up, and until
  then that one step reports the missing permission and the run goes on (tokens are requested as .default, so the
  sign-in is unaffected).
- Long runs: Exchange, SharePoint, Teams and Azure renew their token before a call when it is near expiry; the
  Exchange and Purview process gets fresh tokens from the main process over a current-user-only pipe and never
  holds the refresh token. Per-user MFA samples 1,000 members on tenants over 5,000 and reads everyone only when
  one has it (`-FullPerUserMfa` reads all). The sign-in read also tallies report-only policy impact, admin
  sign-ins and single-factor use, failures by error code and password-spray addresses.
- Scale (2026-11-20), for tenants with hundreds of thousands of users, groups and devices and millions of
  sign-ins: every Graph read retries throttling and transient failures (honouring Retry-After) and renews an expired
  token mid-read; users, registration, groups, Entra devices and Intune devices stream to disk in one pass with
  their summaries tallied on the way; evidence is parsed once per evaluation and shared by every domain; the
  report page carries at most 500 affected objects per check, with affected/<id>.csv holding all of them.
- `SignIns` collector and check ID-016 (2026-11-20): the Entra sign-in log for `-SignInDays` (default 7, up to
  30), streamed and tallied, checkpointed every ten pages, self-resuming after a failure and resumable with
  Resume-PostureRun. Needs Entra ID P1 and Reports Reader or Global Reader.
- Clear errors and Resume-PostureRun (2026-11-20): requirements.json names the least-privilege role, delegated
  permission and licence for every collector and the steps that differ; a failed step is classified from its error
  text and written to errors.jsonl with what it needs. Start-PostureRun checks the account's roles before collecting
  and ends with the failures grouped by cause; the report has a banner and a Run Health view with what to grant.
  `Resume-PostureRun -Path <run>` collects again, into the same folder, only the domains that did not finish or failed
  for a reason a retry fixes, and rebuilds the report. Each run writes run.json (tenant, client, planned and skipped
  collectors). Start-PostureRun takes `-Folder` to collect into an existing run.
- `Import-PostureSharingReport` and check CL-015 (2026-11-20): the SharePoint Advanced Management site permissions
  report (downloaded from the admin center; no API reads it) gives Anyone links, organization-wide links and
  Everyone grants per site. The cmdlet validates and files it, summarises it into the newest run
  (spo-dag-site-permissions.json) and rebuilds the report; every run summarises the newest files again.
- Run folders where you want them (2026-11-20): `outputRoot` in profile.json (`New-PostureProfile -OutputRoot`, or
  the wizard's new last question) is where Start-PostureRun puts a client's runs; `-OutRoot` still wins for one run.
- A pleasanter run (2026-11-20): a progress bar with the domain and step, time so far and an estimate of the time
  left (each run records its per-collector times in collection.json for the next estimate); the machine is kept from
  idle sleep until the run ends (`-AllowSleep` to opt out); Exchange and Purview start first in their second
  process, Purview signing in first, so the one extra prompt comes in the first minute and the two processes collect
  at the same time.
- Fixed: when Exchange and Purview wrote collection.json after the main process, the Graph API versions and scopes
  the main process recorded were overwritten. The manifest is now merged under a lock file in the run folder.
- Fixed: New-PostureProfile, which Start-PostureRun calls on every run, dropped every profile key it does not own,
  so review dates under `attestations` were lost on the next run. It now keeps them.
- Risk register retired (2026-11-20): the report no longer has the Risk Register or Settings views, the exception
  form or the save bar, and writes no files. `Export-PostureFindings` drops `-Merge` and writes findings.csv fresh
  each run (ID, Domain, Finding, Severity, Priority, Status, Affected, Remediation, Portal, Learn, Evidence, Checked,
  Licence). Accepted risks stay in exceptions.json; the runbook no longer writes findings.csv back to the `client`
  container.
- `Add-PostureException`, `Get-PostureException`, `Remove-PostureException` and `Set-PostureAttestation` (2026-11-20):
  accept a risk, list and withdraw accepted risks, and record a portal review date in the client folder, found from
  the tenant id. Each change rebuilds the newest report from its evidence, so a page refresh shows it. The report's
  check panel copies the matching command.
- Relayed alerts to TenantKeep On-Call retired (2026-11-15): `ca-relay.ps1`, `New-PostureRelaySender.ps1` and the
  `-RelayPairingCode` and `-RelaySenderKey` parameters are gone, and the runbook no longer reads `RELAY_SENDER_KEY` or
  `RELAY_PAIRING_CODES`. Phone alerts are TenantKeep On-Call's Instant alerts. Posture relays nothing now.

- Relayed alerts: a busy relay or Apple (503), the relay's rate limit (429) or no answer within 15 seconds is tried
  again, at most twice, honouring Retry-After up to 30 seconds; every other answer is final. The run's relay and
  entitlement calls share one connection and time out after 15 seconds, so a relay that never answers cannot stall
  the cycle. A failure still names the relay's error code only. The same rule as the On-Call repository's sender.

## 0.3.0-alpha (2026-10-27)

- Free 30-day trial: Start-PostureRun prints the trial link with the tenant id when the tenant has no Full
  licence, and the report says "Trial licence, ends <date>" under a trial. The module still sends nothing anywhere.
- CP-009 (Restricted SharePoint Search) no longer fails on a tenant that never set the mode: PnP.PowerShell 3.2
  reports it as "Restricted search mode is currently not set.", which is off. Evidence with no mode now reads as not
  evaluated.
- Azure Automation: the runtime environment is PowerShell 7.6 (`tenantkeep-ps76`), and deploy.ps1 imports the
  collector modules at the versions the module is tested with. It now waits for every module import to finish,
  sends one that Automation fails on its side again (twice at most), and says when a job can start; it stops with an
  error if an import still has not finished after `-ImportWaitMinutes` (20 by default).

## 0.2.0-alpha (2026-10-27)

The first build Authenticode-signed by Kainor LLC on the PowerShell Gallery, through Azure Artifact Signing.

- `Initialize-PostureClient`: creates the client folder where you want it, verifies and copies the licence in, seeds
  the profile, and prints the Start-PostureRun line.
- Every release is signed and carries the integrity manifest. The release workflow drafts on the tag, then after a
  maintainer's approval signs every file on a Windows runner, verifies the signatures, writes the manifest, attaches
  the package to the GitHub release and publishes to the Gallery. No certificate or key exists as a file anywhere.
- The SHA-256 file next to each package reads correctly with `shasum -c` and `sha256sum -c` on every platform.

## 0.1.0-alpha (2026-10-25; on the PowerShell Gallery 2026-10-26, that copy unsigned; the GitHub release package Authenticode-signed by Kainor LLC through Azure Artifact Signing 2026-10-27)

First tagged pre-release, from a public repository under PolyForm Shield 1.0.0. Everything built 2026-10-13 to
2026-10-25. Not yet on the PowerShell Gallery; install from the release zip or a clone.

- Conditional Access: `Export-PostureCaSnapshot` (raw wire JSON, name resolution, group scope hashes),
  `New-PostureCaDocument` (Markdown, self-contained HTML, PDF, coverage findings) and `Compare-PostureCaSnapshot`
  (field-level diff, scope drift, risk-relevant change rules, non-zero exit for pipelines).
- Check engine: `Invoke-PostureChecks` and `Get-PostureCheckCatalog` over a data-only catalog of thirteen domains
  (identity, authentication, Conditional Access, devices, endpoint, email, Purview, collaboration, Copilot readiness,
  governance, operations, Azure, hybrid), with baselines for NIST CSF 2, NIST 800-171, CMMC 2, CISA SCuBA,
  ISO 27001:2022, HIPAA and Copilot readiness, profiles and exceptions.
- Collectors: Entra, Intune, Defender (advanced hunting), Exchange Online, SharePoint, Teams, Purview and Azure
  through `Invoke-PostureCollection`, plus the Windows-only Active Directory script for a jump box.
- Report: `New-PostureReport` (weighted score, domain scorecards, interactive single-file HTML with a risk register,
  exception form and settings view, trend against a previous run, PDF), `Export-PostureFindings` for the register,
  `New-PostureProfile` for tenant discovery and the questions evidence cannot answer.
- One sign-in: `Connect-PostureSession`, `Disconnect-PostureSession` and `Start-PostureRun`, which runs every
  collector from one delegated sign-in through the Kainor-published multi-tenant app and opens the report.
  Purview signs in on its own because Security and Compliance PowerShell issues no token to a third-party app.
- Requirements: `Get-PostureRequirement` shows each service module installed against the version the collectors
  were tested with; `Start-PostureRun` warns on an older one, and collection.json records the module versions,
  PowerShell version and operating system of every run.
- Licence: PolyForm Shield 1.0.0 (use, change and redistribute for anything except a competing product) replaces the
  placeholder text, with Kainor's Required Notice and Licensor Line of Business lines.
- Licensing: offline, signed licence files verified against public keys in the module; the Conditional Access domain
  is free, the rest needs the Full tier. Signed integrity manifest and build state in every report.
- Deployment: Azure Automation templates and runbooks for the scheduled Conditional Access cycle and the monthly
  posture cycle, with a managed identity and a customer-side Key Vault for the Purview certificate; GitHub Action
  and launchd samples; Teams and email notifications that stay inside the customer's environment.

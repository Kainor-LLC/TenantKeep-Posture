# Evidence collection

`Start-PostureRun` signs in once and runs everything on this page, in the right processes, from that sign-in
(docs/guide.md section 1). What follows is what each collector writes and what it needs, for reading a run folder and
for the manual path, where you open each session yourself.

`Invoke-PostureCollection` writes one run folder, `<OutRoot>/<yyyyMMdd-HHmm>/`, with the audit plan's file names
(Appendix A) so findings and checks reference the same evidence whether it came from the module or from the
original scripts. Read-only. Every step is independent: a permission failure is one line in `errors.txt` and the
run continues.

A list marked (+csv) is written twice, as a JSON array and as a CSV with the same rows. Everything that runs after
collection reads the lists with a row per user, device, group, mailbox, site, service principal or app a row at a
time, or reads a summary the collector counted while writing the list. Most are read from the CSV; the service
principals and the app registrations from the JSON, a few hundred rows at a time, because their checks tell a
property Microsoft did not return from one it returned empty, which a CSV cell cannot. None of them is loaded
whole, which keeps the report's memory about the same on a tenant of 300 users and one of 300,000. Dates in the
CSV are ISO 8601 in UTC (`2026-11-15T02:03:22Z`), the same instant the JSON carries. CSV files written before
2026-11-21 carry dates with no zone (`11/15/2026 02:03:22`); those are UTC too, and are read as UTC.

A property Microsoft did not return is left out of the JSON row, and one it returned empty is written as null, so
the JSON tells the two apart. A CSV keeps every column on every row and writes both as an empty cell; an empty cell is
read as no value, so a check that needs the property has no answer, except where Microsoft's empty value is an answer
of its own (an account with no email address, a group that never synced, a device Entra does not know). Advanced
hunting rows, the destinations of an Azure diagnostic setting and a Defender for Cloud security contact's addresses
are written as null either way: the query names its columns, and a destination or an address that is not set is none.

A list is written to `<name>.json.part` and `<name>.csv.part` and takes its name when it is finished, so nothing
ever reads half a list. Collected again into the same run folder (`Resume-PostureRun`, or `-OutputFolder`), a long
list that finished there less than a day ago is kept, and a list with a cursor that stopped part way carries on from
it (in `logs/`). These lists have a cursor: users, authentication method registration, groups, Entra devices and Intune
managed devices (the link to Graph's next page), and per-user MFA (how far through the user list on disk it got,
saved after every batch, so only the batch that was cut off is asked about again); the sign-in log has its own
checkpoint (below). Every other list starts over when it stopped part way. Among them, applications, service
principals with their owners, app sign-in activity, delegated permission grants, ownerless groups, Autopilot devices,
Intune apps and the Defender device lists have no cursor yet. The Exchange and PnP lists cannot have one: their cmdlets hand over a list with no way to ask for
the rest of it. The run's journal, `logs/journal.jsonl`, records every step, file and domain as it happens; it is
what says a list finished, and what says a file is left from an earlier attempt and must not be read.
One collection writes into a run folder at a time: a second, started while the first is alive, refuses before it
writes anything (`logs/.tenantkeep-run.lock` records the process, its machine and a heartbeat), since it could
otherwise replace a list the first is still writing with a half-written one. `-Force` overrides.

A step that reads many things (the settings of every assigned policy, the plans of every subscription) writes what it
could read and then fails, saying what it could not. The journal has the file under that attempt and the failure after
it, so the file is read in part: a check that needs it has no answer, with the step's message, unless what the check
finds in part of the data stands (a weak setting seen in a policy that was read), and then it can still fail, never
pass. A step that reads what an earlier step returned (the per-subscription reads, which need the subscription list)
is not attempted when that step failed: it writes nothing, the journal records it as skipped with what was missing,
and Run Health lists it under the failure it waits on.

A few lists cost a request per item and are read further for their first items only: 50 Microsoft Sentinel
workspaces, the diagnostic settings of 200 network resources, who is assigned to 500 Private Access applications. A
few tallies stop counting at a ceiling, and the Defender device lists cover the last 7 days. Each writes what it
covered into its summary: how many it read, how many there are where that is known, whether some were left out, and
the cap or the days. A check judged on such a list fails on a gap among those read and says how many were judged,
passes where one item is enough and says so, and otherwise has no answer. A list from a run before these summaries,
with exactly as many rows as the cap, is taken as one that may have stopped there.

## What the Entra collector writes

| File | Source | Notes |
|---|---|---|
| `01-organization`, `01-subscribed-skus` (+csv), `01-onprem-sync-features` | organization, subscribedSkus, directory sync | SKUs feed `New-PostureProfile -Evidence`; sync features need OnPremDirectorySynchronization.Read.All |
| `01-krbtgt-azuread-synced` | users, synced and named krbtgt something, asked only of a tenant that syncs | HY-038: whether krbtgt_AzureAD is synced. One advanced query (verify that Graph takes it) |
| `01-subscriptions` (+csv) | directory/subscriptions | What was bought with its state (Enabled, Warning for the grace period, Suspended, LockedOut), whether it is a trial, and the date it changes state; feeds OP-010 and the expiry calendar |
| `02-*` tenant policies | authorization, security defaults, authentication methods, strengths, admin consent, app management (`02-app-management-policy`, the tenant default; feeds ID-028 and ID-029), cross-tenant access | |
| `02-device-registration-policy` | policies/deviceRegistrationPolicy (v1.0, where Microsoft documents it; step Device registration policy, a step of its own) | The device settings whole, as Graph sends them: who may join a device to Entra (`azureADJoin.allowedToJoin`), whether Global Administrators and the person who joins a device become its local administrators (`azureADJoin.localAdmins`), whether registering or joining asks for MFA (`multiFactorAuthConfiguration`), the device limit per user and the Entra LAPS switch. The allowed and local administrator lists hold object ids only. A person reads it with Policy.Read.All and a role such as Global Reader; an application cannot read it with Policy.Read.All, only with Policy.Read.DeviceConfiguration (verify). The grant script gives the scheduled run's identity that role since 2026-11-30 (`Grant-ManagedIdentityGraphRole.ps1 -IncludePosture`); an identity set up earlier must have the script run again, and until then a scheduled run logs the step as failed and its checks have no answer. Feeds DEV-041 to DEV-045 and CA-036 |
| `02-authentication-flows-policy` | policies/authenticationFlowsPolicy (v1.0; step Authentication flows policy) | Whether guests may sign themselves up through a user flow; feeds ID-075. Policy.Read.All, for a person and for the scheduled run's identity |
| `02-mdm-policies` (+csv) | policies/mobileDeviceManagementPolicies (beta, where Microsoft documents it; step Automatic enrolment) | One row per MDM service the tenant lists: id, name and whom automatic enrolment applies to (all, selected or none); the groups and the addresses of the service are not asked for. Feeds DEV-046. Policy.Read.All, for a signed-in person only: Microsoft lists no application permission, so a scheduled run has no answer there (verify) |
| `04-role-definitions`, `04-role-assignments-active` (+csv), `04-role-assignments-pim-eligible` (+csv), `04-role-assignments-summary` | PIM schedule instances; plain role assignments when PIM is unavailable | Needs RoleManagement.Read.Directory for PIM |
| `04-role-privilege` (+csv) | roleManagement/directory/roleDefinitions (beta, for isPrivileged) | One row per role definition: id, name, built in or custom, and whether Entra marks it privileged (a role with at least one sensitive permission). A definition Graph sent with the flag empty carries `IsPrivileged: null`; only a property Graph did not send is left out of the row. The checks take either role as unknown. The role checks count a role as privileged when Entra marks it or the catalog lists it (ID-002, ID-026, ID-027, ID-059, ID-062) or when Entra marks it (ID-061); without the file they use the catalog's sixteen and say so. RoleManagement.Read.Directory. Read from beta because v1.0 refused isPrivileged in `$select` on 2026-10-13; v1.0's page now lists the property, so whether v1.0 still refuses it is not known (verify) |
| `04-role-holders` (+csv), `04-role-holders-summary` | groups/{id}/transitiveMembers/microsoft.graph.user for each group that holds a role; PIM for Groups eligibilitySchedules for the same groups where the tenant has PIM | One row per person and role: `Held` is Direct, Eligible, Group or EligibleGroup, with the group and the kind of membership. Every admin set (registration, users, sign-in tallies, the checks, the admins table) reads it. A group that could not be opened is named in the summary (`GroupsNotRead`, `EligibleMembersNotRead`), the step is logged as failed, and the checks that count administrators say what they did not see. Needs Directory.Read.All (Group.Read.All before 2026-11-24) and, for who can join, PrivilegedEligibilitySchedule.Read.AzureADGroup (verify: a Global Reader can read the members of a role-assignable group) |
| `04-role-holders-service-principals`, `04-role-holders-service-principals-summary` | groups/{id}/transitiveMembers/microsoft.graph.servicePrincipal for each group that holds a role (step Role group service principals, after Role holders) | One row per service principal and role among a role group's members, which only ID-007, ID-063 and ID-080 read, so the people files stay people. A group whose service principals could not be read is named in the summary (`ServicePrincipalGroupsNotRead`) and the step is logged as failed; the people read by Role holders keep their answers. Needs Directory.Read.All |
| `04-pim-role-policies` (+csv) | roleManagementPolicyAssignments with rules | Activation MFA, the Conditional Access authentication context asked for on activation (`ActivationAuthContext`, its claim value, empty when off), justification, max duration, approval per role; feeds ID-006, which reads what the context asks from `policies`. For the three alerts (made eligible, made active, activated): whether the default recipients get it and how many further addresses do, counted and not saved; feeds ID-026 and ID-027. The same for the six notices to the assignee or requestor and to the approvers (ID-083), and how many approvers the approval names (`ApproverCount`, for ID-006) |
| `04-pim-alerts` | identityGovernance/roleManagementAlerts/alerts, the alert for administrators who do not use their privileged roles, and its incidents (beta, the only version; step PIM alerts) | Whether the alert is active and on, when it last ran, and each person and role it names. Read page by page while the alert is active. RoleManagementAlert.Read.Directory; not yet seen from a live tenant (verify); feeds ID-081 |
| `04-pim-alert-stale`, `04-pim-alert-outside` | the same read, for the alerts on stale accounts in a privileged role and on roles assigned outside PIM (beta; steps PIM stale account alert and PIM outside assignment alert) | As `04-pim-alerts`, one file per alert, with each account's last sign-in or the date of the assignment, and the stale alert's number of days (`Window`); not yet seen from a live tenant (verify); feeds ID-084 and ID-085 |
| `05-auth-registration` (+csv), `05-auth-registration-summary` | userRegistrationDetails report | Needs AuditLog.Read.All and UserAuthenticationMethod.Read.All. The summary carries `Tally` (users, self-service reset enabled, phishable, phishable administrators), counted in the same pass, so the report reads the counts and never the list. The percentages are rounded down, and `MfaRegistered` is the count behind the first |
| `05-per-user-mfa` (+csv), `05-per-user-mfa-summary` | users/{id}/authentication/requirements, batched 20 per request | Legacy per-user MFA state; feeds AU-009. Every member up to 5,000. Above that a sample: every administrator and 1,000 other members at random, and the summary (`Mode`, `SampledAdmins`, `SampledMembers`) and the check say so. `-FullPerUserMfa` reads everyone, a request per account, and a read that stopped carries on after the last batch that answered; `-SkipPerUserMfa` leaves it out |
| `08-entra-devices` (+csv), `08-entra-devices-by-join-os`, `08-entra-devices-stale` | devices | Join type and staleness against StaleDays; feeds the devices domain |
| `06-users`, `06-users-guests` (+csv), `06-users-summary` | users with signInActivity; retried without it when AuditLog.Read.All is missing | `SignInActivityAvailable` in the summary says which. `LastInteractiveSignIn` and `LastNonInteractiveSignIn` are attempts, successful or not; `LastSuccessfulSignIn` is the last sign-in that succeeded, which Entra has kept since December 2023, and is null where none is on record, whether Graph sent null, empty text or nothing. ID-012 reads it for the guests, `EnabledMembersUnused` in the summary counts the members for GV-001 by it (a recent attempt is use only in a list that holds no success for anyone), and `InactiveGuests` counts the guests as ID-012 does, at the run's stale days (90 unless the run sets `-StaleDays`), where ID-012 uses its threshold |
| `07-groups` (+csv), `07-groups-summary` | groups with Kind and Dynamic | The summary is counted as the list is written: groups, by kind, role-assignable, synced, licensed, dynamic |
| `07-groups-memberof` (+csv) | groups/{id}?$select=id,displayName,dynamicMembershipPriority, batched 20 per request (beta; step Groups with a memberOf rule) | One row per dynamic group in `07-groups` whose rule uses user.memberOf or device.memberOf, with its priority: Standard is MemberOf Next. Microsoft's page on dynamic groups reads the property this way; its group resource page lists neither the property nor the permission that reads it, so an empty priority is not read as the default, High, until it is seen live (verify). Directory.Read.All (verify); feeds GV-014 |
| `07-groups-dynamic-status` (+csv) | groups/{id}?$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus, batched 20 per request (beta, the one version with the status, which Microsoft returns only for a group read by itself; step Dynamic group processing) | One row per dynamic group in `07-groups`: whether its processing is on or paused, and Microsoft's processing status (NotStarted, Running, Failed, Succeeded) with its error message. A paused group has no status; a group deleted since the list was read has no row; a read refused leaves a row with neither and fails the step. Directory.Read.All (verify); feeds GV-023 |
| `07-ca-groups` (+csv) | groups/{id}?$select=id,displayName,isAssignableToRole,isManagementRestricted, batched 20 per request (v1.0; step Conditional Access groups) | One row per group that a policy of the run's snapshot, on or in report-only, includes or excludes; a group that is gone has `Exists` false. Not written in a run without a snapshot. Directory.Read.All; not yet seen from a live tenant (verify); feeds CA-039 |
| `10-app-registrations`, `10-app-registration-owners`, `10-service-principals`, `10-graph-app-permissions`, `10-oauth2-delegated-grants` (+csv) | applications, applications with owners, servicePrincipals, Graph appRoleAssignedTo, oauth2PermissionGrants | Credential expiry and SAML certificate expiry computed. `10-app-registrations-summary` counts every secret and certificate by the day it ends for 200 days ahead, with those already expired, those later and those with no date, and `10-service-principals-summary` the token signing certificates of SAML applications, both from the same pages as the rows. `CredentialsNotRead` in each counts the applications Graph sent without their secrets or their certificates: what rests on those is left out of the row and out of the counts, which are then at least; the report's What Lapses Next reads them. Each app registration row carries whether its app instance property lock is on (ID-074), how many secrets and certificates it holds, the earliest expiry, the next one ahead and the last (OP-006), the longest validity of its certificates in days, and how many of its redirect addresses have a wildcard, use plain http or are on a URL shortener (ID-086; no address is saved), and its owners are in `10-app-registration-owners` (+csv), read in a step of their own (App registration owners, `applications?$expand=owners`) so a refusal leaves the registrations read: one row per registration with `OwnerCount` (every owner), `UserOwnerCount`, `OwnerUpns` (the user owners' sign-in names), `OwnerIds` (every owner's object id) and `OwnerIdsComplete` (whether those are all of them), which the service principal rows have too, for ID-071 and ID-076, and `OwnersCapped`, set when Graph sent 20, the most it returns in an expanded list, for ID-070 and ID-071; each service principal row carries how many secrets and certificates sit on the service principal itself, with a SAML application's token signing set (the Sign key, its Verify key and the key's password) counted apart (verify on a tenant with SAML applications). Counts and dates only, never a credential |
| `10-app-federated-credentials` (+csv), `10-app-federated-credentials-summary` | applications?$expand=federatedIdentityCredentials (beta, where Microsoft documents the claims matching expression; step Federated identity credentials) | One row per federated identity credential of an app registration: the registration, the credential's name, its issuer and the subject or claims matching expression it trusts. The summary counts the registrations, those with credentials, the credentials, and the registrations Graph sent without the list (`CredentialsNotRead`). The credentials of user-assigned managed identities are read by the Azure collector (`az-25-managed-identity-federated-credentials`). Where this file or its summary was not collected, or the file was read in part, ID-088 keeps a fail found on a managed identity, or in the rows of a file read in part, and otherwise has no answer, as it does when the managed identities were not read. Application.Read.All; the expansion is not yet seen live (verify); feeds ID-088 |
| `10-exchange-sharepoint-app-permissions` (+csv) | appRoleAssignedTo of Office 365 Exchange Online and Office 365 SharePoint Online (v1.0; step Exchange and SharePoint application permissions) | The application permissions granted on those two APIs, with the API's name, as 10-graph-app-permissions has Graph's. Feeds ID-011 and ID-024. Application.Read.All |
| `10-app-proxy` (+csv) | applications, filtered to those published through Application Proxy, then applications/{id}, batched 20 per request (beta) | One row per published application: its ids, its name and the kind of pre-authentication, nothing else of its settings. Feeds ID-077. Application.Read.All (verify, and verify the filter, on a tenant with Application Proxy) |
| `10-agent-identities`, `10-agent-blueprints`, `10-agent-blueprint-principals`, `10-agent-users` (+csv), `10-agent-ca-policies` (+csv), `10-agent-summary` | servicePrincipals/microsoft.graph.agentIdentity, applications/microsoft.graph.agentIdentityBlueprint, servicePrincipals/microsoft.graph.agentIdentityBlueprintPrincipal, users/microsoft.graph.agentUser; identity/conditionalAccess/policies (beta) | AI agents (Microsoft Entra Agent ID). Each of the three typed lists needs a permission of its own: AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All, AgentIdentityBlueprintPrincipal.Read.All; Microsoft names Agent ID Administrator as the least privileged role for a signed-in admin (verify whether Global Reader is enough). A row carries how many owners and sponsors the object has, never who they are: owners come with the list (`$expand=owners`), sponsors from a second pass (`$expand=sponsors`, verify on a live tenant). A blueprint row carries how many working secrets and expired credentials it has, the longest validity in days, how many redirect addresses have a wildcard or use plain http, and on how many APIs it passes on everything it holds (one request per blueprint); no secret, certificate or address is saved. Conditional Access keeps its agent conditions in the beta form of a policy, so the policies are read once more and only the ones that name agents are saved, as name, state, what they target, the agent risk levels and whether they block. `10-agent-summary` holds the counts and `NotRead`, the parts Graph refused, which leave their checks without an answer |
| `10-app-provisioning` (+csv) | servicePrincipals/{id}/synchronization/jobs, and jobs/{id}/schema for each job, batched 20 per request (v1.0; step Application provisioning) | One row per application that is on, has single sign-on set up and asks for no assignment: its ids, its name, how many provisioning jobs it has and how many of them have a mapping without a scope; nothing else of a job or its schema. Synchronization.Read.All; not yet seen from a live tenant (verify); feeds GV-018 |
| `10-app-signin-activity` (+csv) | reports/servicePrincipalSignInActivities (beta) | When each application last signed in, the latest of its kinds of sign-in; an application with none on record has no row. AuditLog.Read.All; feeds ID-024. (verify) how far back the record goes |
| `06-guest-sponsors` (+csv) | users, the guests, with their sponsors expanded (v1.0; step Guest sponsors) | One row per guest: how many sponsors it has, never who they are; a guest Graph sent without them leaves the count out. User.Read.All; not yet seen from a live tenant (verify, among the rest that Graph expands sponsors on a list of users); feeds GV-022 |
| `11-risky-workload-identities` (+csv) | identityProtection/riskyServicePrincipals (v1.0; step Risky workload identities) | Applications Entra ID Protection has flagged, with state, level, since when and whether they are on. IdentityRiskyServicePrincipal.Read.All, and Microsoft Entra Workload ID Premium: not asked for where the subscriptions hold no Workload ID plan (`licensing/features.json`), asked for where a subscription does not name its plans, and not attempted where the subscriptions (step Subscribed SKUs) were not read. That Graph refuses a tenant without it, and the answer, are not yet seen from a live tenant (verify); feeds ID-087 |
| `11-risky-users`, `11-risk-detections-30d` (+csv) | Identity Protection | P2; denied without it and logged. Risky users are the ones at risk now (`riskState` atRisk or confirmedCompromised), not everyone who ever had a risk |
| `gov-01-access-reviews` (+csv) | identityGovernance/accessReviews/definitions | Scope queries joined, recurrence; needs AccessReview.Read.All |
| `gov-02-access-packages` (+csv), `gov-02-access-packages-summary` | entitlementManagement packages, catalogs, connected organizations | EntitlementManagement.Read.All |
| `gov-02-assignment-policies` (+csv) | entitlementManagement/assignmentPolicies with their access package (v1.0; step Access package policies) | One row per policy: the package, whom it lets in (a kind, never the people), whether anyone can ask through it, whether anyone can ask to be let in, whether that takes approval, whether it assigns automatically, the kind of expiration, and whether reviews are on and repeat. Feeds GV-013 and GV-019 to GV-021. EntitlementManagement.Read.All |
| `gov-02-package-approvers` (+csv) | the approval settings of the same policies, then users/{id} and groups/{id} with their first members, batched 20 per request (v1.0; step Access package approvers) | One row per policy: whether it asks for approval, how many stages, how many stages have no approver, and how many of the approvers it names are gone, disabled or empty groups. Counts only, never who. Directory.Read.All; not yet seen from a live tenant (verify); feeds GV-015 and GV-016 |
| `gov-02-catalog-resources` | accessPackages/{id} with resourceRoleScopes, catalogs/{id}/resources, groups/{id}, batched 20 per request (v1.0; step Access package resources) | What each package hands out and each catalog holds, by kind and id, whether each group among them still exists, and whether the read included SharePoint sites, which Graph lists only to a signed-in person. A package whose list carries a next link counts as not read; whether Graph can cut the expanded list short without one is not known (verify). EntitlementManagement.Read.All and Directory.Read.All; not yet seen from a live tenant (verify); feeds GV-015 and GV-017 |
| `gov-03-lifecycle-workflows` (+csv) | lifecycleWorkflows/workflows | LifecycleWorkflows.Read.All |
| `gov-04-pim-groups` (+csv), `gov-04-pim-groups-summary` | privilegedAccess/group/eligibilitySchedules | PrivilegedEligibilitySchedule.Read.AzureADGroup (verify). Read once per role-assignable group, every one of them; the summary records `RoleAssignableGroups` and `GroupsRead`, and GV-006 has no answer when fewer were read and a group that gives people a role is not among those under PIM |
| `gov-05-administrative-units` (+csv) | directory/administrativeUnits | AdministrativeUnit.Read.All |
| `01-domains` (+csv) | domains with authentication type and password expiry | Federated domains feed the identity model discovery; expiry feeds ID-017, with `IsRoot`: a root domain with no period is no answer (Microsoft's page gives it 90 days; verify what Graph sends), a child takes its root's |
| `01-company-branding` | organization/{id}/branding | Presence only (logo, background, sign-in text); a 404 means no branding. A person reads it with User.Read and a role such as Global Reader; the managed identity with OrganizationalBranding.Read.All (verify, and verify that the logo reads below accept it too) |
| `01-company-branding-logos` | organization/{id}/branding/localizations/default/bannerLogo, squareLogo, favicon | The organisation's logo and icon as pictures (base64, with their kind), read only when the branding has them, for the top of the report and its browser tab. Kept only when the bytes begin as a PNG, a JPEG, a GIF or an icon, and never above half a megabyte. No check reads it; a redacted report leaves it out |
| `02-directory-settings` | groupSettings | Tenant directory settings; Password Rule Settings feed ID-018 and ID-019. The banned password list is kept as a count, never its words |
| `01-federation-settings` (+csv) | domains/{id}/federationConfiguration, one request for each federated domain | When each federated domain's token-signing certificate runs out, its thumbprint, the next certificate's date and how the last automatic renewal went; never the certificate. Empty for a tenant with no federated domain. Domain-InternalFederation.Read.All; on the expiry calendar (OP-006) |
| `12-service-health` (+csv) | admin/serviceAnnouncement/issues | The incidents and advisories Microsoft has open for the tenant. ServiceHealth.Read.All; listed in Run Health, judged by no check |
| `12-message-center` (+csv), `12-message-center-summary` | admin/serviceAnnouncement/messages | The posts with a date to act by that is ahead or passed in the last 30 days, and a count of the rest. ServiceMessage.Read.All; feeds OP-011 |
| `13-mdi-health-issues` (+csv) | security/identities/healthIssues | Open Defender for Identity health issues, read only on a tenant that syncs from a domain. SecurityIdentitiesHealth.Read.All; feeds HY-034 |
| `13-mdi-sensors` (+csv) | security/identities/sensors (v1.0) | Each Defender for Identity sensor: its server's name and domain, kind, version, deployment, service and health status and the number of open health issues. Read only on a tenant that syncs from a domain. SecurityIdentitiesSensors.Read.All; feeds HY-036. Not seen on a tenant yet (verify) |
| `gsa-01-forwarding-profiles`, `gsa-02-filtering-profiles`, `gsa-03-settings` | networkAccess (beta); each forwarding profile's service principal, who is assigned to it and which of the groups assigned hold another group (v1.0) | Read only where the tenant holds Internet Access or Private Access; NetworkAccess.Read.All. Each forwarding profile with its state, whether it asks for an assignment, whether anyone is assigned and how many of the groups assigned hold another group (who is not saved; feeds NET-016 and NET-026; a lookup that was refused is named in errors.txt). The settings: signaling, tagging for universal tenant restrictions, remote networks and private networks counted, deployments of the last 30 days and how many failed, devices seen in the last week, and the id of the compliant network location. A setting that could not be read is empty; for private networks and deployments, Graph's reason is kept under `NotRead`, since neither read is in Microsoft's published Graph beta schema (checked 2026-12-04, (verify) on a tenant with Global Secure Access) |
| `gsa-04-security-profiles` | networkAccess/filteringProfiles with their policy links and Conditional Access policies (beta) | Each security profile: id, state, priority, whether it is the baseline, how many Conditional Access policies it lists, and each linked policy by kind (web filtering, threat intelligence, TLS inspection, file, prompt, cloud firewall) with the link's state. Feeds NET-005 to NET-009 and NET-012 to NET-015 |
| `gsa-05-filtering-policies` | networkAccess/filteringPolicies with their rules (beta) | Each web filtering policy: action, kinds of rule and the web categories named. Host names in a rule are counted, never saved. Feeds NET-008 |
| `gsa-06-tls-inspection` | networkAccess/tlsInspectionPolicies and the TLS certificates (beta) | Each TLS inspection policy: default action, when it was last changed, rules and bypass rules of its own counted. Each certificate by name, status and expiry; the certificate itself is never saved. Feeds NET-010, NET-011 |
| `gsa-07-private-apps` (+csv) | servicePrincipals tagged for Private Access, who is assigned to each and which of the groups assigned hold another group (v1.0) | Each Private Access application, Quick Access among them: on or off, whether it asks for an assignment, whether anyone is assigned, and how many of the groups assigned hold another group (the assignments are read to answer it; who is not saved). Every application is listed; who is assigned is looked up for the first 500, Quick Access first, is empty beyond them, a lookup that was refused, of who is assigned or of what an assigned group holds, is named in errors.txt, and `gsa-07-private-apps-summary` says how many were looked up of how many. Feeds NET-020, NET-021, NET-025, NET-027. Private network connectors are not read: Graph lists them only with Directory.ReadWrite.All, a write permission |
| `gsa-10-private-app-segments` (+csv) | applications by appId, batched 20 per request (v1.0), then each one's onPremisesPublishing/segmentsConfiguration application segments (beta, the only version that has them) | Application.Read.All. Each Private Access application: how many segments it has, how many are broad (a wildcard, a name with no domain, a top-level DNS suffix, a range wider than /16) and of which kind, how many are wider than /24 or run over more than ten ports, and to how many destinations published with Kerberos and LDAP, each alone or in a run of at most three ports, it takes Remote Desktop, and to how many published with them only in a longer run. Counts only: no host name, address or port is saved. Read for the first 500 applications, Quick Access first; the counts are empty beyond them and where the read was refused, which errors.txt names (Microsoft names Application Administrator and Global Secure Access Administrator as the least roles; whether Global Reader is enough: verify), and `gsa-10-private-app-segments-summary` says how many were read of how many. Feeds NET-028, NET-029, NET-030 |
| `gsa-08-conditional-access` | identity/conditionalAccess/policies (beta) | Read with the above; Policy.Read.All. Each Conditional Access policy by id, name and state, with whether it hands out a security profile, which one, whether that session control is on, and the mode of the continuous access evaluation control (`ContinuousAccessEvaluation`, null with no such control). Graph v1.0, which `policies.json` is read from, does not carry either control (verify). Nothing else of the policy is saved here. Feeds NET-002, NET-005, NET-006, NET-008 to NET-010, NET-013, NET-014, NET-019 |
| `gsa-09-cloud-firewall` | networkAccess/cloudFirewallPolicies and each one's policyRules (beta) | Each cloud firewall policy: its rules and how many are on, counted. What a rule matches is not saved. Feeds NET-015 |
| `policies`, `named-locations`, `auth-strengths`, `auth-context`, `resolved-names`, `group-scope`, `metadata` | Export-PostureCaSnapshot into the same folder | The CA checks and documents read these. The snapshot also writes `01-subscribed-skus` (+csv), the same read and files as the Entra collector's, so a snapshot on its own says which licences the tenant holds; a failed read leaves it out, is in errors.txt and sets `subscriptionsRead` false in `metadata.json`. Compare-PostureCaSnapshot does not read it |
| `collection` | run manifest: tenant, account, scopes, API versions (`graphApiVersions`; `azureApiVersions`, each Resource Manager provider namespace with the api-version used, such as `Microsoft.Security 2024-01-01`), files, errors | `metadata.json` stays the CA snapshot's own |

Users and groups carry `Source`: ActiveDirectory (synced), EntraFromAD (came from AD, source of authority switched to
Entra) or Cloud. Microsoft's own flag for the switch (onPremisesSyncBehavior isCloudManaged) needs a write permission
even to read, so the collector infers it: after the switch onPremisesSyncEnabled is empty, as for a cloud object, and
the object keeps its AD security identifier (verify on a tenant that has switched a group). Groups also carry
`Licensed`. 06-users-summary counts `EntraManagedFromAd`. HY-032 and HY-033 read them with the Conditional Access
snapshot.

## What the Intune collector writes

| File | Source | Notes |
|---|---|---|
| `09-intune-managed-devices` (+csv), `09-intune-summary-os-agent-join`, `09-intune-summary-compliance`, `09-intune-summary-windows-builds` | managedDevices (beta, for joinType and autopilotEnrolled) | |
| `09-autopilot-devices` (+csv) | windowsAutopilotDeviceIdentities | |
| `09-intune-compliance-policies`, `09-intune-config-profiles-templates`, `09-intune-config-profiles-settings-catalog`, `09-intune-apps` (+csv) | compliance policies and device configurations (beta since 0.4.1, v1.0 before), configurationPolicies (beta) with template family and assignment counts, mobile apps | Endpoint security policies are settings catalog policies with a `TemplateFamily`. A policy's `Targets` (settings catalog, compliance policy and template profile alike, and the Autopilot and feature update profiles) says what kind of target each assignment names (group, allUsers, allDevices, groupExcluded for any exclusion whether or not its kind starts with `#`, configurationManagerCollection, unknown; `+filter` where a filter narrows it), never which group. `Assignments` counts the assignments that reach somebody: one that has an id and whose target says a kind that is not an exclusion. Maester 3.0.0's compliance policy and app protection helpers count one whose target says a kind that is not an exclusion, with an id or without (the app protection helper also counts a policy as assigned when Graph's `isAssigned` says so), its Gatekeeper helper first drops one with no id, and its Windows settings helper counts every assignment, exclusions too, which is laxer. One that excludes a group does not count, with or without the leading `#` on its kind, so a policy assigned only to excluded groups has 0 and its settings are not saved as those of an assigned policy. A target of a kind the collector does not know counts, and a filter does not take an assignment away. A Configuration Manager collection counts, as Maester counts it; Microsoft's Zero Trust test 41051 does not. So the settings catalog checks of the endpoint domain, and DEV-010, DEV-011, UX-001, UX-002 and UX-014 to UX-016, read `Targets` as well: a policy whose only targets are collections and excluded groups gets no credit for a setting a check asks for, and a setting in it that turns a protection off or sets it lower still counts, because the collection's devices get it. EP-048 and EP-049 read `Targets` alone, whatever the count says, and count such a policy as reaching nobody, and one whose only target is of a kind the collector does not know as not known. Microsoft uses a collection as the target of the endpoint security policies for devices Configuration Manager manages (verify); the other lists are read by their count. An assignment whose target does not say its kind or that has no target, which Maester's helpers count for nobody, or that has no id, which its Gatekeeper helper drops, says nothing of whom it reaches: a policy with nothing else to go on has `Assignments` left out, which the checks read as no answer. Its settings are saved with those of assigned policies, and every check that reads a settings file looks the policy up in its list: the compliance policy settings in `09-intune-compliance-policies`, the update ring settings (EP-014, UX-017) in `09-intune-config-profiles-templates`, and the settings catalog settings in `09-intune-config-profiles-settings-catalog`, where each policy is judged by itself: a check passes when a policy known to reach somebody settles it, fails when it fails whether or not the policies that do not say reach anybody, and otherwise gives no answer and names them, with why: assignments Graph did not return, a row from an older collection, a count of assignments that is no number or that the targets do not bear out, or a target of a kind the collector does not know. It says to collect Intune again only where a new collection can change that, so not for a target of a kind the collector does not know, which it reads the same way again; there it says to check the policy's assignments in Intune. Either way it names only the policies that bear on that check: one that sets nothing the check reads, or whose reach changes neither the answer nor what the check lists, is left out of its sentence. In rare cases either sentence, the reason for no answer or the Not judged sentence of a fail that stands, can leave out a policy that bears on the check only together with others: where what the policies change together is also what one of them changes alone, a count they move together stays between the most one moves it alone and the sum of what each does, or each policy the check lists that they add or take away together is added or taken away by one of them alone, only the policies that change it alone are named (Get-PostureAlternativeSource). The check's answer is the same either way, since it is worked out with every such policy counted at once. Past eight such policies (the rows that name no policy counting as one), the endpoint checks name every one of them, as each would cost the evaluation two more passes over the settings catalog. A settings catalog policy whose row does not say its `Targets` is one that does not say. A setting of a policy the list leaves without a count, does not have, or that names no policy gives no answer, never a pass, and the check says which. Evidence collected before 0.4.3 counted every assignment and has no `Targets`, so the settings catalog checks give it no pass, and evidence collected before the next release counted one with no kind, no target or no id as reaching somebody. The first two lists are read on beta because Microsoft documents some of their kinds there only: fully managed Android compliance, the Wi-Fi profiles for iOS, macOS and fully managed Android, and the macOS update profile (DEV-031, DEV-033 to DEV-035, EP-034). Whether a v1.0 read leaves those kinds out is (verify) |
| `09-intune-compliance-policies-summary`, `09-intune-config-profiles-templates-summary` | written with each list | `ApiVersion` (beta) and `Rows`, the number of policies or profiles in the list. A list with no summary was read on v1.0: a kind found there counts, and none found has no answer for the checks above |
| `09-apple-push-cert`, `09-apple-vpp-tokens` (+csv) | APNs certificate, VPP tokens | Expiry feeds DEV-008 |
| `09-apple-ade-tokens` (+csv) | deviceManagement/depOnboardingSettings (beta) | Automated Device Enrollment tokens with their expiry; on the expiry calendar (OP-006) |
| `09-apple-ade-profiles` (+csv) | deviceManagement/depOnboardingSettings/{id}/enrollmentProfiles (beta), for each token | Each enrollment profile's kind and, for a Mac profile, whether it creates a local administrator and whether Intune rotates its password: flags only, never the administrator's name or password; not yet seen from a live tenant (verify); feeds DEV-040 |
| `09-apple-ade-profile-devices` (+csv) | deviceManagement/depOnboardingSettings/{id}/importedAppleDeviceIdentities (beta), for each profile that creates a local administrator | Whether any device is assigned to the profile, for DEV-040; one device is asked for, and no serial number is written. Not yet seen live (verify) |
| `09-android-enterprise` | deviceManagement/androidManagedStoreAccountEnterpriseSettings (beta) | The managed Google Play binding's state, its last app sync and how many days before the read it was; `NotFound` true when Intune has none (verify). Never the enrolment tokens, QR codes or owner; feeds DEV-038 |
| `09-intune-branding` (+csv) | deviceManagement/intuneBrandingProfiles (beta) | Each Company Portal branding profile: whether it is the default, and whether it has the organisation name, a privacy statement link (a profile with neither name nor link is blank), and a support phone number and email address. No logos or contact details; not yet seen from a live tenant (verify); feeds UX-025 |
| `09-intune-mdm-authority` | organization/{id}?$select=mobileDeviceManagementAuthority (v1.0, as Intune documents it; verify on a live tenant) | The MDM authority, intune, office365, sccm or unknown; one request under the tenant id the collection signed in to, a read of its own so it cannot fail the organisation read; feeds DEV-039 |
| `09-intune-role-assignments` (+csv), `09-intune-scope-tags` (+csv), `09-intune-approval-policies` (+csv) | deviceManagement/roleAssignments, roleScopeTags, operationApprovalPolicies (beta) | Intune's own role assignments with their scope, the scope tags, and the multi-admin approval policies with how many approver groups each names, from a read of each policy (operationApprovalPolicies/{id}, batched). DeviceManagementRBAC.Read.All; feed DEV-025 and DEV-026 |
| `09-intune-role-groups` (+csv) | groups/{id}?$select=id,displayName,isAssignableToRole,isManagementRestricted, batched 20 per request (v1.0; step Intune role groups) | One row per group the Intune role assignments name, with the roles it holds; a group that is gone has `Exists` false. Directory.Read.All; not yet seen from a live tenant (verify); feeds DEV-047 |
| `09-certificate-connectors` (+csv) | deviceManagement/ndesConnectors (beta) | The on-premises certificate connectors with their state, last contact and how many days silent at the read; feeds DEV-024 |
| `09-intune-enrollment-restrictions` (+csv) | deviceEnrollmentConfigurations (beta) | Per-platform personal enrollment blocked (verify the newer per-platform shape) |
| `09-intune-mde-connector` (+csv) | mobileThreatDefenseConnectors (beta) | (verify) partner identification. IosMobileApplicationManagementEnabled and AndroidMobileApplicationManagementEnabled say whether app protection uses a connector's data (Graph beta: "data from the Mobile Threat Defense partner can be used during Mobile Application Management (MAM) evaluations"), as EP-061 and EP-065 ask; IosEnabled and AndroidEnabled are for compliance. DaysSinceLastHeartbeat, counted at the read (none for a heartbeat Graph sends empty or dated in year 1), is how DEV-012, EP-061 and EP-065 tell a connector Intune has not heard from lately; an empty or year-1 heartbeat is a connector that has never reported, which fails them. PartnerUnresponsivenessThresholdInDays, the tenant's own count of days without a heartbeat before Intune marks a partner unresponsive (no default documented, verify), is read, and the three checks judge the heartbeat against it where it is shorter than their 7 days |
| `09-intune-device-cleanup` | managedDeviceCleanupSettings (beta) | (verify) endpoint |
| `08-bitlocker-keys-by-device` (+csv), `08-bitlocker-keys-summary` | informationProtection/bitlocker/recoveryKeys, ids only | Key presence per device; the key material is never read |
| `09-intune-policy-settings` (+csv) | configurationPolicies/{id}/settings (beta) for every assigned settings catalog policy (one with an assignment that reaches somebody) | One row per setting instance, recursed through choice children and groups; the endpoint facts match on the definition ids. A secret setting (`deviceManagementConfigurationSecretSettingValue`, or a value with a `valueState`) is written with no value and `Secret` true, so neither its plaintext nor its token is saved; every other row has `Secret` false |
| `09-intune-unassigned-policy-settings` (+csv) | configurationPolicies/{id}/settings (beta) for every settings catalog policy assigned to nobody, batched (step Unassigned settings catalog policies) | The device control, removable storage and Disable Local Admin Merge settings of those policies, in the shape of `09-intune-policy-settings`; nothing else of them is saved, and only Disable Local Admin Merge has its value. Not yet seen live (verify); feeds EP-048 and EP-049 |
| `09-intune-config-profile-settings` (+csv), `09-intune-compliance-policy-settings` (+csv) | scalar properties of assigned template profiles and compliance policies | Update ring deadlines, jailbreak detection, SIP, SmartScreen in classic profiles, the security type of a Wi-Fi profile (`wiFiSecurityType`), the iOS passcode settings and minimum OS version (DEV-049, DEV-050), the attack surface reduction rules of a legacy Endpoint protection profile (EP-008). Flags and numbers are always written, and so is a setting with no value (Microsoft's Not configured), whatever its name, `preSharedKey` apart. A text value is left out when the setting is `preSharedKey` or its name holds key, password, passcode, secret, exit code, token, certificate, payload, xml, blob or license (the two ASR properties `defenderScriptDownloadedPayloadExecution` and `defenderScriptDownloadedPayloadExecutionType`, whose values are rule states, apart), or when the value is longer than 64 characters or holds anything but letters, digits, space and `_ . : @ -` (base64, XML, line breaks); in a list every entry is held to it |
| `09-intune-intents` (+csv), `09-intune-intent-settings` (+csv) | deviceManagement/templates, deviceManagement/intents, and for each intent intents/{id}/assignments and, where it may reach somebody, intents/{id}/settings, batched (beta only; step Intune template intents; DeviceManagementConfiguration.Read.All) | The security baselines and endpoint security profiles made from templates before the settings catalog, the older Defender for Endpoint baseline among them. Each intent with its template's `TemplateType` and `TemplateSubtype` (left out when its template is not in the template list: whether that list holds deprecated templates is (verify)), `Assignments` and `Targets` as for the other policy lists, and `SettingCount`, how many settings were read, left out when they were not. Of the settings, only the attack surface reduction rules are written: definition ids `deviceConfiguration--windows10EndpointProtectionConfiguration_` and a legacy Endpoint protection profile's property, as intents exported from tenants show them (Microsoft's pages do not list the ids: verify on a tenant), with the value as a word (`block`, `enable`, `auditMode`, `warn`, `disable`, `userDefined`) taken from a string setting's `value` or a JSON string `valueJson`, held to the plain text rule. Ids are matched whatever their case. Any other setting of the same `..._defender` family whose value is one of those words is kept too, so that a rule under an id TenantKeep does not know leaves EP-008 with no answer instead of being read as unset; network protection, controlled folder access, potentially unwanted apps, the scan type and the scheduled scan day take those words and are no rule. Not yet seen live (verify); feeds EP-008, which gives no answer when a baseline that sets ASR rules was not read |
| `09-intune-windows-hello` | the tenant-wide deviceEnrollmentWindowsHelloForBusinessConfiguration | |
| `09-intune-app-protection-policies` (+csv) | managedAppPolicies | iOS and Android, with IsAssigned |
| `09-intune-app-protection-access` (+csv) | iosManagedAppProtections and androidManagedAppProtections (beta) | What each policy does when the person can no longer sign in (EP-039) and how soon it checks access again, behind what (EP-040). Not yet seen live (verify) |
| `09-intune-app-protection-device-conditions` (+csv) | iosManagedAppProtections and androidManagedAppProtections (beta; step App protection device conditions, a read of its own so that a refusal of these properties takes no other answer) | What each policy does on a jailbroken or rooted device, and what Android asks of Google's device attestation. Not yet seen live (verify); feeds EP-051 and EP-066 |
| `09-intune-app-protection-settings` (+csv) | iosManagedAppProtections and androidManagedAppProtections (beta; step App protection settings, each platform asked only for its own properties) | The PIN, where organization data may go and how it is encrypted (screen capture on Android), the minimum versions and the offline periods of each policy. EP-059 counts iOS data as encrypted at whenDeviceLocked or whenDeviceLockedExceptOpenFiles. That the admin center's Encrypt org data set to Require writes whenDeviceLocked is assumed and not yet seen live (verify): Microsoft's settings page says only that Require makes Intune enforce "iOS/iPadOS device-level encryption to protect app data while the device is locked", and Graph lists the values without saying which the admin center writes. Not yet seen live (verify); feeds EP-058 to EP-060 and EP-062 to EP-064 |
| `09-intune-app-protection-threat` (+csv) | iosManagedAppProtections and androidManagedAppProtections (beta; step App protection threat level, a read of its own) | The highest device threat level each policy allows and what it does above it. Not yet seen live (verify); feeds EP-061 and EP-065 |
| `09-intune-feature-update-profiles` (+csv) | windowsFeatureUpdateProfiles (beta) | |

Scopes: DeviceManagementManagedDevices.Read.All, DeviceManagementConfiguration.Read.All,
DeviceManagementServiceConfig.Read.All, DeviceManagementApps.Read.All, BitlockerKey.ReadBasic.All.

The managed device list (`09-intune-managed-devices`) carries `IntuneWorkloads` for co-managed Windows devices: the
co-management workloads Intune holds (compliance policies, device configuration, Windows Update policies, endpoint
protection, resource access, client apps, Office Click-to-Run, inventory), from Graph's
configurationManagerClientEnabledFeatures (verify on a co-managed tenant). `09-intune-comanagement` counts them across
the co-managed devices. With the Entra device list, the devices checks tell Intune alone, co-managed, Configuration
Manager alone (tenant attach) and hybrid-joined devices that nothing in the cloud manages (DEV-019 to DEV-021). With
the AD collector's `ad-06-computers`, DEV-020 also counts workstations in use in AD (not servers or domain controllers)
whose names Entra does not know at all; the collector's summary now carries `ActiveWindowsWorkstations`. Without that
file DEV-020 can fail on what Entra knows but has no answer where it would pass.

`09-intune-compliance-partners` (beta) and `09-intune-device-management-partners` (v1.0) list the MDMs connected to
Intune, Jamf for Macs being the usual one: the platforms each is onboarded for, its state and its last heartbeat
(DeviceManagementServiceConfig.Read.All). DEV-022 asks that a Mac MDM report compliance to Intune, DEV-023 that its Macs
come through as compliant in Entra; the profile's `thirdParty.macMdm` is filled from a connected partner while it says
none, and covers the macOS checks Intune would otherwise judge.

## What the Exchange collector writes

Needs a connected Exchange Online PowerShell session (ExchangeOnlineManagement 3.x, `Connect-ExchangeOnline`), with
Global Reader, View-Only Organization Management or an equivalent read-only role. The module never connects; with no session the
collector is skipped with a warning, or refused when `-Collector Exchange` was asked for by name. Every cmdlet goes
through one `Get-` only entry point, so a write is impossible by construction. Rich cmdlet objects are projected to
scalars and string lists before they are written. A property the cmdlet did not return is left out of the row, and
one it returned empty is written empty, so the file tells the two apart; a check that needs a property that is not
there has no answer. The mailbox and protocol lists keep every column and write a value Exchange did not give as
empty, never as false; `exo-10-cas-summary` counts those mailboxes as `ProtocolsNotSaid`.

| File | Source | Notes |
|---|---|---|
| `exo-01-orgconfig`, `exo-01-arc-config`, `exo-01-transport-config`, `exo-01-auth-policies`, `exo-01-audit-config` | organization, ARC, transport and audit config, authentication policies | SMTP AUTH, mailbox audit default, unified audit log, whether Direct Send is rejected (`RejectDirectSend`, EM-028; absent where the environment does not have the setting), modern authentication (`OAuth2ClientProfileEnabled`, EM-042) and delicensing resiliency (`DelayedDelicensingEnabledState`, EM-043, judged only above 5,000 Exchange licences; the text matched is Maester's "Enabled: True", verify on a tenant that qualifies). The trusted ARC sealers (EM-021) come from `Get-ArcConfig`, where Microsoft documents them; an empty value there is no sealer trusted (verify). A run collected before 0.4.1 has no `exo-01-arc-config`, and EM-021 is judged on the organisation config's `ArcTrustedSealers` when it holds the property (whether `Get-OrganizationConfig` returns it at all is not known, verify) and otherwise has no answer for a tenant with a partner connector |
| `exo-02-accepted-domains`, `exo-02-dkim` | accepted domains, DKIM signing config | |
| `exo-03-inbound-connectors`, `exo-03-outbound-connectors`, `exo-03-transport-rules` | connectors, mail flow rules | Enhanced Filtering fields, SCL -1 rules with their scope |
| `exo-04-eop-content-filter`, `exo-04-eop-connection-filter`, `exo-04-eop-malware`, `exo-04-antiphish`, `exo-04-outbound-spam` | EOP policies | Full property set. EM-041 reads the anti-malware policies' `EnableInternalSenderNotifications`, which Microsoft documents on Set-MalwareFilterPolicy for on-premises Exchange only. Exchange Online returned it on no policy on a live tenant (2026-12-10), and with no policy carrying it EM-041 does not apply; whether a policy from an older configuration can carry it on is not known (verify) |
| `exo-04-outbound-spam-rules` | Get-HostedOutboundSpamFilterRule | Which outbound spam policy each rule applies, whether the rule is on, and the senders, groups and domains it names or leaves out (the shape is not yet seen on a tenant, verify). EM-008 and EM-022 count a custom outbound spam policy only when an enabled rule applies it; the default policy has no rule and always applies. A run collected before 0.4.1 has no such file, and EM-008 then has no answer only where a custom policy is On or Automatic and the default is not |
| `exo-04-antiphish-rules` | Get-AntiPhishRule | Whom each custom anti-phishing policy covers, for EM-048 (the shape is not yet seen on a tenant, verify) |
| `exo-04-preset-rules-eop`, `exo-04-preset-rules-mdo` | preset security policy rules | The scope columns say whether Standard or Strict reaches everyone |
| `exo-04-builtin-protection-rule` | Get-ATPBuiltInProtectionRule, the one rule of the built-in protection preset | Its state and the three exception lists (recipients, groups, domains); any entry fails EM-045. A list Exchange leaves null is read as empty (verify the shape on a live tenant). Absent without Defender for Office 365 (verify); logged |
| `exo-05-mdo-safelinks`, `exo-05-mdo-safeattachments`, `exo-05-mdo-global`, `exo-05-quarantine-policies` | Defender for Office 365 policies | Absent or denied without MDO; logged |
| `exo-05-teams-protection` | Get-TeamsProtectionPolicy | The policy's name and whether zero-hour auto purge is on for Teams messages (EM-049). Not yet seen on a tenant (verify) |
| `exo-06-remote-domains`, `exo-06-sharing-policies`, `exo-06-owa-policies` | remote domains, sharing, OWA policies | |
| `exo-07-eas-org-settings`, `exo-07-mobile-device-policies` | ActiveSync | |
| `exo-08-role-groups` | role groups with members | |
| `exo-08-role-assignment-policies` | Get-RoleAssignmentPolicy, and Get-ManagementRoleAssignment for the roles each has | EM-047: whether people can install Outlook add-ins. The assignments of role groups and people are passed over (verify that Global Reader reads both) |
| `exo-08-app-role-assignments` (+csv) | Get-ManagementRoleAssignment -RoleAssigneeType ServicePrincipal (step Exchange application role assignments) | EM-050 (EM-051 names an app's assignment in its detail): one row per Exchange role assigned to an application (RBAC for Applications), with its role, the app (its service principal's object id in Entra, as Maester reads it; verify), whether it is on, and its management scope, administrative unit, group or organisational unit. A property Exchange does not send is left out; a scope it sends empty is null, which is no scope. Global Reader is expected to read it (verify) |
| `exo-08-app-access-policies` | Get-ApplicationAccessPolicy (step Application access policies) | EM-050 and EM-051: one row per Exchange application access policy, with the app's application id, whether it restricts the app to its group or denies it the group (RestrictAccess, DenyAccess), and the group's name and identity. The description is not read. A property Exchange does not send is left out. An organisation with no policy is written as an empty list when Exchange answers with ManagementObjectNotFoundException, or, with an error that carries no type name, says an object couldn't be found, as Maester reads it (verify); any other error writes no file. Without it, EM-050 has no answer for a grant a policy could limit, and EM-051 has none at all. Global Reader is expected to read it (verify) |
| `exo-09-mailboxes` (+csv), `exo-09-mailboxes-by-type`, `exo-09-mailboxes-with-forwarding`, `exo-09-mailboxes-summary` | Get-EXOMailbox, unlimited | Forwarding, holds, audit flag, primary address, the Entra object id for the shared mailbox join. The summary counts the mailboxes, discovery mailboxes aside, whose primary address is on an onmicrosoft.com domain, with the first 500 by address (EM-044, without Defender for Office 365 Plan 2). `-SkipMailboxEnumeration` at very large sizes |
| `exo-10-cas-mailboxes` (+csv), `exo-10-cas-summary` | Get-EXOCASMailbox, unlimited | POP, IMAP, ActiveSync, SMTP AUTH override per mailbox |
| `exo-11-attack-simulations` (+csv) | Graph security/attackSimulation/simulations | Only with AttackSimulation.Read.All; skipped quietly otherwise |
| `exo-14-allow-block-list` (+csv) | Get-TenantAllowBlockListItems, allow entries of the Sender, Url, FileHash and IP lists | What is allowed (a URL without its query and its fragment), until when, and whether a note says why, never the note (EM-046). A list that is refused leaves the others read, and EM-046 can then fail and not pass. The shape is not yet seen on a tenant (verify) |
| `exo-15-irm-configuration` | Get-IRMConfiguration | Two switches: Azure Rights Management and internal licensing (PV-021). Not yet seen on a tenant (verify) |
| `dns-01-mail-records` (+csv) | public DNS through dig (Resolve-DnsName on Windows) | MX, SPF, DMARC, MTA-STS and TLS-RPT per custom authoritative domain; the initial onmicrosoft.com domain is left out. `LookupFailed` lists the records whose lookup got no answer (a timeout, a server failure); the checks read those as unknown, never as not published |

```powershell
Connect-ExchangeOnline -UserPrincipalName reader@contoso.example -ShowBanner:$false
Invoke-PostureCollection -OutRoot ~/tenantkeep/evidence        # Entra, Intune and Exchange into one folder
```

Not yet collected: inbox rules forwarding externally (spec 4.10, needs an audit search at scale) and Maester (A.4).

## What the sign-in read writes

The `SignIns` collector reads the Entra sign-in log for the last 7 days (`-SignInDays`, up to 30) a page at a time
and keeps counts, never the records. It needs AuditLog.Read.All and Entra ID P1.

| File | Notes |
|---|---|
| `06-signins-summary` | Totals, by client app, by Conditional Access status, by day and country, failures by error code, what each report-only policy would have done, administrators' sign-ins, and the addresses many accounts failed from (`SprayAddresses`, the 50 with most accounts). `Scope` says what is counted: interactive user sign-ins. `Coverage` says, for each list and tally with a ceiling, how many it holds, how many there are where that is known, and whether the ceiling was reached |
| `06-signins-legacy-users` (+csv) | The accounts that signed in with a legacy client app, most active first (500 at most; the summary's `LegacyUsers` is the number of different accounts) |

While the read is under way a checkpoint, `.signins-checkpoint.json`, is saved every ten pages so a failure or a
restart carries on from where it stopped; it is removed when the read ends. Where the question is only how many
different accounts (per address, per report-only policy, legacy in all), an account is remembered by a keyed hash
made for that read, so neither the counts nor the checkpoint hold a list of who failed to sign in from where. An
address keeps 200 accounts at most, and `AccountsFailedOrMore` says when it met that.

`exo-12-remote-powershell-users` (+summary) is about the accounts with Exchange Online PowerShell on (Get-User filtered
on RemotePowerShellEnabled; left out with -SkipMailboxEnumeration). The setting is on for everyone by default, so the
collector counts them all and lists the first 500 that are people and, when the Entra evidence is in the same run
folder, not administrators; the summary carries `RemotePowerShellEnabled`, `NonAdmin`, `Listed` and `AdminsExcluded`.
When the Exchange Online PowerShell app is closed to everyone but assigned people the read is skipped (`Skipped` says
so), and EM-025 passes on the app alone.

For the user experience checks, the Exchange collector also writes `exo-13-external-in-outlook` (the built-in External
tag), `exo-13-report-submission` (user reported settings, the Report button), and `exo-01-orgconfig` carries the
MailTips for outside recipients and large audiences and auto-expanding archiving. The Entra collector writes
`02-auth-system-preferred` (beta: system-preferred MFA, Report suspicious activity, and each method's include targets
as method, id and target type, which AU-017 looks up in `07-groups`; the Password method, which Microsoft documents without include targets, is the method alone and names no group); the Intune collector's app protection policies
carry the PIN, fingerprint and Face ID settings.

## What the Defender collector writes

Graph only, on the same session as the Entra collector: advanced hunting is a query-style POST that changes nothing.
Scopes: ThreatHunting.Read.All (hunting), SecurityIncident.Read.All (incidents), SecurityAlert.Read.All (alerts),
SecurityEvents.Read.All (Secure Score). Skipped with a warning when ThreatHunting.Read.All is missing. The device tables are read in 16 shards by
the first character of the device id, to stay under the row cap of one query (10,000 rows when this was written
(verify); the cap is the service's to change). One query per table first asks how many rows each shard has, and
the summary records `RowsExpected`, `RowsRead` and `Truncated`. A shard that returns fewer rows than it has is read
again in sixteen parts, by the second character of the id. When it is still short after that, the list is cut
short and the checks that count devices over it (EP-019, EP-020, EP-021) have no answer, with the two numbers as
the reason. Needs Defender for Endpoint P2 for the configuration and vulnerability tables (verify: P1
answers DeviceInfo only).

| File | Source | Notes |
|---|---|---|
| `def-01-devices` (+csv), `def-01-devices-summary` | DeviceInfo, last 7 days (`WindowDays` in the summary), latest row per device: a device silent for longer is not in it | Onboarding, sensor health (hunting writes it in words, such as `No sensor data`; EP-020 reads those and the machine API's names alike), exposure; joined to Intune on the Entra device id for coverage |
| `def-02-av-state` (+csv), `def-02-av-state-summary` | DeviceTvmInfoGathering, last 7 days (`WindowDays`) | Antivirus mode and signature state (verify field names and mode values) |
| `def-03-secure-config` (+csv) | DeviceTvmSecureConfigurationAssessment joined to its KB | Compliant and applicable device counts per configuration; the facts match on names and subcategory (verify) |
| `def-04-vulnerabilities-summary`, `def-04-vulnerabilities-top` (+csv) | DeviceTvmSoftwareVulnerabilities joined to its KB | Critical CVEs, over 30 days since publication, top 50 by device count |
| `def-07-onmicrosoft-outbound` | EmailEvents, last 14 days, asked only where the subscriptions hold Defender for Office 365 Plan 2 (or when `01-subscribed-skus` is not in the folder) | Maester MT.1074's query: one row per onmicrosoft.com sending domain and day with 100 messages or more out (EM-044) |
| `def-08-critical-asset-approvals`, `def-09-exposed-devices`, `def-10-critical-credentials`, `def-11-linked-accounts` | ExposureGraphNodes and ExposureGraphEdges, DeviceNetworkEvents, the vulnerability tables, IdentityAccountInfo and IdentityInfo: Maester's own queries, each asked only where the subscriptions hold Defender for Endpoint P2 or Defender for Identity, as its check needs (or when `01-subscribed-skus` is not in the folder) | One finding per row, none when there is none: classifications waiting for a decision, devices reached from the internet with a likely exploited vulnerability, devices with critical credentials and no Credential Guard (users counted, never named), and enabled accounts linked to a disabled primary account (every linked account, read over 30 days). `def-09` and `def-10` also count, in `NodeKeys`, the nodes of each kind the query reads and how many carry each key inside NodeProperties it reads; no row from nodes that carry none of a key is no answer, not none. Not yet seen from a licensed tenant (verify); feed EP-043, EP-041, EP-042 and ID-082 |
| `def-14-discovered-devices` | DeviceInfo, last 7 days (`WindowDays`), counted by the service; asked only with Defender for Endpoint P2 or Defender for Business | Devices by onboarding status, platform, type, excluded or not and transient or not. Feeds EP-055. How hunting writes the two flags is (verify) |
| `def-15-shared-credentials`, `def-16-critical-credentials-tpm` | ExposureGraphNodes and ExposureGraphEdges, asked only with Defender for Endpoint P2 | One device per row: with how many critical and other accounts it leads to (EP-056, Maester's own query), or what it says of its TPM (EP-057). Accounts are counted, never named. Each also counts, in `NodeKeys`, the user nodes and how many carry a criticality level; no row from users none of whom carries one is no answer. Not yet seen from a licensed tenant (verify) |
| `def-05-incidents` (+csv), `def-05-incidents-summary` | security/incidents, active | Open over 7 days, unassigned |
| `def-13-mail-incidents` | security/incidents (v1.0) with their alerts, active or in progress, created in the last 30 days; asked only with Defender for Office 365 Plan 2 | Counts only: open mail incidents, and those with no owner and no change for 24 hours. The options inside `$expand` are (verify). SecurityIncident.Read.All; feeds EP-054 |
| `def-12-identity-alerts` | security/alerts_v2 (v1.0), Defender for Identity: open, with their evidence, and raised in the last 30 days; asked only with Defender for Identity | Counts only: open alerts by what was done about the accounts they mark as compromised, how many with nothing done are over a day old, and alerts classified or still new after 7 days. No account is saved. SecurityAlert.Read.All; feeds EP-052 and EP-053 |
| `def-08-alerts-summary` | security/alerts_v2 (v1.0), status new or in progress | Counts only: open alerts; high-severity ones over 24 hours old that are new or assigned to nobody; Defender for Endpoint investigations that have waited for approval, failed or stopped part way for over 24 hours; each by service with the date of the oldest, and how many alerts did not say what decides. No title, person, device or file is asked for or saved ($select is not named on Microsoft's page for this list: verify). SecurityAlert.Read.All; feeds EP-037 and EP-038 |
| `def-06-secure-score`, `def-06-secure-score-controls` (+csv) | security/secureScores, secureScoreControlProfiles | Spec 4.12: reported beside the posture score, never the grade |
| `def-06-secure-score-history` (+csv) | security/secureScores, the 90 days Microsoft keeps | A row a day: date, score, maximum. Feeds OP-009, the fall from the best day |

## What the Azure collector writes

On a `Connect-AzAccount` session with Reader on the subscriptions (or the management group) and Security Reader.
Resource Graph at tenant scope carries the fleet-wide reads; Resource Manager GET calls go to every enabled
subscription for six things: Defender plans, security contacts, activity log export, classic administrators,
budgets and pay-as-you-go spend. A subscription that refuses one of them costs its own rows and nothing else: the
others are read and written, the step is logged once with how many refused, and `az-01-subscriptions` says per
subscription whether every read went through (`DetailRead`, and `DetailError` with the refusal). The checks on
those files judge the subscriptions that were read and no others: a gap among them is a finding whose reason says
"Judged on N of M subscriptions", and with no gap among them the check has no answer for the tenant. Throttling
(429) and a busy service are waited out, after Retry-After when Azure sends one. Resource Graph is paged by its
skip token, and by position when a full page comes with none ((verify) live). A list answer without `value`, a next
link or skip token already followed, or 100 empty pages in a row stops the read with an error naming the address,
as it does for Graph, Fabric and Power Platform: the step fails and its checks have no answer. Every query that can run past one
page ends in an `order by` on a key that tells its rows apart, so that pages read by position repeat and miss no
row, as far as Resource Graph keeps that order from one request to the next ((verify)); without one, Resource Graph
does not promise two requests the same order ((verify)). Both go through Get-only entry
points. Sign in to Graph before importing Az.Accounts in the same
process: imported first, Az breaks `Connect-MgGraph` with "Entry point was not found" (observed 2026-10-15 on macOS). On macOS the Az browser sign-in can hit the same MSAL
conflicts as the others. What works (confirmed 2026-10-15): a token from the Azure CLI with the classic Resource
Manager audience, handed to Az.Accounts:

```powershell
az login --tenant <tenant id>
$arm = az account get-access-token --tenant <tenant id> --resource https://management.core.windows.net/ --query accessToken -o tsv
Connect-AzAccount -AccessToken $arm -AccountId <upn> -Tenant <tenant id> -SkipContextPopulation
```

With the `https://management.azure.com` audience the context is created but every call fails as expired. The token
lasts about an hour; the collector finishes well inside that on a few hundred subscriptions.

| File | Source | Notes |
|---|---|---|
| `az-01-subscriptions` (+csv), `az-01-management-groups` (+csv) | resourcecontainers | Management group chain; subscriptions at the tenant root |
| `az-01-management-group-settings` | Microsoft.Management hierarchy settings of the root group, 2020-05-01 | AZ-054: whether creating a management group needs permission. No root group in sight, or a 404, is recorded and is no answer. Reader on the root group is expected to be enough (verify) |
| `az-01-subscription-policy` | Microsoft.Subscription/policies/default, 2021-10-01 (step Azure subscription policy) | AZ-060: whether subscriptions may leave the tenant (`BlockSubscriptionsLeavingTenant`) or be brought into it (`BlockSubscriptionsIntoTenant`). A tenant that never saved the policy answers with the error code TenantPolicyNotFound, as Maester 3.0.0 reads it (verify), and is recorded as `PolicySaved` false; any other refusal fails the step. The exempted users are not read. Microsoft's page says every user can read the policy (verify for a managed identity) |
| `az-02-defender-pricings` (+csv), `az-02-security-contacts` (+csv) | Microsoft.Security pricings and securityContacts per subscription | (verify) contact shape |
| `az-02-secure-scores` (+csv), `az-02-assessments-summary` (+csv), `az-02-assessments-top` (+csv) | securityresources | Microsoft's numbers, reported beside the posture score. The top recommendations say whether each is Microsoft's own (AssessmentType), so a copy made to share can hide the others |
| `az-03-policy-assignments` (+csv) | policyresources | Benchmark assignments flagged |
| `az-03-policy-compliance` (+csv), `az-03-policy-noncompliant-assignments` (+csv) | policyresources, the policy states | For each subscription the resources Azure Policy evaluated and how many break a policy, and the fifty assignments most resources break; feeds AZ-029 |
| `az-25-managed-identity-federated-credentials` (+csv), `az-25-managed-identity-federated-credentials-summary` | resources (Resource Graph) for the user-assigned managed identities, then Microsoft.ManagedIdentity federatedIdentityCredentials, 2024-11-30, one GET for each identity, paged through nextLink (step Managed identity federated credentials) | One row per federated identity credential of a user-assigned managed identity: the identity, its subscription and resource group, the credential's name, its issuer and the subject it trusts. A property Azure did not send is left out of the row. The summary counts the identities, those with credentials, the credentials, the identities whose credentials could not be read (`CredentialsNotRead`), and those deleted after the list was read, which answer 404 with ResourceNotFound, ParentResourceNotFound or ResourceGroupNotFound (`Gone`; verify which Azure sends). Any other 404, such as InvalidResourceType, counts as not read. ID-088 has no answer on a summary where every identity listed is gone. An identity that refuses costs its own rows; once the file and the summary are written the step fails with the first refusal, so Run Health says why and the file is read in part. The resource group is taken from the identity's id, in Azure's casing. Reader on the subscriptions covers it (verify on a tenant); system-assigned identities are not asked, as they cannot hold a federated credential (verify). Feeds ID-088, beside the app registrations |
| `az-17-lighthouse-delegations` (+csv) | managedservicesresources (Resource Graph) | Subscriptions and resource groups another tenant manages through Azure Lighthouse: the offer, the managing tenant, the role ids (standing and eligible); feeds AZ-030. (verify) the property names on a tenant that has a delegation |
| `az-04-activity-log-exports` (+csv) | Microsoft.Insights diagnosticSettings per subscription | |
| `az-05-role-assignments-inherited` (+csv) | Resource Manager role assignments at or above each subscription (`atScope()`) | The assignments at the root and at management groups, each once; feeds AZ-011 to AZ-015 |
| `az-05-role-assignments` (+csv), `az-05-role-definitions-custom` (+csv), `az-05-classic-administrators` (+csv) | authorizationresources, classicAdministrators | Role names resolved, scope level and subscription parsed; joined to 06-users, 07-groups and 10-service-principals by the facts |
| `az-06-resources-by-type` (+csv), `az-06-resources-summary`, `az-06-vaults` (+csv) | resources | Tags, orphans, Key Vaults and Recovery Services vaults |
| `az-06-management-locks` (+csv) | Resource Manager locks per subscription | Delete and read-only locks at any scope; feeds AZ-007. Resource Graph lists no lock |
| `az-06-ai-accounts-by-kind` (+csv) | resources (Resource Graph) | Azure AI (Cognitive Services) accounts counted by subscription and kind, never listed one by one; feeds AZ-052, which counts the OpenAI and AIServices kinds |
| `az-07-keyvaults` (+csv), `az-07-storage` (+csv), `az-07-sql-servers` (+csv) | resources | Access model, purge protection, shared keys, anonymous blobs, TLS, Entra-only SQL (asked of Resource Manager for a server whose setting Resource Graph has no value for) |
| `az-08-entra-connect-health` (+csv) | Microsoft.ADHybridHealthService (verify) | Feeds OP-007 |
| `az-09-entra-diagnostic-settings` (+csv) | microsoft.aadiam diagnosticSettings | Feeds ID-014: sign-in and audit logs to a workspace or event hub; and ID-073: every log category exported |
| `az-24-intune-diagnostic-settings` (+csv) | microsoft.intune diagnosticSettings, 2017-04-01-preview | DEV-048: whether the Intune audit log is sent somewhere (verify which role reads it) |

Also from the Azure collector: `az-12-open-management-ports` (inbound allow rules from anywhere for SSH, RDP and WinRM on
network security groups in use), `az-13-budgets` (budgets per subscription, and how many of them alert someone (verify the notification shape on a
tenant with budgets)), `az-14-backup-vaults` (soft delete and
immutability on Recovery Services and Backup vaults), `az-15-sentinel` (Sentinel workspaces, their resource ids and their data connector
kinds; its summary says how many Log Analytics workspaces there are, the ones Defender for Cloud makes by itself counted apart, and, where no Sentinel workspace is listed, how many of them have Sentinel on and how many could not be asked, one request each for the first 200 (verify)), `az-22-sentinel-settings` (for each Sentinel workspace: how many analytics rules are on and of which kinds,
how many automation rules are active and how many run a playbook that is turned off, watchlists and how many of them are not marked deleted, whether behaviour
analytics is on and with which sources, threat intelligence connectors and the indicator count, whether Sentinel's
health and audit events are kept (a diagnostic setting on Sentinel's own resource that sends every category to a
workspace: all logs, or DataConnectors, Analytics and Automation by name (verify the category names on a tenant with
Sentinel)), the workspace's retention with the total retention and plan of its security
tables, saved hunting queries (counted, not judged: the installed solutions add their own), bookmarks, workbooks, data collection rules that send to it, the names of the
installed solutions, and what could not be read; counts and names of settings only; the first 50 workspaces, in both files, with a summary each, `az-15-sentinel-summary` and `az-22-sentinel-settings-summary`, saying how many there are), `az-16-entra-domain-services` (the managed domain's security settings), `az-18-firewall-policies` (each Azure
Firewall policy's tier, threat intelligence mode, intrusion detection mode and whether TLS inspection is set up) and
`az-19-waf-policies` (each Application Gateway and Front Door WAF policy: whether it is attached, to an Application Gateway for Containers too, on and in Prevention,
whether it reads request bodies, which of the default, bot and HTTP DDoS rule sets it has, its tier for Front Door
(a Standard policy fails AZ-035 and AZ-036, which ask for what that tier does not offer), how many rate limit, JavaScript challenge and CAPTCHA
rules are on, how many of rules 500100 and 500110 of the HTTP DDoS rule set are turned off, and which Front Door profiles it is attached to;
the rules themselves are not saved), `az-23-front-door-profiles` (each Front Door Standard and Premium profile: its name,
subscription, resource group, tier and id; one Resource Graph query with the Reader role), `az-21-public-ip-ddos` (each
public IP that is attached to something: its protection mode, what it is attached to, the virtual network it sits in,
and whether it is protected, by itself or by the network's DDoS plan; unknown where the network cannot be worked
out) and `az-20-network-diagnostics` with its summary (for each Azure Firewall, Application Gateway with a WAF, Front
Door profile and DDoS-protected public IP, whether a diagnostic setting sends a log category to a workspace, a
storage account or an event hub, which of the logs AZ-037 asks for by name none sends, and whether metrics are sent; one request per resource, the first 200), read through Resource Graph and ARM GETs
(verify the vault, Sentinel, Entra Domain Services, firewall, WAF and DDoS property paths on a tenant that has them). The Defender
collector's Secure Score controls carry each control's points and Microsoft's action link.

## What the Windows collector writes (hybrid)

collectors/windows/Get-ADBaseline.ps1 is Windows-only and runs outside the module: once, on any domain-joined machine
with RSAT (ActiveDirectory; GroupPolicy for the GPO inventory), as a domain user. It writes ad-01 to ad-10 (forest and
domain, trusts, domain controllers and their SMB settings, privileged groups and admin accounts, krbtgt and built-in accounts, delegation,
Kerberoastable and AS-REP roastable accounts, LAPS coverage and computers, users, GPOs with a cpassword scan, AD CS
templates with ESC1 candidates, the seamless SSO and cloud Kerberos accounts) plus errors.txt, a transcript and
bundle.json (every file with its SHA-256, and the forest's domains and UPN suffixes). `Export-PostureCollector -Kind
ActiveDirectory -Run <run folder>` writes the script and a RUN-ME.txt to carry to that machine. Bring the folder it
writes into the run with `Import-PostureEvidence -Path <folder> -Run <run folder>`; the hybrid checks evaluate from it
next to the Entra-side facts (sync features, federation, Connect Health) the cloud collectors already wrote. Nothing is
installed or scheduled.

On a large domain: users and computers are read through the pipeline and counted as they arrive, never held as a
list. GPO links come from one directory query for `gPLink`, and passwords stored in Group Policy Preferences from one
pass over the preference files in SYSVOL (`ad-08-gpos-summary` says whether SYSVOL could be read; when it could not,
HY-030 has no answer instead of "none"). The privileged groups are
looked up by SID, whatever a domain calls them, and `ad-03-privileged-groups-summary` says how each was read (read,
absent, failed); HY-010 to HY-012 take an empty group only as read. `ad-01-trusts` carries each trust's attributes,
which HY-027 judges. The collector reads one domain for each run. `ad-01-forest-domain` records
the forest's domains and the one that was read, and on a forest with more than one the checks on accounts, groups,
policies and computers say which domain they judged: a finding stands with that note, and where nothing was found
there is no answer for the forest. bundle.json carries the forest name, its domains and its UPN suffixes.

One read goes to the domain controllers themselves: the SMB server settings (`ad-02-dc-smb`), over WinRM with CIM, which
takes an account that is an administrator of the domain controllers (verify). A domain controller that does not answer is
recorded as not read, with the reason in errors.txt, and HY-040 and HY-041 have no answer unless another one fails them.
The collector goes on without that right, and the rest needs no more than a domain user. The domain controllers are read
one at a time, up to a minute for one that does not answer. `ad-10-entra-accounts` says in `LookedUpBy` that the Seamless
SSO and cloud Kerberos accounts were looked for by filter; a file without it comes from a collector that wrote a failed
read as no account, so HY-037 takes only its yes.

It runs on Windows PowerShell 5.1 and PowerShell 7. Each CSV row is written as an object with one column per field, in
the JSON's order: Windows PowerShell 5.1 writes a dictionary's own properties (Count, Keys, Values) as the columns, so
a CSV from a collector before 0.4.1 run there has the wrong columns. The module reads `ad-06-computers.csv` itself (the
other AD files from their JSON). On such a file DEV-020 is judged without those computers, so it never passes on them,
and it asks for the collector to be run again.
errors.txt is written as UTF-8 on both.

## What the Windows SharePoint collector writes

collectors/windows/Get-SpoBaseline.ps1 is the SharePoint admin read without any third-party app: Windows-only, outside
the module, on Microsoft's SharePoint Online Management Shell (Microsoft.Online.SharePoint.PowerShell), run by an
account holding SharePoint Administrator (activate it in PIM for the run). Before reading it looks up the tenant id
behind `-Tenant` in Microsoft's public sign-in metadata and refuses anything but `-TenantId`. Only Get-SPO commands run.
It writes the files the module's SharePoint collector writes, with the same names and properties:
`spo-tenant-settings.json`, `spo-restricted-search.json`, `spo-sites.csv` and `spo-sites-summary.json` (the site list
is left out with `-SkipSiteEnumeration`, and lists the OneDrives only with `-IncludeOneDriveSites`), plus errors.txt, a
transcript and bundle.json.

The site list comes in two passes. Microsoft's Get-SPOSite page says that with `-Limit` "the following site collection
properties will not be populated and may contain a default value", and the list names SharingCapability,
SensitivityLabel and DenyAddAndCustomizePages among them; `-Detailed` is deprecated. So the collector lists the sites,
then reads each site (not each OneDrive) on its own with `Get-SPOSite -Identity`, and takes every column from that
read. That is one request per site: a tenant with 10,000 sites makes 10,000 more, which can add hours to the run
(verify the time per request). `-SkipSiteDetails` leaves the second pass out: the three columns are then empty, never
the list's default value, and the summary's AnonymousSharingAllowed and Labeled counts are unknown, so CP-007 and
PV-004 have no answer. A site that cannot be read on its own is named in errors.txt and leaves the same counts
unknown. The summary's `SiteDetailsRead` says whether every site was read. RestrictedAccessControl,
RestrictContentOrgWideSearch, the owner columns and StorageUsageCurrent are not on Microsoft's list and are taken from
the list when a site is not read on its own (verify). StorageUsageCurrent is the storage the site uses, as Microsoft's
SharePoint Online shell reports it, in megabytes (verify the unit on Microsoft's Get-SPOSite page); it is written for
whoever opens the CSV, and no check reads it.

Split collection, for example most of a run on a Mac and SharePoint on a Windows cloud PC:

```powershell
# On the cloud PC, as the SharePoint admin
.\Get-SpoBaseline.ps1 -Tenant contoso -TenantId <tenant id> -OutputPath C:\audit\spo
# Where the run lives, after copying the folder (or a .zip of it) across
Import-PostureEvidence -Path ./spo -Run ~/tenantkeep/evidence/<stamp>
New-PostureReport -Evidence ~/tenantkeep/evidence/<stamp>
```

Import-PostureEvidence is the one way Windows-collected evidence enters a run. It checks every file against
bundle.json, refuses SharePoint evidence from another tenant, copies only the evidence files the checks read, refuses
to overwrite a different file already in the run unless `-Force`, adds the collector's errors.txt to the run's errors
and records the import, which Run Health lists, then rebuilds the run's report when it has one (`-NoReport` leaves
it). It also takes the evidence folder of a SharePoint-only run made with the module on another machine (the tenant
comes from that run).

Active Directory evidence has no tenant id in it, so it is tied to the tenant by name: one of the forest's UPN
suffixes (or its domains) must be a domain the run's tenant has verified, or sit under or over one. A forest that
shares none is refused, which is what keeps one client's domain controllers out of another client's report; `-Force`
accepts it, for a forest whose people sign in to Microsoft 365 with another name than their AD one. A collector
folder from before the suffixes were recorded, or a run without the tenant's domain list, is accepted with a warning
that says the check could not be made. `-Client <client folder>` also files the read in the client's `hybrid/`, and
`Start-PostureRun` brings that folder into each later run through the same checks; a folder that fails one is not
used and Run Health says why.

## What the Purview collector writes

Through Security and Compliance PowerShell (`Connect-IPPSSession`, ExchangeOnlineManagement 3.x; Compliance
Administrator, or Global Reader for most reads, verify). The A.2 pv-* files: `pv-01-sensitivity-labels` (+csv),
`pv-01-label-policies`, `pv-01-autolabel-policies`, `pv-02-dlp-policies` (+csv), `pv-02-dlp-rules` (+csv),
`pv-03-retention-policies`, `pv-03-retention-rules` (+csv), `pv-03-retention-labels` (+csv),
`pv-04-insider-risk-policies`, `pv-04-communication-compliance`, `pv-04-communication-compliance-rules`,
`pv-04-information-barriers`,
`pv-05-audit-retention-policies`, `pv-06-ediscovery-cases` (+csv), `pv-07-alert-policies` (+csv), `pv-08-role-groups`.
Purview and Exchange share cmdlet names (Get-RoleGroup is one), so run `-Collector Purview` in a process of its own
after `Connect-IPPSSession`, into the run folder the other collectors filled. The same Get-only entry point as
Exchange carries every call.

Each row of `pv-02-dlp-rules` carries `SensitiveInformationTypes`, the sensitive information types the rule looks
for, as a list of `Name` and `Id`, taken from the same `Get-DlpComplianceRule` response: from
`ContentContainsSensitiveInformation`, including the types inside a grouped condition, or for a rule made in the
advanced editor from `AdvancedRule`, leaving out a type named only as an exception (verify both shapes on a live
tenant). A rule whose response says neither, or whose advanced rule cannot be read, has no `SensitiveInformationTypes`
at all, which PV-014 reads as not known. A collection made before 0.4.1 has none on any rule: collect Purview again.
`UsesInsiderRiskLevel` beside it says whether the rule applies by the insider risk level of the person, from
`SharedByIRMUserRisk` or `AdvancedRule` of the same response (PV-024).

`pv-04-communication-compliance-rules` comes from `Get-SupervisoryReviewRule -IncludeRuleXml` (the role groups of
Communication Compliance, as for the policies; verify). Each row is the rule's `Name`, the id of its `Policy` and
`ReadsCopilot`; the rule's XML, which holds its conditions, is read in memory and not saved. The policies carry
`HasReviewMailbox`, not the mailbox's address (PV-026). None of these has been seen on a live tenant (verify).

## What the SharePoint and Teams collectors write

| File | Source | Notes |
|---|---|---|
| `spo-tenant-settings` | Get-PnPTenant, the audit plan's property list plus a few | Sharing level, link defaults, anonymous link expiry, domain restrictions, Everyone claims, guest expiration, restricted access control, legacy auth, labels on PDF files (PV-022) and default labels on document libraries (PV-023) |
| `spo-restricted-search` | Get-PnPTenantRestrictedSearchMode and its allow list | Copilot readiness C9 |
| `spo-sites` (+csv), `spo-sites-summary` | Get-PnPTenantSite -Detailed | Ownerless, anonymous-capable, labeled and restricted counts. The sites, not the OneDrives: there is one OneDrive per user and no check reads them. `-IncludeOneDriveSites` lists them as well (the summary then counts them apart; without it `OneDrives` is empty, which means not listed). `-SkipSiteEnumeration` leaves the list out |
| `teams-federation`, `teams-client-config`, `teams-meeting-policy-global`, `teams-live-event-policy-global`, `teams-guest-messaging` | the Teams tenant configurations, the Global meeting policy and the Global live events policy | Single objects |
| `teams-external-access` (+csv), `teams-app-permission-policies` (+csv), `teams-messaging-policies` (+csv) | the policy collections | CL-010 reads whether an external access policy names domains of its own. App permission policies only decide CL-014 on a tenant not yet moved to app centric management |
| `teams-app-settings`, `teams-app-availability` (+csv) | Get-M365UnifiedTenantSettings and Get-AllM365TeamsApps (with the one sign-in only under `Start-PostureRun -TeamsAppSignIn`, where the Teams module signs in by itself, in a browser window on Windows and with a device code elsewhere: it reads these with a token the TenantKeep Posture app cannot be given. A tenant that allows device code sign-in accepts the code (seen on macOS, 2026-12-10); one that blocks it, as many do with Conditional Access, refuses it, and the two steps then say so and stay unread) | App centric management (tenants moved since April 2025): the org-wide default per kind of app, and each app's availability (everyone, named users and groups, no one) and whether it is blocked. CL-014 reads the third-party default (`GlobalApp`) |

The Entra collector adds `02-group-lifecycle-policy` and `07-groups-ownerless` (+summary) for the collaboration checks. The
oversharing views that need SharePoint Advanced Management reports (sites shared with Everyone except external users,
active anonymous links, inactive sites) are not collected yet.

## What the Power BI and Power Platform collectors write

Two collectors behind two optional permissions, each approved from a consent link of its own (`Start-PostureRun`
prints it when a tenant has not approved one, and collects everything else as usual). Power BI's permission is on
the TenantKeep app; Power Platform's is on the second app, TenantKeep Posture for Azure, Teams and Power Platform. Neither uses a PowerShell module: the requests
are made by the module's own entry points in `Invoke-PosturePowerRequest.ps1`, which allow GET on the two admin APIs
and one POST, the listing of the Power Platform tenant settings.

| File | Source | Notes |
|---|---|---|
| `pbi-01-tenant-settings` | Fabric admin API, `GET v1/admin/tenantsettings`, every page | One row per tenant setting: name, title, group, on or off, and the security groups it is limited to or excludes. Feeds BI-001 to BI-008. Needs Tenant.Read.All on the Power BI Service and a Fabric Administrator whose account has a Power BI or Fabric licence (Microsoft Fabric (Free) counts) and has opened the Power BI portal once: an account with no licence is answered 401 `UserNotLicensed`, and so is one whose new licence Power BI has not taken up yet. The run then reads the licences of the account that signed in (`me/licenseDetails`) and says which of the two it is and what to do |
| `pp-01-tenant-settings` | Power Platform admin API, `POST listTenantSettings` (a read) | The settings as Microsoft returns them. Feeds PP-001, PP-002, PP-006, PP-007 |
| `pp-02-environments` (+csv) | `GET scopes/admin/environments` | Name, display name, whether it is the default, kind, region, created |
| `pp-03-dlp-policies` | `GET scopes/admin/apiPolicies` | Each policy with the environments it reaches: all, only the named, or all but the named. With the environments, feeds PP-003 and PP-004 |
| `pp-04-tenant-isolation` | `GET tenants/{id}/tenantIsolationPolicy` | Whether isolation is off, and how many tenants are on the allow list (counted, not saved). Feeds PP-005 |

Power Platform needs a Power Platform Administrator. Its admin API has no read-only permission and no read-only role,
so the permission it is read with (User on the PowerApps Service) is not a read permission by name. That is why it
is on the second app and never on the TenantKeep app, and what makes the run a read is the entry point. For the same reason a scheduled run does not read Power Platform: an unattended
identity would have to be registered with full Power Platform administration. Commercial cloud only for now.

## SharePoint and Teams setup

Without any SharePoint setup the SharePoint checks read Graph's SharePoint settings (the Entra collector, read-only
SharePointTenantSettings.Read.All): the tenant sharing level, domain restrictions, legacy authentication, and Anyone
links and OneDrive when the tenant rules Anyone out. The rest (default links, Anyone link expiry, guest expiry, the
Everyone claims, restricted access control, the site list, restricted search) needs the SharePoint admin read, which
needs SharePoint Administrator and one of:

- **TenantKeep Posture for SharePoint**, Kainor's second app, the only one asking for SharePoint full control. It is
  never consented for the organisation. A Global Administrator grants it to named admins and requires assignment:

  ```powershell
  Connect-MgGraph -TenantId <tenant id> -Scopes Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, AppRoleAssignment.ReadWrite.All, User.Read.All -NoWelcome
  ./deploy/setup/Grant-PostureSharePointAccess.ps1 -TenantId <tenant id> -Admin spadmin@contoso.com
  ./deploy/setup/Grant-PostureSharePointAccess.ps1 -TenantId <tenant id> -Disable   # between runs; -Enable before the next
  ```

  Start-PostureRun asks Graph whether the app is granted to the account signed in; only then does a second browser
  window open (it goes straight through when that account is already signed in), and the SharePoint collector runs
  with that sign-in. Otherwise the run notes why in run health and carries on with Graph. By hand:
  `Connect-PostureSession -SharePoint` after `Connect-PostureSession`.
- **The Windows collector** (`collectors/windows/Get-SpoBaseline.ps1`) on Microsoft's SharePoint Online Management
  Shell, run by a SharePoint admin on Windows, with no third-party app at all; bring its folder into the run with
  `Import-PostureEvidence`.
- **An app registration of your own**, below.

PnP.PowerShell 3.x can also sign in through an Entra app registration of your own. `deploy/setup/New-PostureSharePointApp.ps1`
creates it with delegated permissions only (SharePoint AllSites.FullControl, which the tenant admin reads need and
which delegated means bound by the reader's own rights; Graph User.Read, Sites.Read.All), asks for admin consent, writes `sharePointClientId` into profile.json and prints the steps that
stay manual: consent if it was declined, the SharePoint Administrator role for the reading account, Conditional
Access on the new app, and the connect commands. It is a tenant write and lives outside the module for that reason;
run it once per tenant as an admin who can register apps. Delete the registration to revoke everything. With `-ClientId` and a Graph session holding Application.ReadWrite.All it
adds the SharePoint permission to an existing registration instead of creating one, and with
DelegatedPermissionGrant.ReadWrite.All grants the admin consent through Graph; the adminconsent web page does not work
for this app (AADSTS500113, its only reply address is localhost).

```powershell
./deploy/setup/New-PostureSharePointApp.ps1 -Tenant contoso.onmicrosoft.com -ProfilePath ~/tenantkeep/clients/contoso/profile.json
Connect-PnPOnline -Url https://contoso-admin.sharepoint.com -ClientId <sharePointClientId> -Interactive
Connect-MicrosoftTeams
```

On macOS, `Connect-MicrosoftTeams` with a browser fails with a kernel32.dll load error (MicrosoftTeams 7.9.0 on
PowerShell 7.6, confirmed 2026-10-14). Two ways around it, both outside the module: `Connect-MicrosoftTeams
-UseDeviceAuthentication`, or tokens from the Azure CLI:

```powershell
az login --tenant <tenant id> --allow-no-subscriptions
$graph = az account get-access-token --resource https://graph.microsoft.com --query accessToken -o tsv
$teams = az account get-access-token --resource 48ac35b8-9aa8-4d74-927d-1f4a14a0b239 --query accessToken -o tsv
Connect-MicrosoftTeams -AccessTokens @($graph, $teams)
```

The same Azure CLI session can sign Exchange Online in without a browser, which also avoids a second macOS problem:
once PnP.PowerShell and MicrosoftTeams are loaded in a session, `Connect-ExchangeOnline` with a browser throws
PlatformNotSupportedException (observed 2026-10-14 on macOS 27 with ExchangeOnlineManagement 3.10). Connect Exchange
first in that session, or:

```powershell
$exo = az account get-access-token --resource https://outlook.office365.com --query accessToken -o tsv
Connect-ExchangeOnline -AccessToken $exo -Organization contoso.onmicrosoft.com -ShowBanner:$false
```

Order matters in the first process too: once PnP.PowerShell is imported, an interactive `Connect-MgGraph` in the same
session fails with the same macOS error, so sign in to Graph first and import PnP afterwards.

That token path hit a further assembly conflict on the same machine (Microsoft.IdentityModel.Tokens versions). The
dependable arrangement on macOS is two processes: one with Graph, PnP and Teams running `-Collector Entra, Intune,
SharePoint, Teams`, then a fresh process with Exchange Online alone running `-Collector Exchange -SkipCaSnapshot
-OutputFolder <the same folder>`. The manifest keeps the collectors and start time of the first run, so the folder
reads as one collection.

## Scopes

Required: Policy.Read.All, Directory.Read.All. Optional, each unlocking the steps named above:
User.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, RoleManagement.Read.Directory,
OnPremDirectorySynchronization.Read.All, IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All. All delegated, all read-only.

```powershell
Connect-MgGraph -Scopes Policy.Read.All, Directory.Read.All, User.Read.All, AuditLog.Read.All, UserAuthenticationMethod.Read.All, RoleManagement.Read.Directory, OnPremDirectorySynchronization.Read.All, IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All, AccessReview.Read.All, EntitlementManagement.Read.All, LifecycleWorkflows.Read.All, PrivilegedEligibilitySchedule.Read.AzureADGroup, AdministrativeUnit.Read.All, ThreatHunting.Read.All, SecurityIncident.Read.All, SecurityAlert.Read.All, SecurityEvents.Read.All, NetworkAccess.Read.All, BackupRestore-Configuration.Read.All, SharePointTenantSettings.Read.All, DeviceManagementRBAC.Read.All, SecurityIdentitiesHealth.Read.All, SecurityIdentitiesSensors.Read.All, ServiceHealth.Read.All, ServiceMessage.Read.All, Domain-InternalFederation.Read.All, AgentIdentity.Read.All, AgentIdentityBlueprint.Read.All, AgentIdentityBlueprintPrincipal.Read.All -NoWelcome
Invoke-PostureCollection -OutRoot ~/tenantkeep/evidence
```

At 20k users the users and registration pulls dominate; expect 20 to 40 minutes, as the audit plan says.

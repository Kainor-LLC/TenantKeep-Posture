# profile.json

The org profile (spec 10.2): facts about the tenant and its risk appetite that every check reads. Written by
`New-PostureProfile`, hand-editable, one per tenant. Without a profile, every check is evaluated and license gating
is off; the appendix says so.

## Discovery first, then the questionnaire

Run the collection first, then point the wizard at the evidence folder. Discovery reads what the tenant already
says about itself and the wizard asks only what evidence cannot answer:

```powershell
$folder = Invoke-PostureCollection -OutRoot ~/tenantkeep/evidence
New-PostureProfile -Path ~/tenantkeep/clients/contoso/profile.json -Evidence $folder
```

| Discovered | From | Rule |
|---|---|---|
| `licenses` | 01-subscribed-skus | service plans and SKUs, mapped by licensing/features.json and bundles.json; suspended subscriptions do not count; Copilot implies SAM |
| `platforms` | 09-intune-managed-devices, 08-entra-devices | a platform with 5 or more devices, or 2% of the fleet (verify the floor) |
| `identityModel` | 01-organization, 01-domains | sync on means hybrid; a federated domain means hybrid-adfs; Cloud Sync reads as hybrid-connect (verify) |
| `byod` | 09-intune-managed-devices, 09-intune-app-protection-policies | 5 or more personal devices means mdm; an assigned app protection policy means mam; else none |
| `externalCollaboration` | 06-users-summary, spo-tenant-settings, teams-federation | no guests and sharing off means locked; guests with expiration, a domain list or a Teams allow list means governed; else open |
| `copilot` | 01-subscribed-skus, 06-users-summary | seats consumed at half the members means deployed; any means pilot |
| `tenantId`, `clientName` | collection, 01-organization | |

Asked: third-party controls, thresholds, break-glass accounts and when they were last tested, the Message Center
owner, partner domains, frameworks, audience, cadence, and `azure` until the Azure collector exists. Every discovered value is printed with its file and rule, a parameter always wins, and
`-AskAll` asks the discovered questions too with the discovered values as defaults. The written profile carries a
`discovery` block with the evidence folder, the keys discovered and the sources, so a reviewer can see what was
measured and what was answered.

```json
{
  "version": 1,
  "clientName": "Contoso Ltd",
  "licenses": ["BusinessPremium", "P1", "P2", "Intune", "MDO1", "MDO2", "MDE2", "MDEBusiness"],
  "platforms": ["windows", "macOS", "iOS"],
  "identityModel": "cloud-only",
  "byod": "mam",
  "externalCollaboration": "governed",
  "copilot": "none",
  "azure": "platform",
  "thirdParty": { "email": "none", "edr": "none", "mfa": "none", "mdm": "none", "siem": "none", "backup": "none", "cspm": "none" },
  "frameworks": ["cisa-scuba"],
  "thresholds": {
    "maxPermanentGlobalAdmins": 2,
    "staleDeviceDays": 90,
    "maxExclusionGroupMembers": 25,
    "inactiveGuestDays": 90,
    "reportOnlyMaxDays": 90,
    "disabledMaxDays": 90,
    "criticalCveMaxAgeDays": 14,
    "namePattern": "^CA\\d{3} - "
  },
  "audience": "technical",
  "cadence": "quarterly",
  "breakGlass": ["breakglass01@contoso.example", "breakglass02@contoso.example"],
  "partnerDomains": ["supplier.example", "law-firm.example"],
  "operations": { "breakGlassTestedUtc": "2026-09-01T00:00:00Z", "messageCenterOwner": "IT operations team" },
  "licensesSource": "evidence:/Users/me/tenantkeep/evidence/20261014-1448",
  "discovery": { "evidence": "...", "timestampUtc": "...", "keys": ["licenses", "platforms", "identityModel", "byod", "externalCollaboration", "copilot", "tenantId", "clientName"], "sources": { "platforms": "..." } },
  "createdUtc": "2026-10-14T04:30:00Z",
  "updatedUtc": "2026-10-14T04:30:00Z"
}
```

| Field | Values | Drives |
|---|---|---|
| `licenses` | E3, M365E5, O365E5, M365A5, M365G5, DefenderSuite, BusinessPremium, P1, P2, Governance, EntraSuite, Intune, IntuneSuite, MDO1, MDO2, MDE1, MDE2, MDEBusiness, MDI, MDCA, IP1, Purview, the Purview add-ons, Copilot, SAM (licensing/features.json and suite-tokens.json list every token) | A check whose `license` list has no overlap is "Not applicable (requires X)" and counts in no score. Without the list, the licences the subscriptions carry decide, when `01-subscribed-skus.json` was read whole; otherwise the licences are not known, and every check that names a licence is "Not evaluated (licences not known)", with the cause and the fix, so that a feature the tenant may not hold never reads as a finding. A check that names no licence is judged either way. Detected from service plans; a bundle expands to what it contains and Plan 2 includes Plan 1. A suite is named exactly: M365E5 is Microsoft 365 E5 (or E7, which includes it), O365E5 is Office 365 E5, which has no Entra ID P1 or P2, no Intune, no Defender for Endpoint and no Safe Documents, M365A5 and M365G5 are Microsoft 365 A5 and G5, and DefenderSuite is Microsoft Defender Suite. Each brings the features its suite has, so a hand-written M365E5 needs no P1 beside it. The report holds no feature list for M365A5 and M365G5. Detection writes them beside the features the subscriptions show, and a detected profile (one with a `licensesUnknown` record, even an empty one) is read as complete apart from that record, so a licence it does not list is not held. In a profile written by hand, what they bring is not known: they gate no check out, a feature listed beside them is held, and nothing is read as missing. Adding one by hand to a detected profile with `New-PostureProfile -Licenses`, or giving a list beside it that leaves out a licence detection wrote, drops its `licensesUnknown` record, so the profile is read as written by hand. If you change the licences by editing profile.json directly, delete `licensesUnknown` as well. A check gated on E5 is judged for either E5. A profile written before these names may list E5, which stays readable: it stands for either E5 suite, so it brings nothing of its own, and the few readings that took it for Microsoft 365 E5 (Safe Documents, Entra ID P2) still do. Detection writes the exact name, never E5 |
| `licensesUnknown` | licence tokens, each with the plan names or part numbers that leave it unknown, for example `{ "P1": ["AAD_PREMIUM_GOV"], "SAM": [] }` | Written by detection, and its presence marks the profile as detected: the licences the subscriptions cannot show either way, such as Entra ID P1 carried only under a government plan name, the suites of a part number the report does not know, or SharePoint Advanced Management, which has no plan of its own. A check that needs one of them is never "Not applicable": the facts decide, or the check says why it has no answer. Naming the licence in `licenses` settles it; a rewrite drops it from here |
| `goals` | licensing/goals.json ids, for example phishing-resistant-mfa, device-risk, copilot-data | The Licensing view's advisor: what the licences cover for these goals and the one combination it recommends to cover the rest (guide, section 8e). Empty: the core goals |
| `platforms` | windows, macOS, linux, iOS, android | `applicableWhen.platforms` on device and endpoint checks; CA-005 requires compliance per desktop platform in scope |
| `identityModel` | cloud-only, hybrid-connect, hybrid-cloud-sync, hybrid-adfs | Whether the hybrid domain renders |
| `byod` | none, mam, mdm | Mobile checks and targets |
| `externalCollaboration` | locked, governed, open | Guest and sharing targets |
| `copilot` | none, pilot, deployed | Whether the readiness domain renders |
| `azure` | none, platform, workloads | Whether the Azure domain renders |
| `thirdParty` | email, edr, mfa, mdm, macMdm, siem, backup, swg, ztna, cspm, training: vendor name, or none. `training` (KnowBe4, Proofpoint Security Awareness) covers the attack simulation check. `cspm` is a cloud security posture product (Wiz, Prisma Cloud, CrowdStrike Falcon Cloud Security, SentinelOne Singularity Cloud) and covers the two Defender CSPM checks; an `edr` answer alone covers neither. Where `edr` names a product, DEV-010 and EP-001 leave out what only configures Microsoft Defender. The wizard asks for it only when the `azure` answer is not none. `mdm` is a vendor for every platform; `macMdm` one for Macs only (Jamf, Kandji, Mosyle), which covers only the macOS checks and is discovered from a partner connected in Intune while it says none | Checks listing the category in `coveredBy` render "Covered by vendor"; the licensing advisor treats the matching Microsoft features (Defender for EDR, Global Secure Access for swg and ztna) as covered and redundant in a bundle |
| `frameworks` | hipaa, pci, cmmc, soc2, iso27001, nist-800-171, cisa-scuba | Shown in the report. The crosswalk appendix comes from running with a framework baseline (`-Baseline hipaa`); of the baselines shipped, copilot-readiness alone changes severities, of four checks |
| `thresholds` | numbers, and `namePattern` | Override the catalog default by key; the appendix prints both. Five targets have no default, because any default would pass every tenant: `minCompliancePct` (DEV-001), `maxHybridJoinedPct` (DEV-003), `minAutopilotPct` (DEV-004), `minLinuxDevices` (DEV-014) and `minPasswordlessCapablePct` (AU-007). Until one is set here or in a baseline, its check is "Not evaluated: no target set" |
| `breakGlass` | UPNs or display names | Exclusion checks know which accounts belong in exclusions; CA-012 fails when none are named or found, and asks each one named to be left out of every policy that blocks or restricts sign-in |
| `partnerDomains` | domains | The suppliers and partners whose mail people act on. EM-048 asks that an anti-phishing policy for everyone protects them all from impersonation; with none named it has no answer. A profile without the key loads as before |
| `audience`, `cadence` | see above | Template depth; trend window |
| `attestations` | `siteAccessReviewsStartedUtc`, `restrictedDiscoveryReviewedUtc`, `dspmReviewedUtc`, `copilotSettingsReviewedUtc` (dates) | The Copilot gates no API can answer pass for 90 days from the date you reviewed the portal page; recorded with `Set-PostureAttestation` (the check's panel copies the command), or by hand as an ISO date, for example `"dspmReviewedUtc": "2026-11-20T00:00:00Z"` |
| `outputRoot` | a folder, `~` allowed | Where this client's run folders go: Start-PostureRun and the exception cmdlets use it unless `-OutRoot` is given; unset means ~/tenantkeep/evidence. The wizard asks for it. A rewrite by New-PostureProfile keeps every key it does not own, attestations included |
| `clientId` | an application (client) id | The organisation's own app registration for the run's main sign-in, in place of the shipped TenantKeep app. It needs the delegated permissions `app.json` lists and nothing that can write. Start-PostureRun and Resume-PostureRun sign in with it; their `-ClientId` wins over it. Set with `New-PostureProfile -ClientId` |
| `servicesClientId` | an application (client) id | The same for the Azure, Teams and Power Platform sign-in, in place of TenantKeep Posture for Azure, Teams and Power Platform, with the permissions `app-services.json` lists. `-ServicesClientId` wins over it |
| `sharePointClientId` | an application (client) id | The organisation's own registration for the SharePoint admin read, written by `deploy/setup/New-PostureSharePointApp.ps1` |

## Reports you provide

Some gates read reports only an admin can download. They live beside profile.json in the client folder, under
`imports/<name>/`, and ride with it into the Automation `client` container:

| Folder | Report | Used by |
|---|---|---|
| `imports/sam-dag/` (also `Import-PostureSharingReport`, which files the site permissions report there by date) | The data access governance report Site permissions across your organization, downloaded as CSV from the SharePoint admin center, for SharePoint and again for OneDrive | C3 oversharing baseline, C17 deployed ahead of the baseline: the Report Date inside the newest SharePoint one dates the baseline. Other files there are not read |

The report's check panel adds the files for you in Edge or Chrome (Add Report Files), or copy them in by hand.

Threshold precedence is catalog default, then profile by key, then baseline per check id.

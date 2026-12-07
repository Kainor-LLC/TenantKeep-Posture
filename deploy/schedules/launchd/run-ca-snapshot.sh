#!/bin/zsh
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Called by the launchd job. Copy to ~/audit/bin/run-ca-snapshot.sh and chmod +x.
#
# Email from this job goes through the organisation's SMTP relay only. Graph email needs Mail.Send, and TenantKeep
# Posture refuses a delegated Graph session that carries it: a Connect-MgGraph sign-in carries every permission the
# tenant granted the app, so once Mail.Send is consented there every later collection would be refused too. For Graph
# email, use the Automation deployment, whose managed identity signs in as an application (docs/scheduling.md).
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
OUTROOT="$HOME/audit/evidence"
CYCLE="$HOME/src/TenantKeep-Posture/deploy/schedules/ca-snapshot-cycle.ps1"   # or the module's deploy/schedules folder
TEAMS_WEBHOOK="${TEAMS_WEBHOOK:-}"
EMAIL_TO="${EMAIL_TO:-}"         # comma-separated; sent through SMTP_SERVER as EMAIL_FROM
EMAIL_FROM="${EMAIL_FROM:-}"
SMTP_SERVER="${SMTP_SERVER:-}"   # required with EMAIL_TO
SMTP_PORT="${SMTP_PORT:-587}"
# The relay's sign-in is never written here. Leave SMTP_SECRET empty for an internal relay that takes mail without
# one; otherwise name a PSCredential stored with Microsoft.PowerShell.SecretManagement (for example in the macOS
# Keychain through a SecretStore or Keychain vault), and the job reads it with Get-Secret at run time.
SMTP_SECRET="${SMTP_SECRET:-}"

# Checked before anything runs, so a missing relay stops the job here and not after the snapshot, when it sends.
if [[ -n "$EMAIL_TO" && -n "$EMAIL_FROM" && -z "$SMTP_SERVER" ]]; then
  echo "SMTP_SERVER is required for email: EMAIL_TO and EMAIL_FROM are set, and this job sends email only through the organisation's SMTP relay. Set SMTP_SERVER, or leave EMAIL_TO empty." >&2
  exit 2
fi

pwsh -NoProfile -NonInteractive -Command "
  Import-Module TenantKeep.Posture
  # Reuses the token cache from the last interactive sign-in. If it has expired, this throws and the .err log says so.
  # Read permissions only: the module refuses a session that carries one that can write.
  Connect-MgGraph -Scopes Policy.Read.All, Directory.Read.All -NoWelcome -ContextScope CurrentUser
  \$p = @{ OutRoot = '$OUTROOT'; KeepRuns = 30; FailOnRiskRelevantChange = \$true }
  if ('$TEAMS_WEBHOOK') { \$p.TeamsWebhookUrl = '$TEAMS_WEBHOOK' }
  if ('$EMAIL_TO' -and '$EMAIL_FROM') {
    \$p.EmailTo = '$EMAIL_TO' -split ','; \$p.EmailFrom = '$EMAIL_FROM'
    \$p.EmailMethod = 'Smtp'; \$p.SmtpServer = '$SMTP_SERVER'; \$p.SmtpPort = [int]'$SMTP_PORT'
    if ('$SMTP_SECRET') { \$p.SmtpCredential = Get-Secret -Name '$SMTP_SECRET' }
  }
  & '$CYCLE' @p
"

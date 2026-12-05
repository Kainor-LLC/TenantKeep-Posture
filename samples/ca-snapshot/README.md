# Sample Conditional Access snapshot

Anonymized, synthetic snapshot in the `Export-PostureCaSnapshot` layout (spec 5.1). Every id, name and
tenant value is made up. Used by the Pester tests for `New-PostureCaDocument` and `Compare-PostureCaSnapshot`,
and as the demo input for the CA document.

Never replace this with real tenant output (docs/conventions.md).

`01-subscribed-skus.json` is the subscription list the snapshot reads beside the policies (Enterprise Mobility +
Security E5, made-up ids and counts), so the checks that need a licence are judged on the snapshot alone. Delete it
from a copy to see a snapshot taken before the file was added: those checks are then not evaluated.

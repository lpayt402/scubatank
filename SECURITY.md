# Security

ScubaTank is an offline defensive evidence correlator under development. Its six bounded assessments and synthetic/public-sample tests do not establish production validation, successful exploitation, certification or a complete control assessment.

## Report a vulnerability

Use this repository's [private vulnerability reporting channel](https://github.com/lpayt402/ScubaTank/security/advisories/new) when GitHub makes it available. If private reporting is unavailable, open a minimal issue requesting a private contact. Include the affected commit, platform, command, expected/actual behavior and a synthetic reproducer in the private report. Do not disclose real topology, tenant/forest IDs, secrets, raw bundles or exploit details publicly. The maintainer will assess scope and coordinate a fix; no response-time guarantee or bounty program is offered.

## Supported scope

Only producer versions and schemas in `docs/source-pins.json` and the adapter version table are tested. ScubaGear 2.0.0 and BloodHound 9.10.1 are unsupported. Missing fields, qualifiers, stale evidence, scope conflicts, parser/candidate limits and unconfirmed operator proposals must remain visible as Unknown or import errors, never silently become Pass. A hash identifies bytes; it does not authenticate an export or establish true authority.

Import, validate, assess, report and manifest creation use saved local files without authentication, network requests or dependency installation. Explicit bootstrap and the public-sample fetch tool have narrowly separate network behavior. Do not add URL fetching, live collectors, arbitrary process execution, or commands supplied by imported data to the assessment path. OPA is a pinned local executable, not a tenant connection.

## Data handling

Exports reveal identities, topology, privileges, app grants and recovery dependencies even without passwords. Keep authorized inputs in ignored `private-input/` and generated outputs in ignored `private-output/`, with appropriate local ACLs, encryption and retention. Preserve these directories during development. Never submit real exports to issues, CI, paid analysis services or public fixtures. Public sample ZIPs and full fetched samples stay under ignored `.build/sample-data/`; commit only a small licensed, attributed fixture without copied baseline prose.

Do not retrieve or supply passwords, credential hashes, bearer tokens, managed-password attributes, private keys or backup credential stores. Imports reject recognized credential-bearing string fields and secret-like values, but no pattern filter can guarantee that an export is safe. Review upstream data before use and treat every retained observation as sensitive.

Output commands require Git-ignored destinations unless `--allow-tracked-output` / `-AllowTrackedOutput` is explicit. Symlink/reparse traversal is refused before output resolution. POSIX outputs use mode 0600; Windows confidentiality depends on the destination's ACLs. The explicit override does not make a destination safe to publish.

Use `report --share-safe` / `Export-ScubaTankReport -ShareSafe` for a reduced review copy. It omits raw previews, properties and free-text descriptions while retaining IDs, hashes and structured findings. IDs and relationships may still identify systems or people; review the result before sharing. A full report remains the local evidence record.

## Operator authorization

Run read-only inventory exports of already-collected graphs only under a separate authorized operator workflow. Never connect tests to a real AD/Entra tenant, use employer property/data, disable EDR/logging/TLS checks, request certificates, test exploitation or write production changes. Do not infer authorization from access to a saved file. Collector execution, package publication, deployment and remediation require their own approval and are outside this repository's offline workflow.

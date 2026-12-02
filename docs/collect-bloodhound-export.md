# Save a bounded BloodHound inventory export

This is an operator guide for authorized, read-only inventory queries against **already-collected** graph data. ScubaTank does not run this request or collect from AD/Entra. Use your approved BloodHound access workflow and a read-only query identity. Do not run it against a live tenant as part of this repository's tests, enable a collector, or put credentials in a script or export.

The tested adapter contract is BloodHound CE **9.7.1**, source commit `1219d5020352051f4169a23e19f6040579d2ac39`. The publisher's [OpenAPI index](https://github.com/SpecterOps/BloodHound/blob/1219d5020352051f4169a23e19f6040579d2ac39/packages/go/openapi/src/openapi.yaml) maps `/api/v2/graphs/cypher` to the [POST request schema](https://github.com/SpecterOps/BloodHound/blob/1219d5020352051f4169a23e19f6040579d2ac39/packages/go/openapi/src/paths/cypher.graphs.cypher.yaml), whose JSON fields are `query` (string) and `include_properties` (boolean). The exact body shape is:

```json
{"query":"...","include_properties":true}
```

This contract review does not establish live export validation or support for another engine version. Version 9.10.1 is not supported; tested on 9.7.1.

## A short inventory query

Use a reviewed domain in place of `EXAMPLE.TEST`; retain the bound and record any truncation. This query returns one-hop paths between User, Group and Computer nodes and only the six relationship labels currently evaluated by the repository. `AZOwns` and `AZAddSecret` normally have cloud endpoints and therefore will not appear in this AD-only query. Export cloud scope separately when authorized. The query is inventory, not an exploitation test, and cannot establish effective denied rights or prerequisites on its own.

```cypher
MATCH p=(a)-[r:MemberOf|ForceChangePassword|AdminTo|AddMember|AZOwns|AZAddSecret]->(b)
WHERE (a:User OR a:Group OR a:Computer)
  AND (b:User OR b:Group OR b:Computer)
  AND toUpper(a.domain) = 'EXAMPLE.TEST'
  AND toUpper(b.domain) = 'EXAMPLE.TEST'
RETURN p
LIMIT 1000
```

The limit and domain filter make this a partial export. Isolated nodes and relationships outside this slice are absent. Keep `completeness.complete` false. A forest may contain multiple explicitly declared domains; do not join arbitrary trusted forests into one namespace. `lastSeen` is retained as an observation property, not substituted for original collection times.

## PowerShell save example

Run this only in a separately authorized operator session. `$ApprovedBloodHoundBaseUri` and `$ApprovedBloodHoundSession` must come from your existing approved authentication process; this example contains no authentication or credential-generation instructions. The session must point to the intended instance and have permission to read its existing graph. Confirm its URL before sending the request. TLS verification stays enabled.

```powershell
$query = "MATCH p=(a)-[r:MemberOf|ForceChangePassword|AdminTo|AddMember|AZOwns|AZAddSecret]->(b) WHERE (a:User OR a:Group OR a:Computer) AND (b:User OR b:Group OR b:Computer) AND toUpper(a.domain) = 'EXAMPLE.TEST' AND toUpper(b.domain) = 'EXAMPLE.TEST' RETURN p LIMIT 1000"
$body = @{ query = $query; include_properties = $true } | ConvertTo-Json -Compress
# The serialized body is {"query":"...","include_properties":true}.
# Confirm these pre-existing session variables locally; do not copy their values into Git.
$exportPath = Join-Path (Get-Location) 'private-input/bloodhound.json'
New-Item -ItemType Directory -Path (Split-Path $exportPath -Parent) -Force | Out-Null
Invoke-WebRequest -Method Post `
    -Uri ($ApprovedBloodHoundBaseUri.TrimEnd('/') + '/api/v2/graphs/cypher') `
    -WebSession $ApprovedBloodHoundSession -ContentType 'application/json' `
    -Body ([Text.Encoding]::UTF8.GetBytes($body)) -OutFile $exportPath
Get-FileHash -LiteralPath $exportPath -Algorithm SHA256
```

Save the full response envelope containing `data.nodes` and `data.edges`; do not save an HTML UI page or unwrap it to CSV. Review properties for credential-bearing fields before import. ScubaTank rejects secret-like values and unsupported versions rather than sanitizing the original file in place.

Record engine and collector versions, exact query, domain/tenant scope, export time, oldest/newest original collection times, exclusions and errors. Missing `denied` or `preconditions` qualifiers remain unknown; a property export cannot manufacture those qualifiers.

## Build a local manifest

From the repository root, load the module and scaffold a manifest beside existing exports:

```powershell
Import-Module ./PowerShell/ScubaTank/ScubaTank.psd1
New-ScubaTankManifest -OutputPath ./private-input/manifest.json `
    -BloodHoundPath ./private-input/bloodhound.json -ForestId example.test `
    -CollectedAt '2026-10-02T08:00:00Z' `
    -OldestObservedAt '2026-10-02T06:00:00Z' `
    -NewestObservedAt '2026-10-02T07:00:00Z' `
    -CollectorVersions @{ SharpHound = 'operator-recorded-version' }
```

Replace example times and version declarations with recorded values; do not infer them from file modification times. Add `-Domains @{ 'child.example.test' = 'S-1-5-21-1-2-3' }` only for reviewed domains within the declared forest. Add `-ScubaGearPath`, `-TenantId`, or `-SupplementalPath` only for saved files within that manifest directory. `-Synthetic` is explicit for test fixtures; it defaults to false. The command computes hashes without parsing source JSON, refuses an existing manifest, and defaults every source to incomplete coverage with no claimed capabilities. Review and supply the capabilities you actually established before assessing. It never confirms tier-zero proposals automatically.

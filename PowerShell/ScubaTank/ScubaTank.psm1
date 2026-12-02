Set-StrictMode -Version Latest
$script:RepoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$script:ImplementedChecks = @(
    'ST.CORR.IDENTITY.001', 'ST.CORR.IDENTITY.003', 'ST.CORR.SYNC.001',
    'ST.CORR.GROUP.001', 'ST.CORR.GROUP.006', 'ST.CORR.APPLICATION.001'
)

function Get-ScubaTankCheck {
    <#
    .SYNOPSIS
    Read check specifications. This does not run an assessment.
    .PARAMETER Kind
    Select correlation, posture, or all specifications.
    #>
    [CmdletBinding()]
    param([ValidateSet('all', 'correlation', 'posture')][string]$Kind = 'all')
    $catalog = Join-Path $script:RepoRoot 'catalog'
    foreach ($folder in @('correlation', 'posture')) {
        if ($Kind -ne 'all' -and $Kind -ne $folder) { continue }
        $prefix = if ($folder -eq 'correlation') { 'CORR' } else { 'POST' }
        $files = Get-ChildItem -LiteralPath (Join-Path $catalog $folder) -Filter '*.psv' -File -ErrorAction Stop | Sort-Object Name
        foreach ($file in $files) {
            $area = $file.BaseName.ToUpperInvariant()
            foreach ($row in (Import-Csv -LiteralPath $file.FullName -Delimiter '|' -Encoding UTF8 -ErrorAction Stop)) {
                if ($row.number -notmatch '^\d{3}$' -or [string]::IsNullOrWhiteSpace($row.title)) {
                    throw "Invalid catalog record in $($file.Name). Run the catalog validation tests."
                }
                $row | Add-Member -NotePropertyName Id -NotePropertyValue "ST.$prefix.$area.$($row.number)"
                $row | Add-Member -NotePropertyName Kind -NotePropertyValue $folder
                $implementation = if ($script:ImplementedChecks -contains $row.Id) { 'synthetic-tested' } else { 'specified' }
                $row | Add-Member -NotePropertyName Implementation -NotePropertyValue $implementation
                $row
            }
        }
    }
}

function Get-ScubaTankProvider {
    <# .SYNOPSIS
    List proposed providers and their implementation state. Nothing is installed or executed.
    #>
    [CmdletBinding()]
    param()
    $path = Join-Path $script:RepoRoot 'config/providers.json'
    $config = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $config.providers
}

function Get-ScubaTankPlan {
    <# .SYNOPSIS
    Show implemented offline scope and remaining specifications without contacting a tenant or domain.
    #>
    [CmdletBinding()]
    param()
    [pscustomobject]@{
        Mode = 'Offline evidence import and six bounded correlations; synthetic validation only'
        CorrelationSpecifications = @(Get-ScubaTankCheck -Kind correlation).Count
        PostureSpecifications = @(Get-ScubaTankCheck -Kind posture).Count
        ValidatedDetectors = 0
        SyntheticTestedDetectors = $script:ImplementedChecks.Count
        ImplementedChecks = $script:ImplementedChecks
        LiveValidatedDetectors = 0
        NetworkAccess = $false
        CustomCollectorsApproved = $false
        Providers = @(Get-ScubaTankProvider)
        NextStep = 'Run scripts/Demo.ps1, then import authorized exports using a versioned manifest.'
    }
}

function Resolve-ScubaTankPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path.StartsWith('\\') -or $Path.StartsWith('//') -or $Path -match '^\w+://') {
        throw 'ScubaTank offline workflows require local disk paths. Copy authorized evidence from remote shares before importing it.'
    }
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
}

function Invoke-ScubaTankPython {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [string]$PythonPath
    )
    if ([string]::IsNullOrWhiteSpace($PythonPath)) {
        $venvPython = Join-Path $script:RepoRoot '.venv/Scripts/python.exe'
        $unixPython = Join-Path $script:RepoRoot '.venv/bin/python'
        $PythonPath = if (Test-Path -LiteralPath $venvPython -PathType Leaf) { $venvPython }
            elseif (Test-Path -LiteralPath $unixPython -PathType Leaf) { $unixPython }
            else { 'python' }
    }
    $python = Get-Command -Name $PythonPath -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $python) {
        throw "Python executable was not found: $PythonPath. Run scripts/Bootstrap.ps1 with an installed Python 3.12."
    }
    Push-Location -LiteralPath $script:RepoRoot
    try {
        & $python.Source '-m' 'scubatank' @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "ScubaTank $($Arguments[0]) failed with exit code $LASTEXITCODE. Review the preceding diagnostic."
        }
    }
    finally { Pop-Location }
}

function Import-ScubaTankEvidence {
    <# .SYNOPSIS
    Import a versioned evidence manifest offline. Does not install or run collectors.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$ManifestPath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [string]$PythonPath,
        [switch]$AllowTrackedOutput
    )
    $arguments = @('import', '--manifest', (Resolve-ScubaTankPath $ManifestPath), '--output', (Resolve-ScubaTankPath $OutputPath))
    if ($AllowTrackedOutput) { $arguments += '--allow-tracked-output' }
    Invoke-ScubaTankPython -PythonPath $PythonPath -Arguments $arguments
}

function Test-ScubaTankEvidence {
    <# .SYNOPSIS
    Validate a normalized bundle. Supply the original evidence root to recheck hashes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$Path,
        [string]$EvidenceRoot,
        [string]$PythonPath
    )
    $arguments = @('validate', (Resolve-ScubaTankPath $Path))
    if (-not [string]::IsNullOrWhiteSpace($EvidenceRoot)) { $arguments += @('--evidence-root', (Resolve-ScubaTankPath $EvidenceRoot)) }
    Invoke-ScubaTankPython -PythonPath $PythonPath -Arguments $arguments
}

function Invoke-ScubaTankAssessment {
    <# .SYNOPSIS
    Evaluate the six implemented correlations from imported evidence with pinned OPA. No live collection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$BundlePath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [string]$EvidenceRoot,
        [string]$AsOf,
        [ValidateRange(1, 8760)][int]$MaxAgeHours = 168,
        [string]$OpaPath,
        [string]$PythonPath,
        [switch]$AllowTrackedOutput
    )
    $arguments = @('assess', '--bundle', (Resolve-ScubaTankPath $BundlePath), '--output', (Resolve-ScubaTankPath $OutputPath), '--max-age-hours', [string]$MaxAgeHours)
    if (-not [string]::IsNullOrWhiteSpace($EvidenceRoot)) { $arguments += @('--evidence-root', (Resolve-ScubaTankPath $EvidenceRoot)) }
    if (-not [string]::IsNullOrWhiteSpace($AsOf)) { $arguments += @('--as-of', $AsOf) }
    if (-not [string]::IsNullOrWhiteSpace($OpaPath)) { $arguments += @('--opa', (Resolve-ScubaTankPath $OpaPath)) }
    if ($AllowTrackedOutput) { $arguments += '--allow-tracked-output' }
    Invoke-ScubaTankPython -PythonPath $PythonPath -Arguments $arguments
}

function Export-ScubaTankReport {
    <# .SYNOPSIS
    Write local HTML, JSON, CSV, and Markdown reports from an assessment.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$AssessmentPath,
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$OutputDirectory,
        [string]$PythonPath,
        [switch]$AllowTrackedOutput,
        [switch]$ShareSafe
    )
    $arguments = @('report', '--assessment', (Resolve-ScubaTankPath $AssessmentPath), '--output-dir', (Resolve-ScubaTankPath $OutputDirectory))
    if ($AllowTrackedOutput) { $arguments += '--allow-tracked-output' }
    if ($ShareSafe) { $arguments += '--share-safe' }
    Invoke-ScubaTankPython -PythonPath $PythonPath -Arguments $arguments
}

function Invoke-ScubaTankDemo {
    <# .SYNOPSIS
    Run the deterministic synthetic evidence demonstration. Bootstrap dependencies separately first.
    #>
    [CmdletBinding()]
    param(
        [ValidateNotNullOrEmpty()][string]$OutputDirectory = '.build/demo',
        [string]$OpaPath,
        [string]$PythonPath,
        [switch]$AllowTrackedOutput
    )
    $arguments = @('demo', '--output-dir', (Resolve-ScubaTankPath $OutputDirectory))
    if (-not [string]::IsNullOrWhiteSpace($OpaPath)) { $arguments += @('--opa', (Resolve-ScubaTankPath $OpaPath)) }
    if ($AllowTrackedOutput) { $arguments += '--allow-tracked-output' }
    Invoke-ScubaTankPython -PythonPath $PythonPath -Arguments $arguments
}


function Get-ScubaTankDriveType {
    param([Parameter(Mandatory = $true)][string]$Root)
    # On Windows DriveType uses the local GetDriveType mapping lookup.
    # Do not inspect files or resolve a mapped share to determine its type.
    return ([IO.DriveInfo]::new($Root)).DriveType
}

function Assert-ScubaTankNoReparsePath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $pathRoot = [IO.Path]::GetPathRoot($Path)
    if ((Get-ScubaTankDriveType -Root $pathRoot) -eq [IO.DriveType]::Network) {
        throw 'ScubaTank offline workflows require local disk paths; mapped network drives are forbidden.'
    }
    # Build ancestors using strings, then inspect root first. Never stat a child
    # through an unchecked reparse point (which could target a remote share).
    $ancestors = New-Object 'System.Collections.Generic.List[string]'
    $cursor = $Path
    while ($cursor) {
        $ancestors.Insert(0, $cursor)
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
    foreach ($ancestor in $ancestors) {
        if (Test-Path -LiteralPath $ancestor) {
            $item = Get-Item -LiteralPath $ancestor -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'Paths cannot traverse a symbolic link or reparse point.'
            }
        }
    }
}

function New-ScubaTankManifest {
    <#
    .SYNOPSIS
    Write an offline manifest for existing local exports, with incomplete coverage until reviewed.
    .DESCRIPTION
    Sources must be below the manifest directory. This command hashes files without parsing them.
    It does not authenticate, collect, infer timestamps, or mark inventory complete.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [string]$ScubaGearPath,
        [string]$BloodHoundPath,
        [string]$SupplementalPath,
        [string]$TenantId,
        [string]$ForestId,
        [hashtable]$Domains,
        [string]$CollectedAt,
        [string]$OldestObservedAt,
        [string]$NewestObservedAt,
        [hashtable]$CollectorVersions,
        [switch]$Synthetic,
        [switch]$AllowTrackedOutput
    )
    $ErrorActionPreference = 'Stop'
    $output = [IO.Path]::GetFullPath((Resolve-ScubaTankPath $OutputPath))
    $manifestRoot = [IO.Path]::GetDirectoryName($output)
    Assert-ScubaTankNoReparsePath -Path $output
    if (-not $AllowTrackedOutput) {
        & git -C $script:RepoRoot check-ignore --quiet -- $output
        if ($LASTEXITCODE -ne 0) { throw 'Manifest output must be ignored by Git; use -AllowTrackedOutput explicitly to override.' }
    }
    if (Test-Path -LiteralPath $output) { throw 'Manifest output already exists; choose a new path.' }
    if ($TenantId) { $TenantId = ([guid]$TenantId).ToString() }
    if ($ForestId -and $ForestId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') { throw 'Invalid forest identifier.' }
    $scope = @{}
    if ($TenantId) { $scope.tenant_id = $TenantId }
    if ($ForestId) { $scope.forest_id = $ForestId.ToLowerInvariant() }
    if ($scope.Count -eq 0) { throw 'An explicit tenant or forest scope is required.' }
    if ($Domains) {
        if (-not $ForestId -or $Domains.Count -gt 64) { throw 'Domains require a forest ID and at most 64 reviewed entries.' }
        $domainMap = @{}
        foreach ($domainName in $Domains.Keys) {
            if ([string]$domainName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' -or [string]$Domains[$domainName] -notmatch '^S-1-(?:[0-9]+-)+[0-9]+$') { throw 'Domain entries require a DNS name and domain SID.' }
            $domainMap[([string]$domainName).ToLowerInvariant()] = ([string]$Domains[$domainName]).ToUpperInvariant()
        }
        $scope.domains = $domainMap
    }
    if ($CollectedAt) {
        if ($CollectedAt -notmatch '(Z|[+-]\d{2}:\d{2})$') { throw 'Collection time requires a timezone.' }
        $CollectedAt = ([datetimeoffset]::Parse($CollectedAt)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ([bool]$OldestObservedAt -ne [bool]$NewestObservedAt) { throw 'Supply both observation window endpoints.' }
    $window = $null
    if ($OldestObservedAt) {
        if ($OldestObservedAt -notmatch '(Z|[+-]\d{2}:\d{2})$' -or $NewestObservedAt -notmatch '(Z|[+-]\d{2}:\d{2})$') { throw 'Observation times require timezones.' }
        $oldest = [datetimeoffset]::Parse($OldestObservedAt)
        $newest = [datetimeoffset]::Parse($NewestObservedAt)
        if (-not $CollectedAt -or $oldest -gt $newest -or $newest -gt [datetimeoffset]::Parse($CollectedAt)) { throw 'Observation window must be ordered and no newer than collection time.' }
        $window = @{ oldest_at = $oldest.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); newest_at = $newest.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    }
    $sources = @()
    $definitions = @(
        @{ path = $ScubaGearPath; id = 'scuba'; producer = 'scubagear'; version = '1.8.0'; schema = 'scubagear-consolidated-1.8.0' },
        @{ path = $BloodHoundPath; id = 'bloodhound'; producer = 'bloodhound-ce'; version = '9.7.1'; schema = 'bloodhound-cypher-9.7.1' },
        @{ path = $SupplementalPath; id = 'operator'; producer = 'operator-evidence'; version = '1.0.0'; schema = 'operator-evidence-1.0.0' }
    )
    $rootPrefix = $manifestRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    foreach ($definition in $definitions) {
        if ([string]::IsNullOrWhiteSpace($definition.path)) { continue }
        if ($definition.producer -eq 'scubagear' -and -not $TenantId) { throw 'ScubaGear requires a tenant ID.' }
        if ($definition.producer -eq 'bloodhound-ce' -and -not $ForestId) { throw 'BloodHound AD inventory requires a forest ID.' }
        if ($definition.producer -ne 'scubagear' -and -not $CollectedAt) { throw 'BloodHound and operator evidence require an explicit collection time.' }
        $sourcePath = [IO.Path]::GetFullPath((Resolve-ScubaTankPath $definition.path))
        if (-not $sourcePath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Every source must be below the manifest directory.' }
        Assert-ScubaTankNoReparsePath -Path $sourcePath
        $sourceItem = Get-Item -LiteralPath $sourcePath -Force
        if ($sourceItem.PSIsContainer) { throw 'A source must be a JSON file.' }
        $source = @{
            source_id = $definition.id; producer = $definition.producer
            producer_version = $definition.version; producer_schema = $definition.schema
            path = $sourcePath.Substring($rootPrefix.Length).Replace('\', '/')
            sha256 = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
            scope = $scope.Clone(); completeness = @{ complete = $false; capabilities = @() }
        }
        if ($definition.producer -ne 'scubagear') { $source.collected_at = $CollectedAt }
        if ($definition.producer -eq 'bloodhound-ce') {
            if ($window) { $source.observation_window = $window }
            if ($CollectorVersions) { $source.collector_versions = $CollectorVersions }
        }
        $sources += $source
    }
    if ($sources.Count -eq 0) { throw 'Supply at least one saved source file.' }
    $manifest = @{ schema_version = '1.0.0'; synthetic = [bool]$Synthetic; sources = @($sources) }
    $json = ($manifest | ConvertTo-Json -Depth 20) + [Environment]::NewLine
    [IO.Directory]::CreateDirectory($manifestRoot) | Out-Null
    $stream = [IO.File]::Open($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($json)
        $stream.Write($bytes, 0, $bytes.Length)
    }
    finally { $stream.Dispose() }
    Get-Item -LiteralPath $output
}

Export-ModuleMember -Function New-ScubaTankManifest, Get-ScubaTankCheck, Get-ScubaTankProvider, Get-ScubaTankPlan, Import-ScubaTankEvidence, Test-ScubaTankEvidence, Invoke-ScubaTankAssessment, Export-ScubaTankReport, Invoke-ScubaTankDemo

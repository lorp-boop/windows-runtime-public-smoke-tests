$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'host.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw 'HOST_PARSE'}
foreach ($name in @('Read-DeclaredEnvironment','Compare-DeclaredEnvironment')) {
    $parts=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if ($parts.Count -ne 1) {throw 'ENV_FUNCTION_IDENTITY'}
    . ([scriptblock]::Create($parts[0].Extent.Text))
}

$fixtures=@(
@{a='{"Env":null}';b='{"Env":null}';pass=$true;name='explicit null'},
@{a='{"Env":null}';b='{"Env":[]}';pass=$true;name='empty equivalent'},
@{a='{"Env":[]}';b='{"Env":[]}';pass=$true;name='empty arrays'},
@{a='{"Env":["PATH=synthetic","TEMP=x"]}';b='{"Env":["temp=x","Path=synthetic"]}';pass=$true;name='Windows keys case insensitive'},
@{a='{"Env":["PATH=synthetic"]}';b='{"Env":["PATH=changed"]}';pass=$false;name='changed'},
@{a='{"Env":["PATH=synthetic"]}';b='{"Env":["PATH=synthetic","TEMP=x"]}';pass=$false;name='injected allowed key'},
@{a='{"Env":null}';b='{"Env":["SECRET=fictitious"]}';pass=$false;name='secret'},
@{a='{"Env":["PATH=synthetic"]}';b='{"Env":null}';pass=$false;name='missing'},
@{a='{"Env":null}';b='{}';pass=$false;name='missing property'},
@{a='{}';b='{"Env":null}';api='1.52';pass=$true;name='documented image omission'},
@{a='{}';b='{"Env":[]}';api='1.54';pass=$true;name='documented omitted and empty'},
@{a='{}';b='{"Env":null}';api='1.51';pass=$false;name='older API omission'},
@{a='{}';b='{"Env":null}';api='1.58';pass=$false;name='unreviewed API omission'},
@{a='{}';b='{"Env":null}';api='';pass=$false;name='unknown API omission'},
@{a='{}';b='{"Env":["PATH=x"]}';api='1.54';pass=$false;name='omitted image cannot inject'},
@{a='{}';b='{}';api='1.54';pass=$false;name='container omission still denied'},
@{a='null';b='{"Env":null}';api='1.54';pass=$false;name='missing image configuration denied'},
@{a='{"Env":null}';b='{"Env":[null]}';pass=$false;name='null element'},
@{a='{"Env":null}';b='{"Env":"PATH=x"}';pass=$false;name='scalar'},
@{a='{"Env":null}';b='{"Env":["PATH"]}';pass=$false;name='malformed'},
@{a='{"Env":["PATH=x","path=x"]}';b='{"Env":["PATH=x"]}';pass=$false;name='duplicate'},
@{a='{"Env":["PATH=x=y"]}';b='{"Env":["PATH=x=y"]}';pass=$true;name='equals in value'},
@{a='{"Env":["OTHER=x"]}';b='{"Env":["OTHER=x"]}';pass=$false;name='unknown inherited key still denied'}
)
foreach($t in $fixtures){$r=Compare-DeclaredEnvironment ($t.a|ConvertFrom-Json) ($t.b|ConvertFrom-Json) ([string]$t.api);if($r.exactMatch -ne $t.pass){throw ('FAIL '+$t.name)}}
Write-Output ("PASS "+$fixtures.Count+" synthetic cases")

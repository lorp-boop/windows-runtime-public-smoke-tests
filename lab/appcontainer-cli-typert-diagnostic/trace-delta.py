"""Pin-preserving telemetry transforms for two files in the disposable compile copy."""
import hashlib

ANALYZER="packages/typert/generator/src/compiler/analyzer.ts"
WORKSPACE="packages/typert/generator/src/workspace.ts"
INPUT={
    ANALYZER:"cdbd9c320bbab81fad07fd156af7bf4001d4c054f2482bc6e3b1876f4fdc8464",
    WORKSPACE:"bba1ce3234afa2a5a88b4a5396e7df6cfcc40ff2cd237d42f60a04d519241269",
}
OUTPUT={ANALYZER:"23894a6b949d5e572c71aa75328a288eb77c1418dc51ec7e6b04186f25ca115d",WORKSPACE:"b3c0645d2e5bd0ef6555985edd1f38145c3d013dcd3c50d04595fb439d10ea95"}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(text,old,new):
    if text.count(old)!=1:
        raise ValueError("DIAG_PATCH_ANCHOR")
    return text.replace(old,new,1)


def analyzer(text):
    text=exact(text,"import { analyzerPath, compilerPath } from './canonical-map.mjs'",
        "import { analyzerPath, compilerPath } from './canonical-map.mjs'\n"
        "import { noteBoundary, noteSite, noteTs } from './diagnostic-tap.mjs'")
    text=exact(text,"""    throw new TypertAnalysisError(
      diagnostics
        .map(diagnostic => formatProgramDiagnostic(this.options.root, face, diagnostic))
        .join('\\n'),
    )""","""    throw noteTs(new TypertAnalysisError(
      diagnostics
        .map(diagnostic => formatProgramDiagnostic(this.options.root, face, diagnostic))
        .join('\\n'),
    ), 'TS_PROGRAM', diagnostics, face)""")
    text=exact(text,"  if (read.error !== undefined) throw new TypertAnalysisError(formatDiagnostic(read.error))",
        "  if (read.error !== undefined) throw noteTs(new TypertAnalysisError(formatDiagnostic(read.error)), 'TS_CONFIG_READ', [read.error], null, compilerPath)")
    text=exact(text,"  if (parsed.errors.length > 0) throw new TypertAnalysisError(parsed.errors.map(formatDiagnostic).join('\\n'))",
        "  if (parsed.errors.length > 0) throw noteTs(new TypertAnalysisError(parsed.errors.map(formatDiagnostic).join('\\n')), 'TS_CONFIG_PARSE', parsed.errors, null, compilerPath)")
    text=exact(text,"  throw new TypertAnalysisError(lines.join('\\n'))",
        "  throw noteBoundary(new TypertAnalysisError(lines.join('\\n')), face, aggregatePath, loads, unresolved)")
    text=exact(text,"""        throw new TypertAnalysisError(
          `typert(${this.face}): ${registration.name} export ${subpath} resolves to missing source ${sourcePath}`,
        )""","""        throw noteSite(new TypertAnalysisError(
          `typert(${this.face}): ${registration.name} export ${subpath} resolves to missing source ${sourcePath}`,
        ), 'EXPORT_SOURCE_MISSING', this.face, join(registration.root, 'package.json'))""")
    for fragment, label in [
        ("Remote endpoint ${endpoint} conflicts with ${existingEndpoint.id}","REMOTE_ENDPOINT_CONFLICT"),
        ("Remote invocation id ${invocation.id} conflicts with ${existingId.id}","REMOTE_ID_CONFLICT"),
    ]:
        detail="`typert(${this.face}): ${invocation.location.file}:${String(invocation.location.line)}:${String(invocation.location.column)}: "+fragment+"`,"
        text=exact(text,"        throw new TypertAnalysisError(\n          "+detail+"\n        )",
            "        throw noteSite(new TypertAnalysisError(\n          "+detail+
            "\n        ), '"+label+"', this.face, invocation.location.file, invocation.location.line, invocation.location.column)")
    text=exact(text,"""    throw new TypertAnalysisError(
      `typert(${this.face}): ${location.file}:${String(location.line)}:${String(location.column)}: ${message}`,
    )""","""    throw noteSite(new TypertAnalysisError(
      `typert(${this.face}): ${location.file}:${String(location.line)}:${String(location.column)}: ${message}`,
    ), 'PUBLIC_TYPE_RULE', this.face, location.file, location.line, location.column, node.kind)""")
    text=exact(text,"  throw new TypertAnalysisError(`typert: unsupported literal type ${literal.getText()}`)",
        "  throw noteSite(new TypertAnalysisError(`typert: unsupported literal type ${literal.getText()}`), 'UNSUPPORTED_LITERAL', null, null, null, null, literal.kind)")
    text=exact(text,"  if (binding === undefined) throw new TypertAnalysisError(`typert: cannot recover export name for ${localName} from ${moduleSpecifier}`)",
        "  if (binding === undefined) throw noteSite(new TypertAnalysisError(`typert: cannot recover export name for ${localName} from ${moduleSpecifier}`), 'EXPORT_BINDING_RECOVERY', null, null)")
    return text


def workspace(text):
    text=exact(text,"import { existsSync, readFileSync } from 'node:fs'",
        "import { existsSync, readFileSync } from 'node:fs'\nimport { noteSite } from './compiler/diagnostic-tap.mjs'")
    groups=[
      ("      ","`typert(${artifact.face}): ${artifact.package} must export ${subpath} as ${JSON.stringify(expected)}`","TYPERT_EXPORT_SHAPE"),
      ("        ","`typert(host): ${artifact.package} publishes Remote artifacts but has no Remote methods`","REMOTE_WITHOUT_METHODS"),
      ("      ","`typert(host): ${artifact.package} must export ./remote as ${JSON.stringify(remoteExpected)}`","REMOTE_EXPORT_SHAPE"),
    ]
    for indent,message,kind in groups:
        original=indent+"throw new TypertAnalysisError(\n"+indent+"  "+message+",\n"+indent+")"
        wrapped=indent+"throw noteSite(new TypertAnalysisError(\n"+indent+"  "+message+",\n"+indent+"), '"+kind+"', artifact.face, manifestPath)"
        text=exact(text,original,wrapped)
    groups=[
      ("`typert(${artifact.face}): ${artifact.package} package files must include ${file}`","TYPERT_FILES"),
      ("`typert(host): ${artifact.package} package files must include ${file}`","REMOTE_FILES"),
    ]
    for message,kind in groups:
        text=exact(text,"        throw new TypertAnalysisError("+message+")",
            "        throw noteSite(new TypertAnalysisError("+message+"), '"+kind+"', artifact.face, manifestPath)")
    return text


def adapt(name,raw,check=True):
    if sha(raw)!=INPUT[name]:
        raise ValueError("DIAG_PATCH_INPUT")
    text=raw.decode("utf-8")
    result=(analyzer(text) if name==ANALYZER else workspace(text)).encode("utf-8")
    if check and sha(result)!=OUTPUT[name]:
        raise ValueError("DIAG_PATCH_OUTPUT")
    return result

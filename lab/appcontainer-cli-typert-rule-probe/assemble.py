"""Compose a single public TypeReference probe with the reviewed Windows controller."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

DIAGNOSTIC_ASSEMBLER = "9e293e1498c0e82706f1da81a63186f9f33c0cc0327eb8e1ac195d40cc5ee874"
BASE = {
    "host.ps1": "0f1f5c46935261b9158be6254c2f26b2979d337f507d165fd0c3173a1873b551",
    "prepare.ps1": "eb0bae43da81d1fe8a1cbe251330e3640b4ab04106c9c3f7219cb4ac25e42014",
    "build-driver.cjs": "d8869c1a359c176bf2bd8b5790232ff7b93c9cc2e67177432fa87868418408ac",
    "typert-leaf.mjs": "c4c32a2e81eaac2bff79d2442cc337e623e1bd9cdffa236419b4cc8484aefa7d",
    "full-authority.cjs": "e50db6422dccca9c25667650fb26f7d54fdbdad6274cab2e9a92cfc5ccbc2265",
    "diagnostic-host.py": "2b43c0e9dfbdf764b68b485a8d4c69ce5277ad9a4309a4cb92cb6f7c1ea371ea",
    "diagnostic-tap.mjs": "8ab7e82cf9a4c15ae70c8a82f24ca235b9ca131452abf9da5e585a4fdf22344b",
    "trace-delta.py": "d36fb970c9bc6755ecc572071ecfce7020ae1d05a766386feb6cfe7bfed8757f",
    "worker.ps1": "0d4fccb787aae64f0cac1665423adeb89d0c71a696f574d3a3e3f99eddeb1ce6",
    "verify-cleanup.ps1": "199fe9e3a39913b7b8811b489818079bcdf33cbdb217d5b0825fbe254f4ee41f",
}
PROTOCOL = "packages/boot/remote-config/src/protocol.ts"
PROTOCOL_SHA = "2f141d5372fd012970a7da0406b6959d02de25de01ac8fdfdd6458e66371a22b"
OLD_ANALYZER = "23894a6b949d5e572c71aa75328a288eb77c1418dc51ec7e6b04186f25ca115d"
ANALYZER = "3518e09a33522e352a67bebcd2da5e2f4662b10256c063ade6f988882263d71b"
RULES = (
    "TYPE_REF_NO_DECLARATION", "TYPE_REF_CROSS_WORKSPACE", "TYPE_REF_WORKSPACE_EXPORT",
    "TYPE_REF_CROSS_FACE_EXPORT", "TYPE_REF_UNSCOPED_EXTERNAL",
)

WORKSPACE_METHOD = """
  // Diagnostic entry only. Same aggregate, compiler host and load guards as analyze().
  probePinnedReference() {
    this.registrations = this.loadRegistrations()
    const file = realPath(join(this.options.root, 'PROTOCOL'))
    const registrations = this.registrations.filter(entry => entry.face === 'host'
      && entry.name === '@deepseek-ai/dsh-remote-config')
    if (registrations.length !== 1 || !registrations[0]?.config.parsed.fileNames.some(name => realPath(name) === file)) {
      throw Object.assign(new Error('TY_RULE_REGISTRATION'), { code: 'TY_RULE_REGISTRATION' })
    }
    const { host, program } = this.openProgram('host', [file])
    const face = new FaceAnalyzer({
      root: this.options.root,
      face: 'host',
      program,
      host,
      registrations,
      allRegistrations: this.registrations,
      mode: 'check',
      queueEdit: () => { throw Object.assign(new Error('TY_RULE_WRITE'), { code: 'TY_RULE_WRITE' }) },
      crossFaceLinks: this.crossFaceLinks,
    })
    return face.probePinnedReference(file)
  }
""".replace("PROTOCOL", PROTOCOL)

FACE_METHOD = """
  probePinnedReference(file: string) {
    const source = this.program.getSourceFile(file)
    const aliases = source?.statements.filter(ts.isTypeAliasDeclaration).filter(node => node.name.text === 'Configuration')
    const imports = source?.statements.filter(ts.isImportDeclaration).filter(node =>
      ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text === 'zod')
    const binding = imports?.[0]?.moduleSpecifier
    const node = aliases?.[0]?.type
    if (source === undefined || aliases?.length !== 1 || imports?.length !== 1 || binding === undefined
      || node === undefined || !ts.isTypeReferenceNode(node) || node.kind !== 184
      || !ts.isQualifiedName(node.typeName) || !ts.isIdentifier(node.typeName.left)
      || node.typeName.left.text !== 'z' || node.typeName.right.text !== 'infer'
      || node.typeArguments?.length !== 1 || !ts.isTypeQueryNode(node.typeArguments[0]!)
      || node.typeArguments[0]!.exprName.getText(source) !== 'configurationSchema') {
      throw Object.assign(new Error('TY_RULE_AST'), { code: 'TY_RULE_AST' })
    }
    const position = source.getLineAndCharacterOfPosition(node.getStart(source))
    if (position.line !== 17 || position.character !== 28) {
      throw Object.assign(new Error('TY_RULE_POSITION'), { code: 'TY_RULE_POSITION' })
    }

    // Invoke the original converter once, before asking the checker for extra facts.
    let outcome: 'ACCEPTED_ZOD' | 'ACCEPTED_OTHER' | 'REJECTED' = 'REJECTED'
    let failure: unknown
    try {
      const model = this.nodes.get(this.convertType(node))
      outcome = model?.kind === 'reference' && model.target.kind === 'external'
        && model.target.module === 'zod' && model.target.subpath === '.' ? 'ACCEPTED_ZOD' : 'ACCEPTED_OTHER'
    } catch (error) {
      failure = error
    }
    function sourceClass(symbol: ts.Symbol | undefined) {
      const declared = symbol === undefined ? undefined : preferredDeclaration(symbol)
      if (declared === undefined) return 'NONE'
      return /(?:^|\\/)node_modules\\/zod\\//.test(slash(declared.getSourceFile().fileName)) ? 'ZOD' : 'OTHER'
    }
    const raw = this.checker.getSymbolAtLocation(node.typeName)
    const resolved = raw === undefined ? undefined : this.resolveSymbol(raw)
    const flags = this.checker.getTypeFromTypeNode(node).flags
    const type = (flags & ts.TypeFlags.Any) !== 0 ? 'ANY' : (flags & ts.TypeFlags.Unknown) !== 0 ? 'UNKNOWN'
      : (flags & ts.TypeFlags.Never) !== 0 ? 'NEVER' : (flags & ts.TypeFlags.Object) !== 0 ? 'OBJECT' : 'OTHER'
    let resolution: 'PINNED_ZOD' | 'UNRESOLVED' | 'OTHER' | 'ERROR' = 'ERROR'
    try {
      const match = ts.resolveModuleName('zod', source.fileName, this.program.getCompilerOptions(), this.host,
        undefined, undefined, this.program.getModeForUsageLocation(source, binding as ts.StringLiteral)).resolvedModule
      resolution = match === undefined ? 'UNRESOLVED'
        : match.packageId?.name === 'zod' && match.packageId.version === '4.6.6'
          && slash(match.resolvedFileName).endsWith('/node_modules/zod/index.d.cts') ? 'PINNED_ZOD' : 'OTHER'
    } catch {
      // Read-only diagnostic after the original conversion. Do not mask an unknown resolver outcome.
    }
    return {
      witness: {
        outcome,
        resolution,
        qualifiedSymbol: raw !== undefined,
        module: sourceClass(this.checker.getSymbolAtLocation(binding)),
        qualified: sourceClass(resolved),
        type,
        preserveSymlinks: this.program.getCompilerOptions().preserveSymlinks === true,
      },
      failure,
    }
  }
"""

DIAG_WITNESS = """
def sanitize_witness(witness, detail):
    need(type(witness) is dict and set(witness)=={"outcome","resolution","qualifiedSymbol","module","qualified","type","preserveSymlinks"},
         "DIAG_WITNESS")
    need(type(witness["outcome"]) is str and witness["outcome"] in ("ACCEPTED_ZOD","ACCEPTED_OTHER","REJECTED")
         and all(type(witness[k]) is str and witness[k] in ("NONE","ZOD","OTHER") for k in ("module","qualified"))
         and type(witness["type"]) is str and witness["type"] in ("ANY","UNKNOWN","NEVER","OBJECT","OTHER")
         and witness["resolution"] in ("PINNED_ZOD","UNRESOLVED","OTHER","ERROR")
         and type(witness["qualifiedSymbol"]) is bool and type(witness["preserveSymlinks"]) is bool,
         "DIAG_WITNESS_FIELDS")
    need(witness["qualifiedSymbol"] or witness["qualified"]=="NONE","DIAG_WITNESS_SYMBOL")
    kind=detail["kind"]
    if witness["outcome"]!="REJECTED":
        need(kind=="UNCLASSIFIED","DIAG_WITNESS_ACCEPTED")
    if kind.startswith("TYPE_REF_"):
        need(detail["face"]=="host" and len(detail["samples"])==1,"DIAG_WITNESS_RULE")
        item=detail["samples"][0]
        need(item["publicPath"]=="PROTOCOL" and item["ordinal"]==9372
             and item["line"]==18 and item["column"]==29 and item["nodeKind"]==184,"DIAG_WITNESS_SITE")
    return witness

""".replace("PROTOCOL", PROTOCOL)


def require(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, digest):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
            and 0 < info.st_size <= 262144, "RULE_INPUT_FILE")
    raw = path.read_bytes()
    require(len(raw) == info.st_size and sha(raw) == digest, "RULE_INPUT_DIGEST")
    return raw


def exact(text, old, new):
    require(text.count(old) == 1, "RULE_ANCHOR")
    return text.replace(old, new, 1)


def load(path):
    spec = importlib.util.spec_from_file_location("public_rule_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def analyzer(text):
    text = exact(text, "  private openProgram(face:", WORKSPACE_METHOD + "\n  private openProgram(face:")
    text = exact(text, "  private analyzePackage(registration:", FACE_METHOD + "\n  private analyzePackage(registration:")
    text = exact(text, "private fail(node: ts.Node, message: string): never {",
                 "private fail(node: ts.Node, message: string, rule = 'PUBLIC_TYPE_RULE'): never {")
    text = exact(text, "), 'PUBLIC_TYPE_RULE', this.face, location.file, location.line, location.column, node.kind)",
                 "), rule, this.face, location.file, location.line, location.column, node.kind)")
    for anchor, rule in zip((
        "this.fail(site, @type symbol ${symbol.name} has no declaration@)",
        "this.fail(site, @reference to ${symbol.name} crosses a package without an explicit package import@)",
        "@package reference ${imported.name} is not exported by ${imported.module.package} at ${imported.module.subpath}@,\n",
        "this.fail(site, @cross-face reference ${imported.name} is not exported by ${module.package} at ${module.subpath}@)",
        "this.fail(site, @reference to ${symbol.name} crosses a package or face without an explicit import@)",
    ), RULES, strict=True):
        anchor = anchor.replace("@", chr(96))
        amended = anchor[:-1] + ", '" + rule + "')" if anchor.endswith(")") else anchor + "            '" + rule + "',\n"
        text = exact(text, anchor, amended)
    return text


def edit_delta(text):
    # First apply the exact prior diagnostic to the stock bytes, then instrument the copy.
    text = exact(text, OLD_ANALYZER, ANALYZER)
    text = exact(text, "    result=(analyzer(text) if name==ANALYZER else workspace(text)).encode",
                 "    result=(narrow(analyzer(text)) if name==ANALYZER else workspace(text)).encode")
    import inspect
    source = inspect.getsource(analyzer).replace("def analyzer(text):", "def narrow(text):")
    return (text + "\n\nWORKSPACE_METHOD = " + repr(WORKSPACE_METHOD) + "\nFACE_METHOD = " + repr(FACE_METHOD)
            + "\nRULES = " + repr(RULES) + "\n" + source)


def edit_leaf(text):
    first = text.index("export function expectedRoots(")
    last = text.index("function errorCode(")
    text = text[:first] + text[last:]
    text = exact(text, """const FILES=['typert.host.js','typert.host.d.ts','typert.remote-client.js',
  'typert.remote-client.d.ts','typert.remote-client.d.ts.map'];
""", "")
    text = exact(text, "function sameSet(a,b){return a.size===b.size&&[...a].every(item=>b.has(item));}\n", "")
    text = exact(text, " const layout=read(path.join(controls,'layout.json'),4*1024*1024,LAYOUT);", "")
    text = exact(text, "const LAYOUT='9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d';\n", "")
    start = text.index("  const [runner,api,writer,config]=")
    finish = text.index(" }catch(error){", start)
    text = text[:start] + """  const [api,compiler]=await Promise.all([
   get('packages/typert/generator/src/workspace.ts'),
   get('packages/typert/generator/src/compiler/analyzer.ts')
  ]);
  done();
  begin('LOCATE');
  const workspace=api.findWorkspaceRoot(source);
  need(workspace===source,'TY_LOCATE');
  done();
  begin('FIXTURE');
  const target=path.join(source,...'PROTOCOL'.split('/'));
  const st=fs.lstatSync(target);
  need(st.isFile()&&!st.isSymbolicLink()&&st.size>0&&st.size<4096,'TY_RULE_FILE');
  const raw=fs.readFileSync(target);
  need(raw.length===st.size&&sha(raw)==='PROTOCOL_SHA','TY_RULE_DIGEST');
  done();
  begin('NARROW_PROBE');
  const run=new compiler.WorkspaceAnalyzer({root:workspace,faces:['host'],checkDiagnostics:false,rejectBuildOutputs:true});
  const {witness:referenceWitness,failure}=run.probePinnedReference();
  writeDiagnostic(diagnosticTap.detailsOf(failure),referenceWitness);
  emit({outcome:'STOPPED',code:'TY_RULE_PROBE_RECORDED'});
  process.exitCode=41;
""".replace("PROTOCOL_SHA", PROTOCOL_SHA).replace("PROTOCOL", PROTOCOL) + text[finish:]
    text = exact(text, " try{\n  begin('MAP');", """ const writeDiagnostic=(detail,witness)=>{
  const body=JSON.stringify({nonce,mapSha:sealedMap,indexSha:sourceIndexSha,phase,detail,witness});
  need(Buffer.byteLength(body)<=8192,'TY_DIAG_BOUND');
  fs.writeFileSync(path.join(allowed,'typert-analysis-diagnostic.json'),body,{flag:'wx'});
 };
 try{
  begin('MAP');""")
    start = text.index("  if(phase==='ANALYZE_GENERATE'")
    finish = text.index("  emit({outcome:'STOPPED',code});", start)
    return text[:start] + """  if(phase==='NARROW_PROBE'&&code==='TypertAnalysisError'){
   try{writeDiagnostic(diagnosticTap.detailsOf(error),null);}catch{}
  }
""" + text[finish:]


def stages(text, count):
    require(text.count("ANALYZE_GENERATE") == count and text.count("DISCOVER") == count, "RULE_STAGE_ANCHOR")
    return text.replace("ANALYZE_GENERATE", "NARROW_PROBE").replace("DISCOVER", "FIXTURE")


def edit_host_reader(text):
    text = exact(text, "ROLES={", "KINDS.update(" + repr(RULES) + ")\nROLES={")
    text = exact(text, "def safe_load(base):", DIAG_WITNESS + "\ndef safe_load(base):")
    text = exact(text, '{"nonce","mapSha","indexSha","phase","detail"}',
                 '{"nonce","mapSha","indexSha","phase","detail","witness"}')
    text = exact(text, "    print(\"PUBLIC_TY_ANALYSIS_DIAGNOSTIC_V1:",
                 """    witness=result["witness"]
    if code=="TY_RULE_PROBE_RECORDED":
        witness=sanitize_witness(witness,safe)
    else:
        need(code=="TypertAnalysisError" and witness is None,"DIAG_WITNESS_STATUS")
    print("PUBLIC_TY_RULE_PROBE_V1:""")
    text = exact(text, '"phase":"ANALYZE_GENERATE","sourceIndexSha256":index_sha,"detail":safe',
                 '"phase":"NARROW_PROBE","sourceIndexSha256":index_sha,"detail":safe,"witness":witness')
    text = exact(text, '(nonce,map_sha,index_sha,"ANALYZE_GENERATE")', '(nonce,map_sha,index_sha,"NARROW_PROBE")')
    text = exact(text, "base,slot,nonce,map_sha,manifest_sha):", "base,slot,nonce,map_sha,manifest_sha,code):")
    return exact(text, 'mode=="readback" and len(rest)==4', 'mode=="readback" and len(rest)==5')


def edit(out):
    old = {name: read(out / name, digest).decode("utf-8") for name, digest in BASE.items()}
    new = {}
    new["host.ps1"] = exact(exact(old["host.ps1"], "'ANALYZE_GENERATE' -and", "'NARROW_PROBE' -and"),
                           "'DISCOVER','ANALYZE_GENERATE'", "'FIXTURE','NARROW_PROBE'")
    new["host.ps1"] = exact(new["host.ps1"], "$buildResult.code -ceq 'TypertAnalysisError'",
                            "$buildResult.code -cin @('TypertAnalysisError','TY_RULE_PROBE_RECORDED')")
    new["host.ps1"] = exact(new["host.ps1"], "$nonce $fullSeal.mapSha $compileManifest\n",
                            "$nonce $fullSeal.mapSha $compileManifest $buildResult.code\n")
    new["host.ps1"] = exact(new["host.ps1"], "$buildResult.outcome -ceq 'GENERATED'){\n   $stage='typert-products'\n"
                            "   Run-TypertProducts $controls $compileSlot $redirectTemp $buildResult.outputManifestSha\n"
                            "   $checks.productReadback=$true\n  }",
                            "$buildResult.outcome -ceq 'GENERATED'){throw 'UNEXPECTED_TY_PRODUCTS'}")
    for marker in ("   $stage='compile-monitor'\n", "} finally{\n"):
        require(old["host.ps1"].count(marker) == new["host.ps1"].count(marker), "RULE_HOST_MARKER")
    start = "   $stage='compile-monitor'\n"
    end = "   $stage='compile-exited'\n"
    require(old["host.ps1"].split(start)[1].split(end)[0] == new["host.ps1"].split(start)[1].split(end)[0],
            "RULE_MONITOR_DELTA")
    # The cleanup body and public gate reporting keep their prior meanings.
    tail = " $safeGen=[ordered]@"
    require(old["host.ps1"].split(tail)[1] == new["host.ps1"].split(tail)[1], "RULE_CLEANUP_DELTA")
    new["prepare.ps1"] = stages(old["prepare.ps1"], 1)
    new["prepare.ps1"] = exact(new["prepare.ps1"], "[string]$manifestSha){\n $python",
                               "[string]$manifestSha,[string]$code){\n $python")
    new["prepare.ps1"] = exact(new["prepare.ps1"], "'readback',$slot,$nonce,$mapSha,$manifestSha)",
                               "'readback',$slot,$nonce,$mapSha,$manifestSha,$code)")
    new["prepare.ps1"] = exact(new["prepare.ps1"], "'^PUBLIC_TY_ANALYSIS_DIAGNOSTIC_V1:\\{'",
                               "'^PUBLIC_TY_RULE_PROBE_V1:\\{'")
    new["build-driver.cjs"] = stages(old["build-driver.cjs"], 1)
    new["build-driver.cjs"] = exact(new["build-driver.cjs"], "![0,41].includes(result.status)", "result.status!==41")
    new["build-driver.cjs"] = exact(new["build-driver.cjs"], "obj.outcome===(result.status===0?'GENERATED':'STOPPED')",
                                     "obj.outcome==='STOPPED'")
    new["build-driver.cjs"] = exact(new["build-driver.cjs"], "timeout:300000", "timeout:90000")
    new["typert-leaf.mjs"] = edit_leaf(old["typert-leaf.mjs"])
    new["diagnostic-host.py"] = edit_host_reader(old["diagnostic-host.py"])
    new["diagnostic-tap.mjs"] = exact(old["diagnostic-tap.mjs"], "'PUBLIC_TYPE_RULE',", "'PUBLIC_TYPE_RULE',"
                                    + ",".join(repr(kind) for kind in RULES) + ",")
    new["trace-delta.py"] = edit_delta(old["trace-delta.py"])
    new["full-authority.cjs"] = exact(old["full-authority.cjs"], OLD_ANALYZER, ANALYZER)
    new["full-authority.cjs"] = exact(new["full-authority.cjs"],
                                     sha(old["diagnostic-tap.mjs"].encode()), sha(new["diagnostic-tap.mjs"].encode()))
    for name, text in new.items():
        raw = text.encode("utf-8")
        destination = out / name
        read(destination, BASE[name])
        destination.write_bytes(raw)
        require(read(destination, sha(raw)) == raw, "RULE_WRITE_READBACK")
    print("PUBLIC_TY_RULE_PROBE_ASSEMBLY_V1:" + sha(new["host.ps1"].encode()))


def main(args):
    reference, alias, stock_delta, generation, diagnostic, out = map(Path, args)
    path = diagnostic / "assemble.py"
    read(path, DIAGNOSTIC_ASSEMBLER)
    base = load(path)
    base.assemble(reference, alias, stock_delta, generation, diagnostic, out)
    edit(out)


if __name__ == "__main__":
    main(sys.argv[1:])

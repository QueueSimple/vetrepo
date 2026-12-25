#!/usr/bin/env bun
/**
 * Contain.ts — the containment gate for VetRepo.
 *
 * Clones a candidate repo into an isolated scratch dir for STATIC READING ONLY,
 * then strips the execute bit from every regular file so a stray invocation
 * fails with EACCES instead of running a stranger's code.
 *
 * This tool never runs the repo's code: no dependency install, no build, no
 * lifecycle scripts. `git clone` executes nothing from the remote's tree.
 * Templates/hooks are neutralised explicitly because a clone honours
 * core.hooksPath from a user's global config, not just the repo's.
 */
import { existsSync, mkdirSync, statSync, lstatSync, readdirSync, chmodSync, realpathSync, readFileSync } from "node:fs";
import { join, basename } from "node:path";
import { execFileSync } from "node:child_process";
import { getPaiDir } from "./Paths.ts";
import { createHash } from "node:crypto";
import { fnSourceProblem, fnWritePrivateFile, fnShownPath, fnWritePathIds } from "./SafeOutput.ts";
import { RX_LFS_POINTER, N_LFS_POINTER_MAX } from "./Census.ts";
import { fnLogError, fnLogResponse } from "./RunLog.ts";
import { fnIsRefused, fnReportProblem, type iVmReport } from "./VmReport.ts";

/**
 * A git command against the candidate failed. The message is a fixed class and git's exit
 * code only: git's stderr can quote a path or remote text the candidate chose, so it goes
 * to an owner-only log in the run folder (logFile) for the operator, never to output.
 */
export class GitFailure extends Error {
  constructor(readonly step: string, readonly exitCode: number | null, readonly logFile: string) {
    super(`git_${step}_failed (exit ${exitCode ?? "none"})`);
  }
}

/** A refusal or check failure in Contain's own words, built from what the operator typed and from shas: safe to print. */
export class ContainError extends Error {}

/** Run git for one step of the containment; a failure is a GitFailure, with git's full message in the run folder's log. */
function fnGit(sStep: string, aArgs: string[], env: NodeJS.ProcessEnv, sRunDir: string): string {
  try {
    return execFileSync(GIT, aArgs, { encoding: "utf8", stdio: "pipe", env, timeout: 300_000, maxBuffer: 256 * 1024 * 1024 });
  } catch (e: any) {
    const sLog = join(sRunDir, "git-error.log");
    fnWritePrivateFile(sLog, `step: ${sStep}\nexit: ${e?.status ?? "none"}\nsignal: ${e?.signal ?? "none"}\nstderr:\n${String(e?.stderr ?? "")}\n${String(e?.stack ?? e)}\n`);
    throw new GitFailure(sStep, typeof e?.status === "number" ? e.status : null, sLog);
  }
}

export type TreeSpecial = { path: string; kind: "git_symlink" | "lfs_pointer" | "submodule" };
/**
 * The tree entries whose checkout is not their content, read from the tree object of the
 * commit (ls-tree), not from the working tree: a git symlink (mode 120000) is checked out as
 * a small file holding its target text, a submodule (mode 160000) as an empty folder whose
 * code lives in another repository, and an LFS-tracked file as its pointer. Census and
 * AgentText name each one unread with this kind. Paths are shown paths (fnShownPath); ids
 * resolve through the run folder's path-ids.json.
 */
export function fnTreeSpecial(sCloneDir: string, env: NodeJS.ProcessEnv, sRunDir: string, mIds: Map<string, string>): TreeSpecial[] {
  const out: TreeSpecial[] = [];
  const sList = fnGit("ls_tree", ["-C", sCloneDir, "ls-tree", "-r", "-z", "-l", "--full-tree", "HEAD"], env, sRunDir);
  for (const sEntry of sList.split("\0")) {
    const iTab = sEntry.indexOf("\t");
    if (iTab < 0) continue;
    const [sMode, , , sSize] = sEntry.slice(0, iTab).split(/ +/);
    const sPath = sEntry.slice(iTab + 1);   // ls-tree -z does not quote: everything after the first tab is the path
    const sShown = fnShownPath(sPath);
    mIds.set(sShown, sPath);
    if (sMode === "120000") out.push({ path: sShown, kind: "git_symlink" });
    else if (sMode === "160000") out.push({ path: sShown, kind: "submodule" });
    else if (Number(sSize) <= N_LFS_POINTER_MAX && fnIsLfsPointer(join(sCloneDir, sPath))) out.push({ path: sShown, kind: "lfs_pointer" });
  }
  return out;
}

function fnIsLfsPointer(sFile: string): boolean {
  try { return lstatSync(sFile).isFile() && RX_LFS_POINTER.test(readFileSync(sFile, "utf8")); } catch { return false; }
}

// PAI_DIR, when set, already points AT the PAI dir — never append "PAI" to it again.
const PAI = getPaiDir();
const WORK_ROOT = join(PAI, "MEMORY", "WORK", "vetrepo");
// Resolve git absolutely: invoking "git" by PATH lets a poisoned PATH supply the binary
// that is supposed to be the trusted half of this operation.
export const GIT = ["/usr/bin/git", "/bin/git", "/usr/local/bin/git"].find((p) => existsSync(p)) ?? "git";

/** The empty tree's id, which --attr-source names at checkout (and the probe names here). */
const S_EMPTY_TREE_SHA1 = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
const mAttrSourceProblem = new Map<string, string | null>();

/**
 * Null when sGit accepts --attr-source (git 2.41 or newer), else the refusal to print.
 * A feature probe, not a version parse: an older git exits 129 on the unknown global
 * option before it runs the command. Contain fails closed without it, because the
 * candidate's own .gitattributes would then rewrite the bytes at checkout.
 * Probed once per git binary.
 */
export function fnAttrSourceProblem(sGit: string = GIT): string | null {
  if (mAttrSourceProblem.has(sGit)) return mAttrSourceProblem.get(sGit)!;
  const env = fnHardenedGitEnv();
  let sProblem: string | null = null;
  try { execFileSync(sGit, [`--attr-source=${S_EMPTY_TREE_SHA1}`, "version"], { stdio: "pipe", env, timeout: 30_000 }); }
  catch {
    let sVersion = "unknown";
    try { sVersion = execFileSync(sGit, ["version"], { encoding: "utf8", stdio: "pipe", env, timeout: 30_000 }).trim().replace(/^git version /, ""); }
    catch { /* the version is only for the message: the refusal stands without it */ }
    sProblem = `git ${sVersion} at ${sGit} does not accept --attr-source: VetRepo needs git 2.41 or newer, so the candidate's own .gitattributes cannot rewrite what is checked out. Refusing.`;
  }
  mAttrSourceProblem.set(sGit, sProblem);
  return sProblem;
}

function slugify(s: string): string {
  const base = basename(s.replace(/\.git$/, "").replace(/\/+$/, ""));
  const slug = base.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
  if (!slug) throw new ContainError(`cannot derive a slug from target "${s}"`);
  return slug;
}

/** Strip +x from regular files; directories keep traversal. Returns count stripped. */
function deExec(dir: string): number {
  let n = 0;
  const walk = (d: string) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, ent.name);
      if (ent.isSymbolicLink()) continue;          // never follow — could point outside containment
      if (ent.isDirectory()) { walk(p); continue; }
      if (!ent.isFile()) continue;
      const mode = statSync(p).mode & 0o7777;
      const stripped = mode & ~0o111;
      if (stripped !== mode) { chmodSync(p, stripped); n++; }
    }
  };
  walk(dir);
  return n;
}

function treeStats(dir: string): { files: number; bytes: number } {
  let files = 0, bytes = 0;
  const walk = (d: string) => {
    for (const ent of readdirSync(d, { withFileTypes: true })) {
      if (ent.isSymbolicLink()) continue;
      const p = join(d, ent.name);
      if (ent.isDirectory()) { if (ent.name === ".git") continue; walk(p); continue; }
      if (ent.isFile()) { files++; bytes += statSync(p).size; }
    }
  };
  walk(dir);
  return { files, bytes };
}

/** Host, history depth and authorship as git records them. Read-only git queries; never fails the vet. */
export function readProvenance(cloneDir: string, src: string, isLocal: boolean, env: NodeJS.ProcessEnv): Record<string, unknown> {
  const q = (...a: string[]) => { try { return execFileSync(GIT, ["-C", cloneDir, ...a], { encoding: "utf8", env, stdio: "pipe" }).trim(); } catch (e) { fnLogError(cloneDir, "Contain", e); return ""; } };
  let host = "local";
  if (!isLocal) {
    // Host only: the userinfo part of a URL can hold a token, and the path can hold one too.
    try { host = new URL(src).host; } catch { host = (src.match(/@([^:/]+)[:/]/)?.[1]) ?? "unparsed"; }
  }
  const shallow = q("rev-parse", "--is-shallow-repository") === "true";
  const authors = q("log", "--format=%an").split("\n").filter(Boolean);
  const dates = q("log", "--format=%cI").split("\n").filter(Boolean);
  return {
    source_host: host,
    shallow,
    commit_count: Number(q("rev-list", "--count", "HEAD")) || 0,
    author_count: new Set(authors).size,
    // Names are the candidate's own text: only a short hash of each, so two runs can be compared.
    author_hashes: [...new Set(authors)].slice(0, 20).map((a) => createHash("sha256").update(a).digest("hex").slice(0, 12)),
    first_commit_at: dates.at(-1) ?? null,
    last_commit_at: dates[0] ?? null,
    signed_head: q("log", "-1", "--format=%G?") || "N",
    note: shallow ? "shallow clone: history numbers are a floor; re-contain with --ref <sha> for full history" : "full history",
    // Commit dates, author names and counts are written by whoever made the commits.
    trust: "claimed by the commits themselves: dates and authorship can be forged, so they describe the history, they do not prove its age",
  };
}

/** The git environment for every command against a candidate. See contain() for why each line exists. */
export function fnHardenedGitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  for (const k of Object.keys(env)) if (k.startsWith("GIT_CONFIG")) delete env[k];
  env.GIT_CONFIG_GLOBAL = "/dev/null";
  env.GIT_CONFIG_SYSTEM = "/dev/null";
  env.GIT_ATTR_NOSYSTEM = "1";
  env.GIT_TERMINAL_PROMPT = "0";
  env.GIT_ASKPASS = "";
  env.GIT_ALLOW_PROTOCOL = "file:git:http:https:ssh";
  return env;
}

/**
 * The commit a requested ref names, or a refusal. `git checkout <ref>` falls back to a
 * PATH checkout when <ref> names no commit but matches a tracked file, leaving HEAD on
 * the default branch while the manifest claims the pin. Resolving to a commit first,
 * then checking out that sha detached, makes "pinned" mean the commit that was read.
 * A branch the clone holds only as origin/<name> is tried second.
 */
export function fnResolveCommit(sCloneDir: string, sRef: string | undefined, env: NodeJS.ProcessEnv): string {
  if (sRef !== undefined && (sRef === "" || sRef.startsWith("-"))) throw new ContainError(`--ref "${sRef}" is not a ref name; refusing`);
  const aCandidates = sRef === undefined ? ["HEAD"] : [sRef, `refs/remotes/origin/${sRef}`];
  for (const sCandidate of aCandidates) {
    try {
      const sSha = execFileSync(GIT, ["-C", sCloneDir, "rev-parse", "--verify", "--quiet", "--end-of-options", `${sCandidate}^{commit}`], { encoding: "utf8", env, stdio: "pipe" }).trim();
      if (/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(sSha)) return sSha;
    } catch { /* not this candidate: the next one is tried, and none matching is the refusal below */ }
  }
  throw new ContainError(sRef === undefined
    ? "the source has no commit at HEAD (an empty repository?)"
    : `--ref "${sRef}" names no branch, tag or commit in the source; refusing rather than checking out a path or another commit`);
}

/** The run folder the current contain() made, so the CLI can log a failure there. Null until one exists. */
let sRunNow: string | null = null;

export function contain(target: string, ref?: string): { dir: string; sha: string; manifest: string } {
  const isLocal = existsSync(target);
  // Refused before anything runs: the URL would otherwise sit in git's argv, readable by
  // every local user, and in the clone's config. Nothing here masks it afterwards.
  const sRefusal = isLocal ? null : fnSourceProblem(target);
  if (sRefusal) throw Object.assign(new Error(sRefusal), { code: 2 });
  const sGitProblem = fnAttrSourceProblem(GIT);
  if (sGitProblem) throw Object.assign(new ContainError(sGitProblem), { code: 2 });
  const slug = slugify(target);
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "-");
  // Never reuse a containment dir — but the stamp only resolves to the second, so a
  // legitimate re-vet moments later must get its own dir instead of being refused.
  let runDir = join(WORK_ROOT, `${slug}-${stamp}`);
  for (let n = 2; existsSync(runDir); n++) {
    if (n > 999) throw new ContainError(`cannot find a free containment dir under ${WORK_ROOT}`);
    runDir = join(WORK_ROOT, `${slug}-${stamp}-${n}`);
  }
  const cloneDir = join(runDir, "clone");
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  sRunNow = runDir;

  const src = isLocal ? realpathSync(target) : target;

  // Checkout — not clone — is where clean/smudge and filter.<driver>.process run, and
  // git accepts config from the ENVIRONMENT as well as from files. Pointing
  // GIT_CONFIG_GLOBAL/SYSTEM at /dev/null does nothing about GIT_CONFIG_COUNT +
  // GIT_CONFIG_KEY_n/VALUE_n or GIT_CONFIG_PARAMETERS, so an inherited filter driver
  // plus a committed .gitattributes could execute a program during checkout. Every
  // git-config-bearing variable is dropped, and attributes files are disabled outright.
  const env = fnHardenedGitEnv();

  // -c flags are belt to the environment's braces: they win over any repo-local config
  // the clone itself writes, and they neutralise the filter/attribute path explicitly.
  const hardening = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.attributesFile=/dev/null",
    "-c", "core.symlinks=false",
    "-c", "filter.lfs.smudge=",
    "-c", "filter.lfs.process=",
    "-c", "filter.lfs.required=false",
    "-c", "protocol.ext.allow=never",
  ];
  // --no-local: a local source goes through git's pack transport, never the local fast path
  // that hard-links its object files (a chmod in the clone would reach the source) and
  // copies its objects/info/alternates. --end-of-options: the source is never an option.
  const args = [...hardening, "clone", "--no-checkout", "--template=", "--no-recurse-submodules", "--no-local"];
  if (!ref) args.push("--depth", "1");
  args.push("--end-of-options", src, cloneDir);
  fnGit("clone", args, env, runDir);
  const sResolved = fnResolveCommit(cloneDir, ref, env);
  // --attr-source=<empty tree>: the candidate's own .gitattributes is not read at checkout,
  // so no working-tree-encoding, eol, ident or filter rewrites the bytes the census reads.
  const sEmptyTree = fnGit("empty_tree", ["-C", cloneDir, "hash-object", "-t", "tree", "/dev/null"], env, runDir).trim();
  fnGit("checkout", ["-C", cloneDir, ...hardening, `--attr-source=${sEmptyTree}`, "checkout", "--detach", sResolved], env, runDir);

  const sha = execFileSync(GIT, ["-C", cloneDir, "rev-parse", "HEAD"], { encoding: "utf8", env }).trim();
  if (sha !== sResolved) throw new ContainError(`checkout landed on ${sha}, not the resolved ${sResolved}; refusing to record a pin that is not what was read`);
  const provenance = readProvenance(cloneDir, src, isLocal, env);
  const mIds = new Map<string, string>();
  const aSpecial = fnTreeSpecial(cloneDir, env, runDir, mIds);
  fnWritePathIds(runDir, mIds);
  const stripped = deExec(cloneDir);
  const { files, bytes } = treeStats(cloneDir);

  const manifest = join(runDir, "contain.json");
  fnWritePrivateFile(manifest, JSON.stringify({
    tool: "VetRepo/Contain", contained_at: new Date().toISOString(),
    target: src, resolved_source: src, is_local: isLocal, ref: ref ?? "default-HEAD",
    commit_sha: sha, clone_dir: cloneDir, files, bytes, exec_bits_stripped: stripped,
    // Who made this and how long it has existed. A shallow clone sees one commit, so
    // its history numbers are a floor, and the manifest says so instead of implying age.
    provenance,
    // Tree entries whose checkout is not their content: named unread by Census and AgentText.
    tree_special: aSpecial,
    tree_special_counts: { git_symlink: aSpecial.filter((x) => x.kind === "git_symlink").length, lfs_pointer: aSpecial.filter((x) => x.kind === "lfs_pointer").length, submodule: aSpecial.filter((x) => x.kind === "submodule").length },
    ...(isLocal ? { local_source_note: "only the files committed at the vetted commit were read; uncommitted, untracked and git-ignored files in the source folder were not" } : {}),
    // Honest scope. These are the controls that were actually applied — NOT a claim that
    // running the candidate's code is impossible. This is hardened retrieval, not a sandbox.
    controls_applied: [
      "no dependency install, build, or lifecycle script was run by this tool",
      "clone used --template=, --no-recurse-submodules, --no-local, --end-of-options and an absolute git binary",
      "every GIT_CONFIG* env var dropped; global/system config /dev/null; GIT_ATTR_NOSYSTEM=1",
      "hooks, attributes file, lfs smudge/process filters, symlink checkout, and protocol.ext disabled at clone AND checkout",
      "checkout read attributes from the empty tree (--attr-source), so the repo's own .gitattributes changed no bytes",
      "execute bit stripped from every regular file",
      "symlinks were not followed while de-execing or measuring",
    ],
    NOT_guaranteed: [
      "this is NOT a sandbox: stripping +x does not stop `bun file.ts`, `bash file.sh`, or an interpreter you point at the tree yourself",
      "reading a file is safe; RUNNING anything from this clone is a separate decision made after the verdict",
    ],
  }, null, 2) + "\n");

  return { dir: cloneDir, sha, manifest };
}

/** Why this download may not happen on the real machine, or null when it may. Inside the VM and for a local folder there is no limit. */
export function fnHostDownloadProblem(sTarget: string, sRef: string | undefined, sReport: string | undefined, bAfterVm: boolean): string | null {
  if (process.env.VETREPO_IN_VM === "1" && process.env.PAI_DIR === "/work") return null;
  // A bad source or a missing folder keeps contain()'s own refusal; only a real remote is held here.
  if (existsSync(sTarget) || fnSourceProblem(sTarget) || !/^(?:[a-z][a-z0-9+.-]*:\/\/|[^/\s]+:)/i.test(sTarget)) return null;
  if (!bAfterVm || !sReport) return "an outside repo is downloaded only inside the VM: run VmBox.ts <url> first. To install the version it passed: --ref <full commit> --after-vm <report.json>";
  let oReport: (iVmReport & { sTarget?: string; bRefused?: boolean }) | null;
  try { oReport = JSON.parse(readFileSync(sReport, "utf8")); } catch { return "the VM report could not be read"; }
  if (!oReport || fnReportProblem(oReport)) return "the VM report is not one VmBox wrote whole";
  if (oReport.bRefused !== false || fnIsRefused(oReport)) return "the VM report refused this repo";
  if (oReport.sTarget !== sTarget) return "the VM report is about a different repo";
  if (!sRef || oReport.sCommit !== sRef) return "--ref must be the full commit in the VM report";
  return null;
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const target = argv.find((a) => !a.startsWith("--"));
  const refIdx = argv.indexOf("--ref");
  // A dangling --ref must not quietly degrade into an unpinned default-HEAD vet: the
  // caller asked to pin something, and silently vetting a moving branch instead is the
  // difference between auditing what ships and auditing whatever landed this morning.
  const ref = refIdx >= 0 ? argv[refIdx + 1] : undefined;
  if (refIdx >= 0 && (!ref || ref.startsWith("--"))) {
    console.error("CONTAIN FAILED: --ref given with no value (refusing to fall back to default HEAD)");
    process.exit(2);
  }
  if (!target) {
    console.error("usage: bun Contain.ts <repo-url|local-path> [--ref <branch|tag|sha>]");
    process.exit(2);
  }
  // A remote repo is downloaded only inside VmBox. It reaches this machine only as the exact commit a VM report passed.
  const sBlocked = fnHostDownloadProblem(target, ref, argv[argv.indexOf("--after-vm") + 1], argv.includes("--after-vm"));
  if (sBlocked) { console.error(`CONTAIN FAILED: ${sBlocked}`); process.exit(2); }
  try {
    const { dir, sha, manifest } = contain(target, ref);
    console.log(`CONTAINED ok: ${dir}`);
    console.log(`  commit: ${sha}`);
    console.log(`  manifest: ${manifest}`);
    const m = JSON.parse(readFileSync(manifest, "utf8"));
    fnLogResponse(dir, "Contain", { dir, sha, manifest, contain: m });
    const p = m.provenance;
    console.log(`  provenance (claimed by the commits, forgeable): ${p.source_host} · ${p.commit_count} commit(s)${p.shallow ? " (shallow)" : ""} · ${p.author_count} author(s) · ${p.first_commit_at ?? "?"} to ${p.last_commit_at ?? "?"}`);
    const c = m.tree_special_counts;
    console.log(`  not content (named unread by Census and AgentText): ${c.git_symlink} git symlink(s) · ${c.lfs_pointer} LFS pointer(s) · ${c.submodule} submodule(s), never fetched`);
    if (m.local_source_note) console.log(`  local source: ${m.local_source_note}`);
    console.log(`  applied: hooks/lfs-filters/symlinks off, in-tree .gitattributes ignored, GIT_CONFIG* scrubbed, +x stripped`);
    console.log(`  NOT a sandbox: this tool ran none of it — but READ it, never run it.`);
  } catch (e: any) {
    fnLogError(sRunNow, "Contain", e);
    // Our own refusals (code 2) are fixed text plus what the operator typed. A git failure is
    // its class and exit code, with git's message in an owner-only log; any other error is its
    // class only, because an fs error message quotes the path, and a path is the candidate's.
    if (e?.code === 2) { console.error(`CONTAIN FAILED: ${e.message}`); process.exit(2); }
    if (e instanceof ContainError) console.error(`CONTAIN FAILED: ${e.message}`);
    else if (e instanceof GitFailure) console.error(`CONTAIN FAILED: ${e.message}; git's own message is in ${e.logFile} (operator only: it can quote the candidate)`);
    else console.error(`CONTAIN FAILED: internal_error ${e?.name ?? "Error"}${typeof e?.code === "string" && /^E[A-Z]+$/.test(e.code) ? ` ${e.code}` : ""}`);
    process.exit(1);
  }
}

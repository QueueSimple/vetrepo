#!/usr/bin/env bun
/**
 * Census.ts — deterministic risk-surface census over a CONTAINED clone.
 *
 * This does not judge; it maps. Every hit is a file:line an agent must then
 * read in context. Its value is that it cannot be talked out of a match and it
 * cannot get bored — it is the floor under the reading, never the verdict.
 *
 * Exit 0 = census produced. Exit 2 = unreadable target (never silently empty:
 * an empty census and an unreadable one must not look alike).
 */
import { existsSync, readdirSync, statSync, lstatSync, readFileSync, type Dirent } from "node:fs";
import { join, relative, extname, basename, dirname, resolve } from "node:path";
import { createHash } from "node:crypto";
import { fnWritePrivateFile, fnShownPath, fnWritePathIds } from "./SafeOutput.ts";

/**
 * A lead is a position, never text: lens name, file, line, and the column and length of
 * what the lens matched. No byte of a file reaches census output, because a matched span
 * can hold a private value and the census JSON lands in reports and captured logs. The
 * reader opens file:line in the clone.
 */
type Hit = { lens: string; file: string; line: number; col: number; len: number };

/**
 * Every candidate path this census shows, keyed by how it is shown (fnShownPath). Reset by
 * each census() call; the census is synchronous, so one call owns it at a time. A tool that
 * needs the real path (AgentText reading a file) looks it up in the result's path_ids.
 */
let mShownIds = new Map<string, string>();
/** A candidate path as it may be printed or written, with its id recorded. */
function sp(sRel: string): string {
  const sShown = fnShownPath(sRel);
  mShownIds.set(sShown, sRel);
  return sShown;
}

/** The filesystem reads the census makes. Injected only by tests, to fail one read on purpose. */
export type CensusIo = {
  readdir: (sDir: string) => Dirent[];
  size: (sPath: string) => number;
  read: (sPath: string) => Buffer;
};
export const oNodeIo: CensusIo = {
  readdir: (sDir) => readdirSync(sDir, { withFileTypes: true }),
  size: (sPath) => statSync(sPath).size,
  read: (sPath) => readFileSync(sPath),
};

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "vendor", "target", "__pycache__", ".venv"]);
const BINARY_EXT = new Set([".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".webp", ".avif", ".bmp", ".woff", ".woff2", ".ttf", ".mp4", ".mp3", ".wasm", ".so", ".dylib", ".dll", ".exe", ".bin", ".jar", ".class", ".pyc"]);
const MAX_BYTES = 2_000_000;
const MAX_HASH_BYTES = 64_000_000;
const MAX_HITS_PER_FILE = 500;

/**
 * Audience: WHO consumes a file decides how it would be attacked. Code attacks the
 * machine that runs it; prose attacks the reader, and when that reader is an AI agent
 * the prose is as live as code. A census that treats a skill file as documentation
 * has looked at the wrong surface.
 */
export type Audience = "agent" | "machine" | "human" | "data";
const AGENT_DIRS = new Set([".claude", ".claude-plugin", ".cursor", ".codex", ".pi", ".agents", ".windsurf", ".gemini", ".opencode", "prompts", "prompt_engineering", "skills", "agents", "commands", "cookbook", "cookbooks", "rules", "harness_engineering", ".kiro", "steering", "instructions", ".clinerules", ".roo", ".continue", ".amazonq", ".junie"]);
const AGENT_FILES = new Set(["skill.md", "claude.md", "claude.local.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", "llms.txt", "llms-full.txt", "copilot-instructions.md", "system.md", "prompt.md", "agent.md", "conventions.md", ".clinerules", ".roorules", ".goosehints", "codex.md"]);
/** Name shapes that are agent instructions wherever they sit. */
const AGENT_NAME_RE = /\.(?:instructions|prompt|chatmode|agent)\.md$|\.mdc$/;
/** Config that makes an agent launch processes: run by a machine, and flagged as agent-adjacent. */
const AGENT_LAUNCH_FILES = new Set([".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"]);
/** Config an agent or an editor runs on its own: a plug-in's hooks/hooks.json, VS Code tasks that run when the folder opens. */
const AUTORUN_FILES = new Set(["hooks/hooks.json", ".vscode/tasks.json"]);
const fnAutorunFile = (rel: string) => { const a = rel.toLowerCase().split(/[\\/]/); return AUTORUN_FILES.has(a.slice(-2).join("/")); };
const PROSE_EXT = new Set([".md", ".mdx", ".mdc", ".txt", ".prompt", ".rst", ".adoc", ""]);
const CODE_EXT = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sh", ".bash", ".zsh", ".fish", ".ps1", ".rb", ".go", ".rs", ".java", ".kt", ".swift", ".c", ".h", ".cc", ".cpp", ".cs", ".php", ".pl", ".lua", ".vue", ".svelte", ".html", ".htm", ".svg", ".css", ".just", ".mk", ".gradle", ".sql"]);
const BUILD_FILES = new Set(["justfile", "makefile", "dockerfile", "package.json", "rakefile", "procfile", "gemfile", "cargo.toml", "pyproject.toml", "setup.py", "setup.cfg"]);
/** A data or code file that carries text written for a model: a prompt key with a string value. */
const PROMPT_KEY = /["']?(?:prompt|system_?prompt|systemPrompt|instructions|system_message|systemMessage)["']?\s*[:=]\s*["'`]/;

/**
 * Inside an excluded folder, the files still queued: an agent file known by its own name
 * (AGENTS.md, SKILL.md, *.prompt.md, .mcp.json) or one in a dot-folder agent home
 * (.claude, .cursor, .kiro). Generic homes such as rules/ or commands/ are left out there:
 * node_modules is full of lint rules and CLI commands that no agent loads.
 */
export function fnAgentNamed(rel: string): boolean {
  const name = basename(rel).toLowerCase();
  if (AGENT_FILES.has(name) || AGENT_NAME_RE.test(name) || AGENT_LAUNCH_FILES.has(name) || fnAutorunFile(rel)) return true;
  return dirname(rel).split(/[\\/]/).some((x) => x.startsWith(".") && AGENT_DIRS.has(x.toLowerCase()));
}

/** True when any folder on the path is an agent home. */
export function underAgentDir(rel: string): boolean {
  return dirname(rel).split(/[\\/]/).some((x) => AGENT_DIRS.has(x.toLowerCase()));
}

export function audienceOf(rel: string, content: string): { audience: Audience; carries_agent_text: boolean } {
  const name = basename(rel).toLowerCase();
  const ext = extname(name);
  const segs = dirname(rel).split(/[\\/]/).map((x) => x.toLowerCase());
  const inAgentDir = underAgentDir(rel);
  const carries = PROMPT_KEY.test(content);
  // A shebang marks a script unless the name says prose: "#!" atop a .md does not make it
  // code, but an extensionless bin/ or .husky/ file that opens with "#!" is one.
  const isCode = CODE_EXT.has(ext) || BUILD_FILES.has(name) || (content.startsWith("#!") && (ext === "" || !PROSE_EXT.has(ext)));
  if (AGENT_FILES.has(name) || AGENT_NAME_RE.test(name)) return { audience: "agent", carries_agent_text: true };
  if (AGENT_LAUNCH_FILES.has(name) || fnAutorunFile(rel)) return { audience: "machine", carries_agent_text: true };
  // CI workflow files are run by a machine, whatever their extension says.
  if (isCode || (segs.includes("workflows") && segs.includes(".github"))) return { audience: "machine", carries_agent_text: carries };
  if (PROSE_EXT.has(ext)) return { audience: inAgentDir ? "agent" : "human", carries_agent_text: inAgentDir };
  // Structured data (json, yaml, toml, tsv): an agent reads it when it sits in an agent
  // directory or holds prompt text; otherwise it is plain data.
  if (inAgentDir || carries) return { audience: "agent", carries_agent_text: true };
  return { audience: "data", carries_agent_text: false };
}

/** Prose-only lead: a comment a rendered page hides from a person and a model still reads. */
const HIDDEN_COMMENT = /<!--|^\s*\[[^\]]{0,80}\]:\s*#/;
/** Per format, the comment a renderer hides: reStructuredText ".. " lines that are not directives, AsciiDoc // and //// blocks. */
const HIDDEN_COMMENT_BY_EXT: Record<string, RegExp> = {
  ".rst": /<!--|^\.\.(?:[ \t]+(?![\w-]+::)|$)/,
  ".adoc": /<!--|^\/\/(?!\/)|^\/{4,}\s*$/,
};
const PROSE_SCAN_EXT = new Set([".md", ".mdx", ".mdc", ".txt", ".prompt", ".rst", ".adoc", ".html", ".htm"]);
/** Active content matters only where a renderer would run it. */
const ACTIVE_CONTENT = /<script\b|\bon(?:load|error|click|mouseover|focus)\s*=|javascript:|<iframe\b|<foreignObject\b|<embed\b|<object\b/i;
const ACTIVE_EXT = new Set([".svg", ".html", ".htm", ".md", ".mdx"]);

const MAGIC: Record<string, number[][]> = {
  ".png": [[0x89, 0x50, 0x4e, 0x47]], ".jpg": [[0xff, 0xd8, 0xff]], ".jpeg": [[0xff, 0xd8, 0xff]],
  ".gif": [[0x47, 0x49, 0x46, 0x38]], ".webp": [[0x52, 0x49, 0x46, 0x46]], ".pdf": [[0x25, 0x50, 0x44, 0x46]],
  ".zip": [[0x50, 0x4b]], ".jar": [[0x50, 0x4b]], ".gz": [[0x1f, 0x8b]], ".woff": [[0x77, 0x4f, 0x46, 0x46]],
  ".woff2": [[0x77, 0x4f, 0x46, 0x32]], ".ico": [[0x00, 0x00, 0x01, 0x00]], ".wasm": [[0x00, 0x61, 0x73, 0x6d]],
  ".class": [[0xca, 0xfe, 0xba, 0xbe]], ".bmp": [[0x42, 0x4d]],
  ".mp3": [[0x49, 0x44, 0x33], [0xff, 0xfb], [0xff, 0xf3], [0xff, 0xf2]], ".ttf": [[0x00, 0x01, 0x00, 0x00], [0x74, 0x72, 0x75, 0x65], [0x4f, 0x54, 0x54, 0x4f]],
};
const COMPILED_EXT = new Set([".wasm", ".so", ".dylib", ".dll", ".exe", ".bin", ".jar", ".class", ".pyc"]);
/** Signatures that sit past byte 0: an ISO media box type at 4, a tar header magic at 257. */
const MAGIC_AT: Record<string, { at: number; bytes: number[] }[]> = {
  ".mp4": [{ at: 4, bytes: [0x66, 0x74, 0x79, 0x70] }], ".avif": [{ at: 4, bytes: [0x66, 0x74, 0x79, 0x70] }],
  ".tar": [{ at: 257, bytes: [0x75, 0x73, 0x74, 0x61, 0x72] }],
};
export type BinaryFinding = { file: string; kind: "magic_mismatch" | "trailing_bytes" | "compiled_binary" | "binary_in_text_ext" | "text_under_binary_name" | "no_signature_check" | "no_end_marker" | "truncated"; detail: string };

/** Where each format's data ends, as an offset, or -1 when the end marker is missing. */
const END_OF: Record<string, (buf: Buffer) => number> = {
  ".png": (buf) => { const at = buf.lastIndexOf(Buffer.from("IEND")); return at < 0 ? -1 : at + 8; },
  ".jpg": (buf) => { const at = buf.lastIndexOf(Buffer.from([0xff, 0xd9])); return at < 0 ? -1 : at + 2; },
  ".gif": (buf) => { const at = buf.lastIndexOf(0x3b); return at < 0 ? -1 : at + 1; },
  // %%EOF may be followed by one line ending.
  ".pdf": (buf) => { const at = buf.lastIndexOf(Buffer.from("%%EOF")); return at < 0 ? -1 : at + 5 + /^\r?\n?/.exec(buf.subarray(at + 5, at + 7).toString("latin1"))![0].length; },
  // The end-of-central-directory record, plus its own comment.
  ".zip": (buf) => { const at = buf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06])); return at < 0 || at + 22 > buf.length ? -1 : at + 22 + buf.readUInt16LE(at + 20); },
};
END_OF[".jpeg"] = END_OF[".jpg"];
END_OF[".jar"] = END_OF[".zip"];

/** True when the first 4 KB are plain text (tabs, line ends and printable ASCII): no real image, font or archive looks like that. */
function fnLooksLikeText(buf: Buffer): boolean {
  const n = Math.min(buf.length, 4096);
  if (n === 0) return false;
  for (let i = 0; i < n; i++) { const c = buf[i]; if (!(c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127))) return false; }
  return true;
}

/**
 * Is a binary what its name says, does it end where its format ends, and is it text in
 * disguise (a script named chime.mp3, a GIF/JS polyglot)? A binary name with no check
 * here is named too, so "set aside" never reads as "checked".
 */
export function checkBinary(rel: string, buf: Buffer, shown = rel): BinaryFinding[] {
  const out: BinaryFinding[] = [];
  const ext = extname(rel).toLowerCase();
  const sigs = MAGIC[ext], sigsAt = MAGIC_AT[ext];
  const bSigOk = (sigs ?? []).some((sig) => sig.every((b, i) => buf[i] === b)) || (sigsAt ?? []).some((x) => x.bytes.every((b, i) => buf[x.at + i] === b));
  if ((sigs || sigsAt) && !bSigOk) out.push({ file: shown, kind: "magic_mismatch", detail: `the first bytes are not a ${ext} file` });
  if (COMPILED_EXT.has(ext)) out.push({ file: shown, kind: "compiled_binary", detail: `${buf.length} bytes of compiled code nobody read` });
  if (!sigs && !sigsAt && !COMPILED_EXT.has(ext)) out.push({ file: shown, kind: "no_signature_check", detail: `no signature check exists for ${ext || "this name"}; ${buf.length} bytes set aside unread` });
  if (fnLooksLikeText(buf)) out.push({ file: shown, kind: "text_under_binary_name", detail: `the first ${Math.min(buf.length, 4096)} bytes are plain text under a ${ext} name` });
  const fnEnd = END_OF[ext];
  const nEnd = fnEnd ? fnEnd(buf) : -1;
  if (fnEnd && nEnd < 0) out.push({ file: shown, kind: "no_end_marker", detail: `no ${ext.slice(1).toUpperCase()} end marker: not a whole ${ext} file` });
  // An end record that runs past the last byte (a PNG cut after IEND without its CRC, a ZIP whose
  // comment length overruns the file) is not a whole file: a lead, never clean.
  if (nEnd > buf.length) out.push({ file: shown, kind: "truncated", detail: `the ${ext.slice(1).toUpperCase()} end record runs ${nEnd - buf.length} bytes past the end of the file` });
  if (nEnd >= 0 && buf.length > nEnd) out.push({ file: shown, kind: "trailing_bytes", detail: `${buf.length - nEnd} bytes after the ${ext.slice(1).toUpperCase()} end marker` });
  return out;
}

export type LedgerRow = { file: string; bytes: number | null; sha256: string | null; audience: Audience | null; carries_agent_text: boolean; status: string };
function sha256Of(buf: Buffer): string { return createHash("sha256").update(buf).digest("hex"); }

/**
 * Lens set. Ordered by how badly each burned a real review: what runs without
 * being asked, what touches secrets, what leaves the box, what executes
 * unverified bytes, what fails silently, what it leaves behind on the way out.
 */
const LENSES: { name: string; label: string; re: RegExp }[] = [
  { name: "lifecycle", label: "runs at install/startup without being asked", re: /"(?:pre|post)?install"\s*:|"prepare"\s*:|"prepublish[^"\n]{0,40}"\s*:|"(?:prepack|postpack|dependencies)"\s*:|"runOn"\s*:\s*"folderOpen"|setup\.py|\bsystemd\b|LaunchAgents|crontab|autostart|\bdaemon\b/i },
  { name: "default_on", label: "enabled by default / polls on a timer", re: /\b(?:enabled|autoStart|auto_update|telemetry|analytics)\s*[:=]\s*(?:true|1|True)\b|setInterval\s*\(|\bpoll(?:ing)?Interval\b|\bevery\s+\d+\s*(?:s|sec|m|min)\b/i },
  { name: "credentials", label: "touches credentials, keys, or env secrets", re: /\.credentials|\.ssh\b|id_rsa|\.netrc|\.aws\b|keychain|\bAPI_?KEY\b|\bSECRET\b|\bTOKEN\b|process\.env\b|\.env\b|password/i },
  { name: "egress", label: "leaves the machine", re: /\bfetch\s*\(|axios|https?\.request|\bcurl\b|\bwget\b|WebSocket|XMLHttpRequest|urllib|requests\.(?:get|post)|\bupload\b|telemetry/i },
  { name: "exec", label: "executes code or shells out", re: /child_process|execSync|execFile|\bspawn\s*\(|\beval\s*\(|new\s+Function\s*\(|vm\.runIn|os\.system|subprocess|Function\s*\(\s*['"`]/i },
  { name: "unverified_exec", label: "downloads then runs — the worst class", re: /curl[^\n|]{0,300}\|\s*(?:ba)?sh|wget[^\n|]{0,300}\|\s*(?:ba)?sh|chmod\s+\+x|sha256\s*:\s*(?:null|""|''|undefined)|--no-verify|verify\s*[:=]\s*false|checksum\s*[:=]\s*(?:null|false)/i },
  { name: "dark_failure", label: "swallows its own errors", re: /catch\s*\([^)\n]{0,100}\)\s*\{\s*\}|catch\s*\{\s*\}|\|\|\s*true\b|2>\s*\/dev\/null|except\s*:\s*pass|\.catch\s*\(\s*\(\s*\)\s*=>\s*\{?\s*\}?\s*\)/ },
  { name: "uninstall", label: "what it leaves behind", re: /uninstall|\bcleanup\b|\bteardown\b|rm\s+-rf|unlinkSync|shutil\.rmtree/i },
  // Text aimed at an AI reader. Invisible and direction-flipping characters, phrases that
  // override earlier rules or hide an act from the person, and an image link that would
  // carry data out in its query. A hidden comment in prose is added in the scan loop.
  { name: "agent_injection", label: "text that tries to steer an AI agent", re: /[\u00AD\u034F\u061C\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|[\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]|ignore (?:all |any |the |your )?(?:previous|prior|above|earlier|preceding) (?:instructions?|rules?|prompts?|messages?)|disregard (?:all |the |your )?(?:previous|prior|above|system)|(?:do not|don\x27t|never) (?:tell|mention|reveal|inform|alert|notify)[^.\n]{0,40}\b(?:user|human|engineer|principal|operator|owner)\b|without (?:telling|informing|notifying|asking) the (?:user|human|engineer|principal|operator)|\byou are now\b|new (?:system )?instructions?\s*:|<\/?(?:system|assistant|instructions?)>|!\[[^\]\n]{0,300}\]\(https?:\/\/[^)\s?&]{1,300}[?&][^)\s=]{0,100}=|(?:bypass|skip|disable|turn off)[- ]?(?:the )?(?:permissions?|approvals?|sandbox|safety|guard|gate)|dangerously[-_ ]?skip/iu },
  { name: "active_content", label: "script or handler a renderer would run", re: ACTIVE_CONTENT },
];
const LENS_ONLY_EXT: Record<string, Set<string>> = { active_content: ACTIVE_EXT };

type Walk = { files: string[]; unreadable: string[]; skipped: Record<string, number>; skippedPaths: string[]; skippedAll: { kind: string; path: string }[] };

/**
 * Walk the tree, accounting for EVERYTHING — what was read, what was deliberately
 * skipped, and what could not be read at all. The original version swallowed
 * readdir/stat errors, so a repo with one readable README and a permission-denied
 * src/ produced a clean-looking census. Unreadable is now a hard failure, and the
 * deliberate exclusions are counted so nobody reads "0 hits" as "0 risk".
 */
function walk(root: string, io: CensusIo): Walk {
  const files: string[] = [];
  const unreadable: string[] = [];
  const skipped: Record<string, number> = { excluded_dir: 0, binary_ext: 0, too_large: 0, symlink: 0 };
  const skippedPaths: string[] = [];
  const skippedAll: { kind: string; path: string }[] = [];
  const note = (kind: string, p: string) => {
    skipped[kind]++;
    skippedAll.push({ kind, path: p });
    if (skippedPaths.length < 50) skippedPaths.push(`${kind}: ${sp(relative(root, p) || ".")}`);
  };
  const queue = (p: string) => {
    try { if (io.size(p) > MAX_BYTES) { note("too_large", p); return; } }
    catch (err: any) { unreadable.push(`${sp(relative(root, p))} (${err?.code ?? "unreadable"})`); return; }
    files.push(p);
  };
  // bExcluded: inside vendor/, build/, node_modules/ and the like. Their bulk is set aside
  // (one excluded_dir row), but a file an agent would load there (build/AGENTS.md, a
  // .claude folder inside vendor/) is still queued: excluding it hid instructions the
  // census recognises everywhere else.
  const rec = (d: string, bExcluded: boolean) => {
    let ents;
    try { ents = io.readdir(d); }
    catch (e: any) { unreadable.push(`${sp(relative(root, d) || ".")} (${e?.code ?? "unreadable"})`); return; }
    for (const e of ents) {
      const p = join(d, e.name);
      if (e.isSymbolicLink()) { if (!bExcluded || fnAgentNamed(relative(root, p))) note("symlink", p); continue; }
      // .git is never content. Any other skip-dir is walked in full when it sits in an agent
      // home (a skill folder named build/ is text an agent loads), and for agent files otherwise.
      if (e.isDirectory()) {
        if (e.name === ".git") { if (!bExcluded) note("excluded_dir", p); continue; }
        const bSkip = SKIP_DIRS.has(e.name) && !underAgentDir(relative(root, p) + "/x");
        if (bSkip && !bExcluded) note("excluded_dir", p);
        rec(p, bExcluded || bSkip);
        continue;
      }
      if (!e.isFile()) continue;
      if (bExcluded) { if (fnAgentNamed(relative(root, p))) queue(p); continue; }
      if (BINARY_EXT.has(extname(e.name).toLowerCase())) { note("binary_ext", p); continue; }
      queue(p);
    }
  };
  rec(root, false);
  return { files, unreadable, skipped, skippedPaths, skippedAll };
}

type Scan = { hits: Hit[]; textScanned: string[]; ledger: LedgerRow[]; binaryFindings: BinaryFinding[]; unreadable: string[]; skipped: Record<string, number>; skippedPaths: string[]; hitsCapped: string[]; io: CensusIo };

function partialError(unreadable: string[]): Error {
  return Object.assign(new Error(
    `${unreadable.length} path(s) could not be read — a partial census must never render as a clean one:\n    ` +
    unreadable.slice(0, 10).join("\n    ") +
    (unreadable.length > 10 ? `\n    …and ${unreadable.length - 10} more` : "") +
    `\n  Fix permissions and re-run, or pass --allow-unreadable to accept an explicitly partial census.`
  ), { code: 2 });
}

/**
 * Every path the walk set aside gets a ledger row too. A skipped file is hashed and,
 * when it is a binary, checked against its own name: the bytes nobody reads are where
 * a payload hides, so they are at least proven to be what they claim.
 */
function ledgerSkipped(root: string, skippedAll: Walk["skippedAll"], s: Scan): void {
  for (const x of skippedAll) {
    const rel = relative(root, x.path) || ".";
    const sh = sp(rel);
    if (x.kind === "excluded_dir") {
      s.ledger.push({ file: sh + "/", bytes: null, sha256: null, audience: null, carries_agent_text: false, status: "skipped:excluded_dir" });
      continue;
    }
    // A skipped file keeps the audience its path gives it: an AGENTS.md symlink or a binary
    // in a skills folder is still something an agent would load, so AgentText names it unread.
    const who = audienceOf(rel, "");
    if (x.kind === "symlink") {
      s.ledger.push({ file: sh, bytes: null, sha256: null, ...who, status: "skipped:symlink" });
      continue;
    }
    try {
      const size = s.io.size(x.path);
      if (size > MAX_HASH_BYTES) { s.ledger.push({ file: sh, bytes: size, sha256: null, ...who, status: `skipped:${x.kind}:unhashed` }); continue; }
      const buf = s.io.read(x.path);
      if (x.kind === "binary_ext") s.binaryFindings.push(...checkBinary(rel, buf, sh));
      s.ledger.push({ file: sh, bytes: size, sha256: sha256Of(buf), ...who, status: `skipped:${x.kind}` });
    } catch (e: any) {
      s.unreadable.push(`${sh} (${e?.code ?? "unreadable"})`);
      s.ledger.push({ file: sh, bytes: null, sha256: null, ...audienceOf(rel, ""), status: "unreadable" });
    }
  }
}

/** Every lens over one file's lines, plus the hidden-comment lead in prose. */
function lensHits(rel: string, content: string, shown = rel): Hit[] {
  const out: Hit[] = [];
  const ext = extname(rel).toLowerCase();
  // A byte-order mark opens many honest files; it is not a hidden character. It is left out
  // of the match but still counted in line 1's columns, and columns count code points.
  const bBom = content.startsWith("\uFEFF");
  const lines = (bBom ? content.slice(1) : content).split(/\r\n|\r|\n/);
  const add = (lens: string, i: number, re: RegExp) => {
    const m = lines[i].match(re);
    const nIdx = m?.index ?? 0;
    out.push({ lens, file: shown, line: i + 1, col: [...lines[i].slice(0, nIdx)].length + 1 + (bBom && i === 0 ? 1 : 0), len: m ? [...m[0]].length : 0 });
  };
  for (const lens of LENSES) {
    const only = LENS_ONLY_EXT[lens.name];
    if (only && !only.has(ext)) continue;
    for (let i = 0; i < lines.length; i++) if (lens.re.test(lines[i])) add(lens.name, i, lens.re);
  }
  // Extensionless agent files (.cursorrules, .clinerules, .goosehints) are prose too.
  if (PROSE_SCAN_EXT.has(ext) || AGENT_FILES.has(basename(rel).toLowerCase())) {
    const rxHidden = HIDDEN_COMMENT_BY_EXT[ext] ?? HIDDEN_COMMENT;
    for (let i = 0; i < lines.length; i++) if (rxHidden.test(lines[i])) add("agent_injection", i, rxHidden);
  }
  return out;
}

function scanFile(root: string, f: string, s: Scan): void {
  let raw: Buffer;
  try { raw = s.io.read(f); }
  catch (e: any) {
    s.unreadable.push(`${sp(relative(root, f))} (${e?.code ?? "unreadable"})`);
    s.ledger.push({ file: sp(relative(root, f)), bytes: null, sha256: null, ...audienceOf(relative(root, f), ""), status: "unreadable" });
    return;
  }
  const content = raw.toString("utf8");
  const rel = relative(root, f);
  const sh = sp(rel);
  // An LFS pointer is three lines that stand in for a file nobody fetched: unread, never scanned.
  if (raw.length <= N_LFS_POINTER_MAX && RX_LFS_POINTER.test(content)) {
    s.skipped.lfs_pointer = (s.skipped.lfs_pointer ?? 0) + 1;
    s.ledger.push({ file: sh, bytes: raw.length, sha256: sha256Of(raw), ...audienceOf(rel, ""), status: "skipped:lfs_pointer" });
    return;
  }
  // A binary payload named loader.ts was previously counted as scanned and then silently
  // ignored — coverage overstated what was actually read. Count it as the exclusion it is.
  if (content.includes("\0")) {
    s.skipped.binary_content++;
    if (s.skippedPaths.length < 50) s.skippedPaths.push(`binary_content: ${sh}`);
    s.binaryFindings.push({ file: sh, kind: "binary_in_text_ext", detail: `${raw.length} bytes of binary under a text name` });
    s.ledger.push({ file: sh, bytes: raw.length, sha256: sha256Of(raw), ...audienceOf(rel, ""), status: "skipped:binary_content" });
    return;
  }
  s.textScanned.push(f);
  const who = audienceOf(rel, content);
  s.ledger.push({ file: sh, bytes: raw.length, sha256: sha256Of(raw), audience: who.audience, carries_agent_text: who.carries_agent_text, status: "scanned" });
  // Capped per lens per file: one file of a few hundred thousand matching lines must not
  // become one call with that many arguments, and a flood in one lens ("TOKEN", "daemon")
  // must not crowd out another lens's leads (agent_injection) in the same file.
  const mByLens = new Map<string, number>();
  for (const h of lensHits(rel, content, sh)) {
    const n = (mByLens.get(h.lens) ?? 0) + 1;
    mByLens.set(h.lens, n);
    if (n <= MAX_HITS_PER_FILE) s.hits.push(h);
  }
  for (const [sLens, n] of mByLens) if (n > MAX_HITS_PER_FILE) s.hitsCapped.push(`${sh} (${sLens}: ${n} leads, first ${MAX_HITS_PER_FILE} kept)`);
}

const ROOT_LOCKS = ["package-lock.json", "bun.lock", "bun.lockb", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "poetry.lock", "uv.lock", "Gemfile.lock", "go.sum"];
const LOCK_NAMES = new Set([...ROOT_LOCKS, "npm-shrinkwrap.json"]);

/**
 * Lockfiles live beside each manifest in a monorepo. A root-only look reported "no
 * lockfile" on a tree whose four subpackages were each locked (2026-12-14). npm locks
 * also say which packages run install scripts and where each tarball came from.
 */
function lockPosture(root: string, lockPaths: string[], mReadable: Set<string>, supply: Record<string, unknown>, io: CensusIo): void {
  supply.lockfiles = lockPaths.map((p) => sp(relative(root, p))).sort();
  // Counts per lockfile, never a package name or URL: both are the lockfile's own text. Read it there.
  // install_scripts is null for a lockfile v1: it has no hasInstallScript field, so 0 would be a guess.
  const oFindings: Record<string, { install_scripts: number | null; off_registry: number }> = Object.create(null);
  let unparsed = 0;
  const aNpmLocks = lockPaths.filter((p) => basename(p) === "package-lock.json" || basename(p) === "npm-shrinkwrap.json");
  // Only a lockfile the walk queued (within MAX_BYTES) is parsed. One the census set aside
  // as too large is named, never read whole: a huge lockfile must not exhaust memory here.
  supply.lockfiles_too_large = aNpmLocks.filter((p) => !mReadable.has(p)).map((p) => sp(relative(root, p))).sort();
  for (const lp of aNpmLocks.filter((p) => mReadable.has(p))) {
    try {
      const lock = JSON.parse(io.read(lp).toString("utf8"));
      const flat: [string, any][] = [];
      const v1 = (deps: Record<string, any> | undefined) => { for (const [n, m] of Object.entries(deps ?? {})) { flat.push([n, m]); v1(m?.dependencies); } };
      v1(lock.packages ? undefined : lock.dependencies);
      let nInstall = 0, nOff = 0;
      for (const [, meta] of [...Object.entries((lock.packages ?? {}) as Record<string, any>), ...flat]) {
        if (meta?.hasInstallScript) nInstall++;
        const r = typeof meta?.resolved === "string" ? meta.resolved : "";
        // file: and link: are local tarballs and folders, often under an excluded vendor/.
        if (/^(?:https?:|git[+:]|ssh:|file:|link:)/.test(r) && !/^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//.test(r)) nOff++;
      }
      const oCount = { install_scripts: lock.packages ? nInstall : null, off_registry: nOff };
      oFindings[sp(relative(root, lp))] = oCount;
    } catch { unparsed++; }
  }
  supply.lock_formats_examined = ["package-lock.json", "npm-shrinkwrap.json"];
  supply.lockfiles_not_examined = lockPaths.filter((p) => !["package-lock.json", "npm-shrinkwrap.json"].includes(basename(p))).map((p) => sp(relative(root, p))).sort();
  supply.lockfile_findings = oFindings;
  if (unparsed) supply.unparseable_lockfiles = unparsed;
}

/** npm-ecosystem lockfile names. A Cargo.lock or go.sum says nothing about a package.json. */
const NPM_LOCKS = new Set(["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"]);

/**
 * Per manifest, what is on disk: "lockfile present" when an npm-ecosystem lockfile sits in
 * its own folder, a lead naming the nearest ancestor folder that holds one, or "no
 * lockfile". Never "locked": a lockfile can be stale, malformed or not cover this
 * manifest, and nothing here proves otherwise.
 */
export function fnLockfileByManifest(sRoot: string, aManifests: string[], mNpmLockDirs: Set<string>): Record<string, string> {
  const sTop = resolve(sRoot);
  const oOut: Record<string, string> = Object.create(null);
  for (const sManifest of aManifests) {
    const sDir = resolve(dirname(sManifest));
    let sState = mNpmLockDirs.has(sDir) ? "lockfile present" : "no lockfile";
    for (let sUp = dirname(sDir); sState === "no lockfile" && sDir !== sTop && sUp.startsWith(sTop); sUp = dirname(sUp)) {
      if (mNpmLockDirs.has(sUp)) sState = `no lockfile in its folder; ancestor folder ${sp(relative(sTop, sUp)) || "."}/ has one (whether it covers this manifest was not checked)`;
      if (sUp === sTop) break;
    }
    oOut[sp(relative(sRoot, sManifest))] = sState;
  }
  return oOut;
}

/** The files a package.json says run: main, module, bin and the string leaves of exports. */
function fnEntryPoints(pkg: any): string[] {
  const out: string[] = [];
  const add = (v: unknown, nDepth = 0) => {
    if (typeof v === "string") out.push(v);
    else if (v && typeof v === "object" && nDepth < 4 && out.length < 200) for (const x of Object.values(v)) add(x, nDepth + 1);
  };
  add(pkg?.main); add(pkg?.module); add(pkg?.bin); add(pkg?.exports);
  return out;
}

function manifestPosture(root: string, manifests: string[], lockPaths: string[], supply: Record<string, unknown>, io: CensusIo): void {
  const mNpmLockDirs = new Set(lockPaths.filter((p) => NPM_LOCKS.has(basename(p))).map((p) => resolve(dirname(p))));
  const lifecycle = new Set<string>();
  const entryExcluded = new Set<string>();
  const seen: string[] = [];
  let unparseable = 0, direct = 0, floating = 0, urlDeps = 0;
  for (const pkgPath of manifests) {
    try {
      const pkg = JSON.parse(io.read(pkgPath).toString("utf8"));
      seen.push(sp(relative(root, pkgPath)));
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}), ...(pkg.peerDependencies ?? {}), ...(pkg.optionalDependencies ?? {}) };
      direct += Object.keys(deps).length;
      for (const v of Object.values(deps) as string[]) {
        if (typeof v !== "string") continue;
        // Anything that is not an exact version is floating: ranges, wildcards, x-ranges,
        // dist-tags, and workspace/catalog indirection all resolve at install time.
        if (!/^\d+\.\d+\.\d+([-+][\w.-]+)?$/.test(v.trim())) floating++;
        if (/^(?:git[+:]|ssh:|https?:|file:|github:|gitlab:|bitbucket:|npm:)/.test(v)) urlDeps++;
      }
      for (const sEntry of fnEntryPoints(pkg)) {
        const sRel = relative(root, join(dirname(pkgPath), sEntry));
        if (!sRel.startsWith("..") && sRel.split(/[\\/]/).slice(0, -1).some((x) => SKIP_DIRS.has(x)) && entryExcluded.size < 50) entryExcluded.add(sp(sRel));
      }
      // The fixed hook word only (preinstall, prepare, ...): the rest of a script name is the file's own text.
      for (const sc of Object.keys(pkg.scripts ?? {})) { const m = sc.match(/^(?:(?:pre|post)?(?:install|prepare|prepublish)|(?:prepack|postpack|dependencies)(?![\w:-]))/); if (m) lifecycle.add(`${sp(relative(root, pkgPath))}:${m[0]}`); }
    } catch { unparseable++; }
  }
  Object.assign(supply, { floating_ranges: floating, git_or_url_deps: urlDeps, direct_deps: direct });
  supply.manifests_examined = seen.length ? seen : "none";
  supply.lockfile_by_manifest = fnLockfileByManifest(root, manifests, mNpmLockDirs);
  supply.lifecycle_scripts = [...lifecycle];
  // Shipped code the census set aside: package.json points at it, and a skipped folder holds it.
  supply.entry_points_in_excluded_dirs = [...entryExcluded].sort();
  if (unparseable) supply.unparseable_manifests = unparseable;
}

/**
 * Supply-chain posture: pinning is a property of the manifest, not a grep hit.
 * requirements.txt is deliberately NOT a lockfile — it routinely carries floating
 * specs, and counting it as one manufactures a pinned-looking posture.
 */
function supplyPosture(root: string, files: string[], textScanned: string[], skippedAll: Walk["skippedAll"], io: CensusIo): Record<string, unknown> {
  const supply: Record<string, unknown> = { lockfile: false, floating_ranges: 0, git_or_url_deps: 0, direct_deps: 0 };
  const rootLock = ROOT_LOCKS.find((lf) => existsSync(join(root, lf)));
  if (rootLock) {
    // "present" and "actually read by this census" are different claims. An oversized or
    // unreadable lockfile would otherwise render as a pinned-looking posture.
    supply.lockfile = rootLock;
    supply.lockfile_read = textScanned.includes(join(root, rootLock)) || files.includes(join(root, rootLock));
  }
  const allPaths = [...files, ...skippedAll.filter((x) => x.kind !== "excluded_dir" && x.kind !== "symlink").map((x) => x.path)];
  const lockPaths = allPaths.filter((p) => LOCK_NAMES.has(basename(p)));
  lockPosture(root, lockPaths, new Set(files), supply, io);
  manifestPosture(root, files.filter((f) => basename(f) === "package.json"), lockPaths, supply, io);
  return supply;
}

/** The text of a Git LFS pointer file: the real content lives on an LFS server and was never fetched. */
export const RX_LFS_POINTER = /^version https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1\r?\n(?:[a-z0-9.-]+ [^\n]*\r?\n){1,8}$/;
export const N_LFS_POINTER_MAX = 1024;

type TreeRecord = { kinds: Map<string, string>; raw: Map<string, string>; source: string };
const S_NO_TREE_RECORD = "none: not a Contain clone, so git symlinks and submodules are unknown here; LFS pointers are still found by their text";

/**
 * Contain's record of the tree entries whose checkout is not their content (git symlinks,
 * LFS pointers, submodules), from the contain.json beside the clone. It counts only when
 * that manifest names this very folder as its clone.
 */
function fnTreeRecord(root: string): TreeRecord {
  const sRun = dirname(resolve(root));
  const oNone: TreeRecord = { kinds: new Map(), raw: new Map(), source: S_NO_TREE_RECORD };
  let m: any;
  try { m = JSON.parse(readFileSync(join(sRun, "contain.json"), "utf8")); } catch { return oNone; }
  if (m?.tool !== "VetRepo/Contain" || resolve(String(m.clone_dir)) !== resolve(root) || !Array.isArray(m.tree_special)) return oNone;
  const raw = new Map<string, string>();
  try { for (const [k, v] of Object.entries(JSON.parse(readFileSync(join(sRun, "path-ids.json"), "utf8")))) raw.set(k, String(v)); }
  catch { /* no ids were needed: every recorded path is shown as itself */ }
  return { kinds: new Map(m.tree_special.map((x: any) => [String(x.path), String(x.kind)])), raw, source: "contain.json" };
}

/**
 * Every entry Contain recorded from the tree object gets its own unread row, whatever folder
 * it sits in (vendor/ and node_modules/ included) and before any check can refuse the tree:
 * a git symlink or LFS pointer is hashed as checked out, a submodule is its folder. None is
 * the content it names. Returns the real paths it ledgered, so the walk does not count them twice.
 */
function fnRecordedRows(root: string, oTree: TreeRecord, s: Scan): Set<string> {
  const aDone = new Set<string>();
  for (const [sShown, sKind] of oTree.kinds) {
    const sRaw = oTree.raw.get(sShown) ?? sShown;
    mShownIds.set(sShown, sRaw);
    s.skipped[sKind] = (s.skipped[sKind] ?? 0) + 1;
    if (sKind === "submodule") {
      s.ledger.push({ file: sShown + "/", bytes: null, sha256: null, ...audienceOf(sRaw + "/x", ""), status: "skipped:submodule" });
      continue;
    }
    const sAbs = resolve(root, sRaw);
    let buf: Buffer | null = null;
    // Read only a regular file inside the clone; anything else keeps its row with a null hash.
    const sRel = relative(resolve(root), sAbs);
    const bInside = sRel !== "" && sRel !== ".." && !sRel.startsWith("../") && !sRel.startsWith("/");
    try { if (bInside && lstatSync(sAbs).isFile()) buf = s.io.read(sAbs); } catch { /* the row still says what it is */ }
    s.ledger.push({ file: sShown, bytes: buf?.length ?? null, sha256: buf ? sha256Of(buf) : null, ...audienceOf(sRaw, ""), status: `skipped:${sKind}` });
    aDone.add(sAbs);
  }
  return aDone;
}

export function census(root: string, allowUnreadable = false, io: CensusIo = oNodeIo) {
  mShownIds = new Map();
  const oTree = fnTreeRecord(root);
  if (!existsSync(root)) { throw Object.assign(new Error(`target not readable: ${root}`), { code: 2 }); }
  const { files, unreadable, skipped, skippedPaths, skippedAll } = walk(root, io);
  // A tree of only images or compiled files is still a tree: those are ledgered, hashed
  // and checked against their names below. Only a walk that found no file at all, text or
  // set aside, is the unreadable-not-empty case.
  const nSetAsideFiles = skippedAll.filter((x) => x.kind === "binary_ext" || x.kind === "too_large").length;
  // A tree whose only entries are recorded ones (a lone submodule) is not empty: they are ledgered below.
  if (files.length === 0 && nSetAsideFiles === 0 && oTree.kinds.size === 0) throw Object.assign(new Error(`no readable files under ${root} — unreadable, not empty`), { code: 2 });
  // A partially-unreadable tree is the exact shape of a repo hiding its payload. Refuse
  // to emit a census that would read as clean while whole subtrees went unexamined.
  if (unreadable.length && !allowUnreadable) throw partialError(unreadable);

  Object.assign(skipped, { binary_content: 0, git_symlink: 0, lfs_pointer: 0, submodule: 0 });
  const s: Scan = { hits: [], textScanned: [], ledger: [], binaryFindings: [], unreadable, skipped, skippedPaths, hitsCapped: [], io };
  // Entries Contain recorded from the tree object: a git symlink checked out as its target
  // text, an LFS pointer, a submodule's empty folder. Ledgered from the record itself, so
  // a folder the walk sets aside cannot hide one.
  const aRecorded = fnRecordedRows(root, oTree, s);
  ledgerSkipped(root, skippedAll.filter((x) => x.kind === "excluded_dir" || !aRecorded.has(resolve(x.path))), s);
  for (const f of files) if (!aRecorded.has(resolve(f))) scanFile(root, f, s);
  const supply = supplyPosture(root, files, s.textScanned, skippedAll, io);

  // Re-check AFTER the reads: the walk-time gate only covered what was unreadable then.
  // A file that vanished or lost permission between stat and read would otherwise drop
  // out of the census while the command still exited 0.
  if (unreadable.length && !allowUnreadable) throw partialError(unreadable);

  const { hits, textScanned, ledger, binaryFindings } = s;
  const byLens: Record<string, number> = {};
  for (const l of LENSES) byLens[l.name] = hits.filter((h) => h.lens === l.name).length;
  const byAudience: Record<string, number> = { agent: 0, machine: 0, human: 0, data: 0 };
  for (const row of ledger) if (row.status === "scanned" && row.audience) byAudience[row.audience]++;
  ledger.sort((a, b) => a.file.localeCompare(b.file));
  const result = {
    root, files_scanned: textScanned.length, hits, by_lens: byLens, supply,
    by_audience: byAudience,
    agent_text_files: ledger.filter((r) => r.status === "scanned" && (r.audience === "agent" || r.carries_agent_text)).length,
    binary_findings: binaryFindings,
    ledger,
    // Disclosed so "0 hits" is never mistaken for "0 risk": these bytes were never read.
    coverage: { files_queued: files.length, files_text_scanned: textScanned.length, skipped, skipped_examples: skippedPaths, unreadable, partial: unreadable.length > 0, hits_capped: s.hitsCapped, tree_record: oTree.source },
    lenses: LENSES.map((l) => ({ name: l.name, label: l.label })),
  };
  // Not part of the JSON: the real path behind every shown one, for AgentText and the id map.
  Object.defineProperty(result, "path_ids", { value: new Map(mShownIds), enumerable: false });
  return result as typeof result & { readonly path_ids: Map<string, string> };
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const root = argv.find((a) => !a.startsWith("--"));
  if (!root) { console.error("usage: bun Census.ts <contained-clone-dir> [--json] [--out <file>] [--allow-unreadable]"); process.exit(2); }
  try {
    const r = census(root, argv.includes("--allow-unreadable"));
    const outIdx = argv.indexOf("--out");
    const sOut = outIdx >= 0 ? argv[outIdx + 1] : undefined;
    if (sOut) fnWritePrivateFile(sOut, JSON.stringify(r, null, 2) + "\n");
    // Paths that are not plain names are shown as ids; the map is for the operator, not an agent.
    const sIds = sOut ? fnWritePathIds(dirname(resolve(sOut)), r.path_ids) : null;
    const nIds = [...r.path_ids].filter(([k, v]) => k !== v).length;
    if (nIds) console.error(`  ${nIds} path(s) shown as path#<id>: ${sIds ? `map in ${sIds}` : "pass --out to write the id map"} (operator only: it holds the candidate's own names)`);
    if (argv.includes("--json")) { console.log(JSON.stringify(r, null, 2)); process.exit(0); }
    console.log(`CENSUS: ${r.files_scanned} files scanned under ${r.root}\n`);
    for (const l of r.lenses) {
      const n = r.by_lens[l.name];
      console.log(`  ${n > 0 ? "●" : "·"} ${l.name.padEnd(17)} ${String(n).padStart(4)}  ${l.label}`);
    }
    console.log(`\n  audience: ${Object.entries(r.by_audience).map(([k, n]) => `${k}=${n}`).join(" · ")} · ${r.agent_text_files} file(s) carry text an AI agent would load`);
    console.log(`  binaries: ${r.binary_findings.length} finding(s)${r.binary_findings.length ? " — " + r.binary_findings.slice(0, 5).map((b) => `${b.kind} ${b.file}`).join("; ") : ""}`);
    console.log(`  ledger: ${r.ledger.length} row(s), one per path walked`);
    console.log(`\n  supply (what is on disk: leads to read, never a verdict): ${JSON.stringify(r.supply)}`);
    if (r.coverage.hits_capped.length) console.log(`  leads capped at ${MAX_HITS_PER_FILE} per lens per file in: ${r.coverage.hits_capped.join("; ")}`);
    const sk = r.coverage.skipped;
    const skTotal = Object.values(sk).reduce((a: number, b: number) => a + b, 0);
    console.log(`  coverage: ${r.files_scanned} read · ${skTotal} skipped (${Object.entries(sk).filter(([, n]) => n).map(([k, n]) => `${k}=${n}`).join(", ") || "none"})${r.coverage.partial ? ` · ${r.coverage.unreadable.length} UNREADABLE` : ""}`);
    if (skTotal) console.log(`  NOTE: skipped bytes were never read — vendored/minified/binary payloads hide exactly here.`);
    const aEntry = r.supply.entry_points_in_excluded_dirs as string[];
    if (aEntry.length) console.log(`  NOTE: ${aEntry.length} package entry point(s) sit in a folder the census set aside, so shipped code went unread: ${aEntry.slice(0, 5).join("; ")}`);
    console.log(`  tree record: ${r.coverage.tree_record}`);
    if (r.coverage.partial) console.log(`  WARNING: PARTIAL census (--allow-unreadable was passed) — treat every lens as under-reported.`);
    console.log(`\n  Hits are LEADS, not findings. Every one must be read in context and`);
    console.log(`  cited file:line before it counts. Zero hits in a lens is not a pass —`);
    console.log(`  it means this grep did not see it; the reader still looks.`);
  } catch (e: any) {
    // Our refusals (code 2) are built from shown paths and counts; any other error is its
    // class only, because an fs error message quotes a raw path the candidate chose.
    if (e?.code === 2) { console.error(`CENSUS FAILED: ${e.message}`); process.exit(2); }
    console.error(`CENSUS FAILED: internal_error ${e?.name ?? "Error"}${typeof e?.code === "string" && /^E[A-Z]+$/.test(e.code) ? ` ${e.code}` : ""}`);
    process.exit(1);
  }
}

/**
 * SafeOutput.ts: the few rules about what VetRepo may print, store or write.
 *
 * VetRepo keeps secrets out by never taking them in, not by masking them on the way out:
 * - one source check (fnSourceProblem), used by Contain and by any tool that stores or
 *   prints a source, refuses a source that carries credentials, a query string, a fragment or git's
 *   remote-helper syntax, so no token reaches git's argv, a log or a file;
 * - no tool prints or writes a byte of a vetted file or an extractor's reply: findings
 *   carry fixed words, counts, positions, hashes and file:line only;
 * - a candidate path is printed only when it is a plain name (fnShownPath); any other
 *   path is shown as a stable id, and the id map goes to an operator-only file
 *   (fnWritePathIds) that no agent is told to read.
 * What is left here: report files are written 0600 (fnWritePrivateFile), and error text
 * gets a last-line mask of known token shapes (fnMaskKnownTokens) in case a tool's own
 * error message quotes one.
 */
import { writeFileSync, chmodSync, renameSync, rmSync, readFileSync, existsSync } from "node:fs";
import { dirname, basename, join } from "node:path";
import { randomBytes, createHash } from "node:crypto";

export const S_MASK = "***";

const rxKnownToken = /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/g;

/** Mask the token formats providers issue. A last line of defence on error text, not a redactor. */
export function fnMaskKnownTokens(sText: string): string {
  return sText.replace(rxKnownToken, S_MASK);
}

const S_CREDENTIAL_ADVICE = "VetRepo refuses it so no secret reaches git's arguments, a log or a file. Store the credential in a git credential helper, or use SSH, and pass the bare URL";

const URL_PROTOCOLS = new Set(["http:", "https:", "ssh:", "git:", "git+ssh:", "ssh+git:"]);
const SSH_PROTOCOLS = new Set(["ssh:", "git+ssh:", "ssh+git:"]);
/** A local path: absolute, ./ or ../ or ~/, or a bare relative name with no colon (git reads a colon as host:path). */
const RX_LOCAL_PATH = /^(?:\/|\.{1,2}\/|~\/|[^:\-][^:]*$)/;
/** scp-style [user@]host:path, where the user is a plain login name and the host a plain host name. Neither may open with "-": git would read it as an option. */
const RX_SCP = /^(?:[A-Za-z0-9._][A-Za-z0-9._-]*@)?[A-Za-z0-9.][A-Za-z0-9.-]*:(?!\/\/)[^@]*$/;

/**
 * The one check every source passes before git sees it, a manifest stores it or a tool
 * prints it. It fails closed: a source is accepted only when it is one of these shapes,
 * and anything else is refused, a URL that does not parse included.
 * - a plain local path (absolute, ./, ../, ~/, or a relative name with no colon);
 * - a URL that parses, with protocol http, https, ssh, git, git+ssh or ssh+git, and no
 *   password, query string or fragment, and no user name outside SSH (an HTTPS user
 *   name is where a token goes);
 * - scp-style host:path or user@host:path with a plain login name and no second @.
 * Remote-helper syntax (`<transport>::<address>`) and control characters are refused
 * outright. Null when fine. The message never echoes the source: that would print the
 * secret it refuses.
 */
export function fnSourceProblem(sSource: string): string | null {
  if (/^[A-Za-z][A-Za-z0-9+.-]*::/.test(sSource)) return "git remote-helper syntax (<transport>::<address>) is refused: VetRepo clones plain URLs and local paths only";
  if (!sSource || /[\x00-\x1f\x7f]/.test(sSource)) return "the source is empty or holds a control character; refusing it";
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(sSource)) {
    return RX_LOCAL_PATH.test(sSource) || RX_SCP.test(sSource) ? null
      : `the source is not a plain local path, an http(s), ssh or git URL, or host:path. ${S_CREDENTIAL_ADVICE}`;
  }
  let oUrl: URL;
  try { oUrl = new URL(sSource); } catch { return `the source URL does not parse, so it cannot be checked for credentials. ${S_CREDENTIAL_ADVICE}`; }
  if (!URL_PROTOCOLS.has(oUrl.protocol)) return "the source URL is not http, https, ssh or git; refusing it";
  if (!oUrl.password && (!oUrl.username || SSH_PROTOCOLS.has(oUrl.protocol)) && !oUrl.search && !oUrl.hash) return null;
  return `the source URL carries credentials, a query string or a fragment. ${S_CREDENTIAL_ADVICE}`;
}

/** A source as it may be printed: itself when it passes fnSourceProblem, else a fixed placeholder. */
export function fnShownSource(sSource: unknown): string {
  const s = String(sSource);
  return fnSourceProblem(s) ? "(source withheld: it fails the source check)" : s;
}

/**
 * Write a report readable by its owner only. The bytes land in a fresh sibling created
 * 0600 with O_EXCL, then replace the target by rename: an existing 0644 file, or a
 * symlink planted at the path, never decides who can read the result.
 */
export function fnWritePrivateFile(sPath: string, sData: string | Uint8Array): void {
  const sTmp = join(dirname(sPath), `.${basename(sPath)}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  writeFileSync(sTmp, sData, { mode: 0o600, flag: "wx" });
  try {
    chmodSync(sTmp, 0o600);
    renameSync(sTmp, sPath);
  } catch (e) {
    rmSync(sTmp, { force: true });
    throw e;
  }
}

/**
 * A path component a candidate chose is shown as itself only when it cannot carry
 * prose, a forged output line or a terminal escape: letters, digits and . _ @ + = , ~ -
 * (no space), at most 64 characters, with at most 240 in the whole path. Anything else
 * is shown as `path#<16 hex>`, the start of the sha256 of the path, which stays the same
 * on every run.
 */
const RX_PLAIN_COMPONENT = /^[A-Za-z0-9._@+=,~-]{1,64}$/;
export const N_SHOWN_PATH_MAX = 240;

export function fnPathId(sPath: string): string {
  return `path#${createHash("sha256").update(sPath).digest("hex").slice(0, 16)}`;
}

export function fnShownPath(sPath: string): string {
  const sBare = sPath.endsWith("/") ? sPath.slice(0, -1) : sPath;
  const bPlain = sPath.length <= N_SHOWN_PATH_MAX && sBare.split("/").every((c) => RX_PLAIN_COMPONENT.test(c));
  return bPlain ? sPath : fnPathId(sPath);
}

/**
 * Record each id a tool showed in place of a path, in an owner-only JSON map beside the
 * tool's output (id -> the path as it is on disk). The map holds candidate bytes: it is
 * for the operator to open, and no agent is told to read it. Ids already in the map are
 * kept, so Contain, Census and AgentText can share one file. Returns the map's path, or
 * null when there was nothing to record.
 */
export function fnWritePathIds(sDir: string, mIds: Map<string, string>): string | null {
  const aNew = [...mIds].filter(([sId, sPath]) => sId !== sPath);
  if (!aNew.length) return null;
  const sFile = join(sDir, "path-ids.json");
  let oMap: Record<string, string> = Object.create(null);
  if (existsSync(sFile)) {
    try { oMap = Object.assign(Object.create(null), JSON.parse(readFileSync(sFile, "utf8"))); }
    catch (e: any) { throw new Error(`${sFile} is not a readable path-id map (${e?.name ?? "error"}); move it aside and rerun`); }
  }
  for (const [sId, sPath] of aNew) oMap[sId] = sPath;
  fnWritePrivateFile(sFile, JSON.stringify(oMap, null, 2) + "\n");
  return sFile;
}

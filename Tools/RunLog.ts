/**
 * RunLog.ts: one line of JSON per error and per response, in run.log in the run folder
 * (the folder Contain makes for a vet, which holds contain.json).
 *
 * - A path outside a run folder writes nothing: there is no other place for the log.
 * - It never throws and never prints: a tool behaves and reads the same with no log.
 * - run.log is owner-only and is opened without following a link; a file that is not a
 *   plain one with a single name is refused.
 * - Known token shapes are masked (fnMaskKnownTokens), and it keeps SafeOutput's rule that no
 *   byte of a vetted file is written: a parse error's message and git's own text are withheld
 *   (both can quote the candidate), and an odd path is shown as its path-ids.json id.
 */
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, openSync, realpathSync, writeSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { getPaiDir } from "./Paths.ts";
import { fnMaskKnownTokens, fnShownPath } from "./SafeOutput.ts";

/** The run folder sPath lies in: the first folder below the vetrepo work root. Null when it is in none. */
function fnRunFolder(sPath: string): string | null {
  const sRoot = resolve(getPaiDir(), "MEMORY", "WORK", "vetrepo");
  const fnUnder = (sTop: string, sFull: string) => {
    const [sFirst] = relative(sTop, sFull).split("/");
    return sFirst && sFirst !== ".." ? join(sTop, sFirst) : null;
  };
  const sRun = fnUnder(sRoot, resolve(sPath)) ?? fnUnder(realpathSync(sRoot), realpathSync(sPath));
  return sRun && lstatSync(sRun).isDirectory() ? sRun : null;
}

/** JSON with every string and key masked first (an escape like \n would hide a token from the mask), in printable ASCII. */
function fnEncode(oRecord: Record<string, unknown>): string {
  const sJson = JSON.stringify(oRecord, (_sKey, value) => {
    if (typeof value === "string") return fnMaskKnownTokens(value);
    if (!value || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).map(([sKey, v]) => [fnMaskKnownTokens(sKey), v]));
  });
  return sJson.replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`) + "\n";
}

function fnAppend(sRun: string, sLine: string): void {
  // O_NONBLOCK: a pipe at this path is an error here, never a wait.
  const nFd = openSync(join(sRun, "run.log"), constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    const oStat = fstatSync(nFd);
    if (!oStat.isFile() || oStat.nlink !== 1) return;
    fchmodSync(nFd, 0o600);
    const oBytes = Buffer.from(sLine);
    for (let i = 0; i < oBytes.length;) i += writeSync(nFd, oBytes, i);
  } finally { closeSync(nFd); }
}

function fnWrite(sPath: string | null, sTool: string, fnRecord: (sRun: string) => Record<string, unknown>): void {
  try {
    const sRun = sPath === null ? null : fnRunFolder(sPath);
    if (!sRun) return;
    const oHead = { at: new Date().toISOString(), tool: sTool };
    let sLine: string;
    try { sLine = fnEncode({ ...oHead, ...fnRecord(sRun) }); }
    catch (e: any) { sLine = fnEncode({ ...oHead, event: "log_failure", type: String(e?.name) }); }
    fnAppend(sRun, sLine);
  } catch { /* no log could be written; the tool's own output and exit code stand */ }
}

/** Log an error's type, message and full stack. oWhere adds fields such as the file it was about. */
export function fnLogError(sPath: string | null, sTool: string, e: any, oWhere: Record<string, unknown> = {}): void {
  fnWrite(sPath, sTool, (sRun) => {
    const sMessage = String(e?.message ?? e);
    let sSafe = sMessage;
    if (e instanceof SyntaxError) sSafe = "(message withheld: a parse error can quote the text it read)";
    else if (e?.stderr !== undefined) sSafe = `(message withheld: it can quote the candidate) child exit ${e.status ?? "none"}`;
    else if (typeof e?.path === "string") sSafe = sMessage.replaceAll(e.path, fnShownPath(relative(join(sRun, "clone"), e.path)));
    const sStack = String(e?.stack ?? "");
    return { ...oWhere, event: "error", type: e?.constructor?.name ?? typeof e, message: sSafe, stack: sMessage ? sStack.replaceAll(sMessage, () => sSafe) : sStack };
  });
}

/** Log what a tool returned. bOk false marks a run that finished without success: files left unread, or problems found. */
export function fnLogResponse(sPath: string | null, sTool: string, oResponse: unknown, bOk = true, oWhere: Record<string, unknown> = {}): void {
  fnWrite(sPath, sTool, () => ({ ...oWhere, event: bOk ? "success" : "not_ok", response: oResponse }));
}

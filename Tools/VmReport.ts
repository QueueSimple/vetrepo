/**
 * VmReport: the shape of a VM report and the one check of it. The host opens the VM's line with
 * fnOpenReport, and AgentText asks fnReportProblem again when it reads the saved file. The check
 * is fail-closed: a field that is missing, of another type, or at odds with another field means
 * there is no verdict.
 */
import { createHash } from "node:crypto";
import type { BinaryFinding, LedgerRow } from "./Census.ts";
import type { iRefusal } from "./Refusals.ts";
import { fnShownPath } from "./SafeOutput.ts";

export class VmBoxError extends Error {}

export interface iVmCensus {
  ledger: LedgerRow[];
  hits: { lens: string; file: string; line: number }[];
  binary_findings: BinaryFinding[];
  coverage: { hits_capped: string[] };
  [sOther: string]: unknown;
}
export interface iVmRun { nExit: number | null; sSignal: string | null; aChanged: string[] }
export interface iVmReport {
  sCommit: string | null;
  oNet: { bGate: boolean; bHost: boolean; bInternet: boolean };
  /** nFiles = nRead + aUnread.length. nRulesOnly of the read ones sit in a folder Census sets aside: only the stop rules read them. */
  nFiles: number;
  nRead: number;
  nRulesOnly: number;
  aRefusals: iRefusal[];
  aUnread: string[];
  aHashes: [string, string][];
  /** Every folder, each name with a "/" at its end: a submodule is one with nothing in it. */
  aFolders: string[];
  /** Contain's provenance block (host, history, authors as hashes). Null for a local folder. */
  oProvenance: Record<string, unknown> | null;
  oCensus: iVmCensus;
  oRun: iVmRun | null;
  /** The real names behind each path#<id>. Not enumerable, so no JSON of the report holds one. */
  readonly path_ids?: Map<string, string>;
}

/**
 * An error as it may be shown. One with a code came from the system, and its message can quote a
 * path the candidate chose: only the code is given. The stack lines name our own files.
 */
export function fnErrorText(e: unknown): string {
  if (!(e instanceof Error)) return "unknown error";
  const sCode = (e as NodeJS.ErrnoException).code;
  const sWhat = e.constructor === Error && sCode === undefined ? e.message : `${e.name} ${sCode ?? ""}`.trim();
  return [sWhat, ...(e.stack ?? "").replace(e.message, () => "").split("\n").filter((s) => /^\s*at /.test(s))].join("\n");
}

/** Every string from the VM: short plain ASCII stays, anything else becomes an id. Short leaves room for a shown path (240 at most) and our own words around it. */
export function fnCleanValue(oValue: unknown, nDepth = 0): unknown {
  if (nDepth > 12) return null;
  if (typeof oValue === "string") return /^[\x20-\x7e]{0,400}$/.test(oValue) ? oValue : `text#${createHash("sha256").update(oValue).digest("hex").slice(0, 16)}`;
  if (Array.isArray(oValue)) return oValue.map((o) => fnCleanValue(o, nDepth + 1));
  if (oValue && typeof oValue === "object") return Object.fromEntries(Object.entries(oValue).map(([s, o]) => [String(fnCleanValue(s)), fnCleanValue(o, nDepth + 1)]));
  return typeof oValue === "number" || typeof oValue === "boolean" ? oValue : null;
}

/** A path from the VM, as it may be shown: a plain name or a path#<id>. Anything else becomes an id here. */
export const fnShown = (o: unknown): string => /^path#[0-9a-f]{16}\/?$/.test(String(o)) ? String(o) : fnShownPath(String(o));

const RX_SHA = /^[0-9a-f]{64}$/;
const fnIsObject = (o: unknown): o is Record<string, unknown> => typeof o === "object" && o !== null && !Array.isArray(o);
const fnIsText = (o: unknown): o is string => typeof o === "string";
const fnIsCount = (o: unknown, nLeast = 0): boolean => Number.isInteger(o) && (o as number) >= nLeast;
const fnIsList = (o: unknown, fnOk: (x: any) => boolean): boolean => Array.isArray(o) && o.every(fnOk);

function fnNetProblem(oNet: unknown): string | null {
  const a = fnIsObject(oNet) ? [oNet.bGate, oNet.bHost, oNet.bInternet] : [];
  if (a.includes(true)) return "the VM could still reach a network during the scan";
  return a.length === 3 && a.every((b) => b === false) ? null : "the VM gave no proof that its network was cut";
}

const fnIsRow = (o: any): boolean => fnIsObject(o) && fnIsText(o.file) && fnIsText(o.status) && (o.sha256 === null || RX_SHA.test(String(o.sha256)))
  && (o.audience === null || ["agent", "machine", "human", "data"].includes(String(o.audience))) && typeof o.carries_agent_text === "boolean";
const fnIsRefusal = (o: any): boolean => fnIsObject(o) && (o.sLevel === "refuse" || o.sLevel === "lead") && fnIsText(o.sRule) && fnIsText(o.sWhy) && fnIsText(o.sFile) && fnIsCount(o.nLine, 1);
const fnIsHit = (o: any): boolean => fnIsObject(o) && fnIsText(o.lens) && fnIsText(o.file) && fnIsCount(o.line, 1);

/** The first field with another shape, or null. */
function fnShapeProblem(o: Record<string, unknown>): string | null {
  const c = fnIsObject(o.oCensus) ? o.oCensus : {};
  const aChecks: [string, boolean][] = [
    ["sCommit", o.sCommit === null || /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(String(o.sCommit))],
    ["nFiles", fnIsCount(o.nFiles, 1)], ["nRead", fnIsCount(o.nRead)], ["nRulesOnly", fnIsCount(o.nRulesOnly)],
    ["aRefusals", fnIsList(o.aRefusals, fnIsRefusal)], ["aUnread", fnIsList(o.aUnread, fnIsText)],
    ["aHashes", fnIsList(o.aHashes, (x) => fnIsList(x, fnIsText) && x.length === 2)], ["aFolders", fnIsList(o.aFolders, fnIsText)],
    ["oProvenance", o.oProvenance === null || fnIsObject(o.oProvenance)],
    ["oCensus.ledger", fnIsList(c.ledger, fnIsRow)], ["oCensus.hits", fnIsList(c.hits, fnIsHit)],
    ["oCensus.binary_findings", fnIsList(c.binary_findings, (x) => fnIsObject(x) && fnIsText(x.file) && fnIsText(x.kind))],
    ["oCensus.coverage", fnIsObject(c.coverage) && fnIsList(c.coverage.hits_capped, fnIsText)],
  ];
  const sBad = aChecks.find(([, bOk]) => !bOk)?.[0];
  return sBad ? `the VM's report has a wrong or missing ${sBad}` : null;
}

/** One ledger row against the file list: scanned means read, with the same sha256; anything else means unread. */
function fnRowFits(o: LedgerRow, mHash: Map<string, string>, setUnread: Set<string>): boolean {
  if (setUnread.has(o.file) === (o.status === "scanned")) return false;
  if (o.status === "skipped:submodule") return true;
  return mHash.has(o.file) && (o.sha256 === null ? o.status !== "scanned" : o.sha256 === mHash.get(o.file));
}

/** The counts, the hashes, the unread list and the census ledger must all tell the same story. */
function fnStoryProblem(o: iVmReport): string | null {
  const mHash = new Map(o.aHashes);
  const setUnread = new Set(o.aUnread);
  const aRows = o.oCensus.ledger.filter((x) => x.status !== "skipped:excluded_dir");
  const setRows = new Set(aRows.map((x) => x.file));
  if (mHash.size !== o.aHashes.length || setUnread.size !== o.aUnread.length || setRows.size !== aRows.length) return "the VM's report names one file twice";
  if (!aRows.every((x) => fnRowFits(x, mHash, setUnread))) return "the VM's ledger and its file list do not agree";
  if (!o.aUnread.every((s) => mHash.has(s) || setRows.has(s)) || !o.aRefusals.every((x) => mHash.has(x.sFile))) return "the VM's report names a file that is not in its list";
  const aRead = [...mHash].filter(([s]) => !setUnread.has(s));
  if (!aRead.every(([, sHash]) => RX_SHA.test(sHash))) return "the VM's report counts something as read that has no sha256";
  const bAdds = o.nRead === aRead.length && o.nFiles === o.nRead + setUnread.size && o.nRulesOnly === aRead.filter(([s]) => !setRows.has(s)).length;
  return bAdds ? null : "the VM's file count does not add up";
}

/** Why this is not a report to trust, or null. The words are ours: nothing from the report is quoted. */
export function fnReportProblem(o: unknown): string | null {
  if (!fnIsObject(o)) return "the VM's report is not an object";
  return fnNetProblem(o.oNet) ?? fnShapeProblem(o) ?? fnStoryProblem(o as unknown as iVmReport);
}

/** The VM's report line as a report: every string cleaned, every path shown, every field checked. Throws when any is wrong. */
export function fnOpenReport({ aPathIds, ...oRaw }: Record<string, unknown>): iVmReport {
  const o = fnCleanValue({ ...oRaw, oRun: null }) as unknown as iVmReport;
  const sBad = fnNetProblem(o.oNet) ?? fnShapeProblem(o as unknown as Record<string, unknown>) ?? (fnIsList(aPathIds, (x) => fnIsList(x, fnIsText) && x.length === 2) ? null : "the VM's report has a wrong or missing aPathIds");
  if (sBad) throw new VmBoxError(sBad);
  const fnFiles = <T extends { file: string }>(a: T[]): T[] => a.map((x) => ({ ...x, file: fnShown(x.file) }));
  const oReport: iVmReport = {
    ...o, aUnread: o.aUnread.map(fnShown), aFolders: o.aFolders.map(fnShown),
    aHashes: o.aHashes.map(([s, sHash]) => [fnShown(s), sHash]),
    aRefusals: o.aRefusals.map((x) => ({ ...x, sFile: fnShown(x.sFile) })),
    oCensus: { ...o.oCensus, ledger: fnFiles(o.oCensus.ledger), hits: fnFiles(o.oCensus.hits), binary_findings: fnFiles(o.oCensus.binary_findings) },
  };
  const sStory = fnStoryProblem(oReport);
  if (sStory) throw new VmBoxError(sStory);
  const mIds = new Map((aPathIds as [string, string][]).filter(([sId, sPath]) => sId !== sPath && fnShownPath(sPath) === sId));
  Object.defineProperty(oReport, "path_ids", { value: mIds, enumerable: false });
  return oReport;
}

/** What --run gave: an exit code or a signal, and every name that changed. */
export function fnOpenRun(o: Record<string, unknown>): iVmRun {
  const bEnded = (o.sSignal === null && Number.isInteger(o.nExit)) || (o.nExit === null && fnIsText(o.sSignal));
  if (!bEnded || !fnIsList(o.aChanged, fnIsText)) throw new VmBoxError("the VM's account of the script run has the wrong shape");
  return { nExit: o.nExit as number | null, sSignal: fnCleanValue(o.sSignal) as string | null, aChanged: (o.aChanged as string[]).map(fnShown) };
}

/** Refused by a stop rule, or by a run that changed or removed something the repo shipped. */
export function fnIsRefused(oReport: iVmReport): boolean {
  const setShipped = new Set([...oReport.aHashes.map(([s]) => s), ...oReport.aFolders]);
  return oReport.aRefusals.some((o) => o.sLevel === "refuse") || (oReport.oRun?.aChanged ?? []).some((s) => setShipped.has(s));
}

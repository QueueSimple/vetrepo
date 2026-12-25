/**
 * VmScan: what the VM does with the tree once the network is cut. It runs Census, applies the stop
 * rules, names every file read or unread, and sends the report and the text copies. VmGuest calls
 * it inside the VM; the tests call it on their own harmless fixtures.
 *
 * Census decides what counts as read. The stop rules look at more (all text, node_modules too), and
 * a file only they saw is counted apart. Every path sent is a shown path (fnShownPath), so a name
 * here is the name in the census ledger. The VM's memory is its disk too, so only one file is held
 * at a time, and a big one is hashed in pieces and never held at all.
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readFileSync, readlinkSync, readSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { audienceOf, fnIsLfsPointer, type LedgerRow } from "./Census.ts";
import { fnFindRefusals, type iVetFile } from "./Refusals.ts";
import { fnShownPath } from "./SafeOutput.ts";

const N_TEXT_MAX = 4 * 1024 * 1024;
const N_HASH_PIECE = 1024 * 1024;
/** More than the VM can hold: only a file full of holes, made by a script, claims to be this big. */
const N_HASH_MAX = 8 * 1024 ** 3;
const fnSha = (x: Buffer | string) => createHash("sha256").update(x).digest("hex");

/** A stand-in is text whose real content is elsewhere (an LFS pointer, a git symlink): the stop rules see it, no reader gets it. */
interface iTreeText { sPath: string; sShown: string; sFull: string; bStandIn: boolean }
export interface iTree { aText: iTreeText[]; aUnread: string[]; aFolders: string[]; nRead: number; nRulesOnly: number; mHash: Map<string, string>; mIds: Map<string, string> }

/** Every entry below sRoot, folders too, links never followed. The root's own .git only when asked for. A folder that cannot be opened is given a second time, as an entry nobody could read. */
function fnWalk(sRoot: string, bGit: boolean): { sFull: string; bFolder: boolean }[] {
  const aOut: { sFull: string; bFolder: boolean }[] = [];
  const aTodo = [sRoot];
  while (aTodo.length) {
    const sDir = aTodo.pop()!;
    let aEntries;
    try { aEntries = readdirSync(sDir, { withFileTypes: true }); }
    catch (e) { if (sDir === sRoot) throw e; aOut.push({ sFull: sDir, bFolder: false }); continue; }
    for (const o of aEntries) {
      if (o.name === ".git" && sDir === sRoot && o.isDirectory() && !bGit) continue;
      const sFull = join(sDir, o.name);
      aOut.push({ sFull, bFolder: o.isDirectory() });
      if (o.isDirectory()) aTodo.push(sFull);
    }
  }
  return aOut.sort((a, b) => (a.sFull < b.sFull ? -1 : 1));
}

/** The sha256 of a file of any size, a piece at a time. */
function fnHashFile(sFull: string): string {
  const oHash = createHash("sha256");
  const yPiece = Buffer.allocUnsafe(N_HASH_PIECE);
  const nFd = openSync(sFull, "r");
  try { for (let n = readSync(nFd, yPiece, 0, N_HASH_PIECE, null); n > 0; n = readSync(nFd, yPiece, 0, N_HASH_PIECE, null)) oHash.update(yPiece.subarray(0, n)); }
  finally { closeSync(nFd); }
  return oHash.digest("hex");
}

/** One entry's hash, and its bytes when it is a file small enough to be text. One that cannot be read says so; it never ends the scan. */
function fnReadEntry(sFull: string): { sHash: string; yBytes: Buffer | null } {
  try {
    const o = lstatSync(sFull);
    if (o.isSymbolicLink()) return { sHash: `link ${fnSha(readlinkSync(sFull, { encoding: "buffer" }))}`, yBytes: null };
    if (!o.isFile()) return { sHash: "not a file", yBytes: null };
    if (o.size > N_HASH_MAX) return { sHash: `too big to hash: ${o.size}`, yBytes: null };
    if (o.size > N_TEXT_MAX) return { sHash: fnHashFile(sFull), yBytes: null };
    const yBytes = readFileSync(sFull);
    return { sHash: fnSha(yBytes), yBytes };
  } catch { return { sHash: "unreadable", yBytes: null }; }   // the caller names it unread
}

/** Every file with its hash, and whether it was read, as the census ledger says. A file the ledger does not explain is unread. */
export function fnReadTree(sRoot: string, aLedger: LedgerRow[]): iTree {
  const mStatus = new Map(aLedger.map((o) => [o.file, o.status]));
  const setAside = new Set(aLedger.filter((o) => o.status === "skipped:excluded_dir").map((o) => o.file));
  const fnSetAside = (sPath: string) => { for (let s = dirname(sPath); s !== "."; s = dirname(s)) if (setAside.has(`${fnShownPath(s)}/`)) return true; return false; };
  const oTree: iTree = { aText: [], aUnread: [], aFolders: ["./"], nRead: 0, nRulesOnly: 0, mHash: new Map(), mIds: new Map() };
  const setUnread = new Set<string>();
  for (const { sFull, bFolder } of fnWalk(sRoot, false)) {
    const sPath = relative(sRoot, sFull);
    const sShown = fnShownPath(sPath);
    oTree.mIds.set(sShown, sPath);
    if (bFolder) { oTree.aFolders.push(`${sShown}/`); continue; }
    const { sHash, yBytes } = fnReadEntry(sFull);
    if (oTree.mHash.has(sShown)) throw new Error("two names in the repo are not UTF-8 and decode to the same text, so one would hide the other");
    oTree.mHash.set(sShown, sHash);
    const bStandIn = mStatus.get(sShown) === "skipped:git_symlink" || (yBytes !== null && fnIsLfsPointer(yBytes));
    const bText = yBytes !== null && !yBytes.subarray(0, 8192).includes(0);
    if (bText) oTree.aText.push({ sPath, sShown, sFull, bStandIn });
    // No row of its own: read by the stop rules only, and only when Census set its whole folder aside (node_modules, dist).
    const bRulesOnly = !mStatus.has(sShown) && fnSetAside(sPath);
    if (bText && !bStandIn && !yBytes.includes(0) && (bRulesOnly || mStatus.get(sShown) === "scanned")) { oTree.nRead++; if (bRulesOnly) oTree.nRulesOnly++; }
    else setUnread.add(sShown);
  }
  // A submodule is an empty folder, so no file stands for it.
  for (const o of aLedger) if (o.status === "skipped:submodule") setUnread.add(o.file);
  oTree.aUnread = [...setUnread];
  return oTree;
}

/** Every entry as it is now: kind, mode, owner and hash. The root itself, every folder and the repo's own .git are in it. A name that cannot be opened ends it: a change there could not be seen. */
export function fnTreeState(sRoot: string): Map<string, string> {
  return new Map([{ sFull: sRoot, bFolder: true }, ...fnWalk(sRoot, true)].map(({ sFull, bFolder }) => {
    const o = lstatSync(sFull, { throwIfNoEntry: false });
    if (!o) throw new Error("a name in the repo cannot be opened, so a change to it could not be seen");
    const sShown = fnShownPath(relative(sRoot, sFull) || ".");
    const sMode = `${o.mode.toString(8)} ${o.uid}:${o.gid}`;
    return bFolder ? [`${sShown}/`, `folder ${sMode}`] : [sShown, `${sMode} ${fnReadEntry(sFull).sHash}`];
  }));
}

/** Every name added, removed or changed between two states. */
export function fnChanged(mBefore: Map<string, string>, mAfter: Map<string, string>): string[] {
  return [...new Set([...mBefore.keys(), ...mAfter.keys()])].filter((s) => mBefore.get(s) !== mAfter.get(s)).sort();
}

/** What the commits claim about themselves, from Contain's manifest beside the clone. Null for a local folder. */
function fnProvenance(sRoot: string): unknown {
  const sManifest = join(dirname(sRoot), "contain.json");
  return existsSync(sManifest) ? JSON.parse(readFileSync(sManifest, "utf8")).provenance : null;
}

function* fnTexts(aText: iTreeText[]): Generator<iVetFile> {
  for (const o of aText) yield { sPath: o.sPath, sText: readFileSync(o.sFull, "utf8") };
}

export interface iScanJob { sRoot: string; sWork: string; oEnv: NodeJS.ProcessEnv; sCommit: string | null; oNet: object; bTexts: boolean }

/** Scan, send the report, then the text copies. */
export function fnScanTree(oJob: iScanJob, fnSend: (o: unknown) => void): void {
  const sOut = join(oJob.sWork, "census.json");
  const oScan = spawnSync(process.execPath, [join(import.meta.dir, "Census.ts"), oJob.sRoot, "--out", sOut, "--allow-unreadable"], { env: oJob.oEnv, encoding: "utf8", timeout: 240_000, maxBuffer: 64 << 20 });
  if (oScan.status !== 0) throw new Error(`scan failed (exit ${oScan.status}): ${(oScan.stderr ?? "").slice(-300)}`);
  const oCensus = JSON.parse(readFileSync(sOut, "utf8"));
  const oTree = fnReadTree(oJob.sRoot, oCensus.ledger);
  const nFiles = oTree.nRead + oTree.aUnread.length;
  if (nFiles === 0) throw new Error("the tree is empty");
  // The real names behind the odd ones: Census wrote its own, the walk adds the rest.
  const sIds = join(oJob.sWork, "path-ids.json");
  const oIds: Record<string, string> = existsSync(sIds) ? JSON.parse(readFileSync(sIds, "utf8")) : {};
  const aPathIds = [...new Map([...Object.entries(oIds), ...[...oTree.mIds].filter(([sId, sPath]) => sId !== sPath)])];
  const aRefusals = fnFindRefusals(fnTexts(oTree.aText)).map((o) => ({ ...o, sFile: fnShownPath(o.sFile) }));
  fnSend({ sKind: "report", sCommit: oJob.sCommit, oNet: oJob.oNet, nFiles, nRead: oTree.nRead, nRulesOnly: oTree.nRulesOnly, aRefusals, aUnread: oTree.aUnread, aHashes: [...oTree.mHash], aFolders: oTree.aFolders, aPathIds, oProvenance: fnProvenance(oJob.sRoot), oCensus });
  if (!oJob.bTexts) return;
  // Bytes, not text: the copy must hash to the sha256 in the ledger, whatever its encoding.
  for (const o of oTree.aText.filter((x) => !x.bStandIn)) {
    const yBytes = readFileSync(o.sFull);
    fnSend({ sKind: "text", sPath: o.sShown, sSha: oTree.mHash.get(o.sShown), bAgent: audienceOf(o.sPath, yBytes.toString("utf8")).carries_agent_text, sBytes: yBytes.toString("base64") });
  }
}

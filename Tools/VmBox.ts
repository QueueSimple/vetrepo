#!/usr/bin/env bun
/**
 * VmBox: vet an outside repo inside an empty VM that exists only in memory.
 *
 *   bun VmBox.ts <https-repo-url | local-folder> [--ref <sha|tag|branch>] [--run <script in the repo>] [--texts] [--json]
 *
 * The VM has no disk, no shared folder, no login and no secret. Its whole filesystem is a memory
 * image built for this one run from: the kernel, bun, git and VetRepo's own scanner. QEMU itself
 * runs in bwrap, which hides the home folder from it. A remote repo is cloned by the VM through one
 * pipe that reaches one public address on port 443 and nothing else; the pipe is removed before
 * the scan. A local folder is copied in as bytes and the VM never gets a network card.
 *
 * Only a JSON report comes back. The host treats it as hostile: size-capped, parsed, and every
 * string that is not short plain ASCII is replaced by an id. With --texts, a text copy of each
 * readable file comes too, kept only when its bytes hash to the sha256 in the report's ledger.
 *
 * Exit 0 the rules saw nothing (never "safe") · 3 refused · 2 no verdict. When the VM cannot run
 * there is no verdict: nothing falls back to the real machine.
 */
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, closeSync, readdirSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { homedir, release } from "node:os";
import { basename, isAbsolute, join, normalize, relative, resolve } from "node:path";
import { getPaiDir } from "./Paths.ts";
import { fnShownPath, fnSourceProblem, fnWritePathIds, fnWritePrivateFile } from "./SafeOutput.ts";
import { fnErrorText, fnIsRefused, fnOpenReport, fnOpenRun, fnShown, VmBoxError, type iVmReport } from "./VmReport.ts";

const S_QEMU = "/usr/bin/qemu-system-x86_64";
const S_BWRAP = "/usr/bin/bwrap";
const S_NCAT = "/usr/bin/ncat";
const S_CA = "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem";
/** The text copies come as base64, a third longer than the text: this holds 96 MB of it. */
const N_REPORT_MAX = 128 * 1024 * 1024;
const N_RUN_LIMIT_MS = 10 * 60_000;
const N_MEMORY_MB = 4096;

export interface iVmJob { sTarget: string; sRef?: string; sRun?: string; sQemu?: string; sConsole?: string; sTexts?: string }

/** Only an address on the public internet: never this machine, the home network or the tailnet. */
export function fnIsPublicV4(sIp: string): boolean {
  const a = sIp.split(".").map(Number);
  if (a.length !== 4 || a.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [n1, n2] = a;
  return !(n1 === 0 || n1 === 10 || n1 === 127 || n1 >= 224 || (n1 === 100 && n2 >= 64 && n2 < 128) || (n1 === 169 && n2 === 254) || (n1 === 172 && n2 >= 16 && n2 < 32) || (n1 === 192 && (n2 === 168 || n2 === 0)) || (n1 === 198 && (n2 === 18 || n2 === 19)));
}

async function fnRemote(sTarget: string): Promise<{ sHost: string; sIp: string }> {
  const sProblem = fnSourceProblem(sTarget);
  if (sProblem) throw new VmBoxError(sProblem);
  const oUrl = new URL(sTarget);
  if (oUrl.protocol !== "https:" || (oUrl.port && oUrl.port !== "443")) throw new VmBoxError("only https repos on the normal port can be vetted");
  if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(oUrl.hostname)) throw new VmBoxError("the repo host is not a plain name");
  const oFound = (await lookup(oUrl.hostname, { all: true, family: 4 })).find((o) => fnIsPublicV4(o.address));
  if (!oFound) throw new VmBoxError("the repo host has no public address");
  return { sHost: oUrl.hostname, sIp: oFound.address };
}

function fnLibraries(sProgram: string): string[] {
  const sOut = execFileSync("/usr/bin/ldd", [sProgram], { encoding: "utf8" });
  return [...sOut.matchAll(/(?:=>\s+)?(\/\S+)\s+\(0x/g)].map((o) => o[1]);
}

/**
 * Copy a local folder in as it is. A link stays a link and is never followed. A pipe, socket or
 * device becomes an empty pipe of the same name. Both are named unread by the scan in the VM.
 */
export function fnCopyInput(sFrom: string, sTo: string): void {
  mkdirSync(sTo, { recursive: true });
  for (const o of readdirSync(sFrom, { withFileTypes: true })) {
    const [sSource, sCopy] = [join(sFrom, o.name), join(sTo, o.name)];
    try {
      if (o.isDirectory()) fnCopyInput(sSource, sCopy);
      else if (o.isFile()) copyFileSync(sSource, sCopy);
      else if (o.isSymbolicLink()) symlinkSync(readlinkSync(sSource, { encoding: "buffer" }), sCopy);
      else execFileSync("/usr/bin/mkfifo", ["--", sCopy], { stdio: "pipe" });
    } catch (e) {
      if (e instanceof VmBoxError) throw e;
      throw new VmBoxError(`${fnShownPath(o.name)} could not be copied into the VM (${(e as NodeJS.ErrnoException).code ?? "no code"})`);
    }
  }
}

function fnBuildImage(sDir: string, oJob: iVmJob, sHost: string | null): { sKernel: string; sImage: string } {
  const sModules = `/usr/lib/modules/${release()}`;
  const sKernel = join(sDir, "vmlinuz");
  copyFileSync(join(sModules, "vmlinuz"), sKernel);
  const sRoot = join(sDir, "root");
  for (const s of ["usr/bin", "usr/lib64", "usr/libexec/git-core", "etc", "vm", "work", "proc", "sys", "dev", "tmp", "input"]) mkdirSync(join(sRoot, s), { recursive: true });
  const fnPut = (sFrom: string, sTo: string) => copyFileSync(realpathSync(sFrom), join(sRoot, sTo));
  fnPut(process.execPath, "usr/bin/bun");
  const setLibs = new Set(fnLibraries(process.execPath));
  // Bun reads /proc before its first line runs, so a shell mounts it and then becomes Bun.
  for (const s of ["bash", "mount"]) { fnPut(`/usr/bin/${s}`, `usr/bin/${s}`); for (const sLib of fnLibraries(`/usr/bin/${s}`)) setLibs.add(sLib); }
  writeFileSync(join(sRoot, "vm/start"), "#!/usr/bin/bash\nfor s in proc:proc sysfs:sys devtmpfs:dev tmpfs:tmp; do /usr/bin/mount -t ${s%%:*} ${s%%:*} /${s##*:}; done\nexec /usr/bin/bun /vm/VmGuest.ts\n", { mode: 0o755 });
  if (sHost) {
    for (const [sFrom, sTo] of [["/usr/bin/git", "usr/bin/git"], ["/usr/libexec/git-core/git-remote-https", "usr/libexec/git-core/git-remote-https"]]) {
      fnPut(sFrom, sTo);
      for (const s of fnLibraries(sFrom)) setLibs.add(s);
    }
    fnPut(S_CA, "vm/ca.pem");
    fnPut(join(sModules, "kernel/drivers/net/ethernet/intel/e1000/e1000.ko.xz"), "vm/e1000.ko.xz");
    writeFileSync(join(sRoot, "etc/hosts"), `127.0.0.1 localhost\n10.0.2.100 ${sHost}\n`);
    writeFileSync(join(sRoot, "etc/nsswitch.conf"), "hosts: files\n");
  }
  for (const s of setLibs) fnPut(s, join("usr/lib64", basename(s)));
  execFileSync("/usr/bin/ln", ["-s", "usr/lib64", join(sRoot, "lib64")]);
  execFileSync("/usr/bin/ln", ["-s", "usr/bin", join(sRoot, "bin")]);
  writeFileSync(join(sRoot, "etc/passwd"), "root:x:0:0::/tmp:/bin/false\n");
  for (const s of readdirSync(import.meta.dir)) if (s.endsWith(".ts") && !s.endsWith(".test.ts")) copyFileSync(join(import.meta.dir, s), join(sRoot, "vm", s));
  writeFileSync(join(sRoot, "vm/job.json"), JSON.stringify({ sSource: sHost ? oJob.sTarget : null, sRef: oJob.sRef ?? null, sRun: oJob.sRun ?? null, bTexts: Boolean(oJob.sTexts) }));
  if (!sHost) fnCopyInput(realpathSync(oJob.sTarget), join(sRoot, "input"));
  const sImage = join(sDir, "image.cpio");
  const nOut = openSync(sImage, "w", 0o600);
  const oList = spawnSync("/usr/bin/find", [".", "-print0"], { cwd: sRoot, maxBuffer: 256 << 20 });
  const oPack = spawnSync("/usr/bin/cpio", ["--null", "-o", "-H", "newc", "-R", "0:0", "--quiet"], { cwd: sRoot, input: oList.stdout, stdio: ["pipe", nOut, "pipe"], maxBuffer: 8 << 20 });
  closeSync(nOut);
  if (oList.status !== 0 || oPack.status !== 0) throw new VmBoxError(`the VM image could not be built (find exit ${oList.status}, cpio exit ${oPack.status})`);
  return { sKernel, sImage };
}

function fnCommand(sDir: string, sQemu: string, sIp: string | null, bConsole: boolean): string[] {
  const aBox = ["--unshare-all", ...(sIp ? ["--share-net"] : []), "--die-with-parent", "--new-session", "--clearenv", "--cap-drop", "ALL",
    "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm",
    "--tmpfs", "/tmp", "--ro-bind", join(sDir, "vmlinuz"), "/box/vmlinuz", "--ro-bind", join(sDir, "image.cpio"), "/box/image.cpio", "--bind", join(sDir, "control"), "/box/control", "--chdir", "/tmp"];
  const aNet = sIp
    ? ["-netdev", `user,id=net0,restrict=on,ipv6=off,guestfwd=tcp:10.0.2.100:443-cmd:${S_NCAT} ${sIp} 443`, "-device", "e1000,netdev=net0,id=nic0,romfile="]
    : ["-nic", "none"];
  return [S_BWRAP, ...aBox, sQemu, "-nodefaults", "-no-user-config", "-no-reboot", "-display", "none", "-machine", "q35,accel=kvm,usb=off,vmport=off", "-cpu", "host", "-smp", "2", "-m", String(N_MEMORY_MB),
    "-kernel", "/box/vmlinuz", "-initrd", "/box/image.cpio", "-append", `rdinit=/vm/start ${bConsole ? "console=ttyS0 loglevel=4" : "quiet loglevel=0"} panic=-1`,
    ...(bConsole ? ["-serial", "file:/box/control/console"] : []),
    "-device", "virtio-serial-pci", "-chardev", "stdio,id=report,signal=off", "-device", "virtserialport,chardev=report,name=report",
    "-qmp", "unix:/box/control/qmp,server=on,wait=off", ...aNet];
}

/** Pull the plug: drop the link, then remove the network pipe. Any refusal ends the run. */
function fnCutNetwork(sSocket: string): Promise<void> {
  return new Promise((fnOk, fnFail) => {
    const aAsk = [{ execute: "qmp_capabilities" }, { execute: "set_link", arguments: { name: "nic0", up: false } }, { execute: "netdev_del", arguments: { id: "net0" } }];
    const oSock = connect(sSocket);
    let sBuf = "";
    let nDone = 0;
    const oTimer = setTimeout(() => { oSock.destroy(); fnFail(new VmBoxError("the VM did not confirm the network cut")); }, 10_000);
    oSock.on("error", (e) => { clearTimeout(oTimer); fnFail(e); });
    oSock.setEncoding("utf8").on("data", (sPart) => {
      sBuf += String(sPart);
      const aLines = sBuf.split("\n");
      sBuf = aLines.pop() ?? "";
      for (const s of aLines.filter((x) => x.trim())) {
        const o = JSON.parse(s) as { QMP?: unknown; return?: unknown; error?: unknown };
        if (o.error) { clearTimeout(oTimer); oSock.destroy(); fnFail(new VmBoxError(`network cut refused: ${JSON.stringify(o.error)}`)); return; }
        if (o.QMP) oSock.write(JSON.stringify(aAsk[0]) + "\n");
        if (!("return" in o)) continue;
        nDone++;
        if (nDone < aAsk.length) oSock.write(JSON.stringify(aAsk[nDone]) + "\n");
        else { clearTimeout(oTimer); oSock.end(); fnOk(); return; }
      }
    });
  });
}

function fnCheckTools(sQemu: string): void {
  const aMissing = [sQemu, S_BWRAP, "/dev/kvm", "/usr/bin/cpio", `/usr/lib/modules/${release()}/vmlinuz`].filter((s) => !existsSync(s));
  if (aMissing.length) throw new VmBoxError(`the VM cannot start, missing: ${aMissing.join(", ")}. Nothing was vetted and nothing ran on this machine.`);
}

/**
 * Why this local folder cannot be vetted, or null. The VM image is built under sCache, so a folder
 * that holds sCache would be copied into itself without end.
 */
export function fnInputProblem(sTarget: string, sCache: string): string | null {
  if (!existsSync(sTarget) || !lstatSync(sTarget).isDirectory()) return "the target is not an https repo or a folder on this machine";
  const sWay = relative(realpathSync(sTarget), realpathSync(sCache));
  return sWay === ".." || sWay.startsWith("../") ? null : "the folder holds VmBox's own work folder, so it would be copied into itself: name the one folder to vet";
}

export async function fnVetInVm(oJob: iVmJob): Promise<iVmReport> {
  const sQemu = oJob.sQemu ?? S_QEMU;
  const bRemote = /^[a-z][a-z0-9+.-]*:/i.test(oJob.sTarget);
  if (oJob.sRef && !bRemote) throw new VmBoxError("--ref works only with an https repo: a local folder is vetted as it is on disk now, so check out the version you want first");
  if (oJob.sRun && (isAbsolute(oJob.sRun) || normalize(oJob.sRun).startsWith(".."))) throw new VmBoxError("--run names a script inside the repo");
  const sCache = join(homedir(), ".cache", "vetrepo-vm");
  mkdirSync(sCache, { recursive: true, mode: 0o700 });
  const sBadInput = bRemote ? null : fnInputProblem(oJob.sTarget, sCache);
  if (sBadInput) throw new VmBoxError(sBadInput);
  fnCheckTools(sQemu);
  const oRemote = bRemote ? await fnRemote(oJob.sTarget) : null;
  const sDir = mkdtempSync(join(sCache, "run-"));
  try {
    mkdirSync(join(sDir, "control"));
    fnBuildImage(sDir, oJob, oRemote?.sHost ?? null);
    const [sBin, ...aArgs] = fnCommand(sDir, sQemu, oRemote?.sIp ?? null, Boolean(oJob.sConsole));
    return await fnTalk(spawn(sBin, aArgs, { stdio: ["pipe", "pipe", "pipe"], env: {} }), join(sDir, "control", "qmp"), oJob.sTexts ?? null, Boolean(oJob.sRun));
  } finally {
    // Kernel messages, only when a person asks for them to debug a VM that will not start.
    if (oJob.sConsole && existsSync(join(sDir, "control", "console"))) copyFileSync(join(sDir, "control", "console"), oJob.sConsole);
    rmSync(sDir, { recursive: true, force: true });
  }
}

/**
 * A text copy for the readers that have no tools: always <sha256>.txt, so nothing here can load as
 * a CLAUDE.md, a skill or code. Files an agent would load go under agents/. The bytes must hash to
 * the sha256 the report gives that file, so a copy is the scanned file or it is not kept.
 */
function fnKeepText(sTexts: string, o: Record<string, unknown>, mKnown: Map<string, string>): void {
  const sSha = String(o.sSha);
  const yBytes = Buffer.from(String(o.sBytes), "base64");
  if (mKnown.get(fnShown(o.sPath)) !== sSha || createHash("sha256").update(yBytes).digest("hex") !== sSha) throw new VmBoxError("the VM sent a text that is not in its report");
  const sInto = join(sTexts, o.bAgent === true ? "agents" : "other");
  mkdirSync(sInto, { recursive: true, mode: 0o700 });
  fnWritePrivateFile(join(sInto, `${sSha}.txt`), yBytes);
}

/** Cut the stream into lines at the newline byte, and decode whole lines only: a character split between two chunks stays whole. */
function fnLineReader(fnLine: (s: string) => void): (y: Buffer) => void {
  let aHeld: Buffer[] = [];
  return (y) => {
    let nFrom = 0;
    for (let n = y.indexOf(10); n >= 0; n = y.indexOf(10, nFrom)) {
      const sLine = Buffer.concat([...aHeld, y.subarray(nFrom, n)]).toString("utf8");
      aHeld = [];
      nFrom = n + 1;
      fnLine(sLine);
    }
    if (nFrom < y.length) aHeld.push(y.subarray(nFrom));
  };
}

/** Listen to one VM until it ends. A line that is not due is no verdict, and so is a script run that was asked for and never told of. Exported so a test can put a stand-in at the other end of the pipe. */
export function fnTalk(oVm: ReturnType<typeof spawn>, sSocket: string, sTexts: string | null, bRun = false): Promise<iVmReport> {
  return new Promise((fnOk, fnFail) => {
    let oReport: iVmReport | null = null;
    let sError = "";
    let sFault = "";
    let nBytes = 0;
    let bDone = false;
    let mKnown = new Map<string, string>();
    if (sTexts) mkdirSync(sTexts, { recursive: true, mode: 0o700 });
    const fnStop = (s: string) => { sFault ||= s; oVm.kill("SIGKILL"); };
    const oTimer = setTimeout(() => fnStop("the VM ran past its time limit"), N_RUN_LIMIT_MS);
    const fnTry = (fnDo: () => void) => { try { fnDo(); } catch (e) { fnStop(e instanceof VmBoxError ? e.message : "the VM sent a report of the wrong shape"); } };
    const fnLine = (sLine: string) => {
      let o: Record<string, unknown>;
      try { o = Object(JSON.parse(sLine)) as Record<string, unknown>; } catch { return fnStop("the VM sent something that is not a report"); }
      if (o.sKind === "fetched") fnCutNetwork(sSocket).then(() => oVm.stdin!.write("cut\n"), (e: Error) => fnStop(e.message));
      else if (o.sKind === "report" && !oReport) fnTry(() => { oReport = fnOpenReport(o); mKnown = new Map(oReport.aHashes); });
      else if (o.sKind === "text" && oReport && sTexts) fnTry(() => fnKeepText(sTexts, o, mKnown));
      else if (o.sKind === "run" && bRun && oReport && !oReport.oRun) fnTry(() => { oReport!.oRun = fnOpenRun(o); });
      else if (o.sKind === "error") fnStop(`inside the VM: ${String(o.sError).replace(/[^\x20-\x7e]+/g, " ").slice(0, 600)}`);
      else if (o.sKind === "done" && oReport && (!bRun || oReport.oRun)) bDone = true;
      else fnStop("the VM sent a line that was not due");
    };
    const fnTake = fnLineReader(fnLine);
    oVm.stdout!.on("data", (y: Buffer) => {
      nBytes += y.length;
      if (nBytes > N_REPORT_MAX) return fnStop("the VM sent too much");
      fnTake(y);
    });
    oVm.stderr!.setEncoding("utf8").on("data", (s: string) => { sError = (sError + s).slice(-600); });
    oVm.stdin!.on("error", () => { /* the VM ended first: the close handler reports it */ });
    oVm.on("error", (e) => { sFault ||= e.message; });
    oVm.on("close", (nCode) => {
      clearTimeout(oTimer);
      if (sFault) fnFail(new VmBoxError(sFault));
      else if (!oReport || !bDone) fnFail(new VmBoxError(`the VM ended with no full report (exit ${nCode}) ${sError}`.trim()));
      else fnOk(oReport);
    });
  });
}

const fnFlag = (aArgv: string[], sName: string): string | undefined => {
  const n = aArgv.indexOf(sName);
  if (n < 0) return undefined;
  if (!aArgv[n + 1] || aArgv[n + 1].startsWith("--")) throw new VmBoxError(`${sName} needs a value`);
  return aArgv[n + 1];
};

/** A new folder for one run. The random end keeps two vets of the same name in the same second apart. */
export function fnNewRunFolder(sTarget: string): string {
  const sSlug = basename(sTarget).toLowerCase().replace(/\.git$/, "").replace(/[^a-z0-9._-]+/g, "-").slice(0, 60) || "repo";
  const sWork = join(getPaiDir(), "MEMORY", "WORK", "vetrepo");
  mkdirSync(sWork, { recursive: true, mode: 0o700 });
  return mkdtempSync(join(sWork, `${sSlug}-vm-${new Date().toISOString().replace(/\D/g, "").slice(0, 14)}-`));
}

/** What a run prints. With --json, stdout is the report and nothing else; the path goes to stderr. */
export function fnPrinted(oReport: iVmReport, sFile: string, bJson: boolean): { sOut: string; sErr: string } {
  if (bJson) return { sOut: JSON.stringify(oReport), sErr: `report: ${sFile}` };
  const nLeads = oReport.aRefusals.length;
  const sSaw = nLeads ? `NO STOP, ${nLeads} LEAD(S) TO READ` : "SAW NOTHING";
  const a = [`${fnIsRefused(oReport) ? "REFUSED" : `${sSaw} (this does not mean safe)`}: ${oReport.nRead} of ${oReport.nFiles} files read in the VM, ${oReport.aUnread.length} not read${oReport.sCommit ? `, commit ${oReport.sCommit}` : ""}`];
  for (const o of oReport.aRefusals) a.push(`  ${o.sLevel === "refuse" ? "STOP" : "look"}  ${o.sFile}:${o.nLine}  ${o.sRule}: ${o.sWhy}`);
  if (oReport.oRun) a.push(`  run: exit ${oReport.oRun.nExit ?? oReport.oRun.sSignal}, files changed by it: ${oReport.oRun.aChanged.join(", ") || "none"}`);
  if (oReport.nRulesOnly) a.push(`  read by the stop rules only (${oReport.nRulesOnly}): they sit in a folder Census sets aside, such as node_modules`);
  if (oReport.aUnread.length) a.push(`  not read (${oReport.aUnread.length}): ${oReport.aUnread.slice(0, 10).join(", ")}${oReport.aUnread.length > 10 ? ", and more in the report" : ""}`);
  return { sOut: [...a, `report: ${sFile}`].join("\n"), sErr: "" };
}

async function fnMain(aArgv: string[]): Promise<number> {
  const sTarget = aArgv[0];
  if (!sTarget || sTarget.startsWith("--")) { console.error("usage: bun VmBox.ts <https-repo-url|folder> [--ref <ref>] [--run <script>] [--texts] [--json] [--console <debug-file>]"); return 2; }
  const oJob: iVmJob = { sTarget, sRef: fnFlag(aArgv, "--ref"), sRun: fnFlag(aArgv, "--run"), sConsole: fnFlag(aArgv, "--console") };
  const sDir = fnNewRunFolder(sTarget);
  const oReport = await fnVetInVm({ ...oJob, sTexts: aArgv.includes("--texts") ? join(sDir, "texts") : undefined });
  const bRefused = fnIsRefused(oReport);
  const sFile = resolve(sDir, "report.json");
  fnWritePrivateFile(sFile, JSON.stringify({ sTarget, bRefused, ...oReport }, null, 2) + "\n");
  fnWritePathIds(sDir, oReport.path_ids ?? new Map());
  const { sOut, sErr } = fnPrinted(oReport, sFile, aArgv.includes("--json"));
  console.log(sOut);
  if (sErr) console.error(sErr);
  return bRefused ? 3 : 0;
}

if (import.meta.main) {
  try { process.exit(await fnMain(process.argv.slice(2))); }
  catch (e) { console.error(`NO VERDICT: ${e instanceof VmBoxError ? e.message : fnErrorText(e)}`); process.exit(2); }
}

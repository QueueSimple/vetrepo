/**
 * VmGuest: process 1 inside the throwaway VM that VmBox.ts boots. Never run it on a real machine:
 * it loads a driver and powers the machine off, so it refuses unless it is process 1.
 *
 * Order: bring the one-host network up (only for a remote repo) -> clone -> ask the host to cut
 * the network -> prove it is cut -> scan and send the report (VmScan.ts) -> optionally run one named script and
 * compare every file and folder before and after -> power off. Candidate code can only run in that last step,
 * after the scan report has left.
 */
import { dlopen, FFIType, ptr } from "bun:ffi";
import { closeSync, lstatSync, openSync, readFileSync, readSync, writeSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fnErrorText } from "./VmReport.ts";
import { fnChanged, fnScanTree, fnTreeState } from "./VmScan.ts";

interface iJob { sSource: string | null; sRef: string | null; sRun: string | null; bTexts: boolean }
const S_GATE = "10.0.2.100";

if (process.pid !== 1) { console.error("VmGuest runs only as process 1 inside VmBox"); process.exit(2); }

const { symbols: C } = dlopen("libc.so.6", {
  socket: { args: [FFIType.i32, FFIType.i32, FFIType.i32], returns: FFIType.i32 },
  ioctl: { args: [FFIType.i32, FFIType.u64, FFIType.ptr], returns: FFIType.i32 },
  syscall: { args: [FFIType.i64, FFIType.i64, FFIType.ptr, FFIType.i64], returns: FFIType.i64 },
  reboot: { args: [FFIType.i32], returns: FFIType.i32 },
});
const fnC = (s: string) => Buffer.from(s + "\0");

let nPort = -1;
const fnSend = (o: unknown) => {
  const y = Buffer.from(JSON.stringify(o) + "\n");
  for (let n = 0; n < y.length;) n += writeSync(nPort, y, n, y.length - n);
};
function fnWaitFor(sWord: string): void {
  const y = Buffer.alloc(64);
  let s = "";
  while (!s.includes(sWord + "\n")) { const n = readSync(nPort, y, 0, 64, null); if (n > 0) s += y.toString("latin1", 0, n); else Bun.sleepSync(20); }
}

function fnNetworkUp(): void {
  const nMod = openSync("/vm/e1000.ko.xz", "r");
  const yArgs = fnC("");
  // 313 is finit_module; flag 4 is MODULE_INIT_COMPRESSED_FILE.
  if (Number(C.syscall(313, nMod, ptr(yArgs), 4)) !== 0) throw new Error("network driver did not load");
  closeSync(nMod);
  const nSock = C.socket(2, 2, 0);
  for (const [sIf, aIp] of [["lo", [127, 0, 0, 1]], ["eth0", [10, 0, 2, 15]]] as const) {
    const yReq = Buffer.alloc(40);
    yReq.write(sIf, 0, "latin1");
    yReq.writeUInt16LE(2, 16);
    aIp.forEach((n, i) => { yReq[20 + i] = n; });
    let nRc = -1;
    for (let i = 0; i < 100 && nRc !== 0; i++) { nRc = C.ioctl(nSock, 0x8916, ptr(yReq)); if (nRc !== 0) Bun.sleepSync(20); }
    if (nRc !== 0) throw new Error(`no address on ${sIf}`);
    if (sIf === "eth0") {
      yReq.fill(0, 16);
      yReq.writeUInt16LE(2, 16);
      [255, 255, 255, 0].forEach((n, i) => { yReq[20 + i] = n; });
      C.ioctl(nSock, 0x891c, ptr(yReq));
    }
    yReq.fill(0, 16);
    yReq.writeUInt16LE(0x41, 16);
    if (C.ioctl(nSock, 0x8914, ptr(yReq)) !== 0) throw new Error(`${sIf} did not start`);
  }
}

const fnCanConnect = (sHost: string, nTo: number): Promise<boolean> => new Promise((fnDone) => {
  const oSock = connect({ host: sHost, port: nTo });
  const fnEnd = (b: boolean) => { oSock.destroy(); fnDone(b); };
  oSock.once("connect", () => fnEnd(true));
  oSock.once("error", () => fnEnd(false));
  setTimeout(() => fnEnd(false), 2500);
});

async function fnMain(): Promise<void> {
  for (let i = 0; i < 200 && nPort < 0; i++) { try { nPort = openSync("/dev/vport0p1", "r+"); } catch { Bun.sleepSync(10); } }
  const oJob = JSON.parse(readFileSync("/vm/job.json", "utf8")) as iJob;
  const oEnv = { PATH: "/usr/bin", HOME: "/tmp", PAI_DIR: "/work", VETREPO_IN_VM: "1", LANG: "C.UTF-8", GIT_SSL_CAINFO: "/vm/ca.pem", GIT_TERMINAL_PROMPT: "0" };
  let sRoot = "/input";
  let sCommit: string | null = null;

  if (oJob.sSource) {
    fnNetworkUp();
    const aArgs = ["/vm/Contain.ts", oJob.sSource, ...(oJob.sRef ? ["--ref", oJob.sRef] : [])];
    const oGet = spawnSync("/usr/bin/bun", aArgs, { env: oEnv, encoding: "utf8", timeout: 240_000, maxBuffer: 8 << 20 });
    if (oGet.status !== 0) throw new Error(`download failed (exit ${oGet.status}): ${(oGet.stderr ?? "").slice(-300)}`);
    sRoot = /CONTAINED ok: (.+)/.exec(oGet.stdout)?.[1]?.trim() ?? "";
    sCommit = /commit: ([0-9a-f]{40,64})/.exec(oGet.stdout)?.[1] ?? null;
    if (!sRoot || !sCommit) throw new Error("download gave no commit");
    fnSend({ sKind: "fetched" });
    fnWaitFor("cut");
    if (await fnCanConnect(S_GATE, 443)) throw new Error("the network was still open after the cut");
  }
  const oNet = { bGate: await fnCanConnect(S_GATE, 443), bHost: await fnCanConnect("10.0.2.2", 22), bInternet: await fnCanConnect("1.1.1.1", 443) };

  fnScanTree({ sRoot, sWork: "/work", oEnv, sCommit, oNet, bTexts: oJob.bTexts }, fnSend);

  if (oJob.sRun) {
    if (!lstatSync(join(sRoot, oJob.sRun), { throwIfNoEntry: false })?.isFile()) throw new Error("--run names no file in the repo");
    const mBefore = fnTreeState(sRoot);
    const oRun = spawnSync("/usr/bin/bun", [join(sRoot, oJob.sRun)], { cwd: sRoot, env: oEnv, stdio: "ignore", timeout: 45_000, killSignal: "SIGKILL" });
    fnSend({ sKind: "run", nExit: oRun.status, sSignal: oRun.signal, aChanged: fnChanged(mBefore, fnTreeState(sRoot)) });
  }
  fnSend({ sKind: "done" });
}

try { await fnMain(); } catch (e) { if (nPort >= 0) fnSend({ sKind: "error", sError: fnErrorText(e) }); }
Bun.sleepSync(100);
C.reboot(0x4321fedc);

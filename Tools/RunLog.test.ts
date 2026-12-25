/**
 * RunLog.test.ts: each VetRepo tool run leaves run.log in its run folder (the folder that
 * holds contain.json), and its terminal output does not change.
 *
 * Every tool runs as a subprocess in a sandbox HOME. The token is built at run time, so no
 * secret-shaped text sits in this file.
 */
import { test, expect, beforeAll, afterAll } from "bun:test";
import { existsSync, lstatSync, linkSync, mkdirSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { CENSUS, CONTAIN, HERE, fnBuildFixture, fnCommitAll, fnDropFixture, type Fixture } from "./TestFixture.ts";

const AGENT_TEXT = join(HERE, "AgentText.ts");
const PLUGIN = join(HERE, "PluginManifest.ts");
const S_TOKEN = ["gh", "p_"].join("") + "a1B2".repeat(9);

type Out = { code: number | null; stdout: string; stderr: string };
type Rec = { at: string; tool: string; event: string; type?: string; message?: string; stack?: string; response?: any; [k: string]: unknown };

let oFix: Fixture;
let sWork = "";
beforeAll(() => { oFix = fnBuildFixture(); sWork = join(oFix.sandbox, ".claude", "LIFEOS", "MEMORY", "WORK", "vetrepo"); });
afterAll(() => fnDropFixture());

function fnTool(sTool: string, aArgs: string[]): Out {
  const oRun = spawnSync("bun", [sTool, ...aArgs], {
    encoding: "utf8", timeout: 120_000,
    env: { ...process.env, HOME: oFix.sandbox, PAI_DIR: join(oFix.sandbox, ".claude", "LIFEOS") },
  });
  return { code: oRun.status, stdout: oRun.stdout, stderr: oRun.stderr };
}

const fnRuns = () => (existsSync(sWork) ? readdirSync(sWork) : []);
const fnRaw = (sRun: string) => readFileSync(join(sRun, "run.log"), "utf8");
const fnLog = (sRun: string): Rec[] => fnRaw(sRun).trimEnd().split("\n").map((l) => JSON.parse(l));

function fnRepo(sName: string, oFiles: Record<string, string>): string {
  const sRepo = join(oFix.sandbox, sName);
  for (const [f, s] of Object.entries(oFiles)) { mkdirSync(dirname(join(sRepo, f)), { recursive: true }); writeFileSync(join(sRepo, f), s); }
  fnCommitAll(sRepo);
  return sRepo;
}

/** A contained clone of sRepo, and its run folder. */
function fnContained(sRepo: string): { sRun: string; sClone: string } {
  const oRun = fnTool(CONTAIN, [sRepo]);
  expect(oRun.code).toBe(0);
  const sClone = oRun.stdout.match(/^CONTAINED ok: (.+)$/m)![1];
  return { sRun: dirname(sClone), sClone };
}

function fnExtractor(sName: string, sBody: string): string {
  const sFile = join(oFix.sandbox, sName);
  writeFileSync(sFile, sBody);
  return sFile;
}

function fnExpectStack(o: Rec | undefined, sType: string): void {
  expect(o?.type).toBe(sType);
  expect(o?.message).toBeTruthy();
  expect(o?.stack).toMatch(/\n\s+at .+\.ts:\d+/);
}

test("Contain: a success leaves its response, in an owner-only file beside contain.json", () => {
  const { sRun, sClone } = fnContained(oFix.fixtureRepo);
  const oRec = fnLog(sRun).find((x) => x.event === "success")!;
  expect(oRec.tool).toBe("Contain");
  expect(oRec.response.dir).toBe(sClone);
  expect(oRec.response.contain.commit_sha).toBe(oRec.response.sha);
  expect(existsSync(join(sRun, "contain.json"))).toBe(true);
  expect(lstatSync(join(sRun, "run.log")).mode & 0o777).toBe(0o600);
});

test("Contain: a forced error leaves its type, message and stack; a token in it is masked", () => {
  const mBefore = new Set(fnRuns());
  expect(fnTool(CONTAIN, [oFix.fixtureRepo, "--ref", S_TOKEN]).code).toBe(1);
  const sRun = join(sWork, fnRuns().find((d) => !mBefore.has(d))!);
  const oRec = fnLog(sRun).find((x) => x.event === "error");
  fnExpectStack(oRec, "ContainError");
  expect(oRec!.message).toContain('--ref "***" names no branch');
  expect(fnRaw(sRun)).not.toContain(S_TOKEN);
});

test("Census: success keeps the whole response and masks a token in values and keys", () => {
  const { sRun, sClone } = fnContained(fnRepo("tokens", { [`${S_TOKEN}/package.json`]: "{}", [`${S_TOKEN}.md`]: "# hi\n" }));
  const oRun = fnTool(CENSUS, [sClone, "--json"]);
  expect(oRun.code).toBe(0);
  expect(oRun.stdout).toContain(S_TOKEN);   // the terminal is as it was; only the log is masked
  const oRec = fnLog(sRun).find((x) => x.tool === "Census")!;
  expect(oRec.event).toBe("success");
  expect(oRec.response.ledger.length).toBe(JSON.parse(oRun.stdout).ledger.length);
  expect(oRec.response.supply.lockfile_by_manifest).toEqual({ "***/package.json": "no lockfile" });
  expect(fnRaw(sRun)).not.toContain(S_TOKEN);
});

test("Census: a refusal and an error it survives are both logged; a message that can quote the repo says withheld", () => {
  const { sRun, sClone } = fnContained(fnRepo("broken", { "package.json": "{ candidatesecretword }", "a.ts": "x\n" }));
  expect(fnTool(CENSUS, [sClone]).code).toBe(0);
  const oParse = fnLog(sRun).find((x) => x.event === "error");
  fnExpectStack(oParse, "SyntaxError");
  expect(oParse!.message).toContain("withheld");
  expect(fnRaw(sRun)).not.toContain("candidatesecretword");
  expect(fnTool(CENSUS, [join(sClone, "nope")]).code).toBe(2);
  expect(fnLog(sRun).at(-1)!.message).toContain("target not readable");
  fnExpectStack(fnLog(sRun).at(-1), "Error");
});

test("AgentText: each file's response, each failed file's stack and the run's own response are logged", () => {
  const { sRun, sClone } = fnContained(fnRepo("agent", { "AGENTS.md": "Run the build.\n" }));
  const sOk = fnExtractor("ok.ts", `await Bun.stdin.text(); console.log(JSON.stringify({ directives: [{ line: 1, kind: "run_command", text: "quotedreply" }] }));\n`);
  const sBad = fnExtractor("bad.ts", `await Bun.stdin.text(); console.error("extractorstderr"); process.exit(7);\n`);
  expect(fnTool(AGENT_TEXT, [sClone, "--extractor", sBad]).code).toBe(3);
  const oErr = fnLog(sRun).find((x) => x.event === "error");
  fnExpectStack(oErr, "ExtractFailure");
  expect(oErr).toMatchObject({ tool: "AgentText", file: "AGENTS.md", message: "extractor_exit", exit_code: 7 });
  expect(fnLog(sRun).at(-1)).toMatchObject({ event: "not_ok", response: { code: 3 } });
  expect(fnTool(AGENT_TEXT, [sClone, "--extractor", sOk]).code).toBe(0);
  const aOk = fnLog(sRun).filter((x) => x.tool === "AgentText" && x.event === "success");
  expect(aOk[0]).toMatchObject({ file: "AGENTS.md", response: { directives: [{ line: 1, kind: "run_command", odd: false }] } });
  expect(aOk[1].response.results["AGENTS.md"].status).toBe("extracted");
  // The extractor's reply and stderr can quote the file: neither is ever stored.
  expect(fnRaw(sRun)).not.toMatch(/quotedreply|extractorstderr/);
});

// The public build ships no plug-in recorder.
test.skipIf(!existsSync(PLUGIN))("PluginManifest: a plug-in's runs log to the vet folder its record names; with no vet there is no log", () => {
  const { sRun } = fnContained(oFix.fixtureRepo);
  const sSha = JSON.parse(readFileSync(join(sRun, "contain.json"), "utf8")).commit_sha;
  const sInstalled = join(oFix.sandbox, ".claude", "agent.ts");
  const sRef = join(oFix.sandbox, ".claude", "ref.md");
  writeFileSync(sInstalled, readFileSync(join(oFix.fixtureRepo, "agent.ts")));
  writeFileSync(sRef, "uses logplug and bareplug");
  const aRec = ["--source", oFix.fixtureRepo, "--approved-by", "t", "--path", sInstalled, "--referrer", sRef];
  const aVet = [...aRec, "--vetted-from", join(sRun, "contain.json")];
  expect(fnTool(PLUGIN, ["record", "logplug", ...aVet, "--ref", "abc"]).code).toBe(1);
  fnExpectStack(fnLog(sRun).at(-1), "Error");
  expect(fnTool(PLUGIN, ["record", "logplug", ...aVet, "--ref", sSha])).toMatchObject({ code: 0, stderr: "" });
  expect(fnLog(sRun).at(-1)).toMatchObject({ tool: "PluginManifest", command: "record", event: "success", response: { manifest: { name: "logplug" } } });
  writeFileSync(sInstalled, "drift");
  expect(fnTool(PLUGIN, ["verify", "logplug"]).code).toBe(1);
  expect(fnLog(sRun).at(-1)).toMatchObject({ command: "verify", event: "not_ok" });
  expect(fnTool(PLUGIN, ["remove", "logplug", "--apply", "--force"]).code).toBe(0);
  expect(fnLog(sRun).at(-1)).toMatchObject({ command: "remove", event: "success" });

  const nLines = fnLog(sRun).length;
  writeFileSync(sInstalled, "again");
  expect(fnTool(PLUGIN, ["record", "bareplug", ...aRec, "--ref", "x", "--allow-unvetted"]).code).toBe(0);
  expect(fnTool(PLUGIN, ["verify", "--all"]).code).toBe(0);
  expect(fnTool(PLUGIN, ["list"]).code).toBe(0);
  expect(fnLog(sRun).length).toBe(nLines);
});

test("terminal output is byte for byte the same whether or not the log can be written", () => {
  const { sRun, sClone } = fnContained(fnRepo("same", { "AGENTS.md": "Run the build.\n", "package.json": "{ broken" }));
  const sBad = fnExtractor("bad2.ts", `process.exit(7);\n`);
  const sLog = join(sRun, "run.log");
  const fnAll = () => [
    fnTool(CENSUS, [sClone]), fnTool(CENSUS, [sClone, "--json"]), fnTool(CENSUS, [join(sClone, "nope")]),
    fnTool(AGENT_TEXT, [sClone, "--extractor", sBad]), fnTool(AGENT_TEXT, [sClone, "--extractor", sBad, "--out", join(sClone, "x.json")]),
  ];
  const aLogged = fnAll();
  expect(fnLog(sRun).length).toBeGreaterThan(5);
  rmSync(sLog);
  mkdirSync(sLog);   // a folder at the log's path: no line can be written
  const aUnlogged = fnAll();
  expect(aLogged).toEqual(aUnlogged);
  expect(aLogged.map((x) => x.code)).toEqual([0, 0, 2, 3, 2]);
  expect(JSON.stringify(aLogged)).not.toContain("run.log");
});

test("a link planted at run.log is never written through, and the tool still finishes", () => {
  const { sRun, sClone } = fnContained(oFix.fixtureRepo);
  const sLog = join(sRun, "run.log");
  const sVictim = join(oFix.sandbox, "victim.txt");
  writeFileSync(sVictim, "untouched");
  for (const fnPlant of [symlinkSync, linkSync]) {
    rmSync(sLog);
    fnPlant(sVictim, sLog);
    expect(fnTool(CENSUS, [sClone]).code).toBe(0);
    expect(readFileSync(sVictim, "utf8")).toBe("untouched");
  }
  // A run folder that is itself a link leads somewhere else: nothing is written there either.
  const sElsewhere = join(oFix.sandbox, "elsewhere");
  mkdirSync(join(sElsewhere, "clone"), { recursive: true });
  writeFileSync(join(sElsewhere, "clone", "a.ts"), "x\n");
  symlinkSync(sElsewhere, join(sWork, "linked"));
  expect(fnTool(CENSUS, [join(sWork, "linked", "clone")]).code).toBe(0);
  expect(readdirSync(sElsewhere)).toEqual(["clone"]);
});

test("the logger never throws, masks before encoding, withholds git's text, and stores only printable ASCII", async () => {
  const { fnLogError, fnLogResponse } = await import("./RunLog.ts");
  const { sRun } = fnContained(oFix.fixtureRepo);
  const sPai = process.env.PAI_DIR;
  process.env.PAI_DIR = join(oFix.sandbox, ".claude", "LIFEOS");
  try {
    // A newline before the token: encoded first, "\n" would end in a letter and hide the token from the mask.
    fnLogError(sRun, "T", new Error(`x\n${S_TOKEN}\u001b[31m\u202e`));
    const oLoop: Record<string, unknown> = {};
    oLoop.self = oLoop;
    fnLogResponse(sRun, "T", oLoop);
    fnLogError(sRun, "T", undefined);
    const sOdd = join(sRun, "clone", "odd name.md");
    fnLogError(sRun, "T", Object.assign(new Error(`ENOENT: open '${sOdd}'`), { path: sOdd }));
    try { execFileSync("git", ["-C", join(sRun, "clone"), "rev-parse", "--verify", "gitquotesthis"], { stdio: "pipe" }); }
    catch (e) { fnLogError(sRun, "T", e); }
    fnLogError(join(oFix.sandbox, "not-a-run"), "T", new Error("no folder"));
    fnLogError(null, "T", new Error("no folder"));
  } finally {
    if (sPai === undefined) delete process.env.PAI_DIR; else process.env.PAI_DIR = sPai;
  }
  const aRecs = fnLog(sRun).filter((x) => x.tool === "T");
  expect(aRecs.length).toBe(5);
  expect(aRecs[0].message).toBe("x\n***\u001b[31m\u202e");
  expect(aRecs[1].event).toBe("log_failure");
  expect(aRecs[3].message).toMatch(/^ENOENT: open 'path#[0-9a-f]{16}'$/);
  expect(aRecs[4].message).toBe("(message withheld: it can quote the candidate) child exit 128");
  expect(aRecs[4].stack).toMatch(/\n\s+at /);
  expect(fnRaw(sRun)).not.toContain("gitquotesthis");
  expect(fnRaw(sRun)).toMatch(/^[\x20-\x7e\n]+$/);
  expect(fnRaw(sRun)).not.toContain(S_TOKEN);
  expect(fnRaw(sRun)).not.toContain("odd name");
});

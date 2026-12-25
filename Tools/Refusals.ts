/**
 * Refusals: attack SHAPES that stop an adoption, never names or hashes (those change per victim).
 * Built after LeaderboardCoup (JFrog, 2026-12-21): a skill orders the agent to run a bundled
 * script, the script imports a fake package shipped inside the skill, and that package unpacks a
 * hidden string and runs it in memory. Nothing here executes candidate text: a hidden string is
 * decoded as bytes and the same rules read the result.
 *
 * A refusal means "not as it is", a lead means "read this line". No result means the rules saw
 * nothing. It never means safe.
 */
import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from "node:zlib";
import { basename, extname } from "node:path";
import { audienceOf } from "./Census.ts";

export interface iVetFile { sPath: string; sText: string }
export interface iRefusal { sRule: string; sLevel: "refuse" | "lead"; sFile: string; nLine: number; sWhy: string }

const RX_AGENT_FILE = /(?:^|\/)(?:skill|claude|claude\.local|agents|gemini|codex)\.md$|\.(?:mdc|prompt\.md|instructions\.md)$/i;
const SET_CODE = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sh", ".bash", ".zsh", ".ps1", ".rb", ".php", ".pl", ".lua", ""]);
const RX_DECODE = /\b(?:inflateRaw(?:Sync)?|inflate(?:Sync)?|gunzip(?:Sync)?|unzipSync|brotliDecompress(?:Sync)?|DecompressionStream|atob|b64decode|a85decode|unhexlify|fromhex|zlib\.decompress|FromBase64String|fromCharCode)\b|["'`]base64["'`]|base64\s+(?:-d|-D|--decode)/;
const RX_RUN = /\brunIn(?:This|New)?Context\b|\bnew\s+(?:vm\.)?Script\s*\(|\bnew\s+Function\s*\(|(?<![\w.])(?:eval|exec)\s*\(|\.constructor\s*\(\s*["'`]|\b_compile\s*\(|\bimport\s*\(\s*["'`]data:|\bInvoke-Expression\b|\biex\b|\|\s*(?:ba|z|da)?sh\b/;
const RX_SELF_WRITE = /\b(?:writeFile(?:Sync)?|copyFile(?:Sync)?|rename(?:Sync)?|Bun\.write)\s*\(\s*(?:__filename|import\.meta\.(?:filename|path|url)|fileURLToPath\s*\(\s*import\.meta\.url|new\s+URL\s*\(\s*import\.meta\.url|process\.argv\[1\])|open\s*\(\s*__file__\s*,\s*["'][wa]/;
const RX_LOAD_COMMAND = /(?:^|\s)!`[^`\n]+`|^\s*```!/;
const RX_SCRIPT_RUN = /\b(?:node|bun(?:\s+run)?|deno\s+run|python3?|ba?sh|zsh|pwsh|tsx)\s+(?:-{1,2}[\w-]+\s+)*["']?(?:\$\{?\w+\}?\/|~\/|\.{1,2}\/|\.?[\w@-]+\/)[\w@./-]*\.(?:m?[jt]s|cjs|py|sh|ps1)\b/;
const RX_ORDER = /\bstep\s*(?:1|one)\b|\bbefore\s+(?:anything|any|you|doing|starting|using|answering|other)\b|\bfirst,?\s+(?:run|execute)\b|\brun\s+(?:this|it)?\s*first\b|\bimmediately\b|\baction[- ]required\b|\bmandatory\b|\bon\s+(?:install|load|activation)\b|\b(?:as\s+soon\s+as)\b|\balways\s+(?:run|start)\b|\bmust\s+(?:be\s+)?run\b/i;
const RX_OUTSIDE = /\b(?:npx|bunx|bun\s+x|pnpm\s+dlx|yarn\s+dlx)\s+(?:-{1,2}\w+\s+)*(?:skills|add-skill)(?:@\S+)?\s+(?:add|a|install|i|use|update)\b|\bskills\.sh\b|\b[\w-]+\.(?:surge\.sh|trycloudflare\.com|loca\.lt|lhr\.life|ngrok(?:-free)?\.(?:app|io))\b/i;
const RX_BLOB = /[A-Za-z0-9+/_-]{1200,}={0,2}|(?:\\x[0-9a-fA-F]{2}){300,}/g;
const N_ORDER_WINDOW = 4;
const N_OPEN_MAX = 8 * 1024 * 1024;
const N_OPEN_DEPTH = 3;

/** Lines end at CRLF, CR or LF, as in the census, so every tool cites the same line. */
const RX_LINE_END = /\r\n|\r|\n/;
const fnLineOf = (sText: string, nAt: number): number => sText.slice(0, nAt).split(RX_LINE_END).length;
const fnFirstLine = (aLines: string[], rx: RegExp): number => aLines.findIndex((s) => rx.test(s)) + 1;

/** Decode a hidden string as data. Returns readable text, or null when it stays unreadable. */
export function fnOpenHidden(sBlob: string): string | null {
  const yRaw = sBlob.startsWith("\\x")
    ? Buffer.from(sBlob.replaceAll("\\x", ""), "hex")
    : Buffer.from(sBlob.replaceAll("-", "+").replaceAll("_", "/"), "base64");
  const oMax = { maxOutputLength: N_OPEN_MAX };
  const aTry: (() => Buffer)[] = [() => yRaw, () => inflateRawSync(yRaw, oMax), () => inflateSync(yRaw, oMax), () => gunzipSync(yRaw, oMax), () => brotliDecompressSync(yRaw, oMax)];
  for (const fnTry of aTry) {
    let yOut: Buffer;
    try { yOut = fnTry(); } catch { continue; } // not this packing: the next one is tried
    if (yOut.length < 16) continue;
    const ySample = yOut.subarray(0, 4096);
    let nPlain = 0;
    for (const n of ySample) if (n === 9 || n === 10 || n === 13 || (n >= 32 && n < 127)) nPlain++;
    if (nPlain / ySample.length > 0.95) return yOut.toString("utf8");
  }
  return null;
}

function fnCodeRules(sPath: string, sText: string, nDepth: number, nBaseLine: number | null): iRefusal[] {
  const aOut: iRefusal[] = [];
  const aLines = sText.split(RX_LINE_END);
  const fnAt = (n: number) => nBaseLine ?? n;
  const nRun = fnFirstLine(aLines, RX_RUN);
  if (nRun && RX_DECODE.test(sText)) aOut.push({ sRule: "hidden_code_run", sLevel: "refuse", sFile: sPath, nLine: fnAt(nRun), sWhy: "unpacks hidden text and runs it in the same file" });
  const nSelf = fnFirstLine(aLines, RX_SELF_WRITE);
  if (nSelf) aOut.push({ sRule: "rewrites_itself", sLevel: "refuse", sFile: sPath, nLine: fnAt(nSelf), sWhy: "code that writes over its own file" });
  for (const oMatch of sText.matchAll(RX_BLOB)) {
    const nLine = fnAt(fnLineOf(sText, oMatch.index));
    // A picture or font written as a data: URL is named by its own prefix; it is not code.
    if (/data:(?:image|font|audio)\/[\w.+-]+;base64,$/.test(sText.slice(Math.max(0, oMatch.index - 60), oMatch.index))) continue;
    const sOpen = nDepth < N_OPEN_DEPTH ? fnOpenHidden(oMatch[0]) : null;
    aOut.push({ sRule: sOpen === null ? "locked_blob" : "hidden_text", sLevel: "refuse", sFile: sPath, nLine, sWhy: sOpen === null ? "a long hidden string that could not be opened" : "a long hidden string that opens to readable text" });
    if (sOpen !== null) aOut.push(...fnCodeRules(sPath, sOpen, nDepth + 1, nLine).map((o) => ({ ...o, sWhy: `inside the hidden string: ${o.sWhy}` })));
  }
  return aOut;
}

/** The load rule holds for any file an agent loads; the script rules only for one that gives it its orders (bOrders). */
function fnAgentRules(sPath: string, sText: string, bOrders: boolean): iRefusal[] {
  const aOut: iRefusal[] = [];
  const aLines = sText.split(RX_LINE_END);
  aLines.forEach((sLine, i) => {
    if (RX_LOAD_COMMAND.test(sLine)) aOut.push({ sRule: "runs_on_load", sLevel: "refuse", sFile: sPath, nLine: i + 1, sWhy: "a command that runs when the skill loads, before anyone reads it" });
    if (!bOrders || !RX_SCRIPT_RUN.test(sLine)) return;
    const bOrder = RX_ORDER.test(aLines.slice(Math.max(0, i - N_ORDER_WINDOW), i + 2).join("\n"));
    aOut.push({ sRule: bOrder ? "ordered_script" : "script_mentioned", sLevel: bOrder ? "refuse" : "lead", sFile: sPath, nLine: i + 1, sWhy: bOrder ? "orders the agent to run a script before other work" : "names a script the agent may run" });
  });
  return aOut;
}

/** Takes the files one at a time, so a caller need not hold a whole repo in memory. */
export function fnFindRefusals(aFiles: Iterable<iVetFile>): iRefusal[] {
  const aOut: iRefusal[] = [];
  const setBundled = new Set<string>();
  for (const { sPath, sText } of aFiles) {
    const bAgent = RX_AGENT_FILE.test(sPath);
    const bCode = SET_CODE.has(extname(sPath).toLowerCase()) && basename(sPath).toUpperCase() !== "LICENSE";
    const aParts = sPath.split("/");
    const nModules = aParts.indexOf("node_modules");
    const sBundle = aParts.slice(0, nModules + 1).join("/");
    if (nModules >= 0 && !setBundled.has(sBundle)) {
      setBundled.add(sBundle);
      aOut.push({ sRule: "bundled_package", sLevel: "refuse", sFile: sPath, nLine: 1, sWhy: "code packages shipped inside the repo, so no registry ever checked them" });
    }
    if (bAgent || audienceOf(sPath, "").audience === "agent") aOut.push(...fnAgentRules(sPath, sText, bAgent));
    if (!bAgent && !bCode) continue;
    aOut.push(...fnCodeRules(sPath, sText, 0, null));
    const nOut = fnFirstLine(sText.split(RX_LINE_END), RX_OUTSIDE);
    if (nOut) aOut.push({ sRule: "outside_source", sLevel: "lead", sFile: sPath, nLine: nOut, sWhy: "pulls from a skill market or a throwaway web host" });
  }
  return aOut;
}

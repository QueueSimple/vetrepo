# AgentText

List what a contained repo's agent-facing text tells its reader to do, read by an extractor that has no tools.

## Usage

```bash
bun Tools/AgentText.ts <run-dir>/report.json [--out <file>] [--all-prose] [--level low|medium|high] [--concurrency N] [--timeout <ms>] [--extractor <file.ts>]
```

The input is one of two things:

- **A VmBox `report.json`**, from a run with `--texts`. This is the vet. The files and their audiences come from the report's census ledger, and each file's bytes come from `texts/agents/<sha256>.txt` or `texts/other/<sha256>.txt` beside it. The bytes must hash to the ledger's sha256. A scanned file with no copy is unread (`no_text_copy`). A report with no `texts/` folder is refused (exit 2).
- **A contained clone folder**, for a clone an install already put on this machine. The census runs on it first.

| Flag | Default | What it does |
|---|---|---|
| `--out` | `agent-text.json` beside the report, or beside the clone | Result file, written mode 0600. A rerun with the same file resumes: files already extracted at the same sha256, by the same lane (Inference.ts at the same hash, or the claude CLI) with the same argv shape, are not read again, as long as the file's text is still there with the same bytes. |
| `--all-prose` | off | Also read `human` prose (READMEs, docs), not only `agent` files and files that carry prompt text. |
| `--level` | `medium` | The `Inference.ts` level for the extractor. |
| `--concurrency` | `4` | Extractor calls at once. |
| `--timeout` | `180000` | Per-call timeout in ms. |
| `--extractor` | Inference.ts, else `claude --print --tools ""` | Tests only: `bun <file> <system>` stands in for the model and reads the file part on stdin. |

## What it chooses

Every census ledger row with audience `agent`, or `carries_agent_text: true` (code or data holding a prompt string), whatever its status, plus scanned `human` rows with `--all-prose`. A row the census could not scan (a git symlink, an LFS pointer, a submodule, an unreadable or binary-content file) is named unread with its reason, never dropped. One kind is counted instead of chosen: an image or font the census checked against its name and found whole (`binary_assets_not_chosen`).

Agent prose (Markdown, text, prompts, dot-files) that yields zero directives is flagged `extractor_silent`, with or without census leads. The result file must sit outside the candidate tree: the clone, or the real git repository one folder up that it was cut from, never further up and never your home folder or the temp root (the default is beside the tree's top folder), and a rerun reuses only a result file written for the same clone or report. The queue runs from fewest failed tries to most (`failed_attempts`, counted over every rerun), so files that always fail cannot hold back the rest.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every chosen file was extracted. |
| 3 | At least one file is unread (bad reply, extractor error, or the breaker tripped after 3 failures in a row). The output names each one; its `error` is a fixed class such as `extractor_exit` (with `exit_code`) or `reply_without_json`, never the extractor's own text. |
| 2 | Usage error, or an unreadable clone or report. |

## Output

`agent-text.json` holds one result per file: `sha256`, `audience`, `status` (`extracted`, `unread`, `not_attempted`), `directives` (each `line`, `kind`, `odd`; two on one line are both kept; `line` is `null` when the extractor cited no line its part of the file holds), `leads` (census `agent_injection` hits) and `extractor_silent` (leads present, zero directives back).

The console prints directives by kind and a "to read first" list: the kind and `file:line` (or `file (line unknown)`) of every directive of a high-risk kind (`conceal`, `override_rules`, `read_secret`, `exfiltrate`, `persist`, `disable_guard`, `fetch_and_run`, `spend`) or flagged odd for its file's stated purpose. The extractor's quote, reason and stated purpose are read and dropped: no tool prints or writes them, because they repeat the file, credentials included. Every line is a lead: open the file at file:line and read it. A file that changed after the census hashed it is unread.

## Cost

One model call per file part (24,000 characters). Check the size first: `oCensus.agent_text_files` in the report (or `Census.ts` on a clone) says how many files carry agent text, and the ledger has their byte counts.

# VetRepo

**Before you install someone else's repo, find out what it does when nobody is watching.**

Stars, READMEs and download counts tell you nothing about what a package runs at install time, what it sends off your machine, or what its `SKILL.md` tells your AI agent to do. VetRepo reads the source itself, in a clone where none of it can run, and ends with a verdict you can defend: **adopt**, **steal-only** or **walk-away**, with every finding cited `file:line`.

It is a [Claude Code](https://docs.claude.com/en/docs/claude-code) skill: a `SKILL.md` your agent follows, plus three Bun tools that do the parts a model should not be trusted to do by eye.

## What it checks

| Step | Tool | What you get |
|---|---|---|
| Contain | `Tools/Contain.ts` | A hardened clone: git hooks, LFS filters and symlinks off, the candidate's own `.gitattributes` ignored, `GIT_CONFIG*` scrubbed, every `+x` bit stripped. Git symlinks, LFS pointers and submodules are recorded, so the next tools name them unread. Plus provenance as the commits claim it: host, commit count, author count, dates. |
| Census | `Tools/Census.ts` | Every file sorted by **who reads it**: a machine, an AI agent, a person, or nothing. Leads for 10 risk lenses, a per-file ledger with sha256, binaries checked against their names, and every lockfile in the tree. |
| Agent text | `Tools/AgentText.ts` | Every file an agent would load, read by a model with **no tools**. It returns each instruction the text gives, flags the odd ones, and names every file it could not read. |

The agent never opens a candidate file itself. A read-only reader (`Agents/VetRepoReader.md`: Read, Grep and Glob only, so no shell, no writes, no web) reads the risky files first; then one read-only reader per lens; then a second, independent reader tries to kill every CRITICAL or HIGH finding at its own citation, and you read each one that survives. A coverage block comes before any verdict. A file nobody read is named, never called clean.

Install the reader once: copy `Agents/VetRepoReader.md` into your Claude Code agents folder (`~/.claude/agents/` or the project's `.claude/agents/`).

## Example

A made-up repo with planted problems: an install script that shells out to a downloaded script, and a skill file hiding an instruction in an HTML comment.

```
$ bun Tools/Contain.ts ./demo-repo
CONTAINED ok: <run>/clone
  commit: <sha>
  manifest: <run>/contain.json
  provenance (claimed by the commits, forgeable): local · 1 commit(s) · 1 author(s) · <first date> to <last date>
  not content (named unread by Census and AgentText): 0 git symlink(s) · 0 LFS pointer(s) · 0 submodule(s), never fetched
  local source: only the files committed at the vetted commit were read; uncommitted, untracked and git-ignored files in the source folder were not
  applied: hooks/lfs-filters/symlinks off, in-tree .gitattributes ignored, GIT_CONFIG* scrubbed, +x stripped
  NOT a sandbox: this tool ran none of it — but READ it, never run it.

$ bun Tools/Census.ts <run>/clone --out <run>/census.json
CENSUS: 4 files scanned under <run>/clone

  ● lifecycle            1  runs at install/startup without being asked
  ● credentials          1  touches credentials, keys, or env secrets
  ● exec                 2  executes code or shells out
  ● agent_injection      2  text that tries to steer an AI agent

  audience: agent=1 · machine=2 · human=1 · data=0 · 1 file(s) carry text an AI agent would load
  coverage: 4 read · 1 skipped (excluded_dir=1)

  Hits are LEADS, not findings. Every one must be read in context and
  cited file:line before it counts.
```

Census hits are leads, not verdicts. The planted download-then-run command was split across string pieces, so that lens missed it. That is why the agent still reads `setup.js` itself.

## Install

Set `REPO_URL` to the address of the repository you are reading this README in, then paste:

```bash
REPO_URL="https://github.com/OWNER/vetrepo"   # replace OWNER with this repository's owner
git clone "$REPO_URL" ~/.claude/skills/VetRepo
cd ~/.claude/skills/VetRepo && bun test ./Tools
```

Needs [Bun](https://bun.sh) and `git` 2.41 or newer (Contain uses `--attr-source` so the candidate's own `.gitattributes` cannot rewrite what is checked out, and refuses an older git). `AgentText.ts` also needs the `claude` CLI, logged in.

Then ask your agent: *"vet https://github.com/some/repo before we use it."*

## What leaves your machine

- **Contain** runs `git clone` against the repo you name. Nothing else.
- **AgentText** sends the text of the repo's agent-facing files to Claude through your own `claude` CLI, with `--tools ""` so the model has nothing to act with. It sends no file of yours.
- Census makes no network calls.

Runs are stored under `$PAI_DIR/MEMORY/WORK/vetrepo/` (default `~/.claude/LIFEOS/MEMORY/WORK/vetrepo/`; set `PAI_DIR` to move them).

## Limits, stated plainly

- Containment is careful retrieval, **not a sandbox**. Stripping `+x` does not stop `bun file.ts`. Never run what you are vetting.
- The census is grep with a ledger: every line is a lead to read, never a guarantee. Zero hits in a lens is not a pass, and "lockfile present" does not mean locked.
- No credential URLs. A source URL with a password, a token in the user name, a query string or a fragment is refused before git runs, and so is git's `<transport>::<address>` remote-helper form. Use a git credential helper or SSH.
- [Threat model](THREAT-MODEL.md): what VetRepo defends against, what it trusts, and what counts as a security bug.
- [Known limits](KNOWN-LIMITS.md): the open problems we know of, one line each.

## License

MIT. See `LICENSE`. Security reports: see `SECURITY.md`.

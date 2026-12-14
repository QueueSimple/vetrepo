/**
 * Where VetRepo keeps its runs and plug-ins. PAI_DIR, when set, already points AT the PAI dir:
 * never append "PAI" to it again (caught live while building this skill). Unset, the default is
 * <config-root>/LIFEOS, with config-root $CLAUDE_CONFIG_DIR or ~/.claude.
 */
import { homedir } from "node:os";
import { join } from "node:path";

export function configRoot(): string {
  return process.env.CLAUDE_CONFIG_DIR ?? join(homedir(), ".claude");
}

export function getPaiDir(): string {
  return process.env.PAI_DIR ?? join(configRoot(), "LIFEOS");
}

/**
 * Text of the copyable commands in the "Connect an agent" dialog. The arguments include the opened file's
 * path and folder, which come from whoever made the file or the archive, so every one of them is quoted
 * for the shell it will be pasted into. No imports, so scripts/agent-snippets.test.mjs runs this file as is.
 */

export type Shell = "powershell" | "bash";

/** A bash word that is always literal: single quotes, or `$'…'` when the text has control characters. */
export function bashLiteral(arg: string): string {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(arg)) {
    const body = arg.replace(/[\\'\x00-\x1f\x7f]/g, (c) => (c === "\\" || c === "'" ? `\\${c}` : `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`));
    return `$'${body}'`;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

/** A PowerShell verbatim string. PowerShell also ends it on the typographic single quotes, so those are doubled too. */
export function powershellLiteral(arg: string): string {
  return `'${arg.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

/** Quotes only what needs it; anything outside a short safe set is quoted. */
export function quoteArg(shell: Shell, arg: string): string {
  if (shell === "bash") return /^[A-Za-z0-9_\-./:=,+@%]+$/.test(arg) ? arg : bashLiteral(arg);
  const bare = /^-/.test(arg) ? /^--?[A-Za-z][A-Za-z-]*$/.test(arg) && arg !== "--" : /^[A-Za-z0-9_\\/.-]+$/.test(arg);
  return bare ? arg : powershellLiteral(arg);
}

export function claudeCodeCommand(shell: Shell, cliPath: string, mcpArgs: string[], name = "paranoia"): string {
  return ["claude", "mcp", "add", name, ...["--", cliPath, ...mcpArgs].map((a) => quoteArg(shell, a))].join(" ");
}

/** REA (github.com/morluto/rea, MIT) as published on npm. A release at least a week old, per Strata DEP-2. */
export const REA_PACKAGE = "rea-agents@7.2.0";

const QUERIES = ["info", "triage", "inventory", "cfg 0x401000", "bytes 0x401000 64", "types"];

/**
 * REA is added beside Terrako, not under it: the agent gets both sets of tools. The published REA has no
 * Terrako provider, so nothing here sets REA_ANALYSIS_PROVIDER.
 */
export function reaCommands(shell: Shell, cliPath: string, sample: string, mcpArgs: string[]): string {
  // Claude Code on Windows cannot start npx as a server without cmd.
  const npx = shell === "powershell" ? ["cmd", "/c", "npx"] : ["npx"];
  // PowerShell runs a quoted path only after the call operator `&`.
  const call = shell === "powershell" ? "& " : "";
  return [
    claudeCodeCommand(shell, cliPath, mcpArgs),
    claudeCodeCommand(shell, npx[0], [...npx.slice(1), "-y", REA_PACKAGE, "mcp"], "rea"),
    `npx -y ${quoteArg(shell, REA_PACKAGE)} doctor`,
    ``,
    `# Quick queries (paranoia-query/1)`,
    ...QUERIES.map((q) => `${call}${quoteArg(shell, cliPath)} query ${quoteArg(shell, sample)} ${q}`),
  ].join("\n");
}

/** The command path after a look for the CLI: a path the person typed is kept. */
export function nextCliPath(current: string, typed: boolean, detected: string | null | undefined): string {
  if (typed && current.trim()) return current;
  return detected || current;
}

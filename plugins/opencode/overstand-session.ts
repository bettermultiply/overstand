/**
 * OpenCode plugin: automatically inject OVERSTAND_SESSION into every bash tool
 * invocation using OpenCode's native `shell.env` hook.
 *
 * Install:
 *   mkdir -p ~/.config/opencode/plugins
 *   cp plugins/opencode/overstand-session.ts ~/.config/opencode/plugins/
 *
 * With this plugin installed, even multiple concurrent sessions inside a single
 * OpenCode server process automatically isolate and route `overstand up`,
 * `ssh overstand`, and `overstand down` with zero manual sandbox names.
 */
export const OverstandSessionPlugin = async () => ({
  "shell.env": async (
    input: { cwd?: string; sessionID?: string; callID?: string },
    output: { env: Record<string, string> },
  ) => {
    if (!process.env.OVERSTAND_SESSION && input.sessionID) {
      output.env.OVERSTAND_SESSION = `opencode-${input.sessionID}`;
    }
  },
});

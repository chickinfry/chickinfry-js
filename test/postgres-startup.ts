import {spawnSync} from "node:child_process";

// Starting the database is not what these checks test, so it has a limit of its own.
const startupSeconds = 120;

// Waits until ready() succeeds. A stopped container can never become ready, so it fails at once.
// The container must be started without --rm, or its exit code and logs are gone by then.
export async function waitForPostgres(
  container: string,
  password: string,
  ready: (timeoutMillis: number) => boolean | Promise<boolean>,
): Promise<void> {
  const deadline = performance.now() + startupSeconds * 1000;
  const docker = (args: string[], timeout: number) =>
    spawnSync("docker", args, {encoding: "utf8", timeout, killSignal: "SIGKILL"});
  const fail = (reason: string): never => {
    const logs = docker(["logs", "--tail", "40", container], 20_000);
    const tail = (String(logs.stdout) + String(logs.stderr)).replaceAll(password, "[redacted]");
    throw new Error("disposable PostgreSQL " + reason + "; last log lines:\n" + tail);
  };
  // One attempt is capped so that the container state is looked at again soon.
  const timeout = () => Math.max(1, Math.min(10_000, Math.ceil(deadline - performance.now())));
  while (performance.now() < deadline) {
    const state = docker(["inspect", "-f", "{{.State.Status}} {{.State.ExitCode}}", container], timeout());
    if (state.status === 0) {
      const [status, exitCode] = state.stdout.trim().split(" ");
      if (status !== "running") fail("stopped during startup (" + status + ", exit code " + exitCode + ")");
      if (await ready(timeout())) return;
    } else if (!state.error) {
      fail("could not be inspected: " + state.stderr.trim());
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  fail("did not become ready within " + startupSeconds + "s");
}

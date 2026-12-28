import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { DEFAULT_DAEMON_USERS_DIR } from "./daemon-client.js";

export const DAEMON_SETUP_PATH = "/usr/local/lib/nooops/nooops-setup";
const DAEMON_CONFIG_PATH = "/etc/nooops/config.json";

export interface OfferOwnDaemonOptions {
  env: NodeJS.ProcessEnv;
  prompt: (question: string) => Promise<string>;
  writeErr: (chunk: string) => void;
  platform?: NodeJS.Platform;
  uid?: number;
  userName?: string;
  configPath?: string;
  usersDir?: string;
  setupPath?: string;
  setupOwnerUid?: number;
  runSetup?: (setupPath: string, userName: string) => boolean;
}

/** True when nooopsd runs here for somebody else and this user has no instance yet. */
export function needsOwnDaemon(opts: OfferOwnDaemonOptions): boolean {
  if ((opts.platform ?? process.platform) !== "linux") return false;
  if (opts.env.NOOOPS_DISABLE_DAEMON === "1" || opts.env.NOOOPS_SOCKET_PATH?.trim()) return false;
  const uid = opts.uid ?? process.getuid?.();
  if (!uid) return false;
  if (fs.lstatSync(path.join(opts.usersDir ?? DEFAULT_DAEMON_USERS_DIR, String(uid)), { throwIfNoEntry: false })) {
    return false;
  }
  try {
    const cfg = JSON.parse(fs.readFileSync(opts.configPath ?? DAEMON_CONFIG_PATH, "utf8")) as { allowedUid?: unknown };
    if (typeof cfg.allowedUid !== "number" || cfg.allowedUid === uid) return false;
    // The helper runs as root, so only a root-owned file that nobody else can change is offered.
    const st = fs.lstatSync(opts.setupPath ?? DAEMON_SETUP_PATH);
    return st.isFile() && st.uid === (opts.setupOwnerUid ?? 0) && (st.mode & 0o022) === 0;
  } catch {
    return false;
  }
}

function runSetupWithSudo(setupPath: string, userName: string): boolean {
  return spawnSync("sudo", [setupPath, "--add-user", userName, "--yes"], { stdio: "inherit" }).status === 0;
}

/**
 * Offers a separate, protected service to a new user on a shared machine. Returns true when the
 * caller must stop, because the new group membership only counts in a new login session.
 */
export async function offerOwnDaemon(opts: OfferOwnDaemonOptions): Promise<boolean> {
  if (!needsOwnDaemon(opts)) return false;
  const setupPath = opts.setupPath ?? DAEMON_SETUP_PATH;
  const userName = opts.userName ?? os.userInfo().username;
  opts.writeErr(
    "\nNoOops runs on this computer for another user. You can have your own protected service, separate from theirs. An administrator password is needed once.\n",
  );
  const answer = (await opts.prompt("  Set it up now? [Y/n] ")).trim().toLowerCase();
  if (answer !== "" && answer !== "y" && answer !== "yes") return false;
  if ((opts.runSetup ?? runSetupWithSudo)(setupPath, userName)) {
    opts.writeErr("\nYour service is ready. Log out and in again, then run: nooops connect\n");
  } else {
    opts.writeErr(
      `\nThat needs an administrator. Ask one to run:\n  sudo ${setupPath} --add-user ${userName}\nThen log out and in again, and run: nooops connect\nTo connect without the protected service: nooops connect --passphrase\n`,
    );
  }
  return true;
}

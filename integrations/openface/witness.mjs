#!/usr/bin/env node
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const [action, keyId, witnessId, publicKey, repo] = process.argv.slice(2);
const cli = fileURLToPath(new URL("./cli.mjs", import.meta.url));
if (!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(keyId ?? "")) {
  throw new Error("Enter the Key ID from your Vault.");
}
if (action === "pair") {
  const args = [cli, "connect", "--openface-key", keyId];
  if (process.env.NOOOPS_URL) args.push("--url", process.env.NOOOPS_URL);
  const result = spawnSync(process.execPath, args, { stdio: "inherit" });
  process.exit(result.status ?? 1);
}
if (!["test", "submit"].includes(action) || !/^[a-zA-Z0-9._-]{1,64}$/.test(witnessId ?? "") ||
    !/^[a-f0-9]{64}$/.test(publicKey ?? "") || !/^[\w.-]+\/[\w.-]+$/.test(repo ?? "")) {
  throw new Error("Usage: node witness.mjs test|submit KEY_ID WITNESS_ID PUBLIC_KEY OWNER/MODEL");
}

// The container receives a single-use connection to the host signer.
const directory = mkdtempSync(join(tmpdir(), "witness-"));
const socketPath = join(directory, "sign.sock");
let signed = false;
const server = createServer({ allowHalfOpen: true }, socket => {
  socket.on("error", () => socket.destroy());
  socket.setTimeout(80_000, () => socket.destroy());
  let input = "";
  socket.setEncoding("utf8");
  socket.on("data", chunk => {
    input += chunk;
    if (input.length > 8192) socket.destroy();
  });
  socket.on("end", () => {
    try {
      const request = JSON.parse(input);
      if (signed || request.repo_id !== repo || request.repo_type !== "model" ||
          request.witness_id !== witnessId) throw new Error("Unexpected witness request.");
      const result = spawnSync(process.execPath, [cli, "sign", "openface", keyId], {
        input, encoding: "utf8", timeout: 75_000, maxBuffer: 16384,
      });
      if (result.status !== 0) {
        if (result.stderr?.includes("OpenFace requires v1 and v2")) {
          throw new Error("Create a dedicated key with OpenFace compatibility enabled and pair it again.");
        }
        throw new Error("Signing failed. Check approval, the paired device, expiry and key ID.");
      }
      const attestation = JSON.parse(result.stdout);
      if (attestation.public_key_hex !== publicKey) throw new Error("Public key mismatch.");
      signed = true;
      socket.end(result.stdout);
    } catch (error) {
      console.error(error.message);
      socket.destroy();
    }
  });
});
try {
  server.listen(socketPath);
  await once(server, "listening");
  const args = [
    "run", "--rm", "--pull=never", "--read-only", "--cap-drop=ALL",
    "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m",
    "--user", process.getuid() + ":" + process.getgid(),
    "--mount", "type=bind,src=" + directory + ",dst=/run/witness,readonly",
    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
    "-e", "GOMEMLIMIT=400MiB", "-e", "GOMAXPROCS=2",
    "nooops-witness:compat-local", "--repo", repo, "--from-hf",
    "--witness-id", witnessId, "--sign-cmd", "/usr/local/bin/sign", "--sign-pubkey", publicKey,
  ];
  if (action === "test") args.push("--dry-run");
  const docker = spawn("docker", args, { stdio: "inherit" });
  const [code] = await once(docker, "exit");
  process.exitCode = signed && code === 0 ? 0 : 1;
} finally {
  server.close();
  rmSync(directory, { recursive: true, force: true });
}

import test from "node:test";
import assert from "node:assert/strict";
import { releasePR } from "./release-pr.mjs";

function fixture() {
  const run = {
    path: ".github/workflows/release-cli.yml", event: "workflow_dispatch",
    head_repository: { full_name: "nooops-dev/nooops" }, head_branch: "main",
    head_sha: "base", status: "completed", conclusion: "success",
  };
  const commit = {
    sha: "signed", parents: [{ sha: "base" }],
    commit: { message: "Release\n\nRelease-Run: 42\n" },
    files: [{ filename: "ui/public/targets.json", status: "modified" }],
  };
  const pr = { head: { sha: "signed" }, html_url: "mock/pr" };
  const existing = [];
  const posts = [];
  async function api(path, body) {
    if (body) posts.push(body);
    switch (path) {
      case "/actions/runs/42": return run;
      case "/commits/release%2Fcli-v1.2.3": return commit;
      case "/pulls?state=open&base=main&head=nooops-dev%3Arelease%2Fcli-v1.2.3": return existing;
      case "/pulls": return pr;
      default: assert.fail(path);
    }
  }
  return { run, commit, pr, existing, posts, api };
}

const open = ["--open", "1.2.3", "42"];

test("check only reads and never waits for approval", async () => {
  const { run, api, posts } = fixture();
  const check = ["--check", ...open.slice(1)];
  assert.match(await releasePR(check, api), /Ready to open/);
  run.status = "waiting";
  await assert.rejects(releasePR(check, api), /pending/);
  assert.deepEqual(posts, []);
});

test("wait for signing and open one PR against main", async () => {
  const { run, api, posts } = fixture();
  run.status = "waiting";
  assert.equal(await releasePR(open, api, () => { run.status = "completed"; }), "mock/pr");
  assert.equal(posts.length, 1);
  assert.equal(posts[0].base, "main");
  assert.equal(posts[0].head, "release/cli-v1.2.3");
  assert.match(posts[0].body, /runs\/42$/);
});

test("return existing PR and reject changed head", async () => {
  const { existing, pr, api, posts } = fixture();
  existing.push(pr);
  assert.equal(await releasePR(open, api), pr.html_url);
  pr.head.sha = "changed";
  await assert.rejects(releasePR(open, api), /branch changed/);
  assert.deepEqual(posts, []);
});

for (const [name, change] of Object.entries({
  failure: f => f.run.conclusion = "failure",
  fork: f => f.run.head_repository.full_name = "fork/nooops",
  workflow: f => f.run.path = "another.yml",
  branch: f => f.run.head_branch = "other",
  parent: f => f.commit.parents[0].sha = "other",
  trailer: f => f.commit.commit.message = "Release-Run: 142",
  deletion: f => f.commit.files[0].status = "removed",
  unrelated: f => f.commit.files.push({ filename: "scripts/foo", status: "added" }),
})) {
  test("refuse " + name, async () => {
    const f = fixture();
    change(f);
    await assert.rejects(releasePR(open, f.api), /Expected|Unexpected|did not succeed/);
    assert.deepEqual(f.posts, []);
  });
}

test("invalid arguments fail before authentication", async () => {
  await assert.rejects(releasePR(["--open", "../bad", "42"], () => assert.fail()), /Usage/);
});

test("surface PR creation errors", async () => {
  const { api } = fixture();
  await assert.rejects(releasePR(open, (path, body) => {
    if (body) throw new Error("HTTP 403");
    return api(path);
  }), /HTTP 403/);
});

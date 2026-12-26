import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  buildReleaseNotes,
  classifyCommit,
  compareSemver,
  parseGitLog,
  parseSemverTag,
  runCli,
  selectPreviousTag,
} from "../release-notes.mjs";

test("parseSemverTag accepts stable and prerelease tags", () => {
  assert.deepEqual(parseSemverTag("v1.2.3"), {
    tag: "v1.2.3",
    major: 1,
    minor: 2,
    patch: 3,
    prerelease: [],
  });
  assert.equal(parseSemverTag("1.2.3-beta.1").prerelease.join("."), "beta.1");
  assert.equal(parseSemverTag("not-a-tag"), null);
  assert.equal(parseSemverTag("v1.2.3-beta.01"), null);
});

test("compareSemver orders core versions and prereleases", () => {
  assert.ok(compareSemver(parseSemverTag("v1.10.0"), parseSemverTag("v1.9.9")) > 0);
  assert.ok(compareSemver(parseSemverTag("v1.0.0"), parseSemverTag("v1.0.0-beta.2")) > 0);
  assert.ok(compareSemver(parseSemverTag("v1.0.0-beta.10"), parseSemverTag("v1.0.0-beta.2")) > 0);
});

test("selectPreviousTag picks the highest lower semver tag", () => {
  const tags = ["v1.0.0", "v1.0.1", "v1.0.2", "v1.1.0", "legacy", "v1.0.1-rc.1"];
  assert.equal(selectPreviousTag(tags, "v1.0.2"), "v1.0.1");
  assert.equal(selectPreviousTag(tags, "v1.1.0"), "v1.0.2");
  assert.equal(selectPreviousTag(["v1.0.0"], "v1.0.0"), null);
});

test("classifyCommit maps conventional types and scopes", () => {
  assert.deepEqual(classifyCommit("fix(ui): 修复启动提示"), {
    type: "fix",
    scope: "ui",
    description: "修复启动提示",
    category: "修复",
  });
  assert.equal(classifyCommit("feat: 新增功能").category, "新增");
  assert.equal(classifyCommit("ci(release): 调整流水线").category, "构建与 CI");
  assert.equal(classifyCommit("docs: 更新说明").category, "文档");
  assert.equal(classifyCommit("随意提交信息").category, "其他变更");
});

test("parseGitLog parses records separated by control characters", () => {
  const raw = "abc123\x1ffix(ui): 修复问题\x1edef456\x1ffeat: 新增功能\x1e";
  assert.deepEqual(parseGitLog(raw), [
    { hash: "abc123", subject: "fix(ui): 修复问题" },
    { hash: "def456", subject: "feat: 新增功能" },
  ]);
});

test("buildReleaseNotes groups commits and skips release commits", () => {
  const notes = buildReleaseNotes({
    tag: "v1.0.1",
    previousTag: "v1.0.0",
    repo: "lsnu73/WinAppGuard-Rust",
    commits: [
      { hash: "1111111aaaa", subject: "chore(release): 发布 v1.0.1" },
      { hash: "2222222bbbb", subject: "fix(ui): 修复界面问题" },
      { hash: "3333333cccc", subject: "feat(installer): 新增安装选项" },
      { hash: "4444444dddd", subject: "docs: 更新文档" },
    ],
  });
  assert.match(notes, /^## 更新内容\n/);
  assert.match(notes, /### 新增\n\n- \*\*installer\*\*：新增安装选项 \(\[3333333\]\(https:\/\/github\.com\/lsnu73\/WinAppGuard-Rust\/commit\/3333333cccc\)\)/);
  assert.match(notes, /### 修复\n\n- \*\*ui\*\*：修复界面问题/);
  assert.match(notes, /\*\*完整变更\*\*：\[v1\.0\.0\.\.\.v1\.0\.1\]\(https:\/\/github\.com\/lsnu73\/WinAppGuard-Rust\/compare\/v1\.0\.0\.\.\.v1\.0\.1\)/);
  assert.doesNotMatch(notes, /chore\(release\)/);
});

test("buildReleaseNotes handles empty ranges and first releases", () => {
  const empty = buildReleaseNotes({
    tag: "v1.0.1",
    previousTag: "v1.0.0",
    commits: [],
    repo: "owner/repo",
  });
  assert.match(empty, /本次发布没有新的功能或修复提交/);
  assert.match(empty, /compare\/v1\.0\.0\.\.\.v1\.0\.1/);

  const first = buildReleaseNotes({
    tag: "v1.0.0",
    previousTag: null,
    commits: [{ hash: "aaaaaaa", subject: "feat: 首次发布" }],
    repo: "owner/repo",
  });
  assert.match(first, /查看全部提交/);
});

test("runCli generates notes for a temporary git repository", () => {
  const repository = mkdtempSync(join(tmpdir(), "winappguard-notes-"));
  try {
    const git = (args) => {
      const result = spawnSync("git", args, { cwd: repository, encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      return result.stdout.trim();
    };
    git(["init", "-q"]);
    git(["config", "user.name", "release test"]);
    git(["config", "user.email", "release@example.test"]);
    writeFileSync(join(repository, "a.txt"), "1");
    git(["add", "a.txt"]);
    git(["commit", "-q", "-m", "feat(ui): 初始功能"]);
    git(["tag", "v1.0.0"]);
    writeFileSync(join(repository, "a.txt"), "2");
    git(["add", "a.txt"]);
    git(["commit", "-q", "-m", "fix(ui): 修复问题"]);
    writeFileSync(join(repository, "a.txt"), "3");
    git(["add", "a.txt"]);
    git(["commit", "-q", "-m", "chore(release): 发布 v1.0.1"]);
    git(["tag", "v1.0.1"]);

    runCli(
      ["--tag", "v1.0.1", "--repo", "owner/repo", "--output", "notes.md"],
      repository,
    );
    const notes = readFileSync(join(repository, "notes.md"), "utf8");
    assert.match(notes, /### 修复/);
    assert.match(notes, /\*\*ui\*\*：修复问题/);
    assert.match(notes, /compare\/v1\.0\.0\.\.\.v1\.0\.1/);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

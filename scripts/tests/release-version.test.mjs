import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  WORKSPACE_PACKAGES,
  assertVersionConsistency,
  inspectVersions,
  nextVersion,
  normalizeVersion,
  readLockVersion,
  readProjectVersion,
  runCli,
  tagFor,
  updateLockVersion,
  updateProjectVersion,
} from "../release-version.mjs";

const MANIFEST = `[workspace]
resolver = "2"
members = [
    "crates/ui",
]

[workspace.package]
version = "1.0.0"
edition = "2021"
license = "GPL-2.0"

[workspace.dependencies]
serde = { version = "1", features = ["derive"] }
`;

function buildLock(version) {
  const lines = [];
  for (const name of WORKSPACE_PACKAGES) {
    lines.push("[[package]]", `name = "${name}"`, `version = "${version}"`, "dependencies = [", ' "contracts",', "]", "");
  }
  lines.push("[[package]]", 'name = "serde"', 'version = "1.0.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', "");
  return lines.join("\n");
}

test("normalizeVersion accepts stable and prerelease versions", () => {
  assert.equal(normalizeVersion("1.2.3"), "1.2.3");
  assert.equal(normalizeVersion("v1.2.3"), "1.2.3");
  assert.equal(normalizeVersion("1.2.3-beta.1"), "1.2.3-beta.1");
  assert.equal(tagFor("1.2.3"), "v1.2.3");
});

test("normalizeVersion rejects invalid versions", () => {
  assert.throws(() => normalizeVersion("1.2"), /x\.y\.z/);
  assert.throws(() => normalizeVersion("1.2.3+build"), /x\.y\.z/);
  assert.throws(() => normalizeVersion("1.2.3-beta.01"), /不能以 0 开头/);
});

test("nextVersion bumps major, minor and patch", () => {
  assert.equal(nextVersion("1.2.3", "major"), "2.0.0");
  assert.equal(nextVersion("1.2.3", "minor"), "1.3.0");
  assert.equal(nextVersion("1.2.3", "patch"), "1.2.4");
  assert.equal(nextVersion("v1.2.3", "patch"), "1.2.4");
  assert.throws(() => nextVersion("1.2.3-beta.1", "patch"), /稳定版本/);
  assert.throws(() => nextVersion("1.2.3", "unknown"), /未知的版本累加类型/);
});

test("readProjectVersion reads the single workspace version", () => {
  assert.equal(readProjectVersion(MANIFEST), "1.0.0");
});

test("updateProjectVersion replaces only the workspace version", () => {
  const updated = updateProjectVersion(MANIFEST, "2.3.4");
  assert.match(updated, /\[workspace\.package\]\r?\nversion = "2\.3\.4"/);
  assert.match(updated, /serde = \{ version = "1"/);
  assert.equal(readProjectVersion(updated), "2.3.4");
});

test("updateProjectVersion rejects missing or duplicate version entries", () => {
  assert.throws(() => updateProjectVersion("[workspace]\nmembers = []", "1.2.3"), /\[workspace\.package\]/);
  assert.throws(
    () => updateProjectVersion('[workspace.package]\nversion = "1.0.0"\nversion = "2.0.0"', "1.2.3"),
    /找到 2 个/,
  );
});

test("lock version helpers update workspace packages only", () => {
  const lock = buildLock("1.2.3");
  assert.equal(readLockVersion(lock), "1.2.3");
  const updated = updateLockVersion(lock, "2.0.0");
  assert.equal(readLockVersion(updated), "2.0.0");
  assert.match(updated, /name = "serde"\nversion = "1\.0\.0"/);
  assert.throws(() => readLockVersion('[[package]]\nname = "ui"\nversion = "1.0.0"'), /缺少工作区包/);
});

test("assertVersionConsistency accepts matching version and rejects a mismatch", () => {
  const files = {
    workspaceManifest: updateProjectVersion(MANIFEST, "1.2.3"),
    workspaceLock: buildLock("1.2.3"),
  };
  assert.equal(assertVersionConsistency(files, "v1.2.3"), "1.2.3");
  assert.throws(() => assertVersionConsistency(files, "1.2.4"), /不一致/);
});

test("inspectVersions reports the version files and versions", () => {
  const files = {
    workspaceManifest: updateProjectVersion(MANIFEST, "1.2.3"),
    workspaceLock: buildLock("1.2.3"),
  };
  assert.deepEqual(inspectVersions(files), [
    { file: "Cargo.toml", version: "1.2.3" },
    { file: "Cargo.lock", version: "1.2.3" },
  ]);
});

test("runCli updates, commits, and tags a temporary repository", () => {
  const repository = mkdtempSync(join(tmpdir(), "winappguard-release-"));
  try {
    const manifestFile = join(repository, "Cargo.toml");
    const lockFile = join(repository, "Cargo.lock");
    writeFileSync(manifestFile, MANIFEST);
    writeFileSync(lockFile, buildLock("1.0.0"));

    const git = (args) => {
      const result = spawnSync("git", args, { cwd: repository, encoding: "utf8" });
      assert.equal(result.status, 0, result.stderr);
      return result.stdout.trim();
    };
    git(["init", "-q"]);
    git(["config", "user.name", "release test"]);
    git(["config", "user.email", "release@example.test"]);
    git(["add", "--", "Cargo.toml", "Cargo.lock"]);
    git(["commit", "-q", "-m", "initial"]);

    runCli(["1.2.3", "--commit"], repository);

    assert.equal(readProjectVersion(readFileSync(manifestFile, "utf8")), "1.2.3");
    assert.equal(readLockVersion(readFileSync(lockFile, "utf8")), "1.2.3");
    assert.equal(git(["log", "-1", "--format=%s"]), "chore(release): 发布 v1.2.3");
    assert.equal(git(["tag", "--list", "v1.2.3"]), "v1.2.3");
    assert.equal(git(["status", "--porcelain"]), "");
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("runCli bumps patch version with --patch", () => {
  const repository = mkdtempSync(join(tmpdir(), "winappguard-release-"));
  try {
    const manifestFile = join(repository, "Cargo.toml");
    const lockFile = join(repository, "Cargo.lock");
    writeFileSync(manifestFile, MANIFEST);
    writeFileSync(lockFile, buildLock("1.0.0"));
    runCli(["--patch"], repository);
    assert.equal(readProjectVersion(readFileSync(manifestFile, "utf8")), "1.0.1");
    assert.equal(readLockVersion(readFileSync(lockFile, "utf8")), "1.0.1");
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

test("runCli refuses an unregistered crate version file", () => {
  const repository = mkdtempSync(join(tmpdir(), "winappguard-release-"));
  try {
    const crateDir = join(repository, "crates", "extra");
    mkdirSync(crateDir, { recursive: true });
    writeFileSync(join(crateDir, "Cargo.toml"), '[package]\nname = "extra"\nversion = "2.0.0"\n');

    assert.throws(() => runCli(["--check"], repository), /未登记的版本文件/);
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});

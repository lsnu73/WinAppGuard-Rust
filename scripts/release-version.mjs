import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

export const VERSION_FILES = {
  workspaceManifest: "Cargo.toml",
  workspaceLock: "Cargo.lock",
};

export const WORKSPACE_PACKAGES = [
  "antiscan",
  "configguard",
  "contracts",
  "corelib",
  "dnsmon",
  "history",
  "ids",
  "incidents",
  "lan",
  "netdetect",
  "npcap",
  "processmon",
  "protected",
  "rules",
  "svc",
  "traffic",
  "ui",
  "wfp",
];

const VERSION_PATTERN =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;
const STABLE_VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

const USAGE = `用法：
  node scripts/release-version.mjs <版本> [--commit]
  node scripts/release-version.mjs --major|--minor|--patch [--commit]
  node scripts/release-version.mjs --check [版本]
  node scripts/release-version.mjs --help

更新：
  默认        把 Cargo 工作区版本更新为指定版本
  --commit    更新版本、提交版本文件并创建 Tag
  --tag       与 --commit 一起使用；单独使用会报错（--commit 已默认创建 Tag）

快捷累加：
  --major, -M  大版本 +1（中版本与修订归零）
  --minor, -m  中版本 +1（修订归零）
  --patch, -p  小版本 +1

其他：
  --check [版本]  只检查版本文件与可选版本是否一致
  --help, -h      显示本说明
  版本可以带 V/v 前缀，格式 x.y.z 或 x.y.z-预发布标识；累加只接受 x.y.z 稳定版本。`;

export function normalizeVersion(value) {
  let version = value.trim();
  if (version.startsWith("v") || version.startsWith("V")) version = version.slice(1);
  const match = VERSION_PATTERN.exec(version);
  if (match === null) {
    throw new Error(`版本号必须是 x.y.z 或 x.y.z-预发布标识，收到：${value}`);
  }
  const prerelease = match[4];
  if (prerelease) {
    for (const identifier of prerelease.split(".")) {
      if (/^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith("0")) {
        throw new Error(`预发布数字标识不能以 0 开头，收到：${value}`);
      }
    }
  }
  return version;
}

export function nextVersion(current, kind) {
  const version = normalizeVersion(current);
  if (!STABLE_VERSION.test(version)) {
    throw new Error(`版本累加只支持 x.y.z 稳定版本，当前版本：${current}`);
  }
  let [major, minor, patch] = version.split(".").map(Number);
  if (kind === "major") {
    major += 1;
    minor = 0;
    patch = 0;
  } else if (kind === "minor") {
    minor += 1;
    patch = 0;
  } else if (kind === "patch") {
    patch += 1;
  } else {
    throw new Error(`未知的版本累加类型：${kind}`);
  }
  return `${major}.${minor}.${patch}`;
}

export function tagFor(version) {
  return `v${normalizeVersion(version)}`;
}

function workspacePackageLines(lines) {
  const start = lines.findIndex((line) => line.trim() === "[workspace.package]");
  if (start === -1) return null;
  let end = lines.length;
  for (let index = start + 1; index < lines.length; index += 1) {
    if (lines[index].trim().startsWith("[")) {
      end = index;
      break;
    }
  }
  return { start, end };
}

function stripCarriageReturn(line) {
  return line.endsWith("\r") ? line.slice(0, -1) : line;
}

function versionLineIndexes(lines, range) {
  const indexes = [];
  for (let index = range.start + 1; index < range.end; index += 1) {
    const body = stripCarriageReturn(lines[index]);
    if (/^\s*version\s*=\s*"[^"]*"\s*(?:#.*)?$/.test(body)) indexes.push(index);
  }
  return indexes;
}

export function readProjectVersion(text) {
  const lines = text.split("\n");
  const range = workspacePackageLines(lines);
  if (range === null) {
    throw new Error("Cargo.toml 缺少 [workspace.package] 段");
  }
  const indexes = versionLineIndexes(lines, range);
  if (indexes.length !== 1) {
    throw new Error(`Cargo.toml 的 [workspace.package] 必须且只能包含一个 version，实际找到 ${indexes.length} 个`);
  }
  const body = stripCarriageReturn(lines[indexes[0]]);
  const match = /^\s*version\s*=\s*"([^"]+)"/.exec(body);
  return normalizeVersion(match[1]);
}

export function updateProjectVersion(text, version) {
  const normalized = normalizeVersion(version);
  const lines = text.split("\n");
  const range = workspacePackageLines(lines);
  if (range === null) {
    throw new Error("Cargo.toml 缺少 [workspace.package] 段");
  }
  const indexes = versionLineIndexes(lines, range);
  if (indexes.length !== 1) {
    throw new Error(`Cargo.toml 的 [workspace.package] 必须且只能包含一个 version，实际找到 ${indexes.length} 个`);
  }
  const index = indexes[0];
  const raw = lines[index];
  const hasCR = raw.endsWith("\r");
  const body = hasCR ? raw.slice(0, -1) : raw;
  lines[index] =
    body.replace(/^(\s*version\s*=\s*")[^"]*(")/, `$1${normalized}$2`) + (hasCR ? "\r" : "");
  return lines.join("\n");
}

function parseLockPackages(text) {
  const lines = text.split("\n");
  const packages = [];
  let current = null;
  const flush = () => {
    if (current !== null) {
      packages.push(current);
      current = null;
    }
  };
  for (let index = 0; index < lines.length; index += 1) {
    const trimmed = stripCarriageReturn(lines[index]).trim();
    if (trimmed === "[[package]]") {
      flush();
      current = { name: null, version: null, versionLine: null };
      continue;
    }
    if (trimmed.startsWith("[")) {
      flush();
      continue;
    }
    if (current === null) continue;
    const nameMatch = /^name\s*=\s*"([^"]+)"\s*$/.exec(trimmed);
    if (nameMatch !== null) {
      current.name = nameMatch[1];
      continue;
    }
    const versionMatch = /^version\s*=\s*"([^"]+)"\s*$/.exec(trimmed);
    if (versionMatch !== null) {
      current.version = versionMatch[1];
      current.versionLine = index;
    }
  }
  flush();
  return { lines, packages };
}

function collectWorkspaceLockPackages(packages) {
  const workspace = new Map(WORKSPACE_PACKAGES.map((name) => [name, []]));
  for (const pkg of packages) {
    if (workspace.has(pkg.name)) workspace.get(pkg.name).push(pkg);
  }
  const missing = WORKSPACE_PACKAGES.filter((name) => workspace.get(name).length === 0);
  if (missing.length > 0) {
    throw new Error(`Cargo.lock 缺少工作区包：${missing.join(", ")}`);
  }
  for (const name of WORKSPACE_PACKAGES) {
    for (const pkg of workspace.get(name)) {
      if (pkg.version === null) {
        throw new Error(`Cargo.lock 中的 ${name} 缺少 version`);
      }
    }
  }
  return workspace;
}

export function readLockVersion(text) {
  const { packages } = parseLockPackages(text);
  const workspace = collectWorkspaceLockPackages(packages);
  const versions = new Set();
  const details = [];
  for (const name of WORKSPACE_PACKAGES) {
    for (const pkg of workspace.get(name)) {
      const version = normalizeVersion(pkg.version);
      versions.add(version);
      details.push(`${name}: ${version}`);
    }
  }
  if (versions.size !== 1) {
    throw new Error(`Cargo.lock 工作区包版本不一致：\n${details.join("\n")}`);
  }
  return [...versions][0];
}

export function updateLockVersion(text, version) {
  const normalized = normalizeVersion(version);
  const { lines, packages } = parseLockPackages(text);
  const workspace = collectWorkspaceLockPackages(packages);
  for (const name of WORKSPACE_PACKAGES) {
    for (const pkg of workspace.get(name)) {
      const index = pkg.versionLine;
      const raw = lines[index];
      const hasCR = raw.endsWith("\r");
      const body = hasCR ? raw.slice(0, -1) : raw;
      lines[index] =
        body.replace(/^(\s*version\s*=\s*")[^"]*(")/, `$1${normalized}$2`) + (hasCR ? "\r" : "");
    }
  }
  return lines.join("\n");
}

export function readVersionFiles(repositoryRoot = root) {
  return Object.fromEntries(
    Object.entries(VERSION_FILES).map(([key, file]) => [
      key,
      readFileSync(resolve(repositoryRoot, file), "utf8"),
    ]),
  );
}

function findVersionCrateFiles(repositoryRoot) {
  const files = [];
  const cratesRoot = resolve(repositoryRoot, "crates");
  let entries;
  try {
    entries = readdirSync(cratesRoot, { withFileTypes: true });
  } catch (error) {
    if (error.code === "ENOENT") return files;
    throw error;
  }
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const manifestPath = resolve(cratesRoot, entry.name, "Cargo.toml");
    let text;
    try {
      text = readFileSync(manifestPath, "utf8");
    } catch (error) {
      if (error.code === "ENOENT") continue;
      throw error;
    }
    if (/^\s*version\s*=\s*["']/m.test(text)) {
      files.push(relative(repositoryRoot, manifestPath).replaceAll("\\", "/"));
    }
  }
  return files;
}

export function assertRegisteredVersionFiles(repositoryRoot) {
  const registered = new Set(Object.values(VERSION_FILES));
  const unexpected = findVersionCrateFiles(repositoryRoot).filter((file) => !registered.has(file));
  if (unexpected.length > 0) {
    throw new Error(`发现未登记的版本文件，请加入 VERSION_FILES：\n${unexpected.join("\n")}`);
  }
}

export function inspectVersions(files) {
  return Object.entries(VERSION_FILES).map(([key, file]) => ({
    file,
    version: key === "workspaceLock" ? readLockVersion(files[key]) : readProjectVersion(files[key]),
  }));
}

export function assertVersionConsistency(files, expectedVersion) {
  const entries = inspectVersions(files);
  const versions = [...new Set(entries.map((entry) => entry.version))];
  if (versions.length !== 1) {
    const details = entries.map((entry) => `${entry.file}: ${entry.version}`).join("\n");
    throw new Error(`版本不一致：\n${details}`);
  }

  const version = versions[0];
  if (expectedVersion) {
    const expected = normalizeVersion(expectedVersion);
    if (version !== expected) {
      throw new Error(`版本 ${version} 与期望值 ${expected} 不一致`);
    }
  }
  return version;
}

export function updateVersions(files, version) {
  const normalized = normalizeVersion(version);
  const updated = Object.fromEntries(
    Object.entries(files).map(([key, text]) => [
      key,
      key === "workspaceLock"
        ? updateLockVersion(text, normalized)
        : updateProjectVersion(text, normalized),
    ]),
  );
  assertVersionConsistency(updated, normalized);
  return updated;
}

function parseArgs(args) {
  const options = { check: false, commit: false, tag: false, bump: null, help: false, positional: [] };
  for (const arg of args) {
    if (arg === "--check") options.check = true;
    else if (arg === "--commit") options.commit = true;
    else if (arg === "--tag") options.tag = true;
    else if (arg === "--major" || arg === "-M") options.bump = "major";
    else if (arg === "--minor" || arg === "-m") options.bump = "minor";
    else if (arg === "--patch" || arg === "-p") options.bump = "patch";
    else if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg.startsWith("-")) throw new Error(`未知参数：${arg}\n\n${USAGE}`);
    else options.positional.push(arg);
  }
  if (options.help) return options;
  if (options.positional.length > 1) throw new Error(USAGE);
  if (options.check) {
    if (options.commit || options.tag || options.bump) {
      throw new Error(`--check 不能与 --commit、--tag 或版本累加同时使用\n\n${USAGE}`);
    }
    return options;
  }
  if (options.bump && options.positional.length > 0) {
    throw new Error(`版本号与 --major/--minor/--patch 只能二选一\n\n${USAGE}`);
  }
  if (options.tag && !options.commit) {
    throw new Error(`--tag 必须与 --commit 一起使用\n\n${USAGE}`);
  }
  if (!options.bump && options.positional.length !== 1) {
    throw new Error(`需要指定版本号或使用 --major/--minor/--patch\n\n${USAGE}`);
  }
  if (options.commit) options.tag = true;
  return options;
}

function runGit(repositoryRoot, args, allowedStatuses = [0]) {
  const result = spawnSync("git", args, {
    cwd: repositoryRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (result.error) throw new Error(`无法执行 git：${result.error.message}`);
  if (!allowedStatuses.includes(result.status)) {
    const detail = result.stderr.trim() || result.stdout.trim();
    throw new Error(`git ${args.join(" ")} 失败${detail ? `：\n${detail}` : ""}`);
  }
  return result;
}

function prepareGitRelease(repositoryRoot, version, tag) {
  if (runGit(repositoryRoot, ["status", "--porcelain"]).stdout.trim()) {
    throw new Error("创建发布提交前，工作区必须干净");
  }
  if (tag) {
    for (const tagName of [`v${version}`, `V${version}`, version]) {
      const existing = runGit(
        repositoryRoot,
        ["show-ref", "--verify", "--quiet", `refs/tags/${tagName}`],
        [0, 1],
      );
      if (existing.status === 0) throw new Error(`Tag ${tagName} 已存在`);
    }
  }
}

function commitAndTag(repositoryRoot, version, tag) {
  const files = Object.values(VERSION_FILES);
  runGit(repositoryRoot, ["add", "--", ...files]);
  runGit(repositoryRoot, ["commit", "-m", `chore(release): 发布 v${version}`, "--", ...files]);
  if (tag) runGit(repositoryRoot, ["tag", `v${version}`]);
}

export function runCli(args, repositoryRoot = root) {
  const options = parseArgs(args);
  if (options.help) {
    console.log(USAGE);
    return;
  }
  assertRegisteredVersionFiles(repositoryRoot);
  const files = readVersionFiles(repositoryRoot);

  if (options.check) {
    const version = assertVersionConsistency(files, options.positional[0]);
    const expected = options.positional[0] ? `，与期望值一致` : "";
    console.log(`版本 ${version} 一致${expected}`);
    return;
  }

  const currentVersion = inspectVersions(files)[0].version;
  const version = options.bump ? nextVersion(currentVersion, options.bump) : normalizeVersion(options.positional[0]);
  const updated = updateVersions(files, version);
  const changed = Object.keys(VERSION_FILES).filter((key) => updated[key] !== files[key]);
  if (changed.length === 0 && (options.commit || options.tag)) {
    throw new Error(`版本已经是 ${version}，没有创建发布提交`);
  }
  if (options.commit) prepareGitRelease(repositoryRoot, version, options.tag);

  for (const key of changed) {
    writeFileSync(resolve(repositoryRoot, VERSION_FILES[key]), updated[key], "utf8");
  }
  assertVersionConsistency(readVersionFiles(repositoryRoot), version);

  if (options.commit) commitAndTag(repositoryRoot, version, options.tag);

  if (changed.length === 0) console.log(`版本已经是 ${version}`);
  else console.log(`已更新 ${changed.length} 个版本文件到 ${version}`);
  if (options.commit) console.log(`已创建提交 chore(release): 发布 v${version}`);
  if (options.tag) console.log(`已创建 Tag v${version}`);
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    runCli(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}

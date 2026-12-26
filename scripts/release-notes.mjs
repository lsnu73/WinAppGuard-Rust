// 根据两个 Release tag 之间的提交历史生成 GitHub Release 更新说明。

import { execFileSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const USAGE = `用法: node scripts/release-notes.mjs --tag <当前 tag> [--previous <上一 tag>] [--repo <owner/repo>] [--output <文件>]

不指定 --previous 时自动选择当前 tag 之前最大的语义版本 tag；
不指定 --output 时输出到标准输出。`;

const CATEGORY_TYPES = [
  ["新增", ["feat"]],
  ["修复", ["fix"]],
  ["性能", ["perf"]],
  ["重构", ["refactor"]],
  ["文档", ["docs"]],
  ["构建与 CI", ["ci", "build"]],
  ["测试", ["test"]],
  ["维护", ["chore", "deps", "style", "revert"]],
];
const OTHER_CATEGORY = "其他变更";
const CATEGORY_ORDER = [...CATEGORY_TYPES.map(([title]) => title), OTHER_CATEGORY];

const SEMVER_PATTERN =
  /^[vV]?(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

export function parseSemverTag(tag) {
  const match = SEMVER_PATTERN.exec(String(tag).trim());
  if (!match) return null;
  const prerelease = match[4] ? match[4].split(".") : [];
  for (const identifier of prerelease) {
    if (/^\d+$/.test(identifier) && identifier.length > 1 && identifier.startsWith("0")) {
      return null;
    }
  }
  return {
    tag: String(tag).trim(),
    major: Number(match[1]),
    minor: Number(match[2] ?? 0),
    patch: Number(match[3] ?? 0),
    prerelease,
  };
}

function comparePrerelease(left, right) {
  if (left.length === 0 && right.length === 0) return 0;
  if (left.length === 0) return 1;
  if (right.length === 0) return -1;
  for (let index = 0; index < Math.min(left.length, right.length); index += 1) {
    const a = left[index];
    const b = right[index];
    if (a === b) continue;
    const aNumeric = /^\d+$/.test(a);
    const bNumeric = /^\d+$/.test(b);
    if (aNumeric && bNumeric) return Number(a) - Number(b);
    if (aNumeric !== bNumeric) return aNumeric ? -1 : 1;
    return a < b ? -1 : 1;
  }
  return left.length - right.length;
}

export function compareSemver(left, right) {
  for (const key of ["major", "minor", "patch"]) {
    if (left[key] !== right[key]) return left[key] - right[key];
  }
  return comparePrerelease(left.prerelease, right.prerelease);
}

export function selectPreviousTag(tags, currentTag) {
  const current = parseSemverTag(currentTag);
  if (!current) return null;
  let best = null;
  for (const tag of tags) {
    if (tag === currentTag) continue;
    const parsed = parseSemverTag(tag);
    if (!parsed) continue;
    if (compareSemver(parsed, current) >= 0) continue;
    if (!best || compareSemver(parsed, best.parsed) > 0) {
      best = { tag, parsed };
    }
  }
  return best ? best.tag : null;
}

export function parseGitLog(raw) {
  return raw
    .split("\x1e")
    .map((record) => record.trim())
    .filter(Boolean)
    .map((record) => {
      const separator = record.indexOf("\x1f");
      if (separator < 0) return { hash: record, subject: "" };
      return {
        hash: record.slice(0, separator).trim(),
        subject: record.slice(separator + 1).trim(),
      };
    });
}

export function classifyCommit(subject) {
  const trimmed = subject.trim();
  const match = /^([A-Za-z]+)(?:\(([^)]+)\))?!?:\s*(.+)$/.exec(trimmed);
  if (!match) {
    return { type: "", scope: "", description: trimmed, category: OTHER_CATEGORY };
  }
  const type = match[1].toLowerCase();
  const scope = (match[2] ?? "").trim();
  const description = match[3].trim();
  const category = CATEGORY_TYPES.find(([, types]) => types.includes(type))?.[0] ?? OTHER_CATEGORY;
  return { type, scope, description, category };
}

function isSkippedCommit(subject) {
  const trimmed = subject.trim();
  return !trimmed || /^Merge\b/.test(trimmed) || /^chore\(release\):/i.test(trimmed);
}

export function buildReleaseNotes({ tag, previousTag, commits, repo }) {
  const grouped = new Map(CATEGORY_ORDER.map((category) => [category, []]));
  for (const commit of commits) {
    if (isSkippedCommit(commit.subject)) continue;
    const info = classifyCommit(commit.subject);
    const text = info.scope ? `**${info.scope}**：${info.description}` : info.description;
    const shortHash = commit.hash.slice(0, 7);
    const reference = repo && commit.hash
      ? `([${shortHash}](https://github.com/${repo}/commit/${commit.hash}))`
      : shortHash
        ? `(${shortHash})`
        : "";
    grouped.get(info.category).push(`- ${text}${reference ? ` ${reference}` : ""}`);
  }

  const sections = ["## 更新内容"];
  let hasItems = false;
  for (const category of CATEGORY_ORDER) {
    const items = grouped.get(category);
    if (items.length === 0) continue;
    hasItems = true;
    sections.push(`### ${category}\n\n${items.join("\n")}`);
  }
  if (!hasItems) {
    sections.push("本次发布没有新的功能或修复提交。");
  }
  if (repo) {
    if (previousTag) {
      sections.push(
        `**完整变更**：[${previousTag}...${tag}](https://github.com/${repo}/compare/${previousTag}...${tag})`,
      );
    } else {
      sections.push(`**查看全部提交**：[${tag}](https://github.com/${repo}/commits/${tag})`);
    }
  }
  return `${sections.join("\n\n")}\n`;
}

function git(repositoryRoot, args) {
  return execFileSync("git", args, {
    cwd: repositoryRoot,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export function readPreviousTag(repositoryRoot, tag) {
  const commit = git(repositoryRoot, ["rev-list", "-n", "1", tag]).trim();
  const tags = git(repositoryRoot, ["tag", "--merged", commit])
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  return selectPreviousTag(tags, tag);
}

export function readCommits(repositoryRoot, previousTag, tag) {
  const range = previousTag ? `${previousTag}..${tag}` : tag;
  const raw = git(repositoryRoot, [
    "log",
    "--no-merges",
    "--format=%H%x1f%s%x1e",
    range,
  ]);
  return parseGitLog(raw);
}

function parseArgs(args) {
  const options = { tag: null, previous: null, repo: null, output: null, help: false };
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    switch (arg) {
      case "--tag":
        options.tag = args[++index] ?? null;
        break;
      case "--previous":
        options.previous = args[++index] ?? null;
        break;
      case "--repo":
        options.repo = args[++index] ?? null;
        break;
      case "--output":
        options.output = args[++index] ?? null;
        break;
      case "--help":
      case "-h":
        options.help = true;
        break;
      default:
        throw new Error(`未知参数: ${arg}`);
    }
  }
  return options;
}

export function runCli(args, repositoryRoot = process.cwd()) {
  const options = parseArgs(args);
  if (options.help) {
    console.log(USAGE);
    return;
  }
  if (!options.tag) throw new Error("缺少 --tag 参数");
  const previousTag = options.previous ?? readPreviousTag(repositoryRoot, options.tag);
  const commits = readCommits(repositoryRoot, previousTag, options.tag);
  const repo = options.repo ?? process.env.GITHUB_REPOSITORY ?? "";
  const notes = buildReleaseNotes({
    tag: options.tag,
    previousTag,
    commits,
    repo,
  });
  if (options.output) {
    writeFileSync(resolve(repositoryRoot, options.output), notes, "utf8");
  } else {
    process.stdout.write(notes);
  }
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

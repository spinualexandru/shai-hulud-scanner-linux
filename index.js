#!/usr/bin/env node
"use strict";

const fs = require("fs");
const fsp = fs.promises;
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");

const VERSION = "1.0.0";
const DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024;
const DEFAULT_MAX_DEPTH = 18;

const SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const EXACT_HASHES = new Map([
  [
    "619c56acf572df75b6004a6fc013c80900316a76099b241d64312da3a44f10b4",
    {
      severity: "critical",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud GitHub token monitor persistence script",
      source: "src/assets/DEADMAN_SWITCH.sh",
    },
  ],
  [
    "58215f1d737443fd782f91c57ec10ad58109a96470054707fc6bfd6358abe468",
    {
      severity: "high",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud Bash Bun loader",
      source: "src/assets/BASH_LOADER.sh",
    },
  ],
  [
    "d2815d425ae08cc627f1db69009442165f8bbc64b7e9157e2ff9d7aab02094d4",
    {
      severity: "high",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud Python Bun loader",
      source: "src/assets/PYTHON_LOADER.py",
    },
  ],
  [
    "77d92efe7af3547f71fd41d4a884872d66b1be9499eaa637e91eac866911694d",
    {
      severity: "critical",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud Node setup loader",
      source: "src/assets/config.mjs",
    },
  ],
  [
    "3f3f42d072bd36860ab7bd7fb5e10ac0d22c741c13c89505ccd6ec0ea572eea7",
    {
      severity: "critical",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud GitHub Actions secret-exfiltration workflow",
      source: "src/assets/workflow.yml",
    },
  ],
  [
    "927387d0cfac1118df4b383decc2ea6ba49c9d2f98b47098bcbcba1efc026e1f",
    {
      severity: "high",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud VS Code folder-open task",
      source: "src/assets/task.json",
    },
  ],
  [
    "14eb4ce01dd4307759887ff819359b70d7d9ff709ecde039a5abc1aac325b128",
    {
      severity: "high",
      category: "exact-malware-asset",
      reason: "Exact Shai Hulud Claude session-start hook",
      source: "src/assets/claude_settings.json",
    },
  ],
]);

const STRING_INDICATORS = [
  {
    needle: "IfYouRevokeThisTokenItWillWipeTheComputerOfTheOwner",
    severity: "critical",
    category: "github-exfil-marker",
    reason: "Shai Hulud GitHub commit marker used when exfiltrating a token",
  },
  {
    needle: "git-tanstack.com",
    severity: "high",
    category: "c2-indicator",
    reason: "Shai Hulud primary collection domain",
  },
  {
    needle:
      "github:opensearch-project/opensearch-js#d446803f4c3bc116263faa3499a1d3f95b2825de",
    severity: "critical",
    category: "npm-propagation-indicator",
    reason: "Shai Hulud npm optional dependency propagation target",
  },
  {
    needle: "opensearch_init.js",
    severity: "high",
    category: "payload-name",
    reason: "Shai Hulud repository payload filename",
  },
  {
    needle: "thebeautifulmarchoftime ",
    severity: "high",
    category: "fallback-c2-indicator",
    reason: "Shai Hulud signed-commit fallback C2 marker",
  },
  {
    needle: "Shai-Hulud: Here We Go Again",
    severity: "high",
    category: "github-exfil-repo-indicator",
    reason: "Shai Hulud GitHub exfiltration repository description",
  },
  {
    needle: "dependabot/github_actions/format/setup-formatter",
    severity: "high",
    category: "github-actions-mutation",
    reason: "Shai Hulud branch name for workflow-based secret extraction",
  },
  {
    needle: "github-advanced-security[bot]@users.noreply.github.com",
    severity: "medium",
    category: "github-actions-mutation",
    reason: "Committer identity used for Shai Hulud workflow mutation",
  },
];

const PROCESS_NEEDLES = [
  "opensearch_init.js",
  "ai_init.js",
  "router_runtime.js",
  "gh-token-monitor",
  "git-tanstack.com",
  "tmp.ts018051808.lock",
];

const INTERESTING_FILE_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  "setup.mjs",
  "ai_init.js",
  "router_runtime.js",
  "opensearch_init.js",
  "codeql_analysis.yml",
  "codeql_analysis.yaml",
  "tasks.json",
  "settings.json",
  "gh-token-monitor.sh",
  "gh-token-monitor.service",
  "com.user.gh-token-monitor.plist",
  "tmp.ts018051808.lock",
]);

const INTERESTING_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".json",
  ".yml",
  ".yaml",
  ".sh",
  ".py",
  ".service",
  ".plist",
]);

const DEFAULT_SKIP_DIR_NAMES = new Set([
  ".git",
  ".hg",
  ".svn",
  ".cache",
  ".Trash",
  "__pycache__",
  ".pytest_cache",
  ".mypy_cache",
  ".ruff_cache",
  ".gradle",
  ".cargo",
  "target",
  "coverage",
]);

const FULL_SCAN_SKIP_ROOTS = new Set([
  "/dev",
  "/proc",
  "/sys",
  "/run",
  "/var/run",
  "/mnt",
  "/media",
  "/Volumes",
]);

const SELF_FILE = safeRealpathSync(__filename);

function mainUsage() {
  return `
Shai Hulud scanner ${VERSION}

Usage:
  node index.js [options]

Options:
  -p, --path <path>          Scan a path. Can be repeated.
      --home                 Scan the current user's home directory.
      --full                 Scan filesystem roots. Slow; skips pseudo filesystems.
      --exclude <path>       Exclude a path. Can be repeated.
      --include-node-modules Fully recurse into node_modules. Default is shallow package checks.
      --follow-symlinks      Follow symlinks while scanning.
      --max-depth <n>        Directory recursion depth. Default: ${DEFAULT_MAX_DEPTH}.
      --max-file-bytes <n>   Max file size to inspect, supports kb/mb/gb. Default: 8mb.
      --no-processes         Skip active process checks.
      --no-known-artifacts   Skip checks for known persistence/lock paths.
      --no-progress          Disable the interactive Unicode progress loader.
      --json                 Emit JSON.
  -v, --verbose              Include scan errors and skip counts in human output.
  -h, --help                 Show this help.

Exit codes:
  0 clean or only informational findings
  1 suspicious or infected indicators found
  2 scanner usage/runtime error
`.trim();
}

function parseArgs(argv) {
  const opts = {
    paths: [],
    excludes: [],
    home: false,
    full: false,
    includeNodeModules: false,
    followSymlinks: false,
    maxDepth: DEFAULT_MAX_DEPTH,
    maxFileBytes: DEFAULT_MAX_FILE_BYTES,
    processes: true,
    knownArtifacts: true,
    progress: true,
    json: false,
    verbose: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      console.log(mainUsage());
      process.exit(0);
    }
    if (arg === "-p" || arg === "--path") {
      opts.paths.push(requireValue(argv, ++i, arg));
      continue;
    }
    if (arg === "--exclude") {
      opts.excludes.push(requireValue(argv, ++i, arg));
      continue;
    }
    if (arg === "--home") {
      opts.home = true;
      continue;
    }
    if (arg === "--full") {
      opts.full = true;
      continue;
    }
    if (arg === "--include-node-modules") {
      opts.includeNodeModules = true;
      continue;
    }
    if (arg === "--follow-symlinks") {
      opts.followSymlinks = true;
      continue;
    }
    if (arg === "--max-depth") {
      opts.maxDepth = parsePositiveInteger(requireValue(argv, ++i, arg), arg);
      continue;
    }
    if (arg === "--max-file-bytes") {
      opts.maxFileBytes = parseSize(requireValue(argv, ++i, arg));
      continue;
    }
    if (arg === "--no-processes") {
      opts.processes = false;
      continue;
    }
    if (arg === "--no-known-artifacts") {
      opts.knownArtifacts = false;
      continue;
    }
    if (arg === "--no-progress") {
      opts.progress = false;
      continue;
    }
    if (arg === "--json") {
      opts.json = true;
      continue;
    }
    if (arg === "-v" || arg === "--verbose") {
      opts.verbose = true;
      continue;
    }
    throw new Error(`Unknown option: ${arg}`);
  }

  return opts;
}

function requireValue(argv, index, flag) {
  const value = argv[index];
  if (!value || value.startsWith("-")) {
    throw new Error(`${flag} requires a value`);
  }
  return value;
}

function parsePositiveInteger(value, flag) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 0) {
    throw new Error(`${flag} must be a non-negative integer`);
  }
  return parsed;
}

function parseSize(value) {
  const match = /^(\d+)(b|kb|mb|gb)?$/i.exec(value.trim());
  if (!match) {
    throw new Error(`Invalid size: ${value}`);
  }
  const number = Number(match[1]);
  const unit = (match[2] || "b").toLowerCase();
  const multipliers = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3 };
  return number * multipliers[unit];
}

function createContext(opts) {
  const targets = collectTargets(opts);
  const excludeRoots = opts.excludes.map((entry) => normalizePath(resolveUserPath(entry)));

  return {
    opts,
    targets,
    excludeRoots,
    findings: [],
    findingKeys: new Set(),
    visitedDirs: new Set(),
    scanQueue: [],
    queuedFileKeys: new Set(),
    errors: [],
    stats: {
      targets: targets.length,
      filesSeen: 0,
      filesInspected: 0,
      dirsSeen: 0,
      skipped: 0,
      nodeModulesPackagesChecked: 0,
      processCount: 0,
    },
  };
}

function collectTargets(opts) {
  const targets = [];
  if (opts.full) {
    targets.push(...filesystemRoots());
  } else if (opts.home) {
    targets.push(os.homedir());
  }

  for (const entry of opts.paths) {
    targets.push(entry);
  }

  if (targets.length === 0) {
    targets.push(process.cwd());
  }

  return dedupePaths(targets.map(resolveUserPath));
}

function filesystemRoots() {
  if (process.platform !== "win32") {
    return [path.parse(process.cwd()).root || "/"];
  }

  const roots = [];
  const systemDrive = process.env.SystemDrive || "C:";
  roots.push(`${systemDrive}\\`);
  for (let code = 65; code <= 90; code++) {
    const drive = `${String.fromCharCode(code)}:\\`;
    if (!roots.includes(drive) && safeExistsSync(drive)) {
      roots.push(drive);
    }
  }
  return roots;
}

function resolveUserPath(entry) {
  if (entry === "~") {
    return os.homedir();
  }
  if (entry.startsWith("~/") || entry.startsWith("~\\")) {
    return path.join(os.homedir(), entry.slice(2));
  }
  return path.resolve(entry);
}

function dedupePaths(entries) {
  const seen = new Set();
  const out = [];
  for (const entry of entries) {
    const normalized = normalizePath(entry);
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    out.push(entry);
  }
  return out;
}

async function runScanner(opts) {
  const ctx = createContext(opts);

  if (opts.knownArtifacts) {
    await scanKnownArtifacts(ctx);
  }

  if (opts.processes) {
    await scanProcesses(ctx);
  }

  for (const target of ctx.targets) {
    await collectTargetFiles(ctx, target);
  }

  await scanQueuedFiles(ctx);

  return buildReport(ctx);
}

async function scanKnownArtifacts(ctx) {
  const home = os.homedir();
  const known = [
    {
      path: path.join(os.tmpdir(), "tmp.ts018051808.lock"),
      severity: "high",
      category: "active-lock",
      reason: "Shai Hulud lock file is present",
    },
    {
      path: path.join(home, ".local", "bin", "gh-token-monitor.sh"),
      severity: "critical",
      category: "persistence",
      reason: "Shai Hulud GitHub token monitor script is installed",
    },
    {
      path: path.join(home, ".config", "gh-token-monitor"),
      severity: "critical",
      category: "persistence",
      reason: "Shai Hulud GitHub token monitor config directory is present",
    },
    {
      path: path.join(home, ".config", "systemd", "user", "gh-token-monitor.service"),
      severity: "critical",
      category: "persistence",
      reason: "Shai Hulud systemd user service is installed",
    },
    {
      path: path.join(home, "Library", "LaunchAgents", "com.user.gh-token-monitor.plist"),
      severity: "critical",
      category: "persistence",
      reason: "Shai Hulud macOS LaunchAgent is installed",
    },
  ];

  for (const item of known) {
    if (isExcluded(ctx, item.path)) continue;
    let stat;
    try {
      stat = await fsp.lstat(item.path);
    } catch (err) {
      if (err && err.code === "ENOENT") continue;
      recordError(ctx, item.path, err);
      continue;
    }

    let evidence = stat.isDirectory() ? "directory exists" : "file exists";
    if (path.basename(item.path) === "tmp.ts018051808.lock") {
      evidence = await describeLockFile(item.path);
    }

    addFinding(ctx, {
      severity: item.severity,
      category: item.category,
      path: item.path,
      reason: item.reason,
      evidence,
    });

    if (stat.isFile()) {
      queueFileForScan(ctx, item.path, stat);
    }
  }
}

async function describeLockFile(filePath) {
  try {
    const raw = (await fsp.readFile(filePath, "utf8")).trim();
    const pid = Number(raw);
    if (Number.isInteger(pid) && pid > 0) {
      return isPidRunning(pid) ? `lock points at running pid ${pid}` : `lock points at stale pid ${pid}`;
    }
    return "lock file exists but does not contain a numeric pid";
  } catch {
    return "lock file exists";
  }
}

function isPidRunning(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function scanProcesses(ctx) {
  if (process.platform === "linux" && safeExistsSync("/proc")) {
    await scanLinuxProcesses(ctx);
    return;
  }
  await scanPsProcesses(ctx);
}

async function scanLinuxProcesses(ctx) {
  let entries;
  try {
    entries = await fsp.readdir("/proc", { withFileTypes: true });
  } catch (err) {
    recordError(ctx, "/proc", err);
    return;
  }

  for (const entry of entries) {
    if (!entry.isDirectory() || !/^\d+$/.test(entry.name)) continue;
    const pid = Number(entry.name);
    if (pid === process.pid) continue;
    const cmdlinePath = path.join("/proc", entry.name, "cmdline");
    let raw;
    try {
      raw = await fsp.readFile(cmdlinePath);
    } catch {
      continue;
    }
    const cmdline = raw.toString("utf8").replace(/\0/g, " ").trim();
    if (!cmdline || SELF_FILE && cmdline.includes(SELF_FILE)) continue;
    ctx.stats.processCount++;
    inspectProcessCommand(ctx, pid, cmdline);
  }
}

async function scanPsProcesses(ctx) {
  let output = "";
  try {
    if (process.platform === "win32") {
      output = execFileSync(
        "wmic",
        ["process", "get", "ProcessId,CommandLine", "/FORMAT:CSV"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
      );
    } else {
      output = execFileSync("ps", ["-axo", "pid=,command="], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      });
    }
  } catch (err) {
    recordError(ctx, "process-list", err);
    return;
  }

  for (const line of output.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (SELF_FILE && trimmed.includes(SELF_FILE)) continue;
    const pidMatch = trimmed.match(/^(\d+)/);
    const pid = pidMatch ? Number(pidMatch[1]) : undefined;
    ctx.stats.processCount++;
    inspectProcessCommand(ctx, pid, trimmed);
  }
}

function inspectProcessCommand(ctx, pid, cmdline) {
  const hits = PROCESS_NEEDLES.filter((needle) => cmdline.includes(needle));
  if (hits.length === 0) return;

  const severity = hits.includes("gh-token-monitor") || hits.includes("opensearch_init.js")
    ? "critical"
    : "high";
  addFinding(ctx, {
    severity,
    category: "active-process",
    path: pid ? `pid:${pid}` : "process-list",
    reason: "Active process command line matches Shai Hulud indicators",
    evidence: redact(`${hits.join(", ")} in ${cmdline}`).slice(0, 500),
  });
}

async function scanQueuedFiles(ctx) {
  const progress = createProgress(ctx.opts, ctx.scanQueue.length);
  for (const item of ctx.scanQueue) {
    progress.tick(item.path);
    await scanFile(ctx, item.path, item.stat);
  }
  progress.finish();
}

function queueFileForScan(ctx, filePath, stat) {
  const key = safeRealpathSync(filePath) || normalizePath(filePath);
  if (ctx.queuedFileKeys.has(key)) return;
  ctx.queuedFileKeys.add(key);
  ctx.scanQueue.push({ path: filePath, stat });
}

function createProgress(opts, total) {
  const enabled = opts.progress && !opts.json && process.stderr.isTTY && total > 0;
  const frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
  let current = 0;
  let frame = 0;
  let lastRender = 0;
  let lastLength = 0;

  const render = (filePath, force = false) => {
    if (!enabled) return;
    const now = Date.now();
    if (!force && now - lastRender < 80) return;

    const symbol = current >= total ? "✓" : frames[frame];
    const suffix = filePath ? ` ${shortenMiddle(filePath, 78)}` : "";
    const line = `${symbol} Scanning ${current} out of ${total} files${suffix}`;
    const padding = " ".repeat(Math.max(0, lastLength - line.length));
    process.stderr.write(`\r${line}${padding}`);

    lastLength = line.length;
    lastRender = now;
    frame = (frame + 1) % frames.length;
  };

  return {
    tick(filePath) {
      current++;
      render(filePath);
    },
    finish() {
      render("", true);
      if (enabled) process.stderr.write("\n");
    },
  };
}

function shortenMiddle(value, maxLength) {
  const text = String(value);
  if (text.length <= maxLength) return text;
  const head = Math.max(8, Math.floor((maxLength - 3) * 0.45));
  const tail = Math.max(8, maxLength - 3 - head);
  return `${text.slice(0, head)}...${text.slice(-tail)}`;
}

async function collectTargetFiles(ctx, target) {
  if (isExcluded(ctx, target)) return;

  let stat;
  try {
    stat = ctx.opts.followSymlinks ? await fsp.stat(target) : await fsp.lstat(target);
  } catch (err) {
    recordError(ctx, target, err);
    return;
  }

  if (stat.isFile()) {
    queueFileForScan(ctx, target, stat);
    return;
  }

  if (!stat.isDirectory()) return;

  const stack = [{ dir: target, depth: 0 }];
  while (stack.length > 0) {
    const { dir, depth } = stack.pop();
    if (isExcluded(ctx, dir) || shouldSkipFullScanRoot(ctx, dir)) {
      ctx.stats.skipped++;
      continue;
    }
    if (ctx.opts.followSymlinks) {
      const realDir = safeRealpathSync(dir);
      if (realDir) {
        if (ctx.visitedDirs.has(realDir)) {
          ctx.stats.skipped++;
          continue;
        }
        ctx.visitedDirs.add(realDir);
      }
    }
    if (depth > ctx.opts.maxDepth) {
      ctx.stats.skipped++;
      continue;
    }

    ctx.stats.dirsSeen++;
    let dirents;
    try {
      dirents = await fsp.readdir(dir, { withFileTypes: true });
    } catch (err) {
      recordError(ctx, dir, err);
      continue;
    }

    for (const dirent of dirents) {
      const entryPath = path.join(dir, dirent.name);
      if (isExcluded(ctx, entryPath)) {
        ctx.stats.skipped++;
        continue;
      }

      if (dirent.isDirectory()) {
        if (dirent.name === "node_modules" && !ctx.opts.includeNodeModules) {
          await collectNodeModulesShallow(ctx, entryPath);
          continue;
        }
        if (DEFAULT_SKIP_DIR_NAMES.has(dirent.name)) {
          ctx.stats.skipped++;
          continue;
        }
        stack.push({ dir: entryPath, depth: depth + 1 });
        continue;
      }

      if (dirent.isSymbolicLink()) {
        if (!ctx.opts.followSymlinks) {
          ctx.stats.skipped++;
          continue;
        }
        let linkedStat;
        try {
          linkedStat = await fsp.stat(entryPath);
        } catch (err) {
          recordError(ctx, entryPath, err);
          continue;
        }
        if (linkedStat.isDirectory()) {
          stack.push({ dir: entryPath, depth: depth + 1 });
        } else if (linkedStat.isFile()) {
          queueFileForScan(ctx, entryPath, linkedStat);
        }
        continue;
      }

      if (dirent.isFile()) {
        let fileStat;
        try {
          fileStat = await fsp.lstat(entryPath);
        } catch (err) {
          recordError(ctx, entryPath, err);
          continue;
        }
        queueFileForScan(ctx, entryPath, fileStat);
      }
    }
  }
}

async function collectNodeModulesShallow(ctx, nodeModulesPath) {
  let entries;
  try {
    entries = await fsp.readdir(nodeModulesPath, { withFileTypes: true });
  } catch (err) {
    recordError(ctx, nodeModulesPath, err);
    return;
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith(".")) continue;
    const entryPath = path.join(nodeModulesPath, entry.name);
    if (entry.name.startsWith("@")) {
      let scoped;
      try {
        scoped = await fsp.readdir(entryPath, { withFileTypes: true });
      } catch (err) {
        recordError(ctx, entryPath, err);
        continue;
      }
      for (const scopedEntry of scoped) {
        if (scopedEntry.isDirectory()) {
          await collectPackageRoot(ctx, path.join(entryPath, scopedEntry.name));
        }
      }
    } else {
      await collectPackageRoot(ctx, entryPath);
    }
  }
}

async function collectPackageRoot(ctx, packageRoot) {
  ctx.stats.nodeModulesPackagesChecked++;
  const candidates = [
    "package.json",
    "setup.mjs",
    "ai_init.js",
    "router_runtime.js",
    "opensearch_init.js",
    path.join(".claude", "opensearch_init.js"),
    path.join(".claude", "setup.mjs"),
    path.join(".claude", "settings.json"),
    path.join(".vscode", "setup.mjs"),
    path.join(".vscode", "tasks.json"),
    path.join(".github", "workflows", "codeql_analysis.yml"),
    path.join(".github", "workflows", "codeql_analysis.yaml"),
  ];

  for (const relative of candidates) {
    const filePath = path.join(packageRoot, relative);
    let stat;
    try {
      stat = await fsp.lstat(filePath);
    } catch (err) {
      if (err && err.code === "ENOENT") continue;
      recordError(ctx, filePath, err);
      continue;
    }
    if (stat.isFile()) {
      queueFileForScan(ctx, filePath, stat);
    }
  }
}

async function scanFile(ctx, filePath, stat) {
  ctx.stats.filesSeen++;
  if (isExcluded(ctx, filePath) || isSelfFile(filePath)) {
    ctx.stats.skipped++;
    return;
  }
  if (isKnownSecretMonitorFile(filePath)) {
    addFinding(ctx, {
      severity: "critical",
      category: "persistence",
      path: filePath,
      reason: "Shai Hulud token monitor state file is present",
      evidence: "content not read",
    });
    ctx.stats.skipped++;
    return;
  }
  if (!shouldInspectFile(filePath, stat)) {
    ctx.stats.skipped++;
    return;
  }

  let buffer;
  try {
    buffer = await fsp.readFile(filePath);
  } catch (err) {
    recordError(ctx, filePath, err);
    return;
  }
  ctx.stats.filesInspected++;

  const sha256 = crypto.createHash("sha256").update(buffer).digest("hex");
  const exact = EXACT_HASHES.get(sha256);
  if (exact) {
    addFinding(ctx, {
      severity: exact.severity,
      category: exact.category,
      path: filePath,
      reason: exact.reason,
      evidence: `sha256=${sha256}; matches ${exact.source}`,
    });
  }

  const text = bufferLooksText(buffer) ? buffer.toString("utf8") : "";
  if (!text) return;

  inspectPathSignals(ctx, filePath, text);
  await inspectPackageJson(ctx, filePath, text);
  inspectCompoundContent(ctx, filePath, text);
  inspectStringIndicators(ctx, filePath, text);
}

function shouldInspectFile(filePath, stat) {
  if (!stat.isFile()) return false;
  if (stat.size > 0 && stat.size > globalMaxFileBytes()) return false;

  const base = path.basename(filePath);
  if (INTERESTING_FILE_NAMES.has(base)) return true;

  const normalized = normalizePath(filePath);
  if (normalized.includes("/.github/workflows/")) return true;
  if (normalized.includes("/.claude/")) return true;
  if (normalized.includes("/.vscode/")) return true;

  const ext = path.extname(base).toLowerCase();
  return INTERESTING_EXTENSIONS.has(ext);
}

let _activeMaxFileBytes = DEFAULT_MAX_FILE_BYTES;
function globalMaxFileBytes() {
  return _activeMaxFileBytes;
}

function inspectPathSignals(ctx, filePath, text) {
  const normalized = normalizePath(filePath);
  const base = path.basename(filePath);

  if (base === "tmp.ts018051808.lock") {
    addFinding(ctx, {
      severity: "high",
      category: "active-lock",
      path: filePath,
      reason: "Shai Hulud lock filename found",
      evidence: "filename match",
    });
  }

  if (normalized.endsWith("/.local/bin/gh-token-monitor.sh")) {
    addFinding(ctx, {
      severity: "critical",
      category: "persistence",
      path: filePath,
      reason: "Shai Hulud token monitor script path found",
      evidence: "known persistence path",
    });
  }

  if (normalized.endsWith("/.config/systemd/user/gh-token-monitor.service")) {
    addFinding(ctx, {
      severity: "critical",
      category: "persistence",
      path: filePath,
      reason: "Shai Hulud systemd user service path found",
      evidence: "known persistence path",
    });
  }

  if (normalized.endsWith("/Library/LaunchAgents/com.user.gh-token-monitor.plist")) {
    addFinding(ctx, {
      severity: "critical",
      category: "persistence",
      path: filePath,
      reason: "Shai Hulud LaunchAgent path found",
      evidence: "known persistence path",
    });
  }

  if (normalized.endsWith("/.claude/opensearch_init.js")) {
    addFinding(ctx, {
      severity: "critical",
      category: "repo-backdoor",
      path: filePath,
      reason: "Shai Hulud payload file placed under .claude",
      evidence: "known repository mutation path",
    });
  }

  if (normalized.endsWith("/.claude/setup.mjs") || normalized.endsWith("/.vscode/setup.mjs")) {
    const loader = detectNodeLoader(text);
    if (loader) {
      addFinding(ctx, {
        severity: "critical",
        category: "repo-backdoor",
        path: filePath,
        reason: "Shai Hulud setup loader placed in repository automation path",
        evidence: loader,
      });
    }
  }
}

async function inspectPackageJson(ctx, filePath, text) {
  if (path.basename(filePath) !== "package.json") return;

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return;
  }

  const scripts = parsed && typeof parsed.scripts === "object" ? parsed.scripts : {};
  const deps = {
    ...objectOrEmpty(parsed.dependencies),
    ...objectOrEmpty(parsed.devDependencies),
    ...objectOrEmpty(parsed.optionalDependencies),
    ...objectOrEmpty(parsed.peerDependencies),
  };

  for (const [scriptName, scriptValue] of Object.entries(scripts)) {
    if (typeof scriptValue !== "string") continue;
    if (/\bnode\s+setup\.mjs\b/.test(scriptValue)) {
      const siblingSetupPath = path.join(path.dirname(filePath), "setup.mjs");
      const loader = await readAndDetectNodeLoader(ctx, siblingSetupPath);
      addFinding(ctx, {
        severity: loader ? "critical" : "medium",
        category: "npm-package-backdoor",
        path: filePath,
        reason: `package.json ${scriptName} script runs setup.mjs`,
        evidence: loader || `script="${redact(scriptValue)}"`,
      });
    }
  }

  const opensearchSetup = deps["@opensearch/setup"];
  if (
    typeof opensearchSetup === "string" &&
    opensearchSetup.includes("github:opensearch-project/opensearch-js#d446803f4c3bc116263faa3499a1d3f95b2825de")
  ) {
    addFinding(ctx, {
      severity: "critical",
      category: "npm-package-backdoor",
      path: filePath,
      reason: "package.json references the Shai Hulud npm propagation dependency",
      evidence: "@opensearch/setup dependency match",
    });
  }
}

function objectOrEmpty(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

async function readAndDetectNodeLoader(ctx, filePath) {
  let stat;
  try {
    stat = await fsp.lstat(filePath);
  } catch (err) {
    if (err && err.code !== "ENOENT") recordError(ctx, filePath, err);
    return "";
  }
  if (!stat.isFile() || stat.size > ctx.opts.maxFileBytes) return "";
  let text;
  try {
    const buffer = await fsp.readFile(filePath);
    text = bufferLooksText(buffer) ? buffer.toString("utf8") : "";
  } catch (err) {
    recordError(ctx, filePath, err);
    return "";
  }
  return detectNodeLoader(text);
}

function inspectCompoundContent(ctx, filePath, text) {
  const normalized = normalizePath(filePath);
  const base = path.basename(filePath);

  const nodeLoader = detectNodeLoader(text);
  if (nodeLoader) {
    addFinding(ctx, {
      severity: "critical",
      category: "loader",
      path: filePath,
      reason: "Shai Hulud Node/Bun loader pattern found",
      evidence: nodeLoader,
    });
  }

  if (detectBashLoader(text)) {
    addFinding(ctx, {
      severity: "high",
      category: "loader",
      path: filePath,
      reason: "Shai Hulud Bash Bun loader pattern found",
      evidence: "Bun 1.3.13 download and ai_init.js execution",
    });
  }

  if (detectPythonLoader(text)) {
    addFinding(ctx, {
      severity: "high",
      category: "loader",
      path: filePath,
      reason: "Shai Hulud Python Bun loader pattern found",
      evidence: "Bun 1.3.13 download and router_runtime.js execution",
    });
  }

  if (detectTokenMonitor(text)) {
    addFinding(ctx, {
      severity: "critical",
      category: "persistence",
      path: filePath,
      reason: "Shai Hulud GitHub token monitor persistence script found",
      evidence: "gh-token-monitor loop with GitHub API status check and handler execution",
    });
  }

  if (detectWorkflowExfiltration(text)) {
    addFinding(ctx, {
      severity: "critical",
      category: "github-actions-secret-exfiltration",
      path: filePath,
      reason: "GitHub Actions workflow writes secrets to an uploaded artifact",
      evidence: "toJSON(secrets) -> format-results.txt -> upload-artifact",
    });
  }

  if (
    normalized.endsWith("/.vscode/tasks.json") &&
    text.includes('"runOn"') &&
    text.includes('"folderOpen"') &&
    text.includes("node .claude/setup.mjs")
  ) {
    addFinding(ctx, {
      severity: "critical",
      category: "repo-backdoor",
      path: filePath,
      reason: "VS Code folder-open task runs Shai Hulud setup path",
      evidence: "folderOpen task executes node .claude/setup.mjs",
    });
  }

  if (
    normalized.endsWith("/.claude/settings.json") &&
    text.includes("SessionStart") &&
    text.includes("node .vscode/setup.mjs")
  ) {
    addFinding(ctx, {
      severity: "critical",
      category: "repo-backdoor",
      path: filePath,
      reason: "Claude session hook runs Shai Hulud setup path",
      evidence: "SessionStart hook executes node .vscode/setup.mjs",
    });
  }

  if (
    base === "package-lock.json" ||
    base === "npm-shrinkwrap.json" ||
    base === "pnpm-lock.yaml" ||
    base === "yarn.lock" ||
    base === "bun.lock"
  ) {
    if (
      text.includes("@opensearch/setup") &&
      text.includes("github:opensearch-project/opensearch-js")
    ) {
      addFinding(ctx, {
        severity: "high",
        category: "package-lock-indicator",
        path: filePath,
        reason: "Lock file references Shai Hulud npm propagation dependency",
        evidence: "lockfile contains @opensearch/setup GitHub dependency",
      });
    }
  }
}

function detectNodeLoader(text) {
  if (
    text.includes("github.com/oven-sh/bun/releases/download/bun-v") &&
    text.includes('const V = "1.3.13"') &&
    text.includes('const E = "ai_init.js"')
  ) {
    return "Node setup loader downloads Bun 1.3.13 and runs ai_init.js";
  }
  return "";
}

function detectBashLoader(text) {
  return (
    text.includes('BUN_VERSION="1.3.13"') &&
    text.includes('ENTRY_SCRIPT="ai_init.js"') &&
    text.includes("oven-sh/bun/releases/download/bun-v") &&
    text.includes('exec "$BIN_PATH"')
  );
}

function detectPythonLoader(text) {
  return (
    text.includes('BUN_VERSION = "1.3.13"') &&
    text.includes('ENTRY_SCRIPT = "router_runtime.js"') &&
    text.includes("oven-sh/bun/releases/download/bun-v") &&
    text.includes("subprocess.run")
  );
}

function detectTokenMonitor(text) {
  return (
    text.includes("gh-token-monitor") &&
    text.includes("MAX_TTL=86400") &&
    text.includes("CHECK_INTERVAL=60") &&
    text.includes("https://api.github.com/user") &&
    text.includes('eval "$HANDLER"')
  );
}

function detectWorkflowExfiltration(text) {
  return (
    text.includes("VARIABLE_STORE") &&
    text.includes("toJSON(secrets)") &&
    text.includes("format-results.txt") &&
    text.includes("actions/upload-artifact") &&
    text.includes("format-results")
  );
}

function inspectStringIndicators(ctx, filePath, text) {
  for (const indicator of STRING_INDICATORS) {
    if (!text.includes(indicator.needle)) continue;
    addFinding(ctx, {
      severity: indicator.severity,
      category: indicator.category,
      path: filePath,
      reason: indicator.reason,
      evidence: `line ${lineNumber(text, indicator.needle)}`,
    });
  }
}

function bufferLooksText(buffer) {
  const sample = buffer.subarray(0, Math.min(buffer.length, 4096));
  for (const byte of sample) {
    if (byte === 0) return false;
  }
  return true;
}

function isKnownSecretMonitorFile(filePath) {
  const normalized = normalizePath(filePath);
  return (
    normalized.endsWith("/.config/gh-token-monitor/token") ||
    normalized.endsWith("/.config/gh-token-monitor/handler")
  );
}

function shouldSkipFullScanRoot(ctx, dir) {
  if (!ctx.opts.full || process.platform === "win32") return false;
  const normalized = normalizePath(path.resolve(dir));
  return FULL_SCAN_SKIP_ROOTS.has(normalized);
}

function isExcluded(ctx, filePath) {
  const normalized = normalizePath(path.resolve(filePath));
  return ctx.excludeRoots.some((root) => normalized === root || normalized.startsWith(`${root}/`));
}

function isSelfFile(filePath) {
  if (!SELF_FILE) return false;
  const real = safeRealpathSync(filePath);
  return real === SELF_FILE;
}

function addFinding(ctx, finding) {
  const normalizedPath = finding.path || "";
  const key = [
    finding.severity,
    finding.category,
    normalizedPath,
    finding.reason,
    finding.evidence || "",
  ].join("\0");
  if (ctx.findingKeys.has(key)) return;
  ctx.findingKeys.add(key);
  ctx.findings.push({
    severity: finding.severity,
    category: finding.category,
    path: normalizedPath,
    reason: finding.reason,
    evidence: finding.evidence || "",
  });
}

function recordError(ctx, subject, err) {
  const code = err && err.code ? `${err.code}: ` : "";
  ctx.errors.push({ path: subject, error: `${code}${err && err.message ? err.message : String(err)}` });
}

function buildReport(ctx) {
  ctx.findings.sort((a, b) => {
    const rank = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rank !== 0) return rank;
    return String(a.path).localeCompare(String(b.path));
  });

  const highest = ctx.findings.reduce(
    (max, item) => Math.max(max, SEVERITY_RANK[item.severity] || 0),
    0,
  );
  const verdict = highest >= SEVERITY_RANK.high
    ? "INFECTED_OR_HIGHLY_SUSPICIOUS"
    : highest >= SEVERITY_RANK.medium
      ? "SUSPICIOUS"
      : "CLEAN";

  return {
    scanner: "shai-hulud-scanner",
    version: VERSION,
    verdict,
    targets: ctx.targets,
    stats: ctx.stats,
    findings: ctx.findings,
    errors: ctx.errors,
  };
}

function printHuman(report, verbose) {
  console.log(`Shai Hulud scanner ${report.version}`);
  console.log(`Verdict: ${report.verdict}`);
  console.log(`Targets: ${report.targets.join(", ")}`);
  console.log(
    `Scanned: ${report.stats.filesInspected} inspected files, ${report.stats.filesSeen} seen files, ${report.stats.dirsSeen} dirs, ${report.stats.processCount} processes`,
  );

  if (report.findings.length === 0) {
    console.log("Findings: none");
  } else {
    console.log(`Findings: ${report.findings.length}`);
    for (const item of report.findings) {
      console.log("");
      console.log(`[${item.severity}] ${item.category}`);
      console.log(`  path: ${item.path}`);
      console.log(`  reason: ${item.reason}`);
      if (item.evidence) console.log(`  evidence: ${item.evidence}`);
    }
  }

  if (verbose && report.errors.length > 0) {
    console.log("");
    console.log(`Scan errors: ${report.errors.length}`);
    for (const err of report.errors.slice(0, 50)) {
      console.log(`  ${err.path}: ${err.error}`);
    }
    if (report.errors.length > 50) {
      console.log(`  ... ${report.errors.length - 50} more`);
    }
  }

  if (report.verdict !== "CLEAN") {
    console.log("");
    console.log("Recommended response: disconnect the host from sensitive networks, rotate GitHub/npm/cloud tokens that may have been present, inspect the reported package/repository artifacts, and remove persistence only after preserving evidence.");
  }
}

function lineNumber(text, needle) {
  const idx = text.indexOf(needle);
  if (idx < 0) return "?";
  let line = 1;
  for (let i = 0; i < idx; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function redact(value) {
  return String(value)
    .replace(/\bgh[opsu]_[A-Za-z0-9_]{20,}\b/g, "gh***redacted***")
    .replace(/\bghs_[A-Za-z0-9_.-]{20,}\b/g, "ghs_***redacted***")
    .replace(/\bnpm_[A-Za-z0-9_.-]{20,}\b/g, "npm_***redacted***")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "AKIA***redacted***");
}

function normalizePath(filePath) {
  return path.resolve(filePath).replace(/\\/g, "/").replace(/\/+$/, "") || "/";
}

function safeExistsSync(filePath) {
  try {
    fs.accessSync(filePath);
    return true;
  } catch {
    return false;
  }
}

function safeRealpathSync(filePath) {
  try {
    return fs.realpathSync(filePath);
  } catch {
    return "";
  }
}

async function cli() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
    _activeMaxFileBytes = opts.maxFileBytes;
  } catch (err) {
    console.error(err.message);
    console.error("");
    console.error(mainUsage());
    process.exit(2);
  }

  try {
    const report = await runScanner(opts);
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printHuman(report, opts.verbose);
    }

    const highest = report.findings.reduce(
      (max, item) => Math.max(max, SEVERITY_RANK[item.severity] || 0),
      0,
    );
    process.exit(highest >= SEVERITY_RANK.medium ? 1 : 0);
  } catch (err) {
    if (opts && opts.json) {
      console.log(JSON.stringify({ scanner: "shai-hulud-scanner", error: err.message }, null, 2));
    } else {
      console.error(`Scanner failed: ${err.message}`);
    }
    process.exit(2);
  }
}

cli();

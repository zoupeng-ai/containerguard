#!/usr/bin/env node
/**
 * ContainerGuard CLI — Zero-Upload Dockerfile / K8s / Docker Compose CIS Security & Layer Auditor
 * Usage:
 *   containerguard audit <file> [--type auto|dockerfile|k8s|compose] [--fail-on critical|high|medium|info] [--json] [--md]
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  auditContainerConfig,
  shouldFailGate,
  formatMarkdownReport,
} from '../src/analyzer.mjs';

function parseArgs(argv) {
  const args = argv.slice(2);
  const cmd = args[0] && !args[0].startsWith('-') ? args[0] : 'help';
  const positional = [];
  const flags = {};
  for (let i = cmd === 'help' ? 0 : 1; i < args.length; i += 1) {
    const token = args[i];
    if (token.startsWith('--')) {
      const key = token.slice(2);
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i += 1;
      } else {
        flags[key] = true;
      }
    } else if (token === '-h') {
      flags.help = true;
    } else {
      positional.push(token);
    }
  }
  return { cmd: flags.help ? 'help' : cmd, positional, flags };
}

function printHelp() {
  console.log(`ContainerGuard v1.0.0 — Dockerfile, Kubernetes YAML & Docker Compose CIS Auditor

Usage:
  containerguard audit <file> [--type auto|dockerfile|k8s|compose] [--fail-on critical|high|medium|info] [--json] [--md]

Exit Codes:
  0  Audit passed (or no finding meets --fail-on threshold)
  1  Usage or file read error
  2  One or more findings met or exceeded --fail-on severity threshold`);
}

function main() {
  const { cmd, positional, flags } = parseArgs(process.argv);
  if (cmd !== 'audit' || positional.length === 0) {
    printHelp();
    if (cmd === 'audit' && positional.length === 0) {
      process.exitCode = 1;
    }
    return;
  }

  const targetPath = path.resolve(positional[0]);
  if (!fs.existsSync(targetPath)) {
    console.error(`Error: file not found: ${targetPath}`);
    process.exitCode = 1;
    return;
  }

  const content = fs.readFileSync(targetPath, 'utf8');
  const result = auditContainerConfig(content, {
    type: flags.type ? String(flags.type) : 'auto',
    fileName: path.basename(targetPath),
  });

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (flags.md) {
    console.log(formatMarkdownReport(result));
  } else {
    console.log(
      `ContainerGuard Audit: ${result.fileName} (${result.format}) — Score ${result.score}/100 (Grade ${result.grade})`
    );
    console.log(
      `Summary: ${result.summary.critical} critical, ${result.summary.high} high, ${result.summary.medium} medium, ${result.summary.info} info`
    );
    for (const f of result.findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} L${f.line} (${f.stage}): ${f.title}`);
    }
  }

  if (flags['fail-on'] && shouldFailGate(result, String(flags['fail-on']))) {
    process.exitCode = 2;
  }
}

try {
  main();
} catch (err) {
  console.error(`ContainerGuard error: ${err?.message || err}`);
  process.exitCode = 1;
}

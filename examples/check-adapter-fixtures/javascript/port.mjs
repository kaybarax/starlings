#!/usr/bin/env node
// Small builtin-only check port for a fictional JavaScript project.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const tests = join(root, 'tests');
const evidenceLimit = 4096;
const digestPattern = /^[0-9a-f]{64}$/;
const objectPattern = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

function fail(message) {
  process.stderr.write(`${message}\n`);
  process.exit(3);
}

function emit(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

function parse(argv) {
  const verbs = {
    describe: ['--candidate-fingerprint', '--binding-fingerprint'],
    plan: ['--base', '--head', '--candidate-id', '--candidate-fingerprint', '--binding-fingerprint'],
    run: ['--base', '--head', '--candidate-id', '--candidate-fingerprint', '--binding-fingerprint', '--plan-fingerprint'],
  };
  const verb = argv[0];
  if (!verbs[verb]) fail('expected describe, plan, or run');
  const args = {};
  for (let index = 1; index < argv.length; index += 2) {
    const flag = argv[index];
    const value = argv[index + 1];
    if (!verbs[verb].includes(flag) || value === undefined || Object.hasOwn(args, flag)) fail(`invalid or duplicate argument: ${flag ?? ''}`);
    args[flag] = value;
  }
  if (verbs[verb].some(flag => !Object.hasOwn(args, flag))) fail('required invocation argument is missing');
  const candidate = args['--candidate-fingerprint'];
  if (!digestPattern.test(candidate) || !digestPattern.test(args['--binding-fingerprint'])) fail('fingerprints must be lowercase SHA-256 digests');
  if (verb !== 'describe') {
    if (args['--candidate-id'] !== `candidate:${candidate}`) fail('candidate ID must match candidate fingerprint');
    const base = args['--base'];
    const head = args['--head'];
    if (!objectPattern.test(base) || !objectPattern.test(head) || base.length !== head.length) fail('base and head must be equal-length full lowercase Git object IDs');
  }
  if (verb === 'run' && !digestPattern.test(args['--plan-fingerprint'])) fail('plan fingerprint must be a lowercase SHA-256 digest');
  return { verb, args };
}

function testFiles() {
  return readdirSync(tests).filter(name => name.endsWith('.test.mjs')).sort();
}

function fingerprint(value) {
  const { plan_fingerprint: ignored, ...body } = value;
  return createHash('sha256').update(JSON.stringify(sortKeys(body))).digest('hex');
}

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map(key => [key, sortKeys(value[key])]));
  return value;
}

function bounded(buffer) {
  return buffer.subarray(0, evidenceLimit).toString('utf8');
}

const { verb, args } = parse(process.argv.slice(2));
const candidateFingerprint = args['--candidate-fingerprint'];
const bindingFingerprint = args['--binding-fingerprint'];
const files = testFiles();
if (verb === 'describe') {
  if (!files.length) {
    emit({ schema: 1, kind: 'check-port-description', status: 'unsupported', candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, reason: 'No JavaScript test files were discovered' });
    process.exit(2);
  }
  emit({ schema: 1, kind: 'check-port-description', status: 'supported', candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, port_version: '1.0', groups: [{ id: 'unit', label: 'JavaScript unit tests', steps: files.map(file => file.replace(/\.test\.mjs$/, '')) }] });
} else if (verb === 'plan') {
  const response = files.length
    ? { schema: 1, kind: 'check-port-plan', status: 'supported', candidate_id: args['--candidate-id'], candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, base: args['--base'], head: args['--head'], groups: [{ id: 'unit', status: 'selected', steps: files.map(file => ({ id: file.replace(/\.test\.mjs$/, ''), status: 'selected' })) }] }
    : { schema: 1, kind: 'check-port-plan', status: 'unsupported', candidate_id: args['--candidate-id'], candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, base: args['--base'], head: args['--head'], reason: 'No JavaScript test files were discovered' };
  response.plan_fingerprint = fingerprint(response);
  emit(response);
  if (!files.length) process.exit(2);
} else if (!files.length) {
  emit({ schema: 1, kind: 'check-port-evidence', status: 'unsupported', candidate_id: args['--candidate-id'], candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, base: args['--base'], head: args['--head'], plan_fingerprint: args['--plan-fingerprint'], checks: [], reason: 'No JavaScript test files were discovered' });
  process.exit(2);
} else {
  const result = spawnSync(process.execPath, ['--test', ...files.map(file => join('tests', file))], { cwd: root, encoding: null, maxBuffer: 1024 * 1024, windowsHide: true });
  if (result.error) {
    const started = ['ENOBUFS', 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'].includes(result.error.code);
    const response = { schema: 1, kind: 'check-port-evidence', status: 'infrastructure_failure', candidate_id: args['--candidate-id'], candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, base: args['--base'], head: args['--head'], plan_fingerprint: args['--plan-fingerprint'], checks: [], reason: 'Node test runner spawn or supervision failed' };
    if (started) {
      const stdout = bounded(result.stdout ?? Buffer.alloc(0));
      const stderr = bounded(result.stderr ?? Buffer.alloc(0));
      response.checks = [{ id: 'unit', status: 'infrastructure_failure', evidence: { stdout, stderr, truncated: (result.stdout?.length ?? 0) > evidenceLimit || (result.stderr?.length ?? 0) > evidenceLimit, supervision_error: result.error.code } }];
    }
    emit(response);
    process.exit(4);
  }
  const code = result.status;
  const interrupted = code === null && result.signal !== null;
  const status = interrupted ? 'infrastructure_failure' : code === 0 ? 'passed' : code === null ? 'infrastructure_failure' : 'failed';
  const stdout = bounded(result.stdout ?? Buffer.alloc(0));
  const stderr = bounded(result.stderr ?? Buffer.alloc(0));
  if (stdout) process.stderr.write(stdout);
  if (stderr) process.stderr.write(stderr);
  const evidence = { exit_code: code, signal: result.signal, stdout, stderr, truncated: (result.stdout?.length ?? 0) > evidenceLimit || (result.stderr?.length ?? 0) > evidenceLimit };
  emit({ schema: 1, kind: 'check-port-evidence', status, candidate_id: args['--candidate-id'], candidate_fingerprint: candidateFingerprint, binding_fingerprint: bindingFingerprint, base: args['--base'], head: args['--head'], plan_fingerprint: args['--plan-fingerprint'], checks: [{ id: 'unit', status, evidence }], ...(status === 'passed' ? {} : { reason: interrupted ? `Node test runner terminated by signal ${result.signal}` : `Node test runner exited with status ${code}` }) });
  process.exit(status === 'passed' ? 0 : status === 'failed' ? 1 : 4);
}

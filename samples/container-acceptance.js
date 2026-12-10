import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inspectElf } from '../images/elf.js';
import { sha256 } from '../common/contracts.js';
import { makeCapture, makeHeader, makePolicy } from './rig.js';
import { packArchive } from './container-rig.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const sourceDir = fileURLToPath(new URL('../fixtures/native/', import.meta.url));
const cli = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));
const baselineAcceptance = fileURLToPath(new URL('./acceptance.js', import.meta.url));

const directory = await mkdtemp(join(tmpdir(), 'airbench-container-acceptance-'));
try {
  const clangFlags = ['-O2', '-Wall', '-Wextra', '-Werror'];
  const navPath = join(directory, 'nav-filter.so');
  const groundPath = join(directory, 'ground-display.so');
  const navLookPath = join(directory, 'nav-filter-lookalike.so');
  const groundLookPath = join(directory, 'ground-display-lookalike.so');
  execFileSync('clang', [...clangFlags, '-fPIC', '-shared', '-Wl,--build-id=sha1',
    join(sourceDir, 'nav_filter.c'), '-o', navPath]);
  execFileSync('clang', [...clangFlags, '-fPIC', '-shared', '-Wl,--build-id=sha1',
    join(sourceDir, 'ground_display.c'), '-o', groundPath]);
  execFileSync('clang', [...clangFlags, '-fPIC', '-shared', '-Wl,--build-id=sha1', '-DNAV_VARIANT=9',
    join(sourceDir, 'nav_filter.c'), '-o', navLookPath]);
  execFileSync('clang', [...clangFlags, '-fPIC', '-shared', '-Wl,--build-id=sha1', '-DGROUND_VARIANT=9',
    join(sourceDir, 'ground_display.c'), '-o', groundLookPath]);

  const navBytes = readFileSync(navPath);
  const groundBytes = readFileSync(groundPath);
  const navLookBytes = readFileSync(navLookPath);
  const groundLookBytes = readFileSync(groundLookPath);

  // Realistic flat packing with a sub-page gap; the loader window maps the
  // whole packed stretch from container offset 0x1000.
  const windowOffset = 0x1000n;
  const windowStart = 0x71000000n;
  const navOffset = 0x1000n;
  const groundOffset = navOffset + BigInt(navBytes.length) + 0x200n;
  const containerSize = Math.ceil(Number(groundOffset + BigInt(groundBytes.length) + 0x1000n) / 4096) * 4096;
  const windowLength = BigInt(containerSize) - windowOffset;

  const archive = packArchive({
    containerSize,
    members: [
      { name: 'nav-filter', role: 'navigation-filter', offset: navOffset, bytes: navBytes },
      { name: 'ground-display', role: 'ground-state-display', offset: groundOffset, bytes: groundBytes },
    ],
  });
  const lookalike = packArchive({
    credentialId: 'assembly-boundaries-v1-lookalike',
    containerSize,
    members: [
      { name: 'nav-filter', role: 'navigation-filter', offset: navOffset, bytes: navLookBytes },
      { name: 'ground-display', role: 'ground-state-display', offset: groundOffset, bytes: groundLookBytes },
    ],
  });

  const containerPath = join(directory, 'container.img');
  const credentialPath = join(directory, 'boundaries.json');
  const lookContainerPath = join(directory, 'container-lookalike.img');
  const lookCredentialPath = join(directory, 'boundaries-lookalike.json');
  await writeFile(containerPath, archive.container);
  await writeFile(credentialPath, archive.credentialBytes);
  await writeFile(lookContainerPath, lookalike.container);
  await writeFile(lookCredentialPath, lookalike.credentialBytes);

  const mapping = {
    id: 'container-code',
    start: `0x${windowStart.toString(16)}`,
    end: `0x${(windowStart + windowLength).toString(16)}`,
    offset: `0x${windowOffset.toString(16)}`,
    image: archive.digest,
  };

  function pcFor(memberBytes, memberOffset, symbolName) {
    const info = inspectElf(memberBytes);
    const symbol = info.symbolList.find(item => item.name === symbolName);
    assert.ok(symbol, `compiled member exports ${symbolName}`);
    const va = BigInt(symbol.start);
    const segment = info.loads.find(load => va >= load.address && va < load.address + load.length);
    assert.ok(segment, `${symbolName} lies in an executable load`);
    const fileOffset = segment.offset + (va - segment.address);
    const position = memberOffset + fileOffset;
    return {
      pc: `0x${(windowStart + position - windowOffset).toString(16)}`,
      virtual: symbol.start,
      position: `0x${position.toString(16)}`,
    };
  }

  const navStep = pcFor(navBytes, navOffset, 'nav_filter_step');
  const navTick = pcFor(navBytes, navOffset, 'component_tick');
  const groundRender = pcFor(groundBytes, groundOffset, 'ground_display_render');
  const groundTick = pcFor(groundBytes, groundOffset, 'component_tick');
  const paddingPosition = navOffset + BigInt(navBytes.length) + 0x100n;
  const paddingPc = `0x${(windowStart + paddingPosition - windowOffset).toString(16)}`;

  const events = [
    { kind: 'snapshot', mappings: [mapping] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', weight: 24, frames: [{ pc: navStep.pc, role: 'pc' }] },
    { kind: 'sample', weight: 6, frames: [{ pc: navTick.pc, role: 'pc' }] },
    { kind: 'sample', weight: 20, frames: [{ pc: groundRender.pc, role: 'pc' }] },
    { kind: 'sample', weight: 5, frames: [{ pc: groundTick.pc, role: 'pc' }] },
    { kind: 'sample', weight: 2, frames: [{ pc: paddingPc, role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ];
  const capturePath = join(directory, 'container-run.ndjson');
  const policyPath = join(directory, 'container-policy.json');
  await writeFile(capturePath, makeCapture(makeHeader('container-run', 'container-v1'), events));
  await writeFile(policyPath, JSON.stringify(makePolicy({
    minObserved: 10,
    maxLostBp: 5000,
    maxUnknownBp: 5000,
    minCompleteStackBp: 0,
    watch: [
      { symbol: 'nav_filter_step', maxShareBp: 10000, maxIncreaseBp: 1000 },
      { symbol: 'ground_display_render', maxShareBp: 10000, maxIncreaseBp: 1000 },
    ],
  })));

  const vault = join(directory, 'vault');
  const call = (...args) => JSON.parse(execFileSync(process.execPath, [cli, '--vault', vault, ...args],
    { encoding: 'utf8', timeout: 15000 }));
  const callExpectError = (...args) => {
    try {
      execFileSync(process.execPath, [cli, '--vault', vault, ...args],
        { encoding: 'utf8', timeout: 15000, stdio: ['ignore', 'pipe', 'pipe'] });
      throw new assert.AssertionError({ message: `expected CLI failure for ${args.join(' ')}` });
    } catch (error) {
      if (error instanceof assert.AssertionError) throw error;
      return JSON.parse(String(error.stderr).trim().split('\n').at(-1));
    }
  };

  const registration = call('register-container', containerPath, credentialPath);
  assert.equal(registration.digest, sha256(archive.container));
  assert.equal(registration.memberCount, 2);
  assert.equal(registration.verifiedMembers, 2);
  assert.deepEqual(registration.members.map(member => member.name), ['nav-filter', 'ground-display']);
  assert.notEqual(registration.members[0].buildId, registration.members[1].buildId);
  assert.equal(registration.findings.length, 0, `clean archive has no findings: ${JSON.stringify(registration.findings)}`);

  const review = call('commit', 'container-case', '0', capturePath, policyPath);
  assert.equal(review.outcome, 'pass', JSON.stringify(review.phases[0].reasons));
  assert.equal(review.containers.length, 1);
  assert.equal(review.containers[0].digest, archive.digest);
  assert.deepEqual(review.containers[0].members.map(member => member.status), ['verified', 'verified']);
  assert.equal(review.phases[0].observed, 57);
  assert.equal(review.phases[0].resolved, 55);
  assert.equal(review.phases[0].watch.find(item => item.symbol === 'nav_filter_step').minimumWeight, 24);
  assert.equal(review.phases[0].watch.find(item => item.symbol === 'ground_display_render').minimumWeight, 20);

  const navLocation = call('locate', 'container-case', '1', navStep.pc);
  const navVerdict = navLocation.query[0].verdict;
  assert.equal(navVerdict.bucket, 'verified-member');
  assert.equal(navVerdict.member.name, 'nav-filter');
  assert.equal(navVerdict.member.symbol, 'nav_filter_step');
  assert.equal(navVerdict.member.digest, registration.members[0].digest);
  assert.equal(navLocation.query[0].frame.virtual, navStep.virtual);

  const groundLocation = call('locate', 'container-case', '1', groundRender.pc);
  const groundVerdict = groundLocation.query[0].verdict;
  assert.equal(groundVerdict.bucket, 'verified-member');
  assert.equal(groundVerdict.member.name, 'ground-display');
  assert.equal(groundVerdict.member.symbol, 'ground_display_render');
  assert.equal(groundVerdict.member.digest, registration.members[1].digest);

  const paddingLocation = call('locate', 'container-case', '1', paddingPc);
  assert.equal(paddingLocation.query[0].verdict.bucket, 'container-padding');
  assert.equal(paddingLocation.query[0].verdict.code, 'container-padding');

  const replay = call('replay', 'container-case', '1');
  assert.equal(replay.replayed, true);
  assert.equal(replay.receipt, review.receipt);

  const check = call('check-container', 'container-case', '1', containerPath, credentialPath);
  assert.equal(check.ok, true);
  assert.equal(check.container.digest, archive.digest);

  // A same-structure, same-function-name container with different bytes must
  // not satisfy the fixed-revision re-verification.
  const rejected = callExpectError('check-container', 'container-case', '1', lookContainerPath, lookCredentialPath);
  assert.equal(rejected.error, 'EVIDENCE_INTEGRITY');
  assert.match(rejected.detail, /pinned|changed|same shape/);

  // Registering the look-alike as its own valid archive must not disturb the
  // pinned revision replay (content-addressed identity isolation).
  const lookRegistration = call('register-container', lookContainerPath, lookCredentialPath);
  assert.notEqual(lookRegistration.digest, archive.digest);
  const replayAfterLookalike = call('replay', 'container-case', '1');
  assert.equal(replayAfterLookalike.replayed, true);
  assert.equal(replayAfterLookalike.receipt, review.receipt);

  // Single-ELF intake/review remains fully functional.
  execFileSync(process.execPath, [baselineAcceptance], { encoding: 'utf8', timeout: 60000, stdio: 'pipe' });

  console.log(JSON.stringify({
    container: archive.digest,
    members: registration.members.map(member => ({
      name: member.name, digest: member.digest.slice(0, 16), buildId: member.buildId, symbols: member.symbolCount,
    })),
    lookalikeContainer: lookalike.digest,
    outcomes: { commit: review.outcome, replay: replay.replayed, originalCheck: check.ok, lookalikeRejected: rejected.error },
    located: {
      nav: { pc: navStep.pc, virtual: navStep.virtual, member: navVerdict.member.name, symbol: navVerdict.member.symbol },
      ground: { pc: groundRender.pc, virtual: groundRender.virtual, member: groundVerdict.member.name, symbol: groundVerdict.member.symbol },
      padding: { pc: paddingPc, bucket: paddingLocation.query[0].verdict.bucket },
    },
    observed: review.phases[0].observed,
    resolved: review.phases[0].resolved,
    elfAcceptance: 'passed',
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}

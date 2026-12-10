import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { ImageCatalog } from '../images/catalog.js';
import { inspectElf } from '../images/elf.js';
import { CaseVault } from '../vault/cases.js';
import { attributeCapture } from '../resolve/attribution.js';
import { locateInstruction, rangeVerdict } from '../resolve/locate.js';
import {
  classifyPosition, readBoundaryCredential, verifyContainer, CODE,
} from '../containers/index.js';
import { ContainerCatalog } from '../containers/catalog.js';
import { makeCapture, makeHeader, makePolicy } from '../samples/rig.js';
import { elfBytes } from '../samples/synthetic-elf.js';
import {
  PC, NAV_OFFSET, GROUND_OFFSET, packArchive, canonicalMembers, canonicalEvents,
} from '../samples/container-rig.js';

async function harness(t, name = 'airbench-container-') {
  const directory = await mkdtemp(join(tmpdir(), name));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const root = join(directory, 'vault');
  return {
    directory,
    root,
    images: new ImageCatalog(root),
    containers: new ContainerCatalog(root),
    async ingest(archive) {
      await this.containers.ingestPair(archive.container, archive.credentialBytes);
      return archive;
    },
    imageView() { return this.images.view(); },
    containerView() { return this.containers.view(); },
  };
}

const permissivePolicy = () => makePolicy({
  minObserved: 10,
  maxLostBp: 5000,
  maxUnknownBp: 5000,
  minCompleteStackBp: 0,
  watch: [
    { symbol: 'nav_filter_step', maxShareBp: 10000, maxIncreaseBp: 1000 },
    { symbol: 'ground_display_render', maxShareBp: 10000, maxIncreaseBp: 1000 },
  ],
});

function captureBytes(events, header = makeHeader('container-test', 'v1')) {
  return makeCapture(header, events);
}

test('a flat container with two same-link-address members verifies from byte ranges', () => {
  const archive = packArchive({ members: canonicalMembers() });
  const credential = readBoundaryCredential(archive.credentialBytes);
  const bundle = verifyContainer(archive.container, credential, sha256(archive.credentialBytes));
  assert.equal(bundle.members.length, 2);
  assert.deepEqual(bundle.members.map(member => member.status), ['verified', 'verified']);
  assert.equal(bundle.members[0].elf.buildId, '11'.repeat(16));
  assert.equal(bundle.members[1].elf.buildId, '22'.repeat(16));
  // Both synthetic members are linked at the identical code address.
  assert.equal(bundle.members[0].elfLive.symbolList.find(s => s.name === 'nav_filter_step').start, '0x4010');
  assert.equal(bundle.members[1].elfLive.symbolList.find(s => s.name === 'ground_display_render').start, '0x4010');

  const nav = classifyPosition(bundle, 0x2010n, 4096);
  assert.equal(nav.bucket, 'verified-member');
  assert.equal(nav.code, CODE.MEMBER_VERIFIED);
  assert.equal(nav.member.name, 'nav-filter');
  assert.equal(nav.member.digest, archive.packed[0].digest);
  assert.ok(nav.page.sharedWith.includes('nav-filter'));
  assert.ok(nav.page.sharedWith.includes('ground-display'));

  const ground = classifyPosition(bundle, 0x3210n, 4096);
  assert.equal(ground.bucket, 'verified-member');
  assert.equal(ground.member.name, 'ground-display');
  assert.equal(ground.member.digest, archive.packed[1].digest);

  const padding = classifyPosition(bundle, 0x2180n, 4096);
  assert.equal(padding.bucket, 'container-padding');
  assert.equal(padding.code, CODE.CONTAINER_PADDING);
  assert.deepEqual(padding.candidates, []);
});

test('attribution locates functions through the mapped window and keeps same-name members distinct', async t => {
  const h = await harness(t);
  const archive = await h.ingest(packArchive({ members: canonicalMembers() }));
  const data = captureBytes(canonicalEvents(archive));
  const containerView = h.containerView();
  const result = await attributeCapture(data, h.imageView(), containerView);
  const phase = result.phases[0];

  assert.equal(phase.observed, 27);
  assert.equal(phase.resolved, 23); // all except the 4-weight padding sample
  assert.equal(phase.completeStacks, 23);
  assert.deepEqual(result.sources, []);

  const navStep = phase.leaves.find(leaf => leaf.name === 'nav_filter_step');
  assert.ok(navStep);
  assert.equal(navStep.weight, 5);
  assert.equal(navStep.image, archive.packed[0].digest);
  assert.equal(navStep.member.name, 'nav-filter');
  assert.equal(navStep.member.offset, '0x1000');
  assert.equal(navStep.member.container, archive.digest);
  const navFrame = navStep.example.frames[0];
  assert.equal(navFrame.pc, PC.navStep);
  assert.equal(navFrame.virtual, '0x4010');
  assert.equal(navFrame.member.digest, archive.packed[0].digest);
  assert.equal(navFrame.container.digest, archive.digest);
  assert.equal(navFrame.container.position, '0x2010');
  assert.equal(navFrame.container.locator.mapping, 'container-window');
  assert.equal(navFrame.container.locator.installedAt, 1);
  assert.ok(navFrame.container.alerts.some(alert => alert.code === CODE.PAGE_SHARES_MEMBERS));

  const groundRender = phase.leaves.find(leaf => leaf.name === 'ground_display_render');
  assert.equal(groundRender.image, archive.packed[1].digest);
  assert.equal(groundRender.example.frames[0].virtual, '0x4010'); // same link VA, different member
  assert.equal(groundRender.example.frames[0].container.position, '0x3210');

  const ticks = phase.leaves.filter(leaf => leaf.name === 'component_tick');
  assert.equal(ticks.length, 2);
  const tickWeights = new Map(ticks.map(leaf => [leaf.image, leaf.weight]));
  assert.equal(tickWeights.get(archive.packed[0].digest), 3);
  assert.equal(tickWeights.get(archive.packed[1].digest), 6);
  assert.ok(ticks.every(leaf => leaf.member?.digest === leaf.image));

  const padding = phase.unresolvedLeaves.find(item => item.reason === 'container-padding');
  assert.ok(padding);
  assert.equal(padding.weight, 4);
  assert.equal(padding.example.frame.container.locator.position, '0x2180');

  const records = containerView.evidence();
  assert.equal(records.length, 1);
  assert.equal(records[0].digest, archive.digest);
  assert.deepEqual(records[0].members.map(member => [member.name, member.status]),
    [['nav-filter', 'verified'], ['ground-display', 'verified']]);
});

test('locate answers at a sequence and across mapping eras with the three-way verdict', async t => {
  const h = await harness(t);
  const archive = await h.ingest(packArchive({ members: canonicalMembers() }));
  const data = captureBytes(canonicalEvents(archive));
  const images = h.imageView();
  const containers = h.containerView();

  const atSnapshot = await locateInstruction(data, images, containers, PC.padding, { seq: 1 });
  assert.equal(atSnapshot.at.frame.reason, 'container-padding');
  assert.equal(rangeVerdict(atSnapshot.at.frame).bucket, 'container-padding');

  const all = await locateInstruction(data, images, containers, PC.navStep);
  assert.equal(all.eras.length, 1);
  assert.equal(all.eras[0].mapping.id, 'container-window');
  const verdict = rangeVerdict(all.eras[0].frame);
  assert.equal(verdict.bucket, 'verified-member');
  assert.equal(verdict.member.name, 'nav-filter');
  assert.equal(verdict.member.symbol, 'nav_filter_step');
  assert.equal(verdict.locator.image, archive.digest);

  await assert.rejects(locateInstruction(data, images, containers, PC.navStep, { seq: 99 }),
    { code: 'SEQUENCE_NOT_FOUND' });
});

test('a missing boundary declaration does not block byte-proven neighboring members', async t => {
  const h = await harness(t);
  const full = packArchive({ members: canonicalMembers() });
  // The credential omits ground-display entirely (缺报), while the container
  // bytes still contain both ELF members.
  const partialCredential = {
    ...full.credential,
    id: 'partial-boundaries',
    members: full.credential.members.filter(member => member.name === 'nav-filter'),
  };
  await h.containers.ingestPair(full.container, Buffer.from(JSON.stringify(partialCredential) + '\n'));
  const containerView = h.containerView();
  const result = await attributeCapture(captureBytes(canonicalEvents(full)), h.imageView(), containerView);
  const phase = result.phases[0];

  // Nav (10) plus the byte-scanned ground member (13) stay resolved.
  assert.equal(phase.resolved, 23);
  const ground = phase.leaves.find(leaf => leaf.name === 'ground_display_render');
  assert.ok(ground, 'the unreported but byte-valid member still yields a function identity');
  assert.equal(ground.member.source, 'byte-scan');
  assert.equal(ground.member.name, null);
  const frame = ground.example.frames[0];
  assert.equal(frame.member.digest, full.packed[1].digest);
  assert.equal(frame.member.credentialState, 'missing-declaration');
  assert.ok(frame.container.alerts.some(alert => alert.code === CODE.MEMBER_UNREPORTED));
  assert.equal(frame.container.code, CODE.MEMBER_UNREPORTED);

  const record = containerView.evidence()[0];
  assert.equal(record.unreportedCandidates.length, 1);
  assert.equal(record.unreportedCandidates[0].offset, '0x2200');
  assert.equal(record.unreportedCandidates[0].digest, full.packed[1].digest);

  const padding = phase.unresolvedLeaves.find(item => item.reason === 'container-padding');
  assert.equal(padding.weight, 4);
});

test('a credential impersonating another same-named member keeps byte truth and a mapping locator', async t => {
  const h = await harness(t);
  const archive = packArchive({ members: canonicalMembers() });
  const falseCredential = {
    ...archive.credential,
    id: 'impersonating-boundaries',
    members: archive.credential.members.map(member => member.name === 'ground-display'
      ? { ...member, name: 'nav-filter', digest: archive.packed[0].digest }
      : member),
  };
  await h.containers.ingestPair(archive.container, Buffer.from(JSON.stringify(falseCredential) + '\n'));
  const result = await attributeCapture(captureBytes(canonicalEvents(archive)), h.imageView(), h.containerView());
  const phase = result.phases[0];

  // The independently provable ground bytes still support the phase.
  assert.equal(phase.resolved, 23);
  const ground = phase.leaves.find(leaf => leaf.name === 'ground_display_render');
  const frame = ground.example.frames[0];
  assert.equal(frame.member.digest, archive.packed[1].digest); // true mapped bytes win
  assert.equal(frame.member.credentialState, 'conflict');
  assert.equal(frame.container.bucket, 'verified-member');
  assert.equal(frame.container.code, CODE.MEMBER_CREDENTIAL_CONFLICT);
  const alert = frame.container.alerts.find(item => item.code === CODE.MEMBER_DIGEST_MISMATCH);
  assert.ok(alert);
  assert.equal(alert.member, 'nav-filter');
  assert.equal(alert.claimedDigest, archive.packed[0].digest);
  assert.equal(alert.actualDigest, archive.packed[1].digest);
  assert.deepEqual(alert.locator, {
    mapping: 'container-window',
    installedAt: 1,
    image: archive.digest,
    window: { start: '0x70000000', end: '0x70003000', offset: '0x1000' },
    position: '0x3210',
  });
});

test('a claimed boundary whose bytes are not an ELF is an indeterminate locatable range', async t => {
  const h = await harness(t);
  const archive = packArchive({ members: canonicalMembers() });
  const ghostCredential = {
    schema: 1,
    id: 'ghost-boundaries',
    container: archive.digest,
    pageSize: 4096,
    members: [
      ...archive.credential.members.filter(member => member.name === 'nav-filter'),
      { name: 'ghost-member', offset: '0x2100', length: '0x100', digest: 'a'.repeat(64) },
    ],
  };
  await h.containers.ingestPair(archive.container, Buffer.from(JSON.stringify(ghostCredential) + '\n'));
  const ghostPc = '0x70001140'; // container position 0x2140 inside the zero gap claim
  const data = captureBytes([
    { kind: 'snapshot', mappings: [archive.mapping] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', weight: 9, frames: [{ pc: ghostPc, role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ]);
  const view = h.containerView();
  const result = await attributeCapture(data, h.imageView(), view);
  const reason = result.phases[0].unresolvedLeaves.find(item => item.reason === CODE.MEMBER_CREDENTIAL_INVALID);
  assert.ok(reason);
  assert.equal(reason.weight, 9);
  assert.equal(reason.example.frame.container.locator.position, '0x2140');
  const located = await locateInstruction(data, h.imageView(), view, ghostPc, { seq: 1 });
  assert.equal(rangeVerdict(located.at.frame).bucket, 'undetermined');
  assert.equal(rangeVerdict(located.at.frame).code, CODE.MEMBER_CREDENTIAL_INVALID);
});

test('overlapping byte-verified ranges are reported as non-unique rather than guessed', () => {
  const imageA = inspectElf(elfBytes({ identity: 0x11 }));
  const imageB = inspectElf(elfBytes({ identity: 0x22 }));
  const stubBundle = {
    size: 0x4000, pageSize: 4096, credentialId: 'overlap', findings: [], scanned: [],
    members: [
      { index: 0, name: 'a', role: null, offset: '0x1000', length: '0x2000', end: '0x3000',
        claimedDigest: 'a'.repeat(64), actualDigest: 'a'.repeat(64), digestMatch: true,
        status: 'verified', elf: { arch: 'x86_64' }, elfLive: imageA, elfError: null },
      { index: 1, name: 'b', role: null, offset: '0x1800', length: '0x2000', end: '0x3800',
        claimedDigest: 'b'.repeat(64), actualDigest: 'b'.repeat(64), digestMatch: true,
        status: 'verified', elf: { arch: 'x86_64' }, elfLive: imageB, elfError: null },
    ],
  };
  const classification = classifyPosition(stubBundle, 0x1900n, 4096);
  assert.equal(classification.bucket, 'undetermined');
  assert.equal(classification.code, CODE.MEMBER_RANGE_OVERLAP);
  assert.equal(classification.candidates.length, 2);
  assert.deepEqual(classification.candidates.map(candidate => candidate.name), ['a', 'b']);
});

test('boundary credentials are strictly validated and duplicate names are legal but flagged', () => {
  const base = packArchive({ members: canonicalMembers() }).credential;
  assert.equal(readBoundaryCredential(Buffer.from(JSON.stringify(base))).duplicateNames.length, 0);
  const duplicate = { ...base, members: [base.members[0], { ...base.members[1], name: 'nav-filter' }] };
  assert.deepEqual(readBoundaryCredential(Buffer.from(JSON.stringify(duplicate))).duplicateNames, ['nav-filter']);
  for (const mutate of [
    cred => ({ ...cred, schema: 2 }),
    cred => ({ ...cred, container: 'nope' }),
    cred => ({ ...cred, pageSize: 8192 }),
    cred => ({ ...cred, members: [{ ...cred.members[0], extra: 1 }] }),
    cred => ({ ...cred, members: [] }),
  ]) {
    assert.throws(() => readBoundaryCredential(Buffer.from(JSON.stringify(mutate(base)))),
      error => error.code === 'INVALID_CREDENTIAL');
  }
});

test('a raw dossier directory is ingested by conventional file names', async t => {
  const h = await harness(t, 'airbench-bundle-');
  const vault = new CaseVault(h.root);
  const archive = packArchive({ members: canonicalMembers() });
  const dossier = join(h.directory, 'rig-dossier');
  await mkdir(dossier, { recursive: true });
  await writeFile(join(dossier, 'container.img'), archive.container);
  await writeFile(join(dossier, 'boundaries.json'), archive.credentialBytes);
  const registered = await vault.registerBundle(dossier);
  assert.equal(registered.digest, archive.digest);
  assert.equal(registered.verifiedMembers, 2);
  assert.equal(registered.bundle.containerPath, join(dossier, 'container.img'));
  await assert.rejects(vault.registerBundle(join(h.directory, 'empty-dossier')),
    error => error.code === 'INVALID_INPUT');
});

test('a vault revision pins the exact container and members and rejects a same-shape substitute', async t => {
  const h = await harness(t, 'airbench-vault-container-');
  const vault = new CaseVault(h.root);
  const archive = packArchive({ members: canonicalMembers() });
  const containerPath = join(h.directory, 'container.img');
  const credentialPath = join(h.directory, 'boundaries.json');
  await writeFile(containerPath, archive.container);
  await writeFile(credentialPath, archive.credentialBytes);
  const registration = await vault.registerContainer(containerPath, credentialPath);
  assert.equal(registration.verifiedMembers, 2);

  const capturePath = join(h.directory, 'run.ndjson');
  const policyPath = join(h.directory, 'policy.json');
  await writeFile(capturePath, captureBytes(canonicalEvents(archive), makeHeader('container-vault', 'v1')));
  await writeFile(policyPath, JSON.stringify(permissivePolicy()));

  const review = await vault.commit('container-case', 0, capturePath, policyPath);
  assert.equal(review.outcome, 'pass', JSON.stringify(review.phases[0].reasons));
  assert.equal(review.revision, 1);
  assert.equal(review.containers[0].digest, archive.digest);
  assert.deepEqual(review.containers[0].members.map(member => member.digest), archive.packed.map(member => member.digest));

  const replay = await vault.replay('container-case', 1);
  assert.equal(replay.replayed, true);
  assert.equal(replay.receipt, review.receipt);

  const located = await vault.locate('container-case', 1, PC.navStep);
  assert.equal(located.query[0].verdict.member.name, 'nav-filter');
  const locatedSeq = await vault.locate('container-case', 1, PC.groundRender, 7);
  assert.equal(locatedSeq.query.verdict.member.name, 'ground-display');
  const trace = await vault.trace('container-case', 1, 3, 3);
  assert.equal(trace.records[0].frames[0].symbol, 'nav_filter_step');
  assert.equal(trace.records[0].frames[0].container.bucket, 'verified-member');
  assert.equal(trace.before.mappings[0].image, archive.digest);
  const checked = await vault.checkContainer('container-case', 1, containerPath, credentialPath);
  assert.equal(checked.ok, true);
  assert.equal(checked.container.digest, archive.digest);

  // Look-alike: identical layout and identical function names, different bytes.
  const lookalike = packArchive({
    credentialId: 'lookalike-boundaries',
    members: [
      { name: 'nav-filter', offset: NAV_OFFSET, bytes: elfBytes({ identity: 0x99, customSymbols: [
        { name: 'nav_filter_step', offset: 16, size: 16 },
        { name: 'component_tick', offset: 32, size: 16 },
        { name: 'nav_filter_tail', offset: 48, size: 16 },
      ] }) },
      { name: 'ground-display', offset: GROUND_OFFSET, bytes: elfBytes({ identity: 0x88, customSymbols: [
        { name: 'ground_display_render', offset: 16, size: 16 },
        { name: 'component_tick', offset: 32, size: 16 },
        { name: 'ground_display_head', offset: 48, size: 16 },
      ] }) },
    ],
  });
  const lookContainerPath = join(h.directory, 'lookalike.img');
  const lookCredentialPath = join(h.directory, 'lookalike.json');
  await writeFile(lookContainerPath, lookalike.container);
  await writeFile(lookCredentialPath, lookalike.credentialBytes);
  await assert.rejects(
    vault.checkContainer('container-case', 1, lookContainerPath, lookCredentialPath),
    error => error.code === 'EVIDENCE_INTEGRITY' && /pinned|changed|same shape/.test(error.message),
  );

  // The substitute can be registered as its own archive without disturbing the
  // fixed revision's replay.
  const lookRegistration = await vault.registerContainer(lookContainerPath, lookCredentialPath);
  assert.notEqual(lookRegistration.digest, archive.digest);
  const replayAfter = await vault.replay('container-case', 1);
  assert.equal(replayAfter.receipt, review.receipt);
});

test('a container committed before its bytes arrive keeps historical absence then corrects', async t => {
  const h = await harness(t, 'airbench-late-container-');
  const vault = new CaseVault(h.root);
  const archive = packArchive({ members: canonicalMembers() });
  const capturePath = join(h.directory, 'run.ndjson');
  const policyPath = join(h.directory, 'policy.json');
  await writeFile(capturePath, captureBytes(canonicalEvents(archive), makeHeader('late-container', 'v1')));
  await writeFile(policyPath, JSON.stringify(permissivePolicy()));

  const first = await vault.commit('late-case', 0, capturePath, policyPath);
  assert.equal(first.outcome, 'hold');
  assert.deepEqual(first.sources, [{ digest: archive.digest, available: false, buildId: null }]);
  assert.deepEqual(first.containers, []);
  const firstReplay = await vault.replay('late-case', 1);
  assert.equal(firstReplay.receipt, first.receipt);

  const containerPath = join(h.directory, 'container.img');
  const credentialPath = join(h.directory, 'boundaries.json');
  await writeFile(containerPath, archive.container);
  await writeFile(credentialPath, archive.credentialBytes);
  await vault.registerContainer(containerPath, credentialPath);

  const second = await vault.commit('late-case', 1, capturePath, policyPath);
  assert.equal(second.revision, 2);
  assert.equal(second.outcome, 'pass', JSON.stringify(second.phases[0].reasons));
  assert.equal(second.containers[0].available, true);
  const secondReplay = await vault.replay('late-case', 2);
  assert.equal(secondReplay.receipt, second.receipt);

  // Revision 1 trace must still explain the missing bytes as image-unavailable.
  const trace = await vault.trace('late-case', 1, 3, 3);
  assert.equal(trace.records[0].frames[0].reason, 'image-unavailable');
});

test('standalone ELF locate still uses the original direct function path', async t => {
  const h = await harness(t, 'airbench-elf-locate-');
  const image = sha256(elfBytes());
  const bytes = elfBytes();
  const path = join(h.directory, 'rig.so');
  await writeFile(path, bytes);
  await h.images.register(path);
  const base = 0x60000000n;
  const data = captureBytes([
    { kind: 'snapshot', mappings: [{ id: 'main', image, start: `0x${base.toString(16)}`, end: `0x${(base + 0x1000n).toString(16)}`, offset: '0x1000' }] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', weight: 3, frames: [{ pc: `0x${(base + 16n).toString(16)}`, role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ]);
  const located = await locateInstruction(data, h.imageView(), null, `0x${(base + 16n).toString(16)}`);
  const verdict = rangeVerdict(located.eras[0].frame);
  assert.equal(verdict.bucket, 'verified-member');
  assert.equal(verdict.code, 'elf-image');
  assert.equal(verdict.member.symbol, 'rig_fuse');
  assert.equal(located.eras[0].frame.image, image);
});

test('one capture can route standalone ELF mappings and container windows through their own evidence', async t => {
  const h = await harness(t, 'airbench-mixed-');
  const elf = elfBytes();
  const elfDigest = sha256(elf);
  const elfPath = join(h.directory, 'standalone.so');
  await writeFile(elfPath, elf);
  await h.images.register(elfPath);
  const archive = await h.ingest(packArchive({ members: canonicalMembers() }));

  const elfBase = 0x60000000n;
  const events = [
    { kind: 'snapshot', mappings: [
      { id: 'standalone', image: elfDigest, start: `0x${elfBase.toString(16)}`, end: `0x${(elfBase + 0x1000n).toString(16)}`, offset: '0x1000' },
      archive.mapping,
    ] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', weight: 4, frames: [{ pc: `0x${(elfBase + 16n).toString(16)}`, role: 'pc' }] },
    { kind: 'sample', weight: 5, frames: [{ pc: PC.navStep, role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ];
  const containerView = h.containerView();
  const result = await attributeCapture(captureBytes(events), h.imageView(), containerView);
  const phase = result.phases[0];
  assert.equal(phase.observed, 9);
  assert.equal(phase.resolved, 9);
  const elfLeaf = phase.leaves.find(leaf => leaf.name === 'rig_fuse');
  assert.equal(elfLeaf.image, elfDigest);
  assert.equal(elfLeaf.member, undefined);
  const containerLeaf = phase.leaves.find(leaf => leaf.name === 'nav_filter_step');
  assert.equal(containerLeaf.image, archive.packed[0].digest);
  assert.equal(containerLeaf.member.name, 'nav-filter');
  assert.deepEqual(result.sources.map(source => source.digest), [elfDigest]);
  const containerRecords = containerView.evidence();
  assert.deepEqual(containerRecords.map(record => record.digest), [archive.digest]);
});

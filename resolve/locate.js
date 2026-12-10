import { address, hex, integer, requireEvidence } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { MAX_RECORDS, readCapture } from '../capture/protocol.js';
import { resolveFrames } from './attribution.js';

function archivedMapping(mapping) {
  return {
    id: mapping.id,
    image: mapping.image,
    start: hex(mapping.start),
    end: hex(mapping.end),
    offset: hex(mapping.offset),
    installedAt: mapping.installedAt,
  };
}

async function classifyAt(epochs, target, header, images, containers, sequence) {
  const [frame] = await resolveFrames([{ pc: target, role: 'pc' }], header, epochs, images, containers);
  return { sequence, frame };
}

// Locate one instruction address against a sealed capture.
//
// With `seq` given, the mapping inventory at that sequence is used. Without
// it, every distinct mapping era that contains the address is returned, so a
// reused address after unmap/reload is never collapsed into one answer.
export async function locateInstruction(bytes, images, containers, addressValue, options = {}) {
  const target = typeof addressValue === 'bigint' ? addressValue : address(addressValue, 'instruction address');
  const wantedSeq = options.seq === null || options.seq === undefined ? null : integer(options.seq, 'sequence', 1, MAX_RECORDS);
  const { header, events } = readCapture(bytes);
  const epochs = new MappingEpochs();
  const eras = [];
  let atSequence = null;
  let sealSeq = null;
  let lastEraKey = null;

  for (const event of events) {
    epochs.accept(event);
    if (event.kind === 'seal') sealSeq = event.seq;
    if (wantedSeq !== null) {
      if (event.seq === wantedSeq) {
        atSequence = await classifyAt(epochs, target, header, images, containers, event.seq);
      }
      continue;
    }
    if (event.kind !== 'snapshot' && event.kind !== 'map' && event.kind !== 'unmap' && event.kind !== 'gap') {
      continue;
    }
    const location = epochs.locate(target);
    if (!location.mapping) {
      lastEraKey = null;
      continue;
    }
    const mapping = location.mapping;
    const key = [mapping.id, mapping.installedAt, mapping.image, hex(mapping.start), hex(mapping.end), hex(mapping.offset)].join('/');
    if (key === lastEraKey) continue;
    lastEraKey = key;
    const classified = await classifyAt(epochs, target, header, images, containers, event.seq);
    eras.push({ ...classified, mapping: archivedMapping(mapping) });
  }

  if (wantedSeq !== null) {
    requireEvidence(wantedSeq <= sealSeq, 'SEQUENCE_NOT_FOUND',
      `locate sequence ${wantedSeq} is beyond sealed sequence ${sealSeq}`);
    requireEvidence(atSequence, 'SEQUENCE_NOT_FOUND', `sequence ${wantedSeq} was not found in the capture`);
  }
  return {
    run: header.run,
    arch: header.arch,
    pageSize: header.pageSize,
    address: hex(target),
    sequence: wantedSeq,
    at: atSequence,
    eras,
  };
}

// Normalize a resolved frame into the engineer-facing three-way range verdict.
export function rangeVerdict(frame) {
  const container = frame?.container;
  if (container?.bucket) {
    return {
      bucket: container.bucket,
      code: frame.reason ?? container.code ?? null,
      reason: frame.reason ?? null,
      member: frame.member ? {
        name: frame.member.name,
        digest: frame.member.digest,
        offset: frame.member.offset,
        credentialState: frame.member.credentialState,
        buildId: frame.buildId ?? frame.member.buildId ?? null,
        symbol: frame.symbol ?? null,
        symbolStart: frame.symbolStart ?? null,
        symbolEnd: frame.symbolEnd ?? null,
        symbolOffset: frame.symbolOffset ?? null,
      } : null,
      alerts: container.alerts ?? [],
      candidates: container.candidates ?? [],
      page: container.page ?? null,
      locator: container.locator ?? null,
    };
  }
  if (!frame?.reason) {
    return {
      bucket: 'verified-member',
      code: 'elf-image',
      member: {
        name: null,
        digest: frame.image ?? null,
        offset: null,
        credentialState: 'standalone-elf',
        buildId: frame.buildId ?? null,
        symbol: frame.symbol ?? null,
        symbolStart: frame.symbolStart ?? null,
        symbolEnd: frame.symbolEnd ?? null,
        symbolOffset: frame.symbolOffset ?? null,
      },
      alerts: [],
      candidates: [],
      page: null,
      locator: { mapping: frame.mapping ?? null, installedAt: frame.installedAt ?? null, image: frame.image ?? null },
    };
  }
  const paddingReasons = new Set(['outside-file-code']);
  return {
    bucket: paddingReasons.has(frame.reason) ? 'container-padding' : 'undetermined',
    code: frame.reason,
    member: null,
    alerts: [],
    candidates: [],
    page: null,
    locator: { mapping: frame.mapping ?? null, installedAt: frame.installedAt ?? null, image: frame.image ?? null },
  };
}

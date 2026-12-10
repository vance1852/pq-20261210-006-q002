import { sha256, hex } from '../common/contracts.js';
import { elfBytes } from './synthetic-elf.js';

// Canonical two-component bench container used by the container tests and
// acceptance. Both synthetic members are built with the SAME link layout
// (code address 0x4000, exec segment file offset 0x1000) so their link
// addresses coincide; their runtime windows are separated by the container
// geometry. Layout:
//   0x1000            nav-filter member A (0x1100 bytes) -> ends 0x2100
//   0x2100..0x2200    container padding (inside mapping page 0x2000)
//   0x2200            ground-display member B (0x1100 bytes) -> ends 0x3300
// The page [0x2000,0x3000) therefore holds A's tail, padding and B's head.
export const WINDOW = Object.freeze({
  id: 'container-window',
  offset: 0x1000n,
  start: 0x70000000n,
  length: 0x3000n,
});
export const CONTAINER_SIZE = 0x4000;
export const NAV_OFFSET = 0x1000n;
export const GROUND_OFFSET = 0x2200n;
export const PADDING_POSITION = 0x2180n;

export const NAV_SYMBOLS = [
  { name: 'nav_filter_step', offset: 16, size: 16 },
  { name: 'component_tick', offset: 32, size: 16 },
  { name: 'nav_filter_tail', offset: 48, size: 16 },
];
export const GROUND_SYMBOLS = [
  { name: 'ground_display_render', offset: 16, size: 16 },
  { name: 'component_tick', offset: 32, size: 16 },
  { name: 'ground_display_head', offset: 48, size: 16 },
];

export function canonicalMembers() {
  return [
    {
      name: 'nav-filter',
      role: 'navigation-filter',
      offset: NAV_OFFSET,
      bytes: elfBytes({ identity: 0x11, customSymbols: NAV_SYMBOLS }),
    },
    {
      name: 'ground-display',
      role: 'ground-state-display',
      offset: GROUND_OFFSET,
      bytes: elfBytes({ identity: 0x22, customSymbols: GROUND_SYMBOLS }),
    },
  ];
}

// Pack member buffers into one flat read-only container and mint the external
// boundary credential. Member claim overrides model defective credentials
// (missing entries, wrong digests or impersonated names).
export function packArchive({
  members,
  credentialId = 'assembly-boundaries-v1',
  pageSize = 4096,
  containerSize = CONTAINER_SIZE,
  credentialContainer,
} = {}) {
  const container = Buffer.alloc(containerSize, 0);
  const packed = members.map(member => {
    const offset = typeof member.offset === 'bigint' ? Number(member.offset) : member.offset;
    if (!Number.isInteger(offset) || offset < 0) throw new Error('member offset must be a non-negative integer');
    if (offset + member.bytes.length > container.length) {
      throw new Error(`member ${member.name} does not fit in the container`);
    }
    member.bytes.copy(container, offset);
    return { ...member, offsetBig: BigInt(offset), offsetHex: hex(BigInt(offset)), digest: sha256(member.bytes) };
  });
  const claims = packed.map(member => {
    const claim = member.claim ?? {};
    const entry = {
      name: claim.name ?? member.name,
      offset: claim.offset ?? member.offsetHex,
      length: claim.length ?? hex(BigInt(member.bytes.length)),
      digest: claim.digest ?? member.digest,
    };
    const role = claim.role ?? member.role;
    if (role) entry.role = role;
    return entry;
  });
  const credential = {
    schema: 1,
    id: credentialId,
    container: credentialContainer ?? sha256(container),
    pageSize,
    members: claims,
  };
  const digest = sha256(container);
  return {
    container,
    credential,
    credentialBytes: Buffer.from(JSON.stringify(credential) + '\n'),
    packed,
    digest,
    mapping: containerMapping(digest),
  };
}

export function containerMapping(containerDigest, id = WINDOW.id) {
  return {
    id,
    start: hex(WINDOW.start),
    end: hex(WINDOW.start + WINDOW.length),
    offset: hex(WINDOW.offset),
    image: containerDigest,
  };
}

// Synthetic ELF code symbol at codeAddress + symbolOffset lives in the exec
// segment with p_offset 0x1000 / p_vaddr 0x4000.
export function memberCodeFileOffset(symbolCodeOffset) {
  return 0x1000n + BigInt(symbolCodeOffset);
}

export function positionFor(memberOffset, memberFileOffset) {
  return BigInt(memberOffset) + BigInt(memberFileOffset);
}

export function pcForPosition(position, window = WINDOW) {
  return hex(window.start + BigInt(position) - window.offset);
}

export function pcForCodeSymbol(memberOffset, symbolCodeOffset, window = WINDOW) {
  return pcForPosition(positionFor(memberOffset, memberCodeFileOffset(symbolCodeOffset)), window);
}

export const PC = Object.freeze({
  navStep: pcForCodeSymbol(NAV_OFFSET, 16),       // 0x70001010
  navTick: pcForCodeSymbol(NAV_OFFSET, 32),       // 0x70001020
  navTail: pcForCodeSymbol(NAV_OFFSET, 48),      // 0x70001030
  padding: pcForPosition(PADDING_POSITION),       // 0x70001180
  groundRender: pcForCodeSymbol(GROUND_OFFSET, 16), // 0x70002210
  groundTick: pcForCodeSymbol(GROUND_OFFSET, 32),   // 0x70002220
  groundHead: pcForCodeSymbol(GROUND_OFFSET, 48),   // 0x70002230
});

// Build the canonical capture events (without the header/seal) for an archive.
export function canonicalEvents(archive, overrides = {}) {
  const mapping = archive.mapping;
  const events = [
    { kind: 'snapshot', mappings: [mapping] },
    { kind: 'begin', phase: 'stabilize' },
    { kind: 'sample', weight: overrides.navStep ?? 5, frames: [{ pc: PC.navStep, role: 'pc' }] },
    { kind: 'sample', weight: overrides.navTick ?? 3, frames: [{ pc: PC.navTick, role: 'pc' }] },
    { kind: 'sample', weight: overrides.navTail ?? 2, frames: [{ pc: PC.navTail, role: 'pc' }] },
    { kind: 'sample', weight: overrides.padding ?? 4, frames: [{ pc: PC.padding, role: 'pc' }] },
    { kind: 'sample', weight: overrides.groundRender ?? 7, frames: [{ pc: PC.groundRender, role: 'pc' }] },
    { kind: 'sample', weight: overrides.groundTick ?? 6, frames: [{ pc: PC.groundTick, role: 'pc' }] },
    { kind: 'end', phase: 'stabilize' },
  ];
  return events;
}

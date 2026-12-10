import {
  address, decode, EvidenceError, fields, hex, identifier, integer, MIB,
  parseJson, requireEvidence, sha256, textField,
} from '../common/contracts.js';
import { inspectElf } from '../images/elf.js';

// A bench container is one read-only flat backing file: member ELF bytes are
// packed at container-relative extents. The boundary credential is delivered
// outside the container and attests those extents plus each member digest.
export const BOUNDARY_SCHEMA = 1;
export const CREDENTIAL_LIMIT = 256 * 1024;
export const CONTAINER_LIMIT = 96 * MIB;
export const MAX_BOUNDARY_MEMBERS = 64;
export const MAX_ELF_SCAN_HITS = 64;
const CREDENTIAL_PAGE_SIZES = [4096, 16384, 65536];
const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);

// Range buckets exposed to engineers and to attribution.
export const BUCKET_MEMBER = 'verified-member';
export const BUCKET_PADDING = 'container-padding';
export const BUCKET_UNDETERMINED = 'undetermined';

// Machine-readable evidence codes. Every code can be located back to the
// original mapping through the mapping id / installed sequence / window that
// the resolver attaches.
export const CODE = {
  MEMBER_VERIFIED: 'member-verified',
  MEMBER_UNREPORTED: 'member-unreported-by-bytes',
  MEMBER_CREDENTIAL_CONFLICT: 'member-credential-conflict',
  MEMBER_RANGE_OVERLAP: 'member-range-overlap',
  MEMBER_BOUNDARY_INCOMPLETE: 'member-boundary-incomplete',
  MEMBER_CREDENTIAL_INVALID: 'member-credential-invalid',
  CONTAINER_PADDING: 'container-padding',
  CONTAINER_POSITION_OUT_OF_RANGE: 'container-position-out-of-range',
  CONTAINER_UNAVAILABLE: 'container-unavailable',
  CREDENTIAL_UNAVAILABLE: 'container-credential-unavailable',
  CREDENTIAL_CONTAINER_MISMATCH: 'credential-container-mismatch',
  MEMBER_DIGEST_MISMATCH: 'member-credential-digest-mismatch',
  MEMBER_NAME_COLLISION: 'member-name-collision',
  PAGE_SHARES_MEMBERS: 'mapping-page-shares-members',
};

export function readBoundaryCredential(bytes) {
  const credential = parseJson(decode(bytes, 'member boundary credential'), 'member boundary credential');
  fields(credential, ['schema', 'id', 'container', 'pageSize', 'members'], 'boundary credential');
  requireEvidence(credential.schema === BOUNDARY_SCHEMA, 'INVALID_CREDENTIAL',
    'expected a version 1 member boundary credential');
  identifier(credential.id, 'boundary credential id');
  credentialDigest(credential.container, 'credential container digest');
  integer(credential.pageSize, 'credential pageSize', 1, 65536);
  requireEvidence(CREDENTIAL_PAGE_SIZES.includes(credential.pageSize), 'INVALID_CREDENTIAL',
    'boundary credential pageSize must be 4096, 16384 or 65536');
  requireEvidence(Array.isArray(credential.members) &&
    credential.members.length >= 1 && credential.members.length <= MAX_BOUNDARY_MEMBERS,
  'INVALID_CREDENTIAL', `boundary credential must list 1 to ${MAX_BOUNDARY_MEMBERS} members`);
  const names = new Map();
  const members = credential.members.map((entry, index) => {
    requireEvidence(entry !== null && typeof entry === 'object' && !Array.isArray(entry),
      'INVALID_CREDENTIAL', `boundary member ${index} must be an object`);
    const allowed = ['name', 'offset', 'length', 'digest', 'role'];
    const unknown = Object.keys(entry).filter(key => !allowed.includes(key));
    const missing = ['name', 'offset', 'length', 'digest'].filter(key => !Object.hasOwn(entry, key));
    requireEvidence(!unknown.length && !missing.length, 'INVALID_CREDENTIAL',
      `boundary member ${index} has unexpected fields [${unknown}] or missing fields [${missing}]`);
    const name = identifier(entry.name, `boundary member ${index} name`);
    const offset = address(entry.offset, `member ${name} offset`);
    const length = address(entry.length, `member ${name} length`);
    requireEvidence(length > 0n, 'INVALID_CREDENTIAL', `boundary member ${name} length must be positive`);
    const digest = credentialDigest(entry.digest, `member ${name} digest`);
    let role = null;
    if (Object.hasOwn(entry, 'role')) role = textField(entry.role, `member ${name} role`, 64);
    if (!names.has(name)) names.set(name, []);
    names.get(name).push(index);
    return { index, name, role, offset, length, end: offset + length, digest };
  });
  const collisions = [...names.entries()].filter(([, indexes]) => indexes.length > 1)
    .map(([name]) => name);
  return { ...credential, members, duplicateNames: collisions };
}

function finding(code, detail, extra = {}) {
  return { code, detail, ...extra };
}

function credentialDigest(value, label) {
  requireEvidence(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    'INVALID_CREDENTIAL', `${label} must be a lowercase SHA-256 digest`);
  return value;
}

function elfSummary(image) {
  return {
    arch: image.arch,
    type: image.type,
    buildId: image.buildId,
    symbolCount: image.symbolCount,
    fileSpan: image.fileSpan,
  };
}

function verifyClaim(container, claim, findings) {
  const ref = {
    index: claim.index,
    name: claim.name,
    role: claim.role,
    offset: hex(claim.offset),
    length: hex(claim.length),
    end: hex(claim.end),
    claimedDigest: claim.digest,
  };
  const containerLength = BigInt(container.length);
  if (claim.end > containerLength) {
    findings.push(finding(CODE.MEMBER_BOUNDARY_INCOMPLETE,
      `member ${claim.name} boundary ${hex(claim.offset)}+${hex(claim.length)} extends past the ${container.length}-byte container`,
      { member: claim.name, offset: ref.offset, length: ref.length }));
    return { ...ref, status: 'boundary-out-of-range', actualDigest: null, digestMatch: false, elf: null, elfError: null };
  }
  const start = Number(claim.offset);
  const end = Number(claim.end);
  const slice = container.subarray(start, end);
  const actualDigest = sha256(slice);
  const digestMatch = actualDigest === claim.digest;
  let elf = null;
  let elfError = null;
  try {
    elf = inspectElf(slice);
  } catch (error) {
    if (error instanceof EvidenceError) elfError = { code: error.code, detail: error.message };
    else throw error;
  }
  let status;
  if (digestMatch && elf) status = 'verified';
  else if (!digestMatch && elf) status = 'digest-mismatch';
  else if (!digestMatch) status = 'digest-mismatch-not-elf';
  else status = 'not-elf';
  if (!digestMatch) {
    findings.push(finding(CODE.MEMBER_DIGEST_MISMATCH,
      `member ${claim.name} credential digest ${claim.digest.slice(0, 12)} does not match the bytes at boundary ${ref.offset} (${actualDigest.slice(0, 12)})`,
      { member: claim.name, offset: ref.offset, claimedDigest: claim.digest, actualDigest }));
  }
  if (elfError) {
    findings.push(finding(CODE.MEMBER_CREDENTIAL_INVALID,
      `member ${claim.name} boundary bytes are not a supported ELF: ${elfError.detail}`,
      { member: claim.name, offset: ref.offset, elfError }));
  }
  return {
    ...ref,
    status,
    actualDigest,
    digestMatch,
    elf: elf ? elfSummary(elf) : null,
    elfLive: elf,
    elfError,
  };
}

// Discover ELF headers directly in the mapped container bytes. This is the
// "candidate members from the actually mapped byte ranges" fallback that keeps
// proving intervals when the external credential omits a member.
export function scanElfMembers(container) {
  const hits = [];
  let searchFrom = 0;
  let rawMagicHits = 0;
  while (hits.length < MAX_ELF_SCAN_HITS && rawMagicHits <= 256) {
    const at = container.indexOf(ELF_MAGIC, searchFrom);
    if (at < 0) break;
    searchFrom = at + 1;
    rawMagicHits += 1;
    if (at + 64 > container.length) continue;
    if (container[at + 4] !== 2 || container[at + 5] !== 1 || container[at + 6] !== 1) continue;
    let image = null;
    try {
      image = inspectElf(container.subarray(at));
    } catch {
      continue;
    }
    const available = container.length - at;
    const span = Math.min(image.fileSpan || available, available);
    if (span <= 0) continue;
    const bytes = container.subarray(at, at + span);
    hits.push({
      offset: BigInt(at),
      length: BigInt(span),
      end: BigInt(at) + BigInt(span),
      digest: sha256(bytes),
      image,
    });
  }
  return hits;
}

export function verifyContainer(container, credential, credentialDigest = null) {
  requireEvidence(Buffer.isBuffer(container) || container instanceof Uint8Array,
    'INVALID_INPUT', 'container bytes must be a byte buffer');
  const digest = sha256(container);
  const findings = [];
  if (credential.container !== digest) {
    findings.push(finding(CODE.CREDENTIAL_CONTAINER_MISMATCH,
      `credential ${credential.id} commits to container ${credential.container.slice(0, 12)} but the presented container is ${digest.slice(0, 12)}`));
  }
  const members = credential.members.map(claim => verifyClaim(container, claim, findings));
  for (const name of credential.duplicateNames ?? []) {
    findings.push(finding(CODE.MEMBER_NAME_COLLISION,
      `boundary credential lists the member name ${name} more than once; identity stays bound to the byte extent and digest`,
      { member: name }));
  }
  const scanned = scanElfMembers(container);
  const claimedOffsets = new Set(members.map(member => member.offset));
  for (const hit of scanned) {
    if (claimedOffsets.has(hex(hit.offset))) continue;
    findings.push(finding(CODE.MEMBER_UNREPORTED,
      `an executable ELF member at container offset ${hex(hit.offset)} is not declared by the boundary credential`,
      { offset: hex(hit.offset), digest: hit.digest, buildId: hit.image.buildId }));
  }
  return {
    kind: 'container',
    digest,
    size: container.length,
    credentialDigest,
    credentialId: credential.id,
    pageSize: credential.pageSize,
    members,
    scanned,
    findings,
  };
}

function publicMember(member) {
  const { elfLive, ...plain } = member;
  return {
    ...plain,
    arch: member.elf?.arch ?? null,
    elfType: member.elf?.type ?? null,
    buildId: member.elf?.buildId ?? null,
    symbolCount: member.elf?.symbolCount ?? 0,
  };
}

// Deterministic, JSON-safe pin/evidence record stored in the case report and
// used by replay to prove the exact container + members relied upon.
export function containerEvidenceRecord(bundle) {
  return {
    kind: 'container',
    digest: bundle.digest,
    available: true,
    size: bundle.size,
    credential: bundle.credentialDigest,
    credentialAvailable: bundle.credentialDigest !== null,
    credentialId: bundle.credentialId,
    pageSize: bundle.pageSize,
    members: bundle.members.map(member => {
      const plain = publicMember(member);
      return {
        index: plain.index,
        name: plain.name,
        role: plain.role,
        offset: plain.offset,
        length: plain.length,
        end: plain.end,
        claimedDigest: plain.claimedDigest,
        digest: plain.actualDigest,
        status: plain.status,
        digestMatch: plain.digestMatch,
        arch: plain.arch,
        elfType: plain.elfType,
        buildId: plain.buildId,
        symbolCount: plain.symbolCount,
      };
    }),
    unreportedCandidates: bundle.scanned
      .filter(hit => !bundle.members.some(member => member.offset === hex(hit.offset)))
      .map(hit => ({
        offset: hex(hit.offset),
        length: hex(hit.length),
        digest: hit.digest,
        arch: hit.image.arch,
        buildId: hit.image.buildId,
        symbolCount: hit.image.symbolCount,
      })),
    findings: bundle.findings.map(item => ({ ...item })),
  };
}

export function unavailableContainerRecord(digest, pin = null, code = CODE.CONTAINER_UNAVAILABLE, detail = null) {
  return {
    kind: 'container',
    digest,
    available: false,
    size: null,
    credential: pin?.credential ?? null,
    credentialAvailable: false,
    credentialId: pin?.credentialId ?? null,
    pageSize: pin?.pageSize ?? null,
    members: [],
    unreportedCandidates: [],
    findings: [{ code, detail: detail ?? `container ${digest} is absent from the evidence object store` }],
  };
}

export function credentialMissingRecord(bundle) {
  return {
    kind: 'container',
    digest: bundle.digest,
    available: true,
    size: bundle.size,
    credential: null,
    credentialAvailable: false,
    credentialId: null,
    pageSize: bundle.pageSize,
    members: [],
    unreportedCandidates: [],
    findings: [{ code: CODE.CREDENTIAL_UNAVAILABLE, detail: 'container bytes are present but no external member boundary credential is pinned or registered' }],
  };
}

function candidateRef(source, member) {
  if (source === 'scan') {
    return {
      source: 'byte-scan',
      name: null,
      offset: hex(member.offset),
      length: hex(member.length),
      digest: member.digest,
      status: 'byte-verified',
      credentialState: 'missing-declaration',
      arch: member.image?.arch ?? null,
      buildId: member.image?.buildId ?? null,
      symbolCount: member.image?.symbolCount ?? 0,
      liveImage: member.image,
    };
  }
  return {
    source: 'boundary-credential',
    index: member.index,
    name: member.name,
    role: member.role,
    offset: member.offset,
    length: member.length,
    end: member.end,
    digest: member.actualDigest,
    claimedDigest: member.claimedDigest,
    status: member.status,
    credentialState: member.status === 'verified' ? 'verified'
      : member.status === 'digest-mismatch' && member.elfLive ? 'conflict' : 'unusable',
    arch: member.elf?.arch ?? null,
    buildId: member.elf?.buildId ?? null,
    symbolCount: member.elf?.symbolCount ?? 0,
    liveImage: member.elfLive ?? null,
  };
}

function pageInfo(bundle, position, pageSize) {
  const page = BigInt(pageSize);
  const index = position / page;
  const start = index * page;
  const end = start + page;
  const owners = new Map();
  for (const member of bundle.members) {
    const offset = BigInt(member.offset);
    const memberEnd = BigInt(member.end);
    if (offset < end && memberEnd > start) owners.set(member.name, member.name);
  }
  for (const hit of bundle.scanned) {
    if (hit.offset < end && hit.end > start) owners.set(`scan@${hex(hit.offset)}`, `scan:${hex(hit.offset)}`);
  }
  return {
    size: pageSize,
    index: hex(index),
    start: hex(start),
    end: hex(end),
    sharedWith: [...owners.values()].sort(),
  };
}

// Classify a container-relative byte position. Returns the three-way bucket
// plus the unique byte-verified member that the resolver should symbolize,
// or explicit candidates/alerts when the range cannot be uniquely settled.
export function classifyPosition(bundle, position, pageSize) {
  const p = typeof position === 'bigint' ? position : BigInt(position);
  const page = pageSize ?? bundle.pageSize;
  const pageInfoValue = pageInfo(bundle, p, page);
  const alerts = [];
  if (pageInfoValue.sharedWith.length > 1) {
    alerts.push(finding(CODE.PAGE_SHARES_MEMBERS,
      `mapping page ${pageInfoValue.index} contains member boundaries [${pageInfoValue.sharedWith.join(', ')}]`,
      { page: pageInfoValue }));
  }

  if (p < 0n || p >= BigInt(bundle.size)) {
    return {
      bucket: BUCKET_UNDETERMINED,
      code: CODE.CONTAINER_POSITION_OUT_OF_RANGE,
      member: null,
      candidates: [],
      alerts: [...alerts, finding(CODE.CONTAINER_POSITION_OUT_OF_RANGE,
        `container position ${hex(p)} is outside the ${bundle.size}-byte container`)],
      page: pageInfoValue,
    };
  }

  const claimsAt = bundle.members.filter(member => {
    const offset = BigInt(member.offset);
    const end = BigInt(member.end);
    return p >= offset && p < end;
  });
  const scansAt = bundle.scanned.filter(hit => p >= hit.offset && p < hit.end);
  const claimedOffsetsAt = new Set(claimsAt.map(member => member.offset));

  // Unique physical members provable from actual bytes at this position.
  const byteMembers = [];
  for (const claim of claimsAt) {
    if (claim.status === 'verified' || (claim.status === 'digest-mismatch' && claim.elfLive)) {
      byteMembers.push(candidateRef('credential', claim));
    }
  }
  for (const hit of scansAt) {
    if (!claimedOffsetsAt.has(hex(hit.offset))) byteMembers.push(candidateRef('scan', hit));
  }

  if (byteMembers.length === 1) {
    const member = byteMembers[0];
    let code = CODE.MEMBER_VERIFIED;
    if (member.source === 'byte-scan') {
      code = CODE.MEMBER_UNREPORTED;
      alerts.push(finding(CODE.MEMBER_UNREPORTED,
        `instruction at ${hex(p)} belongs to an ELF member at ${member.offset} that the boundary credential does not declare`,
        { offset: member.offset, digest: member.digest }));
    } else if (member.credentialState === 'conflict') {
      code = CODE.MEMBER_CREDENTIAL_CONFLICT;
      alerts.push(finding(CODE.MEMBER_DIGEST_MISMATCH,
        `credential calls the bytes at ${member.offset} "${member.name}" (digest ${member.claimedDigest.slice(0, 12)}), ` +
        `but the mapped bytes are member digest ${member.digest?.slice(0, 12)} (build ${member.buildId ?? 'unknown'})`,
        { member: member.name, offset: member.offset, claimedDigest: member.claimedDigest, actualDigest: member.digest }));
      if ((bundle.credentialId || '') && bundle.members.filter(m => m.name === member.name).length > 1) {
        alerts.push(finding(CODE.MEMBER_NAME_COLLISION,
          `name "${member.name}" is claimed by more than one boundary entry; the byte extent decides identity`));
      }
    }
    return { bucket: BUCKET_MEMBER, code, member, candidates: byteMembers, alerts, page: pageInfoValue };
  }

  if (byteMembers.length > 1) {
    return {
      bucket: BUCKET_UNDETERMINED,
      code: CODE.MEMBER_RANGE_OVERLAP,
      member: null,
      candidates: byteMembers.map(({ liveImage, ...plain }) => plain),
      alerts: [...alerts, finding(CODE.MEMBER_RANGE_OVERLAP,
        `position ${hex(p)} is covered by ${byteMembers.length} byte-verified member ranges: ` +
        byteMembers.map(candidate => `${candidate.name ?? 'scan'}@${candidate.offset}`).join(', '))],
      page: pageInfoValue,
    };
  }

  if (claimsAt.length > 0) {
    const claim = claimsAt[0];
    let code = CODE.MEMBER_BOUNDARY_INCOMPLETE;
    let detail = `position ${hex(p)} is inside the declared boundary of ${claim.name} at ${claim.offset}, but the member bytes cannot be verified`;
    if (claim.status === 'not-elf' || claim.status === 'digest-mismatch-not-elf') code = CODE.MEMBER_CREDENTIAL_INVALID;
    if (claim.status === 'digest-mismatch') code = CODE.MEMBER_CREDENTIAL_CONFLICT;
    if (claim.status === 'boundary-out-of-range') detail = `declared boundary of ${claim.name} at ${claim.offset} is incomplete in the container bytes`;
    return {
      bucket: BUCKET_UNDETERMINED,
      code,
      member: null,
      candidates: claimsAt.map(item => ({ ...candidateRef('credential', item), liveImage: undefined })),
      alerts: [...alerts, finding(code, detail, { member: claim.name, offset: claim.offset })],
      page: pageInfoValue,
    };
  }

  return {
    bucket: BUCKET_PADDING,
    code: CODE.CONTAINER_PADDING,
    member: null,
    candidates: [],
    alerts,
    page: pageInfoValue,
  };
}

// Translate a container position into the member ELF link address using the
// member's own executable segments. Container mappings are flat direct maps,
// so unlike a standalone ELF mapping we do not require a page-aligned ELF
// relocation slide; the mapping window arithmetic and segment containment are
// the governing checks.
export function translateMemberAddress(image, memberOffset, containerPosition, lookup, pageSize) {
  const q = containerPosition - memberOffset;
  const page = BigInt(pageSize);
  const candidates = [];
  for (const segment of image.loads) {
    if (q < segment.offset || q >= segment.offset + segment.length) continue;
    const virtual = segment.address + (q - segment.offset);
    const slide = lookup - virtual;
    candidates.push({
      segment: segment.index,
      virtual,
      fileOffset: q,
      slide,
      slidePageAligned: slide % page === 0n,
    });
  }
  if (!candidates.length) return { reason: 'outside-file-code' };
  if (candidates.length > 1) return { reason: 'ambiguous-segment' };
  return candidates[0];
}

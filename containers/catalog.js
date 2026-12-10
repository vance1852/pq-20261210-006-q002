import { mkdir, readFile, readdir, rename, stat, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  boundedRead, canonical, EvidenceError, hex, requireEvidence, sha256,
} from '../common/contracts.js';
import { fetchObject, storeObject } from '../vault/files.js';
import {
  CREDENTIAL_LIMIT, CONTAINER_LIMIT, classifyPosition, containerEvidenceRecord,
  credentialMissingRecord, readBoundaryCredential, translateMemberAddress,
  unavailableContainerRecord, verifyContainer,
} from './boundary.js';

const BINDING_SCHEMA = 1;

function memberLocator(mapping, position) {
  return {
    mapping: mapping.id,
    installedAt: mapping.installedAt ?? null,
    image: mapping.image,
    window: { start: hex(mapping.start), end: hex(mapping.end), offset: hex(mapping.offset) },
    position: hex(position),
  };
}

function publicAlert(alert, locator) {
  const { code, detail, member, ...extra } = alert;
  return {
    code,
    detail,
    ...(member ? { member } : {}),
    ...extra,
    locator,
  };
}

// Stores container bytes and external boundary credentials as content-addressed
// objects and keeps an ordered binding from container digest to credential
// digests that were registered against it.
export class ContainerCatalog {
  #root;
  #containers;
  #credentials;
  #bindings;

  constructor(root) {
    this.#root = resolve(root);
    this.#containers = join(this.#root, 'objects', 'containers');
    this.#credentials = join(this.#root, 'objects', 'boundaries');
    this.#bindings = join(this.#root, 'objects', 'container-bindings');
  }

  async registerPair(containerPath, credentialPath) {
    const [containerBytes, credentialBytes] = await Promise.all([
      boundedRead(containerPath, CONTAINER_LIMIT, 'container archive'),
      boundedRead(credentialPath, CREDENTIAL_LIMIT, 'member boundary credential'),
    ]);
    return this.ingestPair(containerBytes, credentialBytes);
  }

  // Intake for a raw rig dossier directory: the recorder delivers one flat
  // container file plus the external boundary credential alongside it.
  async registerBundle(directory) {
    const root = resolve(directory);
    let entries;
    try {
      entries = await readdir(root);
    } catch (error) {
      if (error.code === 'ENOENT') {
        throw new EvidenceError('INVALID_INPUT', `rig dossier directory does not exist: ${root}`);
      }
      throw error;
    }
    const containerNames = ['container.img', 'container.bin', 'container.raw', 'container', 'rig-container.img', 'archive.bin'];
    const credentialNames = ['boundaries.json', 'boundary.json', 'boundary-credential.json', 'members.json', 'member-boundaries.json'];
    const pick = async (names, kind) => {
      for (const name of names) {
        const path = join(root, name);
        try {
          const info = await stat(path);
          if (info.isFile() && entries.includes(name)) return path;
        } catch (error) {
          if (error.code !== 'ENOENT') throw error;
        }
      }
      throw new EvidenceError('INVALID_INPUT', `rig dossier ${root} is missing a ${kind} file (looked for ${names.join(', ')})`);
    };
    const [containerPath, credentialPath] = await Promise.all([
      pick(containerNames, 'container'), pick(credentialNames, 'boundary credential'),
    ]);
    const descriptor = await this.registerPair(containerPath, credentialPath);
    return { ...descriptor, bundle: { directory: root, containerPath, credentialPath } };
  }

  async addCredentialFile(credentialPath) {
    const credentialBytes = await boundedRead(credentialPath, CREDENTIAL_LIMIT, 'member boundary credential');
    return this.ingestCredential(credentialBytes);
  }

  async ingestPair(containerBytes, credentialBytes) {
    const credential = readBoundaryCredential(credentialBytes);
    const containerDigest = sha256(containerBytes);
    requireEvidence(credential.container === containerDigest, 'CONTAINER_BINDING',
      `boundary credential ${credential.id} commits to container ${credential.container}, ` +
      `but the presented container has digest ${containerDigest}`);
    const credentialDigest = sha256(credentialBytes);
    await storeObject(this.#containers, containerBytes, CONTAINER_LIMIT, 'container archive');
    await storeObject(this.#credentials, credentialBytes, CREDENTIAL_LIMIT, 'member boundary credential');
    await this.#appendBinding(containerDigest, credentialDigest);
    const bundle = verifyContainer(containerBytes, credential, credentialDigest);
    return registrationDescriptor(bundle);
  }

  async ingestCredential(credentialBytes) {
    const credential = readBoundaryCredential(credentialBytes);
    const credentialDigest = sha256(credentialBytes);
    await storeObject(this.#credentials, credentialBytes, CREDENTIAL_LIMIT, 'member boundary credential');
    await this.#appendBinding(credential.container, credentialDigest);
    return { credential: credentialDigest, container: credential.container, id: credential.id };
  }

  async readContainer(digest) {
    return fetchObject(this.#containers, digest, CONTAINER_LIMIT, 'container archive');
  }

  async readCredential(digest) {
    return fetchObject(this.#credentials, digest, CREDENTIAL_LIMIT, 'boundary credential');
  }

  async binding(containerDigest) {
    const path = join(this.#bindings, containerDigest);
    let bytes;
    try {
      bytes = await readFile(path);
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
    const index = JSON.parse(bytes.toString('utf8'));
    requireEvidence(index?.schema === BINDING_SCHEMA && index.container === containerDigest &&
      Array.isArray(index.credentials), 'EVIDENCE_INTEGRITY',
      `container binding index for ${containerDigest} is corrupt`);
    return index;
  }

  async #appendBinding(containerDigest, credentialDigest) {
    await mkdir(this.#bindings, { recursive: true });
    const current = await this.binding(containerDigest);
    const credentials = current?.credentials ?? [];
    if (!credentials.includes(credentialDigest)) credentials.push(credentialDigest);
    const index = { schema: BINDING_SCHEMA, container: containerDigest, credentials };
    const target = join(this.#bindings, containerDigest);
    const scratch = join(this.#bindings, `.stage-${process.pid}-${randomSuffix()}`);
    await writeFile(scratch, JSON.stringify(index) + '\n', { mode: 0o600 });
    await rename(scratch, target);
  }

  view(pins = null, offers = []) {
    return new ContainerView(this, pins, offers);
  }

  async verifyPresented(containerBytes, credentialBytes, pinnedRecord) {
    return this.view().verifyPresented(containerBytes, credentialBytes, pinnedRecord);
  }
}

function randomSuffix() {
  return Math.random().toString(36).slice(2, 10);
}

export function registrationDescriptor(bundle) {
  return {
    kind: 'container',
    digest: bundle.digest,
    size: bundle.size,
    credential: { digest: bundle.credentialDigest, id: bundle.credentialId, pageSize: bundle.pageSize },
    memberCount: bundle.members.length,
    verifiedMembers: bundle.members.filter(member => member.status === 'verified').length,
    members: bundle.members.map(member => ({
      index: member.index,
      name: member.name,
      role: member.role,
      offset: member.offset,
      length: member.length,
      status: member.status,
      digest: member.actualDigest,
      claimedDigest: member.claimedDigest,
      arch: member.elf?.arch ?? null,
      buildId: member.elf?.buildId ?? null,
      symbolCount: member.elf?.symbolCount ?? 0,
    })),
    unreportedCandidates: containerEvidenceRecord(bundle).unreportedCandidates,
    findings: bundle.findings,
  };
}

// Resolves container-backed mappings during attribution/trace/locate.
// Pinned mode (replay/trace against a fixed revision) only opens containers
// named by the report's container pins and enforces identity equality.
// Fresh mode discovers registered containers through the object store and the
// credential binding index (or explicit commit offers).
export class ContainerView {
  #catalog;
  #pins;
  #pinByDigest;
  #offers;
  #seen = new Map();

  constructor(catalog, pins = null, offers = []) {
    this.#catalog = catalog;
    this.#pins = pins === null ? null : pins;
    this.#pinByDigest = pins === null ? null : new Map(pins.map(pin => [pin.digest, pin]));
    this.#offers = new Map((offers ?? []).map(offer => [offer.container, offer]));
  }

  evidence() {
    return [...this.#seen.values()]
      .map(state => state.record)
      .sort((a, b) => a.digest.localeCompare(b.digest, 'en'));
  }

  async #load(digest) {
    const cached = this.#seen.get(digest);
    if (cached) return cached;
    const pin = this.#pinByDigest?.get(digest) ?? null;
    if (this.#pins !== null && !pin) return { handled: false };

    if (pin && pin.available === false) {
      const record = unavailableContainerRecord(digest, pin);
      const state = { handled: true, bundle: null, record };
      this.#seen.set(digest, state);
      return state;
    }

    const containerBytes = await this.#catalog.readContainer(digest);
    if (!containerBytes) {
      if (pin) {
        throw new EvidenceError('EVIDENCE_INTEGRITY', `pinned container ${digest} is unavailable`);
      }
      const offer = this.#offers.get(digest);
      const binding = await this.#catalog.binding(digest);
      if (!offer && !binding) return { handled: false };
      const record = unavailableContainerRecord(digest);
      const state = { handled: true, bundle: null, record };
      this.#seen.set(digest, state);
      return state;
    }

    let credentialBytes = null;
    let credentialDigest = null;
    if (pin?.credential) {
      credentialDigest = pin.credential;
      credentialBytes = await this.#catalog.readCredential(credentialDigest);
      if (!credentialBytes) {
        throw new EvidenceError('EVIDENCE_INTEGRITY',
          `pinned boundary credential ${credentialDigest} for container ${digest} is unavailable`);
      }
    } else {
      const offer = this.#offers.get(digest);
      if (offer) {
        credentialBytes = offer.bytes;
        credentialDigest = offer.digest;
      } else {
        const binding = await this.#catalog.binding(digest);
        const bound = binding?.credentials.at(-1);
        if (bound) {
          credentialDigest = bound;
          credentialBytes = await this.#catalog.readCredential(bound);
        }
      }
    }

    if (!credentialBytes) {
      const bundleStub = { digest, size: containerBytes.length, pageSize: null };
      const record = credentialMissingRecord(bundleStub);
      const state = { handled: true, bundle: null, record, missingCredential: true };
      this.#seen.set(digest, state);
      return state;
    }

    const credential = readBoundaryCredential(credentialBytes);
    const bundle = verifyContainer(containerBytes, credential, credentialDigest);
    const record = containerEvidenceRecord(bundle);
    if (pin) {
      requireEvidence(canonical(pin) === canonical(record), 'EVIDENCE_INTEGRITY',
        `pinned container ${digest} or its members changed bytes or boundaries`);
    }
    const state = { handled: true, bundle, record };
    this.#seen.set(digest, state);
    return state;
  }

  // Returns a complete frame evidence object for a container-backed mapping,
  // or null when the mapping digest belongs to a standalone ELF image.
  async resolveFrame({ mapping, lookup, header, evidence }) {
    const loaded = await this.#load(mapping.image);
    if (!loaded.handled) return null;
    const locator = memberLocator(mapping, lookup);

    if (!loaded.bundle) {
      const code = loaded.missingCredential ? 'container-credential-unavailable' : 'container-unavailable';
      return {
        ...evidence,
        reason: code,
        container: {
          digest: mapping.image,
          classification: 'undetermined',
          bucket: 'undetermined',
          code,
          locator,
          findings: loaded.record?.findings ?? [],
        },
      };
    }

    const bundle = loaded.bundle;
    const position = mapping.offset + lookup - mapping.start;
    const classification = classifyPosition(bundle, position, header.pageSize);
    const container = {
      digest: bundle.digest,
      credential: bundle.credentialDigest,
      credentialId: bundle.credentialId,
      position: hex(position),
      window: {
        start: hex(mapping.start),
        end: hex(mapping.end),
        offset: hex(mapping.offset),
        length: hex(mapping.end - mapping.start),
      },
      bucket: classification.bucket,
      classification: classification.bucket,
      code: classification.code,
      page: classification.page,
      locator: { ...locator, position: hex(position) },
      alerts: classification.alerts.map(alert => publicAlert(alert, { ...locator, position: hex(position) })),
      candidates: classification.candidates
        .map(({ liveImage, ...plain }) => plain)
        .map(candidate => ({ ...candidate, locator: { ...locator, position: hex(position) } })),
    };

    if (classification.bucket !== 'verified-member' || !classification.member?.liveImage) {
      return { ...evidence, reason: classification.code, container };
    }

    const member = classification.member;
    const memberOffset = BigInt(member.offset);
    const link = translateMemberAddress(member.liveImage, memberOffset, position, lookup, header.pageSize);
    const memberEvidence = {
      name: member.name,
      source: member.source,
      offset: member.offset,
      length: member.length,
      digest: member.digest,
      credentialState: member.credentialState,
      status: member.status,
      buildId: member.buildId,
    };
    if (link.reason) {
      return { ...evidence, member: memberEvidence, container, reason: link.reason };
    }
    const symbol = member.liveImage.symbolAt(link.virtual);
    if (symbol.reason) {
      return {
        ...evidence,
        member: memberEvidence,
        container,
        segment: link.segment,
        virtual: hex(link.virtual),
        fileOffset: hex(link.fileOffset),
        reason: symbol.reason,
      };
    }
    return {
      ...evidence,
      buildId: member.buildId,
      member: memberEvidence,
      container,
      segment: link.segment,
      virtual: symbol.start,
      linkVirtual: hex(link.virtual),
      fileOffset: hex(link.fileOffset),
      slidePageAligned: link.slidePageAligned,
      symbol: symbol.name,
      symbolStart: symbol.start,
      symbolEnd: symbol.end,
      symbolOffset: symbol.offset,
    };
  }

  // Cross-lab fixed-revision check: verify a presented container/credential
  // pair against the pin recorded in a case revision.
  async verifyPresented(containerBytes, credentialBytes, pinnedRecord) {
    const credential = readBoundaryCredential(credentialBytes);
    const digest = sha256(containerBytes);
    requireEvidence(credential.container === digest, 'EVIDENCE_INTEGRITY',
      'presented boundary credential does not commit to the presented container bytes');
    const credentialDigest = sha256(credentialBytes);
    const bundle = verifyContainer(containerBytes, credential, credentialDigest);
    const record = containerEvidenceRecord(bundle);
    requireEvidence(pinnedRecord?.kind === 'container' && pinnedRecord.digest === digest,
      'EVIDENCE_INTEGRITY',
      `presented container ${digest} is not one of the containers pinned by the fixed revision`);
    requireEvidence(canonical(pinnedRecord) === canonical(record), 'EVIDENCE_INTEGRITY',
      `presented container ${digest} has the same shape but different members, boundaries or bytes than the pinned revision`);
    return { record, descriptor: registrationDescriptor(bundle) };
  }
}

// Small helper for tooling/tests that want to list container object digests.
export async function listContainerObjects(root) {
  const directory = join(resolve(root), 'objects', 'containers');
  try {
    return (await readdir(directory)).filter(name => /^[0-9a-f]{64}$/.test(name)).sort();
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
}

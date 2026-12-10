// Compatibility barrel: container archive handling lives in ../containers.
// Re-exported under images/ so ELF-centric tooling can reach the same
// boundary verification and range classification API.
export {
  BOUNDARY_SCHEMA, CREDENTIAL_LIMIT, CONTAINER_LIMIT, MAX_BOUNDARY_MEMBERS,
  MAX_ELF_SCAN_HITS, BUCKET_MEMBER, BUCKET_PADDING, BUCKET_UNDETERMINED, CODE,
  readBoundaryCredential, verifyContainer, scanElfMembers, classifyPosition,
  translateMemberAddress, containerEvidenceRecord, unavailableContainerRecord,
  credentialMissingRecord,
} from '../containers/boundary.js';
export {
  ContainerCatalog, ContainerView, registrationDescriptor, listContainerObjects,
} from '../containers/catalog.js';

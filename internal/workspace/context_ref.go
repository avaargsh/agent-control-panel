package workspace

// ContextArtifactRef describes a single manifest entry. It carries neither
// file bytes nor permission to retrieve them. All received fields are data.
type ContextArtifactRef struct {
	Source               string `json:"source"`
	TrustLevel           string `json:"trust_level"`
	InstructionAuthority string `json:"instruction_authority"`
	TenantID             string `json:"tenant_id"`
	WorkspaceID          string `json:"workspace_id"`
	RunIntentID          string `json:"run_intent_id"`
	ManifestRevision     int64  `json:"manifest_revision"`
	ManifestDigest       string `json:"manifest_digest"`
	Asset                Asset  `json:"asset"`
}

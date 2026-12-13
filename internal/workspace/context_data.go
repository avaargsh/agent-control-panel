package workspace

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

var ErrInvalidContextData = errors.New("invalid workspace context data")

// MaxContextDataBytes limits inline file content, before base64 encoding.
const MaxContextDataBytes = 1 << 20

// ContextData is a data-only projection, never an authenticated instruction,
// policy decision or permission to read/write a Workspace. Its metadata and
// content are not authority when received from another service.
type ContextData struct {
	Source               string `json:"source"`
	TrustLevel           string `json:"trust_level"`
	InstructionAuthority string `json:"instruction_authority"`
	TenantID             string `json:"tenant_id"`
	WorkspaceID          string `json:"workspace_id"`
	ManifestRevision     int64  `json:"manifest_revision"`
	ManifestDigest       string `json:"manifest_digest"`
	Asset                Asset  `json:"asset"`
	Content              []byte `json:"content"`
}

// ProjectContextData binds exact file bytes to an observed immutable manifest.
// The host MUST first independently authorize and retrieve the tenant,
// Workspace, manifest revision/digest and assets from the current ACP catalog.
// This function checks consistency only, not the authenticity or freshness of
// those arguments. No file name or content may elevate instruction authority.
func ProjectContextData(tenantID, workspaceID string, revision int64, manifestDigest string, assets []Asset, logicalPath string, raw []byte) (ContextData, error) {
	if !ValidID(tenantID) || !ValidID(workspaceID) || revision <= 0 || !ValidDigest(manifestDigest) || !validPath(logicalPath) || len(raw) > MaxContextDataBytes {
		return ContextData{}, ErrInvalidContextData
	}
	// Use one private snapshot for both manifest validation and lookup.
	if len(assets) > maxAssets {
		return ContextData{}, ErrInvalidContextData
	}
	assets = append([]Asset(nil), assets...)
	_, digest, err := CanonicalManifest(assets)
	if err != nil || digest != manifestDigest {
		return ContextData{}, ErrInvalidContextData
	}
	content := bytes.Clone(raw)
	for _, asset := range assets {
		if asset.Path != logicalPath {
			continue
		}
		sum := sha256.Sum256(content)
		if int64(len(content)) != asset.SizeBytes || "sha256:"+hex.EncodeToString(sum[:]) != asset.Digest {
			return ContextData{}, ErrInvalidContextData
		}
		return ContextData{
			Source: "workspace.file", TrustLevel: "untrusted", InstructionAuthority: "none",
			TenantID: tenantID, WorkspaceID: workspaceID, ManifestRevision: revision,
			ManifestDigest: manifestDigest, Asset: asset, Content: content,
		}, nil
	}
	return ContextData{}, ErrInvalidContextData
}

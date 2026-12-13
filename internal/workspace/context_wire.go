package workspace

import (
	"bytes"
	"encoding/json"
)

// Allow base64 expansion of the existing content limit plus bounded metadata.
const maxContextWireBytes = ((maxContextDataBytes+2)/3)*4 + 8192

// DecodeContextData accepts only the exact JSON representation emitted by a
// validated ContextData projection. It is an internal checkpoint candidate,
// not a public wire protocol. Expected scope and manifest must come from an
// independently authorized current catalog observation, never the payload.
func DecodeContextData(wire []byte, tenantID, workspaceID string, revision int64, manifestDigest string, assets []Asset, logicalPath string) (ContextData, error) {
	if len(wire) == 0 || len(wire) > maxContextWireBytes {
		return ContextData{}, ErrInvalidContextData
	}
	var received ContextData
	if err := json.Unmarshal(wire, &received); err != nil {
		return ContextData{}, ErrInvalidContextData
	}
	projected, err := RevalidateContextData(received, tenantID, workspaceID, revision, manifestDigest, assets, logicalPath)
	if err != nil {
		return ContextData{}, err
	}
	// Re-encoding the independently reconstructed projection rejects duplicate
	// keys, field aliases, unknown fields and alternative byte representations.
	canonical, err := json.Marshal(projected)
	if err != nil || !bytes.Equal(canonical, wire) {
		return ContextData{}, ErrInvalidContextData
	}
	return projected, nil
}

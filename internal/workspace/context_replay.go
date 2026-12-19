package workspace

// RevalidateContextData checks a decoded, untrusted projection against an
// independently authorized current manifest and expected path. The caller
// must not derive these expected values from received. This is not a wire
// decoder, live catalog lookup, authorization decision or freshness fence.
// Consumers must use the returned projection rather than the input.
func RevalidateContextData(received ContextData, tenantID, workspaceID string, revision int64, manifestDigest string, assets []Asset, logicalPath string) (ContextData, error) {
	if received.Source != "workspace.file" || received.TrustLevel != "untrusted" || received.InstructionAuthority != "none" ||
		received.TenantID != tenantID || received.WorkspaceID != workspaceID || received.ManifestRevision != revision ||
		received.ManifestDigest != manifestDigest || received.Asset.Path != logicalPath {
		return ContextData{}, ErrInvalidContextData
	}
	projected, err := ProjectContextData(tenantID, workspaceID, revision, manifestDigest, assets, logicalPath, received.Content)
	if err != nil || projected.Asset != received.Asset {
		return ContextData{}, ErrInvalidContextData
	}
	return projected, nil
}

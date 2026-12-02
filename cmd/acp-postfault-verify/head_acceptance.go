package main

import (
	"crypto/ed25519"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/postfault"
)

const (
	headAcceptanceSchema   = postfault.HeadAcceptanceSchema
	headAcceptanceDomain   = postfault.HeadAcceptanceDomain
	maxHeadAcceptanceBytes = postfault.MaxHeadAcceptanceBytes
)

type headAcceptanceEnvelope = postfault.HeadAcceptanceEnvelope
type headAcceptanceStatement = postfault.HeadAcceptanceStatement

var errHeadAcceptance = postfault.ErrHeadAcceptance

func verifyHeadAcceptance(raw []byte, expected expectedBinding,
	acceptor ed25519.PublicKey, sourceKeys map[string]ed25519.PublicKey,
	now time.Time) error {
	_, err := postfault.VerifyHeadAcceptance(raw, expected, acceptor, sourceKeys, now)
	return err
}

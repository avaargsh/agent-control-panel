package postfault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
)

// HeadAcceptancePublisher is a trusted internal candidate, not an externally
// callable authorization service. Its caller must obtain the original binding,
// accepted source Head, fault and Guard authorization from independently
// authenticated owners. A signed observation bundle is not a live Permit.
// The source's separate accepted-head gate remains mandatory. This candidate
// supports explicit initial enrollment and same-Head renewal only; advancement
// requires independent verification of the previous digest at its ordinal.
// No production identity, signer provisioning, listener or effect is enabled.
type HeadAcceptancePublisher struct {
	ledger *HeadAcceptanceLedger
	signer ed25519.PrivateKey
}

func NewHeadAcceptancePublisher(ledger *HeadAcceptanceLedger, signer ed25519.PrivateKey) (*HeadAcceptancePublisher, error) {
	if ledger == nil || ledger.pool == nil || len(signer) != ed25519.PrivateKeySize ||
		!bytes.Equal(signer, ed25519.NewKeyFromSeed(signer.Seed())) ||
		!bytes.Equal(signer.Public().(ed25519.PublicKey), ledger.acceptor) {
		return nil, ErrHeadAcceptance
	}
	return &HeadAcceptancePublisher{ledger: ledger, signer: bytes.Clone(signer)}, nil
}

// Publish verifies the original evidence over real mTLS before constructing
// an acceptance, then atomically appends the next revision via the ledger.
// A failure returns no envelope; an ambiguous commit returns only the
// candidate ticket and error for exact independent readback, not blind retry.
// A wholly lost response without a known ticket remains unresolved.
// No authority to dispatch,
// approve, retry or release is created by this method.
func (p *HeadAcceptancePublisher) Publish(ctx context.Context, binding HeadAcceptanceBinding,
	expected HeadAcceptanceCheckpoint, bundle Bundle, endpoint string, credentials *tls.Config,
	now time.Time, lifetime time.Duration) ([]byte, HeadAcceptanceCheckpoint, error) {
	return p.publish(ctx, binding, expected, bundle, endpoint, credentials, now, lifetime, nil)
}

// PublishOperation binds the precomputed operation to the exact request.
// A used operation is never republished; reconcile it through the independent
// Reader, even when the entire publication response was lost.
func (p *HeadAcceptancePublisher) PublishOperation(ctx context.Context, operation HeadAcceptanceOperation,
	binding HeadAcceptanceBinding, expected HeadAcceptanceCheckpoint, bundle Bundle, endpoint string,
	credentials *tls.Config, now time.Time, lifetime time.Duration) ([]byte, HeadAcceptanceCheckpoint, error) {
	want, err := NewHeadAcceptanceOperation(operation.ID, binding, expected, bundle, lifetime)
	if err != nil || want != operation {
		return nil, HeadAcceptanceCheckpoint{}, ErrHeadAcceptance
	}
	return p.publish(ctx, binding, expected, bundle, endpoint, credentials, now, lifetime, &operation)
}

func (p *HeadAcceptancePublisher) publish(ctx context.Context, binding HeadAcceptanceBinding,
	expected HeadAcceptanceCheckpoint, bundle Bundle, endpoint string, credentials *tls.Config,
	now time.Time, lifetime time.Duration, operation *HeadAcceptanceOperation) ([]byte, HeadAcceptanceCheckpoint, error) {
	var empty HeadAcceptanceCheckpoint
	if p == nil || p.ledger == nil || ctx == nil || ctx.Err() != nil ||
		now.IsZero() || lifetime <= 0 || lifetime > 5*time.Minute || expected.Revision >= math.MaxInt64 {
		return nil, empty, ErrHeadAcceptance
	}
	started := time.Now()
	scope, err := acceptanceLedgerScope(binding)
	if err != nil || bundle.Subject != binding.Subject || bundle.Fault.ID != binding.FaultID ||
		!bundle.Fault.At.Equal(binding.FaultAt) {
		return nil, empty, ErrHeadAcceptance
	}
	if operation != nil {
		var used bool
		if err := p.ledger.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.acp_g05_head_acceptance_ledger
			WHERE scope_digest=$1 AND operation_id=$2)`, scope, operation.ID).Scan(&used); err != nil || used {
			return nil, empty, ErrHeadAcceptance
		}
	}
	prior, err := readAcceptanceLedger(ctx, p.ledger.pool, scope)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if expected != empty {
			return nil, empty, ErrHeadAcceptance
		}
	case err != nil || prior.revoked || prior.checkpoint != expected:
		return nil, empty, ErrHeadAcceptance
	default:
		if prior.count != binding.AgentDHead.InspectCount || prior.head != binding.AgentDHead.Digest {
			return nil, empty, ErrHeadAcceptance
		}
	}
	at := now.Add(time.Since(started)).UTC()
	if err := Verify(bundle, p.ledger.keys, at); err != nil {
		return nil, empty, err
	}
	if err := FetchAndVerifyAgentDEvidence(ctx, endpoint, credentials, bundle, p.ledger.keys,
		ExpectedAgentDWait{Ref: *binding.AgentDRef, GuardOperationID: binding.AgentDGuardOperationID},
		TrustedAgentDInspectHead{
			InspectCount:   binding.AgentDHead.InspectCount,
			JournalVersion: binding.AgentDHead.JournalVersion,
			Digest:         binding.AgentDHead.Digest,
		}, at); err != nil {
		return nil, empty, err
	}
	acceptedAt := now.Add(time.Since(started)).UTC()
	if ctx.Err() != nil || acceptedAt.Before(binding.FaultAt) ||
		Verify(bundle, p.ledger.keys, acceptedAt) != nil {
		return nil, empty, ErrHeadAcceptance
	}
	payload, err := json.Marshal(HeadAcceptanceStatement{
		Schema:     HeadAcceptanceSchema,
		Binding:    binding,
		Revision:   expected.Revision + 1,
		AcceptedAt: acceptedAt,
		ExpiresAt:  acceptedAt.Add(lifetime),
		Operation:  operation,
	})
	if err != nil {
		return nil, empty, ErrHeadAcceptance
	}
	raw, err := json.Marshal(HeadAcceptanceEnvelope{
		PayloadB64: base64.StdEncoding.EncodeToString(payload),
		SignatureB64: base64.StdEncoding.EncodeToString(
			ed25519.Sign(p.signer, append([]byte(HeadAcceptanceDomain), payload...))),
	})
	if err != nil || ctx.Err() != nil {
		return nil, empty, ErrHeadAcceptance
	}
	checkpoint, err := p.ledger.Append(ctx, binding, raw, expected, now.Add(time.Since(started)).UTC())
	if err != nil {
		if errors.Is(err, ErrHeadAcceptanceCommitUnknown) {
			return nil, checkpoint, err
		}
		return nil, empty, ErrHeadAcceptance
	}
	return raw, checkpoint, nil
}

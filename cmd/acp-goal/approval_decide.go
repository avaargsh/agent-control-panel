package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	approvalDecidePath      = "/internal/v1/approvals:decide"
	approvalDecisionUnknown = "Guard approval decision outcome unconfirmed; UNKNOWN/HOLD; retry only with the same decision ID, outcome and expected revision"
)

type approvalDecisionReceipt struct {
	ApprovalID string `json:"approval_id"`
	Status     string `json:"status"`
	Revision   uint64 `json:"revision"`
	Revoked    *bool  `json:"revoked"`
	ExpiresAt  string `json:"expires_at"`
}

func approvalDecide(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("approval-decide", flag.ContinueOnError)
	flags.SetOutput(stderr)
	operation := flags.String("operation-id", "", "exact operation identifier")
	approval := flags.String("approval-id", "", "exact recovered approval identifier")
	decision := flags.String("decision-id", "", "stable caller-generated decision ID; reuse unchanged after an ambiguous response")
	outcome := flags.String("outcome", "", "APPROVED or REJECTED")
	expected := flags.Uint64("expected-revision", 0, "exact current approval revision for compare-and-swap")
	confirm := flags.String("confirm", "", "must equal: DECIDE <outcome> <operation-id> <approval-id>")
	endpoint := flags.String("url", "", "direct loopback HTTPS "+approvalDecidePath+" endpoint")
	ca := flags.String("ca-file", "", "explicit Guard TLS CA bundle")
	cert := flags.String("cert-file", "", "reviewer's independently provisioned client certificate PEM")
	key := flags.String("key-file", "", "reviewer's private regular key file (0600)")
	reviewer := flags.String("reviewer-spiffe", "", "exact reviewer SPIFFE URI (not a workload identity)")
	server := flags.String("server-spiffe", "", "exact Guard server workload SPIFFE URI")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() != 0 || !validApprovalID(*operation) || !validApprovalID(*approval) ||
		!validApprovalID(*decision) || *expected == 0 ||
		(*outcome != "APPROVED" && *outcome != "REJECTED") ||
		*confirm != "DECIDE "+*outcome+" "+*operation+" "+*approval {
		return errors.New("approval-decide requires exact operation, approval, stable decision ID, outcome, expected revision and matching explicit confirmation")
	}
	if err := validGoalLoopbackURL(*endpoint, approvalDecidePath); err != nil {
		return err
	}
	client, closeClient, err := newApprovalReviewerClient(*ca, *cert, *key, *reviewer, *server)
	if err != nil {
		return err
	}
	defer closeClient()
	body, err := json.Marshal(struct {
		OperationID      string `json:"operation_id"`
		ApprovalID       string `json:"approval_id"`
		DecisionID       string `json:"decision_id"`
		Outcome          string `json:"outcome"`
		ExpectedRevision uint64 `json:"expected_revision"`
	}{*operation, *approval, *decision, *outcome, *expected})
	if err != nil {
		return errors.New(approvalDecisionUnknown)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New(approvalDecisionUnknown)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := client.Do(req)
	if err != nil {
		return errors.New(approvalDecisionUnknown)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return errors.New("reviewer identity unavailable")
		case http.StatusForbidden:
			return errors.New("reviewer is not authorized to decide this operation")
		case http.StatusConflict:
			return errors.New("approval decision conflict; refresh status and obtain a new explicit decision before changing the decision ID")
		default:
			return errors.New(approvalDecisionUnknown)
		}
	}
	contentTypes, cache := resp.Header.Values("Content-Type"), resp.Header.Values("Cache-Control")
	if len(contentTypes) != 1 || len(cache) != 1 ||
		!strings.EqualFold(strings.TrimSpace(cache[0]), "no-store") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > maxApprovalReceipt {
		return errors.New(approvalDecisionUnknown)
	}
	media, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" || len(params) != 0 {
		return errors.New(approvalDecisionUnknown)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxApprovalReceipt+1))
	if err != nil || len(raw) == 0 || len(raw) > maxApprovalReceipt || ctx.Err() != nil {
		return errors.New(approvalDecisionUnknown)
	}
	receipt, err := decodeApprovalDecisionReceipt(raw, *approval, *outcome, *expected)
	if err != nil || ctx.Err() != nil {
		return errors.New(approvalDecisionUnknown)
	}
	return json.NewEncoder(stdout).Encode(receipt)
}

func decodeApprovalDecisionReceipt(raw []byte, approval, outcome string, expected uint64) (approvalDecisionReceipt, error) {
	var receipt approvalDecisionReceipt
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
		return approvalDecisionReceipt{}, errors.New(approvalDecisionUnknown)
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(raw)) ||
		receipt.ApprovalID != approval || receipt.Status != outcome || receipt.Revoked == nil ||
		expected == ^uint64(0) {
		return approvalDecisionReceipt{}, errors.New(approvalDecisionUnknown)
	}
	wantRevision := expected + 1
	if *receipt.Revoked {
		if expected > ^uint64(0)-2 {
			return approvalDecisionReceipt{}, errors.New(approvalDecisionUnknown)
		}
		wantRevision = expected + 2
	}
	expires, err := time.Parse(time.RFC3339Nano, receipt.ExpiresAt)
	if err != nil || expires.IsZero() || expires.UTC().Format(time.RFC3339Nano) != receipt.ExpiresAt ||
		receipt.Revision != wantRevision {
		return approvalDecisionReceipt{}, errors.New(approvalDecisionUnknown)
	}
	return receipt, nil
}

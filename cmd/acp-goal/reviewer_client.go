package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"os"
	"time"
)

func newApprovalReviewerClient(caPath, certPath, keyPath, reviewer, server string) (*http.Client, func(), error) {
	if caPath == "" || certPath == "" || keyPath == "" ||
		!validApprovalSPIFFE(reviewer, reviewerURI) || !validApprovalSPIFFE(server, guardURI) {
		return nil, nil, errors.New("reviewer and Guard identities plus explicit TLS files are required")
	}
	roots, err := explicitGoalTrustRoots(caPath)
	if err != nil {
		return nil, nil, errors.New("Guard TLS trust anchor unavailable or invalid")
	}
	certPEM, err := readReviewerPEM(certPath, false)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := readReviewerPEM(keyPath, true)
	if err != nil {
		return nil, nil, err
	}
	credential, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil || len(credential.Certificate) == 0 {
		return nil, nil, errors.New("reviewer TLS credential invalid")
	}
	leaf, err := x509.ParseCertificate(credential.Certificate[0])
	if err != nil || !exactApprovalIdentity(leaf, reviewer, x509.ExtKeyUsageClientAuth) {
		return nil, nil, errors.New("reviewer TLS identity invalid")
	}
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, DisableCompression: true,
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxResponseHeaderBytes: maxApprovalReceipt,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{credential},
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 ||
					len(state.PeerCertificates) == 0 ||
					!exactApprovalIdentity(state.PeerCertificates[0], server, x509.ExtKeyUsageServerAuth) {
					return errors.New("Guard TLS identity invalid")
				}
				return nil
			},
		},
	}
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return client, transport.CloseIdleConnections, nil
}

func exactApprovalIdentity(leaf *x509.Certificate, want string, usage x509.ExtKeyUsage) bool {
	now := time.Now()
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		len(leaf.URIs) != 1 || leaf.URIs[0] == nil || leaf.URIs[0].String() != want ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	for _, u := range leaf.ExtKeyUsage {
		if u == usage {
			return true
		}
	}
	return false
}

func readReviewerPEM(path string, private bool) ([]byte, error) {
	fail := errors.New("reviewer TLS credential file unavailable or unsafe")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxReviewerPEM ||
		(private && info.Mode().Perm()&0077 != 0) {
		return nil, fail
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fail
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		(private && opened.Mode().Perm()&0077 != 0) {
		return nil, fail
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxReviewerPEM+1))
	if err != nil || len(raw) == 0 || len(raw) > maxReviewerPEM {
		clear(raw)
		return nil, fail
	}
	return raw, nil
}

// Package attest authenticates a runtime snapshot for offline evaluation.
package attest

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	kjson "sigs.k8s.io/json"
)

const (
	payloadType   = "application/vnd.in-toto+json"
	statementType = "https://in-toto.io/Statement/v1"
	manifestType  = "https://github.com/Yanofnasr/proof-of-remediation/attestations/remediation-evidence/v2"
	predicateType = "https://github.com/Yanofnasr/proof-of-remediation/attestations/runtime-observation/v1"
)

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type signature struct {
	KeyID string `json:"keyid,omitempty"` // Optional DSSE lookup hint, never a trust root.
	Sig   string `json:"sig"`
}

type statement struct {
	Type          string          `json:"_type"`
	Subjects      []subject       `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     *proof.Snapshot `json:"predicate"`
}

type subject struct {
	Digest struct {
		SHA256 string `json:"sha256"`
	} `json:"digest"`
}

func subjects(snapshot proof.Snapshot) ([]subject, error) {
	seen := map[string]bool{}
	for _, workload := range snapshot.Workloads {
		for _, pod := range workload.Pods {
			for _, container := range pod.Containers {
				if container.Digest == "" {
					continue
				}
				if !proof.IsDigest(container.Digest) {
					return nil, fmt.Errorf("invalid runtime digest for %s/%s/%s", workload.Name, pod.Name, container.Name)
				}
				seen[container.Digest] = true
			}
		}
	}
	result := make([]subject, 0, len(seen))
	for digest := range seen {
		var s subject
		s.Digest.SHA256 = strings.TrimPrefix(digest, "sha256:")
		result = append(result, s)
	}
	slices.SortFunc(result, func(a, b subject) int { return strings.Compare(a.Digest.SHA256, b.Digest.SHA256) })
	return result, nil
}

func pae(mediaType string, payload []byte) []byte {
	header := fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(mediaType), mediaType, len(payload))
	return append(header, payload...)
}

// Sign wraps the observations in a single-signature DSSE envelope.
func Sign(snapshot proof.Snapshot, privatePEM []byte) ([]byte, error) {
	key, err := privateKey(privatePEM)
	if err != nil {
		return nil, err
	}
	images, err := subjects(snapshot)
	if err != nil {
		return nil, err
	}
	kind := predicateType
	if snapshot.Manifest != nil {
		kind = manifestType
	}
	body, err := json.Marshal(statement{Type: statementType, Subjects: images, PredicateType: kind, Predicate: &snapshot})
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(pae(payloadType, body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures:  []signature{{Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
}

// Verify uses the caller's pinned public key and returns only the authenticated observations.
func Verify(data, publicPEM []byte) (proof.Snapshot, error) {
	var zero proof.Snapshot
	key, err := publicKey(publicPEM)
	if err != nil {
		return zero, err
	}
	var env envelope
	if err := decode(data, &env); err != nil {
		return zero, fmt.Errorf("read DSSE envelope: %w", err)
	}
	if env.PayloadType != payloadType || len(env.Signatures) != 1 {
		return zero, errors.New("expected a single-signature in-toto DSSE envelope")
	}
	payload, err := decodeBase64(env.Payload)
	if err != nil {
		return zero, fmt.Errorf("decode payload: %w", err)
	}
	sig, err := decodeBase64(env.Signatures[0].Sig)
	if err != nil {
		return zero, fmt.Errorf("decode signature: %w", err)
	}
	hash := sha256.Sum256(pae(env.PayloadType, payload))
	if !ecdsa.VerifyASN1(key, hash[:], sig) {
		return zero, errors.New("invalid evidence signature")
	}
	var st statement
	if err := decode(payload, &st); err != nil {
		return zero, fmt.Errorf("read signed statement: %w", err)
	}
	if st.Type != statementType || st.Predicate == nil || st.Subjects == nil {
		return zero, errors.New("expected an in-toto statement with subjects and a predicate")
	}
	if (st.Predicate.Manifest == nil && st.PredicateType != predicateType) ||
		(st.Predicate.Manifest != nil && st.PredicateType != manifestType) {
		return zero, errors.New("evidence predicate does not match its signed type")
	}
	images, err := subjects(*st.Predicate)
	if err != nil {
		return zero, err
	}
	if !slices.Equal(st.Subjects, images) {
		return zero, errors.New("signed subjects differ from observed image digests")
	}
	return *st.Predicate, nil
}

func decode(data []byte, target any) error {
	if !utf8.Valid(data) {
		return errors.New("invalid UTF-8 in JSON")
	}
	issues, err := kjson.UnmarshalStrict(data, target)
	if err != nil {
		return err
	}
	return errors.Join(issues...)
}

// DSSE permits standard and URL-safe base64, with optional padding.
func decodeBase64(text string) ([]byte, error) {
	encoding := base64.StdEncoding
	if strings.ContainsAny(text, "-_") {
		encoding = base64.URLEncoding
	}
	if !strings.HasSuffix(text, "=") {
		encoding = encoding.WithPadding(base64.NoPadding)
	}
	return encoding.Strict().DecodeString(text)
}

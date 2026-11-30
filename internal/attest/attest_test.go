package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
)

func observation() proof.Snapshot {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return proof.Snapshot{
		ClusterUID: "demo", Namespace: "shop", StartedAt: at, ObservedAt: at,
		Workloads: []proof.Workload{{Name: "api", Pods: []proof.Pod{{Containers: []proof.Container{
			{Name: "older", Digest: "sha256:" + strings.Repeat("b", 64)},
			{Name: "patched", Digest: "sha256:" + strings.Repeat("a", 64)},
			{Name: "duplicate", Digest: "sha256:" + strings.Repeat("b", 64)},
			{Name: "pending"},
		}}}}},
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func signedEvidence(t *testing.T) (private, public []byte, env envelope, st statement) {
	t.Helper()
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	data, err := Sign(observation(), private)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(payload, &st); err != nil {
		t.Fatal(err)
	}
	return private, public, env, st
}

func TestSignedEvidence(t *testing.T) {
	_, public, env, st := signedEvidence(t)
	if len(st.Subjects) != 2 || st.Subjects[0].Digest.SHA256 != strings.Repeat("a", 64) || st.Subjects[1].Digest.SHA256 != strings.Repeat("b", 64) {
		t.Fatalf("unexpected subjects: %v", st.Subjects)
	}
	got, err := Verify(mustJSON(t, env), public)
	if err != nil || !reflect.DeepEqual(got, observation()) {
		t.Fatalf("round trip: %v, %v", got, err)
	}

	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	env.Signatures[0].Sig = base64.RawURLEncoding.EncodeToString(sig)
	env.Signatures[0].KeyID = "untrusted-hint"
	if _, err := Verify(mustJSON(t, env), public); err != nil {
		t.Fatalf("DSSE URL-safe signature: %v", err)
	}
}

func TestEmptySubjectSet(t *testing.T) {
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := observation()
	snapshot.Workloads = nil
	env, err := Sign(snapshot, private)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, public)
	if err != nil || !reflect.DeepEqual(got, snapshot) {
		t.Fatalf("empty inventory: %v, %v", got, err)
	}
}

func TestIncorrectKeysAndTamperedEnvelopes(t *testing.T) {
	private, public, env, st := signedEvidence(t)
	_, other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	valid := mustJSON(t, env)
	for _, key := range [][]byte{other, private, nil, append(bytes.Clone(public), public...)} {
		if _, err := Verify(valid, key); err == nil {
			t.Fatal("accepted incorrect verification key")
		}
	}
	st.Predicate.Namespace = "different"
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString(mustJSON(t, st))
	wrongType := env
	wrongType.PayloadType = "application/json"
	unsigned := env
	unsigned.Signatures = nil
	doubleSigned := env
	doubleSigned.Signatures = append(doubleSigned.Signatures, env.Signatures[0])
	badSig := env
	badSig.Signatures = []signature{{Sig: "%"}}
	for _, corrupted := range [][]byte{
		mustJSON(t, tampered), mustJSON(t, wrongType), mustJSON(t, unsigned),
		mustJSON(t, doubleSigned), mustJSON(t, badSig),
		bytes.Replace(valid, []byte(`"payloadType":`), []byte(`"payloadType":"","payloadType":`), 1),
		bytes.Replace(valid, []byte(`"payloadType":`), []byte(`"PayloadType":`), 1),
		append(bytes.Clone(valid), []byte(" {}")...),
	} {
		if _, err := Verify(corrupted, public); err == nil {
			t.Fatal("accepted corrupted envelope")
		}
	}
}

func TestSignedStatementProfile(t *testing.T) {
	private, public, env, st := signedEvidence(t)
	signer, err := privateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	body := string(mustJSON(t, st))
	for name, corrupted := range map[string]string{
		"wrong statement":      strings.Replace(body, statementType, "https://example.com/statement", 1),
		"wrong predicate":      strings.Replace(body, predicateType, "https://example.com/predicate", 1),
		"missing predicate":    strings.Replace(body, `"predicate":`, `"other":`, 1),
		"missing subjects":     strings.Replace(body, `"subject":`, `"other":`, 1),
		"subject mismatch":     strings.Replace(body, strings.Repeat("a", 64), strings.Repeat("0", 64), 1),
		"invalid image digest": strings.Replace(body, "sha256:", "sha257:", 1),
		"ambiguous predicate":  strings.Replace(body, `"namespace":`, `"namespace":"other","namespace":`, 1),
		"invalid UTF-8":        strings.Replace(body, "shop", string([]byte{0xff}), 1),
	} {
		t.Run(name, func(t *testing.T) {
			hash := sha256.Sum256(pae(payloadType, []byte(corrupted)))
			sig, err := ecdsa.SignASN1(rand.Reader, signer, hash[:])
			if err != nil {
				t.Fatal(err)
			}
			env.Payload = base64.StdEncoding.EncodeToString([]byte(corrupted))
			env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
			if _, err := Verify(mustJSON(t, env), public); err == nil {
				t.Fatal("accepted invalid signed statement")
			}
		})
	}
}

func TestWrongCurve(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(observation(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("accepted P-384 key")
	}
}

func TestOpenSSLInterop(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("OpenSSL unavailable")
	}
	private, public, env, _ := signedEvidence(t)
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	input := pae(env.PayloadType, payload)
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	for name, data := range map[string][]byte{"private.pem": private, "public.pem": public, "body": input, "sig": sig} {
		if err := os.WriteFile(path(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("openssl", "dgst", "-sha256", "-verify", path("public.pem"), "-signature", path("sig"), path("body"))
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("OpenSSL verification: %s (%v)", output, err)
	}
	external, err := exec.Command("openssl", "dgst", "-sha256", "-sign", path("private.pem"), path("body")).Output()
	if err != nil {
		t.Fatal(err)
	}
	env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(external)
	if _, err := Verify(mustJSON(t, env), public); err != nil {
		t.Fatalf("OpenSSL signature: %v", err)
	}
}

func TestPAEVectors(t *testing.T) {
	for _, tc := range []struct{ kind, body, want string }{
		{"http://example.com/HelloWorld", "hello world", "DSSEv1 29 http://example.com/HelloWorld 11 hello world"},
		{"type", "π", "DSSEv1 4 type 2 π"},
		{"", "", "DSSEv1 0  0 "},
	} {
		if got := string(pae(tc.kind, []byte(tc.body))); got != tc.want {
			t.Fatalf("PAE = %q, want %q", got, tc.want)
		}
	}
}

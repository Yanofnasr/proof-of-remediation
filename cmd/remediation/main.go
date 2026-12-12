// Command remediation collects and verifies evidence for one Kubernetes finding.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Yanofnasr/proof-of-remediation/internal/attest"
	"github.com/Yanofnasr/proof-of-remediation/internal/cluster"
	"github.com/Yanofnasr/proof-of-remediation/internal/proof"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
	kjson "sigs.k8s.io/json"
)

const maxEnvelopeBytes = 16 << 20

const usage = `Usage: remediation <command> [flags]

  keygen   Generate a local signing key pair
  collect  Sign runtime evidence and the decision for a Kubernetes context
  verify   Authenticate and evaluate a saved observation offline
  replay   Reconstruct a historical decision at the signed observation time
  watch    Reconcile on Kubernetes changes and at regular intervals
  metrics  Recompute historical metrics from signed bundles supplied as arguments

Run remediation <command> -h for flags.`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmd := args[0]
	if cmd == "help" || cmd == "-h" || cmd == "--help" {
		_, err := fmt.Fprintln(out, usage)
		return err
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var privatePath, publicPath, keyPath, policyPath, configPath, kubeContext, bundlePath, directory, sbomDir string
	var interval time.Duration
	var legacy bool
	if cmd == "keygen" {
		fs.StringVar(&privatePath, "private", "", "new private PEM file")
		fs.StringVar(&publicPath, "public", "", "new public PEM file")
	} else {
		fs.StringVar(&policyPath, "policy", "", "reviewer policy JSON")
		fs.StringVar(&keyPath, "key", "", "signing private PEM for collection or trusted public PEM for verification")
		switch cmd {
		case "collect", "watch":
			fs.StringVar(&configPath, "kubeconfig", "", "trusted kubeconfig file")
			fs.StringVar(&kubeContext, "context", "", "explicit Kubernetes context")
		case "verify", "replay":
			fs.BoolVar(&legacy, "legacy", false, "allow only v1 observations without a bound policy or decision")
			fs.StringVar(&bundlePath, "bundle", "", "signed DSSE envelope")
		case "metrics":
		// Positional paths are authenticated individually before aggregation.
		default:
			return fmt.Errorf("unknown command %q\n%s", cmd, usage)
		}
		if cmd == "collect" {
			fs.StringVar(&bundlePath, "out", "", "new evidence file")
		}
		fs.StringVar(&sbomDir, "sboms", "", "directory of hash-named CycloneDX documents and OCI indexes")
		if cmd == "watch" {
			fs.DurationVar(&interval, "interval", 30*time.Second, "maximum wait after each reconciliation")
			fs.StringVar(&directory, "dir", "", "evidence output directory")
		}
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if cmd == "metrics" && (fs.NArg() == 0 || fs.NArg() > 10000) {
		return errors.New("metrics requires 1 to 10000 evidence paths")
	}
	if cmd != "metrics" && fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	var missing string
	fs.VisitAll(func(f *flag.Flag) {
		if f.Value.String() == "" && missing == "" {
			missing = f.Name
		}
	})
	if missing != "" {
		return fmt.Errorf("--%s is required", missing)
	}
	if cmd == "keygen" {
		private, public, err := attest.GenerateKey()
		if err != nil {
			return err
		}
		// Publish the public half first so an existing destination cannot leave a new secret behind.
		if err := publish(publicPath, public, 0644); err != nil {
			return err
		}
		if err := publish(privatePath, private, 0600); err != nil {
			return errors.Join(err, os.Remove(publicPath))
		}
		return nil
	}

	p, err := loadPolicy(policyPath)
	if err != nil {
		return err
	}
	if legacy {
		if p.PolicyRevision != "" || p.AdvisoryRevision != "" || len(p.Indexes) != 0 {
			return errors.New("legacy observations require an unversioned policy without OCI indexes")
		}
	} else if err := proof.ValidateRevisions(p); err != nil {
		return err
	}
	key, err := readLimited(keyPath, 16<<10)
	if err != nil {
		return err
	}
	if cmd == "metrics" {
		results := make([]proof.Result, 0, fs.NArg())
		for _, name := range fs.Args() {
			if err := ctx.Err(); err != nil {
				return err
			}
			result, err := checkBundle(p, key, name, sbomDir, true, false)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			results = append(results, result)
		}
		summary, err := proof.Summarize(results)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(summary)
	}
	if cmd == "verify" || cmd == "replay" {
		result, err := checkBundle(p, key, bundlePath, sbomDir, cmd == "replay", legacy)
		if err != nil {
			return err
		}
		if cmd == "replay" {
			return json.NewEncoder(out).Encode(struct {
				AsOf     time.Time    `json:"asOf"`
				Decision proof.Result `json:"decisionAtObservation"`
			}{result.ObservedAt, result})
		}
		return json.NewEncoder(out).Encode(result)
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{ExplicitPath: configPath},
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext}).ClientConfig()
	if err != nil {
		return err
	}
	cfg.Timeout = 15 * time.Second
	client, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	collect := func(ctx context.Context) (proof.Snapshot, error) {
		ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		return cluster.Collect(ctx, client, p)
	}
	if cmd == "watch" {
		if interval <= 0 {
			return errors.New("--interval must be positive")
		}
		if err := os.MkdirAll(directory, 0700); err != nil {
			return err
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		return watch(ctx, collect, p, key, sbomDir, directory, interval, out, cluster.Changes(ctx, client, p))
	}
	s, err := collect(ctx)
	if err != nil {
		return err
	}
	_, err = record(p, s, key, sbomDir, bundlePath)
	return err
}

func loadPolicy(path string) (proof.Policy, error) {
	var p proof.Policy
	data, err := readLimited(path, 1<<20)
	if err != nil {
		return p, err
	}
	if !utf8.Valid(data) {
		return p, errors.New("invalid policy encoding")
	}
	problems, err := kjson.UnmarshalStrict(data, &p)
	if err = errors.Join(append(problems, err)...); err != nil {
		return p, fmt.Errorf("read policy: %w", err)
	}
	return p, proof.ValidatePolicy(p)
}

func signTo(s proof.Snapshot, key []byte, path string) error {
	data, err := attest.Sign(s, key)
	if err != nil {
		return err
	}
	if len(data) > maxEnvelopeBytes {
		return fmt.Errorf("signed evidence exceeds %d bytes", maxEnvelopeBytes)
	}
	return publish(path, data, 0600)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readFileLimited(f, limit)
}

func readFileLimited(f *os.File, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", f.Name(), limit)
	}
	return data, nil
}

// A same-directory hard link publishes a complete file and atomically refuses existing destinations.
func publish(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".remediation-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), path)
}

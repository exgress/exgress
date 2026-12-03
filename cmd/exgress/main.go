// Command exgress is the egress gateway binary.
//
//	exgress serve  -config exgress.yaml            run the gateway
//	exgress verify <receipts> -key <pubkey.pem>    verify a receipts file offline
//	exgress keygen -private <file> -public <file>  generate an Ed25519 signing keypair
//	exgress version                                print build version and metadata
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/credentials"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
	"github.com/exgress/exgress/internal/server"
)

// Build metadata stamped via -ldflags at release time (GoReleaser / Docker).
// When installed via `go install`, resolveBuildInfo falls back to Go's
// embedded module version and VCS settings.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "exgress: "+err.Error())
			os.Exit(1)
		}
	case "verify":
		if err := runVerify(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "exgress verify: "+err.Error())
			os.Exit(1)
		}
	case "keygen":
		if err := runKeygen(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "exgress keygen: "+err.Error())
			os.Exit(1)
		}
	case "version", "-version", "--version":
		if err := runVersion(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "exgress version: "+err.Error())
			os.Exit(1)
		}
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage:
  exgress serve   -config <file> [-listen <addr>]          run the gateway
  exgress verify  <file> -key <pubkey.pem> [options]       verify receipts offline
  exgress keygen  -private <file> -public <file> [-force]  generate an Ed25519 keypair
  exgress version [-json]                                  print version and build metadata
`)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	configPath := fs.String("config", "exgress.yaml", "path to the gateway configuration file")
	listen := fs.String("listen", "", "override listen address (default from config)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := core.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.ListenAddr = *listen
	}

	// Evaluator selection is one URL: unset = built-in static rules; set =
	// external evaluator over the hook protocol (docs/hook-spec.md), in the
	// configured dialect (native | opa).
	var evaluator policy.Evaluator
	switch {
	case cfg.EvaluatorURL == "":
		evaluator = policy.Builtin{PolicyVersion: cfg.PolicyVersion}
	case cfg.EvaluatorMode == core.EvaluatorModeOPA:
		evaluator = policy.NewHookOPA(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorOPAPath, cfg.EvaluatorTimeoutMS)
	default:
		evaluator = policy.NewHook(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorTimeoutMS)
	}

	// Credential providers. A configuration error here (an unset environment
	// variable, a bad AWS region) is a startup failure: discovering it at
	// request time would deny traffic the configuration promised to serve.
	var providers []credentials.Provider
	var releasers []interface{ Release() }
	defer func() {
		for _, r := range releasers {
			r.Release()
		}
	}()
	if cfg.Credentials != nil {
		if st := cfg.Credentials.Static; st != nil {
			p, err := credentials.NewStatic(st.Env)
			if err != nil {
				return err
			}
			providers = append(providers, p)
			releasers = append(releasers, p)
		}
		if sm := cfg.Credentials.AWSSecretsManager; sm != nil {
			p, err := credentials.NewAWSSecretsManager(context.Background(), sm.Region, sm.Secrets,
				time.Duration(sm.CacheTTLSeconds)*time.Second)
			if err != nil {
				return err
			}
			providers = append(providers, p)
			releasers = append(releasers, p)
		}
	}
	resolver := credentials.NewResolver(cfg.PlaceholderSyntax(), providers...)

	// Optional Ed25519 receipt signing key. Load errors fail startup cleanly
	// rather than silently dropping signatures.
	var signingKey ed25519.PrivateKey
	switch {
	case cfg.ReceiptsSigningKeyPath != "":
		signingKey, err = receipts.LoadPrivateKeyFile(cfg.ReceiptsSigningKeyPath)
		if err != nil {
			return err
		}
	case cfg.ReceiptsSigningKeyEnv != "":
		signingKey, err = receipts.LoadPrivateKeyEnv(cfg.ReceiptsSigningKeyEnv)
		if err != nil {
			return err
		}
	}
	defer receipts.ZeroPrivateKey(signingKey)

	// Receipts sink: the gateway refuses to run without evidence. A receipts
	// failure (including a corrupted existing chain) is a startup failure, not
	// a warning.
	rec, err := receipts.OpenWithOptions(cfg.ReceiptsPath, receipts.Options{
		SigningKey:    signingKey,
		SignBatchSize: cfg.ReceiptsSignBatchSize,
		SyncPolicy:    cfg.ReceiptsSync,
	})
	if err != nil {
		return err
	}
	// Writer keeps its own private copy of signingKey; zero our local copy now.
	receipts.ZeroPrivateKey(signingKey)
	defer func() {
		if err := rec.Close(); err != nil {
			log.Printf("receipts: close failed: %v", err)
		}
	}()

	srv := server.New(cfg, evaluator, rec, resolver)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	mode := "enforce"
	if cfg.Shadow {
		mode = "shadow"
	}
	providersDesc := "none"
	if len(providers) > 0 {
		providersDesc = fmt.Sprintf("%d configured", len(providers))
	}
	signingDesc := "hash-chain only"
	if rec.KeyID() != "" {
		signingDesc = fmt.Sprintf("ed25519 (%s, batch=%d)", rec.KeyID(), cfg.ReceiptsSignBatchSize)
	}
	log.Printf("exgress serving on %s (mode: %s, evaluator: %s, receipts: %s [%s], mappings: %d, credential providers: %s)",
		cfg.ListenAddr, mode, evaluatorName(cfg), cfg.ReceiptsPath, signingDesc, len(cfg.Mappings), providersDesc)

	// Graceful drain on SIGINT / SIGTERM: stop accepting new connections, wait
	// up to shutdown_timeout_seconds for in-flight requests to complete and
	// append their receipts, then deferred Close() writes the final Ed25519
	// batch signature and fsyncs, and deferred Release() zeroes cached secrets.
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-sigCtx.Done():
		secs := cfg.ShutdownTimeoutSeconds
		if secs <= 0 {
			secs = 15
		}
		timeout := time.Duration(secs) * time.Second
		log.Printf("exgress shutting down; draining in-flight requests (timeout %s)", timeout)
		drainCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if err := httpSrv.Shutdown(drainCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		return nil
	}
}

func runVerify(args []string, out io.Writer) error {
	// Accept flags before or after the positional receipts file path so both
	// `exgress verify receipts.jsonl -key pub.pem` and
	// `exgress verify -key pub.pem receipts.jsonl` work.
	reordered := reorderFlagsFirst(args, map[string]bool{
		"-key":  true,
		"--key": true,
	})
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	keyPath := fs.String("key", "", "path to the Ed25519 public key PEM file")
	chainOnly := fs.Bool("chain-only", false, "verify SHA-256 hash chain without requiring signatures")
	allowUnsignedTail := fs.Bool("allow-unsigned-tail", false, "allow unsigned trailing receipts after the last valid batch signature")
	jsonOut := fs.Bool("json", false, "print verification result as JSON")
	if err := fs.Parse(reordered); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("expected exactly one receipts file path (usage: exgress verify <file> -key <pubkey.pem>)")
	}
	receiptsPath := fs.Arg(0)

	var pub ed25519.PublicKey
	if *keyPath != "" {
		var err error
		pub, err = receipts.LoadPublicKeyFile(*keyPath)
		if err != nil {
			return err
		}
	}

	res, err := receipts.VerifyFile(receiptsPath, receipts.VerifyOptions{
		PublicKey:         pub,
		ChainOnly:         *chainOnly,
		AllowUnsignedTail: *allowUnsignedTail,
	})
	if err != nil {
		return err
	}

	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	if *chainOnly && len(pub) == 0 {
		fmt.Fprintf(out, "OK: verified hash chain of %d receipt(s) (chain %s, unsigned chain-only check)\n",
			res.ReceiptCount, res.ChainID)
		return nil
	}
	if res.UnsignedTail > 0 {
		fmt.Fprintf(out, "OK: verified %d receipt(s) (%d signed in %d batch(es), %d unsigned tail allowed; chain %s, key %s)\n",
			res.ReceiptCount, res.SignedReceipts, res.BatchCount, res.UnsignedTail, res.ChainID, res.KeyID)
		return nil
	}
	fmt.Fprintf(out, "OK: verified %d receipt(s) in %d signed batch(es) (chain %s, key %s)\n",
		res.ReceiptCount, res.BatchCount, res.ChainID, res.KeyID)
	return nil
}

func runKeygen(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	privPath := fs.String("private", "exgress-signing.pem", "output path for Ed25519 private key (PKCS#8 PEM, mode 0600)")
	pubPath := fs.String("public", "exgress-signing.pub.pem", "output path for Ed25519 public key (PKIX PEM, mode 0644)")
	force := fs.Bool("force", false, "overwrite existing key files")
	ifMissing := fs.Bool("if-missing", false, "succeed without overwriting when both key files already exist")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if *privPath == "" || *pubPath == "" {
		return fmt.Errorf("-private and -public paths must be non-empty")
	}
	if filepath.Clean(*privPath) == filepath.Clean(*pubPath) {
		return fmt.Errorf("-private and -public must be distinct file paths")
	}
	if *force && *ifMissing {
		return fmt.Errorf("-force and -if-missing are mutually exclusive")
	}
	_, privErr := os.Stat(*privPath)
	_, pubErr := os.Stat(*pubPath)
	privExists := privErr == nil
	pubExists := pubErr == nil
	if *ifMissing {
		if privExists && pubExists {
			priv, err := receipts.LoadPrivateKeyFile(*privPath)
			if err != nil {
				return fmt.Errorf("existing private key invalid: %w", err)
			}
			defer receipts.ZeroPrivateKey(priv)
			pub, err := receipts.LoadPublicKeyFile(*pubPath)
			if err != nil {
				return fmt.Errorf("existing public key invalid: %w", err)
			}
			derivedPub, _ := priv.Public().(ed25519.PublicKey)
			if !derivedPub.Equal(pub) {
				return fmt.Errorf("existing private key %s does not match public key %s", *privPath, *pubPath)
			}
			fmt.Fprintf(out, "keeping existing Ed25519 keypair (%s)\n", receipts.KeyID(pub))
			return nil
		}
		if privExists != pubExists {
			return fmt.Errorf("only one of %s / %s exists; remove it or pass -force to regenerate both", *privPath, *pubPath)
		}
	} else if !*force {
		if privExists {
			return fmt.Errorf("%s already exists (pass -force to overwrite)", *privPath)
		}
		if pubExists {
			return fmt.Errorf("%s already exists (pass -force to overwrite)", *pubPath)
		}
	}

	pub, priv, err := receipts.GenerateKeyPair()
	if err != nil {
		return err
	}
	defer receipts.ZeroPrivateKey(priv)

	privPEM, err := receipts.EncodePrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	defer func() {
		for i := range privPEM {
			privPEM[i] = 0
		}
	}()
	pubPEM, err := receipts.EncodePublicKeyPEM(pub)
	if err != nil {
		return err
	}

	for _, p := range []string{*privPath, *pubPath} {
		if dir := filepath.Dir(p); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return fmt.Errorf("create dir for %s: %w", p, err)
			}
		}
	}
	if err := os.WriteFile(*privPath, privPEM, 0o600); err != nil {
		return fmt.Errorf("write private key: %w", err)
	}
	// os.WriteFile preserves an existing file's mode when overwriting (-force);
	// explicitly tighten the private key to owner-only read/write.
	if err := os.Chmod(*privPath, 0o600); err != nil {
		return fmt.Errorf("chmod private key: %w", err)
	}
	if err := os.WriteFile(*pubPath, pubPEM, 0o644); err != nil {
		return fmt.Errorf("write public key: %w", err)
	}
	fmt.Fprintf(out, "generated Ed25519 keypair (%s)\n  private: %s\n  public:  %s\n",
		receipts.KeyID(pub), *privPath, *pubPath)
	return nil
}

// reorderFlagsFirst moves flags ahead of positional arguments so Go's flag
// package accepts both `exgress verify <file> -key <pub>` and
// `exgress verify -key <pub> <file>`. Everything from "--" onward stays
// positional so paths beginning with "-" still parse cleanly.
func reorderFlagsFirst(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

type buildMetadata struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func resolveBuildInfo() buildMetadata {
	meta := buildMetadata{
		Version:   version,
		Commit:    commit,
		Date:      date,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		if meta.Version == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			meta.Version = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if meta.Commit == "none" && s.Value != "" {
					if len(s.Value) > 12 {
						meta.Commit = s.Value[:12]
					} else {
						meta.Commit = s.Value
					}
				}
			case "vcs.time":
				if meta.Date == "unknown" && s.Value != "" {
					meta.Date = s.Value
				}
			}
		}
	}
	return meta
}

func runVersion(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "print version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	meta := resolveBuildInfo()
	if *jsonOut {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(meta)
	}
	fmt.Fprintf(out, "exgress %s (commit %s, built %s, %s, %s/%s)\n",
		meta.Version, meta.Commit, meta.Date, meta.GoVersion, meta.OS, meta.Arch)
	return nil
}

func evaluatorName(cfg core.Config) string {
	if cfg.EvaluatorURL != "" {
		return "hook:" + cfg.EvaluatorURL
	}
	return "builtin rules"
}

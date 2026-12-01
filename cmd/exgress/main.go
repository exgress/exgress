// Command exgress is the egress gateway binary.
//
//	exgress serve  -config exgress.yaml   run the gateway
//	exgress verify <receipts> -key pub    verify a receipts file (M3)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/credentials"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
	"github.com/exgress/exgress/internal/server"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "exgress: "+err.Error())
			os.Exit(1)
		}
	case "verify":
		// M3 deliverable: hash-chain + Ed25519 verification of a receipts
		// file. The subcommand exists now so scripts and docs can target the
		// final CLI shape.
		fmt.Fprintln(os.Stderr, "exgress verify: implemented in M3 (receipt hash chain + Ed25519 signatures)")
		os.Exit(1)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  exgress serve  -config <file>   run the gateway
  exgress verify <file> -key <file>
`)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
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
	resolver := credentials.NewResolver(cfg.PlaceholderPrefix(), providers...)

	// Receipts sink: the gateway refuses to run without evidence. A receipts
	// failure is a startup failure, not a warning.
	rec, err := receipts.Open(cfg.ReceiptsPath)
	if err != nil {
		return err
	}
	defer func() { _ = rec.Close() }()
	defer func() {
		for _, r := range releasers {
			r.Release()
		}
	}()

	srv := server.New(cfg, evaluator, rec, resolver)
	addr := cfg.ListenAddr
	mode := "enforce"
	if cfg.Shadow {
		mode = "shadow"
	}
	providersDesc := "none"
	if len(providers) > 0 {
		providersDesc = fmt.Sprintf("%d configured", len(providers))
	}
	log.Printf("exgress serving on %s (mode: %s, evaluator: %s, receipts: %s, mappings: %d, credential providers: %s)",
		addr, mode, evaluatorName(cfg), cfg.ReceiptsPath, len(cfg.Mappings), providersDesc)
	return http.ListenAndServe(addr, srv.Handler())
}

func evaluatorName(cfg core.Config) string {
	if cfg.EvaluatorURL != "" {
		return "hook:" + cfg.EvaluatorURL
	}
	return "builtin rules"
}

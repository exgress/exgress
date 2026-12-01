// Command exgress is the egress gateway binary.
//
//	exgress serve  -config exgress.yaml   run the gateway
//	exgress verify <receipts> -key pub    verify a receipts file (M3)
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"

	"github.com/exgress/exgress/internal/core"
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

	// Receipts sink: the gateway refuses to run without evidence. A receipts
	// failure is a startup failure, not a warning.
	rec, err := receipts.Open(cfg.ReceiptsPath)
	if err != nil {
		return err
	}
	defer func() { _ = rec.Close() }()

	srv := server.New(cfg, evaluator, rec)
	addr := cfg.ListenAddr
	mode := "enforce"
	if cfg.Shadow {
		mode = "shadow"
	}
	fmt.Printf("exgress serving on %s (mode: %s, evaluator: %s, receipts: %s, mappings: %d)\n",
		addr, mode, evaluatorName(cfg), cfg.ReceiptsPath, len(cfg.Mappings))
	return http.ListenAndServe(addr, srv.Handler())
}

func evaluatorName(cfg core.Config) string {
	if cfg.EvaluatorURL != "" {
		return "hook:" + cfg.EvaluatorURL
	}
	return "builtin rules"
}

// Package main provides the whyhttps CLI and TUI entry point.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
	"github.com/GBerghoff/whyhttps/internal/render"
	"github.com/GBerghoff/whyhttps/internal/tui"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

var version = "dev"

type cliFlags struct {
	jsonOut         bool
	shortOut        bool
	mdOut           bool
	tuiMode         bool
	compareURL      string
	timeout         time.Duration
	method          string
	headers         []string
	origin          string
	corsMethod      string
	corsHeaders     []string
	corsCredentials bool
	maxRedirects    int
	noRedirects     bool
	caCertFile      string
	clientCertFile  string
	clientKeyFile   string
	sni             string
	resolveIP       string
	warnDays        int
	ipv4Only        bool
	ipv6Only        bool
	proxyURL        string
	noProxy         bool
	checkOCSP       bool
	checkHTTP3      bool
	startTLS        string
	outputFile      string
	inputFile       string
	concurrency     int
	noColor         bool
	showVersion     bool
}

type exitError struct {
	code int
	err  error
}

func (e exitError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit %d", e.code)
}

func main() {
	os.Exit(execute(os.Args[1:]))
}

func execute(args []string) int {
	var f cliFlags

	rootCmd := &cobra.Command{
		Use:   "whyhttps <url-or-host[:port]>",
		Short: "Find out why an HTTPS or HTTP endpoint is failing or slow",
		Long: `Check HTTPS, HTTP, HTTP/3, and STARTTLS endpoints across local hosts/proxy/CA
env vars, DNS, IPv4 vs IPv6 reachability, TLS certificate chains, OCSP/CRL
revocation, HTTP redirects, and CORS preflight headers.

Examples:
  whyhttps https://api.example.com
  whyhttps api.example.com:8443 --short
  whyhttps https://api.example.com --json -o report.json
  whyhttps https://api.example.com --http3 --md
  whyhttps postgres://db.example.com:5432
  whyhttps smtp://mail.example.com:587
  whyhttps laptop.json --compare ci.json
  whyhttps https://api.example.com --ocsp --proxy socks5h://127.0.0.1:1080
  whyhttps https://api.example.com --origin https://app.example.com --cors-method POST
  whyhttps https://api.example.com --tui --compare https://staging.example.com
  whyhttps --input targets.txt --concurrency 5 --md
  whyhttps demo

Exit Codes:
  0  OK (endpoint reachable and verified, no warnings)
  1  OK with warnings (expiring cert, IPv6 fallback/blackhole, chain order, hosts override)
  2  Usage error or invalid target URL / conflicting flags
  3  DNS resolution failure (NXDOMAIN, timeout, no records)
  4  TCP or proxy connection failure (refused, timeout, 407/SOCKS5 auth)
  5  TLS or certificate failure (missing intermediate, expired, revoked, wrong SAN, untrusted CA, mTLS)
  6  HTTP 4xx/5xx error or redirect loop
  7  CORS preflight (OPTIONS) failure`,
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, posArgs []string) error {
			if f.showVersion {
				fmt.Printf("whyhttps %s\n", version)
				return nil
			}
			targets, err := collectTargets(posArgs, f.inputFile)
			if err != nil {
				return exitError{code: diag.ExitUsage, err: err}
			}
			if len(targets) == 0 {
				if f.inputFile != "" {
					return exitError{code: diag.ExitUsage, err: errors.New("no targets found in --input")}
				}
				if !f.jsonOut {
					printZeroArgQuickstart(cmd.ErrOrStderr())
				}
				return exitError{code: diag.ExitUsage, err: errors.New("missing target URL or host")}
			}
			if len(targets) > 1 || f.inputFile != "" {
				return runBatch(targets, f)
			}
			return runDiagnostic(targets[0], f)
		},
	}

	rootCmd.CompletionOptions.HiddenDefaultCmd = true

	tuiCmd := &cobra.Command{
		Use:   "tui <url-or-host[:port]>",
		Short: "Open the interactive TUI inspector for a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, posArgs []string) error {
			f.tuiMode = true
			return runDiagnostic(posArgs[0], f)
		},
	}

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		Run: func(_ *cobra.Command, _ []string) {
			fmt.Printf("whyhttps %s\n", version)
		},
	}

	pf := rootCmd.PersistentFlags()
	pf.SortFlags = false
	pf.BoolVarP(&f.shortOut, "short", "s", false, "Print a short 5-line summary")
	pf.BoolVar(&f.jsonOut, "json", false, "Output JSON")
	pf.BoolVar(&f.mdOut, "md", false, "Output Markdown")
	pf.BoolVar(&f.tuiMode, "tui", false, "Open interactive terminal UI")
	pf.StringVarP(&f.outputFile, "output", "o", "", "Write JSON report to file")
	pf.BoolVar(&f.noColor, "no-color", false, "Disable ANSI color output")

	pf.StringVar(&f.caCertFile, "cacert", "", "PEM CA bundle file to trust in addition to system roots")
	pf.StringVar(&f.clientCertFile, "cert", "", "Client certificate PEM file for mTLS")
	pf.StringVar(&f.clientKeyFile, "key", "", "Client private key PEM file for mTLS")
	pf.StringVar(&f.sni, "sni", "", "Override TLS Server Name Indication (SNI)")
	pf.BoolVar(&f.checkOCSP, "ocsp", false, "Query leaf certificate OCSP responder or CRL for revocation status")
	pf.BoolVar(&f.checkHTTP3, "http3", false, "Probe HTTP/3 (QUIC/UDP) reachability and ALPN")
	pf.StringVar(&f.startTLS, "starttls", "", "Negotiate STARTTLS before TLS (auto, smtp, imap, postgres)")
	pf.IntVar(&f.warnDays, "warn-days", 30, "Warn when leaf certificate expires within this many days")

	pf.BoolVarP(&f.ipv4Only, "ipv4", "4", false, "Resolve and probe IPv4 only")
	pf.BoolVarP(&f.ipv6Only, "ipv6", "6", false, "Resolve and probe IPv6 only")
	pf.StringVar(&f.resolveIP, "resolve", "", "Override DNS resolution with a specific IP address")
	pf.StringVar(&f.proxyURL, "proxy", "", "Use explicit proxy URL (http://, https://, socks5://, socks5h://)")
	pf.BoolVar(&f.noProxy, "no-proxy", false, "Ignore HTTP_PROXY/HTTPS_PROXY/ALL_PROXY environment variables")
	pf.StringVarP(&f.method, "method", "X", "GET", "HTTP request method")
	pf.StringArrayVarP(&f.headers, "header", "H", nil, "Extra HTTP request header ('Name: value')")
	pf.IntVar(&f.maxRedirects, "max-redirects", 10, "Maximum HTTP redirect hops to follow")
	pf.BoolVar(&f.noRedirects, "no-redirects", false, "Do not follow HTTP 3xx redirects")
	pf.DurationVar(&f.timeout, "timeout", 10*time.Second, "Timeout per diagnostic stage")
	pf.StringVar(&f.origin, "origin", "", "Simulate CORS OPTIONS preflight from this Origin")
	pf.StringVar(&f.corsMethod, "cors-method", "GET", "Access-Control-Request-Method for CORS preflight")
	pf.StringArrayVar(&f.corsHeaders, "cors-headers", nil, "Access-Control-Request-Headers for CORS preflight")
	pf.BoolVar(&f.corsCredentials, "cors-credentials", false, "Require Access-Control-Allow-Credentials: true")

	pf.StringVar(&f.compareURL, "compare", "", "Second URL/host or snapshot file to compare side by side")
	pf.StringVar(&f.inputFile, "input", "", "Read target URLs/hosts from file or '-' for stdin")
	pf.IntVar(&f.concurrency, "concurrency", 5, "Max concurrent targets in batch mode")
	pf.BoolVarP(&f.showVersion, "version", "v", false, "Print version information")

	installGroupedRootUsage(rootCmd)

	rootCmd.AddCommand(tuiCmd, newDemoCmd(&f), versionCmd)
	rootCmd.SetArgs(args)

	err := rootCmd.Execute()
	if err == nil {
		return diag.ExitOK
	}

	var ee exitError
	if errors.As(err, &ee) {
		if f.jsonOut && ee.code == diag.ExitUsage {
			emitJSONUsageError(ee.err)
		}
		if ee.err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", ee.err)
		}
		return ee.code
	}

	if f.jsonOut {
		emitJSONUsageError(err)
	}
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	return diag.ExitUsage
}

func toProbeOptions(f cliFlags) probe.Options {
	return probe.Options{
		Timeout:         f.timeout,
		Method:          f.method,
		Headers:         f.headers,
		Origin:          f.origin,
		CORSMethod:      f.corsMethod,
		CORSHeaders:     f.corsHeaders,
		CORSCredentials: f.corsCredentials,
		MaxRedirects:    f.maxRedirects,
		NoRedirects:     f.noRedirects,
		CACertFile:      f.caCertFile,
		ClientCertFile:  f.clientCertFile,
		ClientKeyFile:   f.clientKeyFile,
		SNI:             f.sni,
		ResolveIP:       f.resolveIP,
		WarnDays:        f.warnDays,
		IPv4Only:        f.ipv4Only,
		IPv6Only:        f.ipv6Only,
		ProxyURL:        f.proxyURL,
		NoProxy:         f.noProxy,
		CheckOCSP:       f.checkOCSP,
		CheckHTTP3:      f.checkHTTP3,
		StartTLS:        f.startTLS,
	}
}

func runBatch(targets []string, f cliFlags) error {
	if err := validateFlags(f); err != nil {
		return exitError{code: diag.ExitUsage, err: err}
	}
	if f.compareURL != "" {
		return exitError{code: diag.ExitUsage, err: errors.New("--compare cannot be used with multiple targets or --input")}
	}
	if f.tuiMode {
		return exitError{code: diag.ExitUsage, err: errors.New("--tui cannot be used in batch mode")}
	}

	opts := toProbeOptions(f)
	noColor := ui.ShouldDisableColor(f.noColor, os.Stdout)
	batch := probe.RunBatch(context.Background(), targets, opts, f.concurrency)

	if f.outputFile != "" {
		if err := diag.SaveJSON(f.outputFile, batch.Results); err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
	}

	switch {
	case f.jsonOut:
		data, err := render.RenderBatchJSON(batch)
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		_, _ = os.Stdout.Write(data)
	case f.mdOut:
		fmt.Print(render.RenderBatchMarkdown(batch))
	case f.shortOut:
		fmt.Print(render.RenderBatchShort(batch, noColor))
	default:
		fmt.Print(render.RenderBatchCLI(batch, noColor))
	}

	if batch.ExitCode != diag.ExitOK {
		return exitError{code: batch.ExitCode}
	}
	return nil
}

func runDiagnostic(rawTarget string, f cliFlags) error {
	if err := validateFlags(f); err != nil {
		return exitError{code: diag.ExitUsage, err: err}
	}

	opts := toProbeOptions(f)
	noColor := ui.ShouldDisableColor(f.noColor, os.Stdout)

	if f.tuiMode {
		if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
			return exitError{
				code: diag.ExitUsage,
				err:  errors.New("interactive TUI requires a terminal (TTY) on stdin and stdout"),
			}
		}
		initPrimary, initSnap1, err := diag.LoadSnapshot(rawTarget)
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		var initSecondary *diag.Report
		var initSnap2 bool
		if f.compareURL != "" {
			initSecondary, initSnap2, err = diag.LoadSnapshot(f.compareURL)
			if err != nil {
				return exitError{code: diag.ExitUsage, err: err}
			}
		}
		tuiProbe := func(pCtx context.Context, targetStr string, pOpts probe.Options) *diag.Report {
			rep, rErr := resolveReport(pCtx, targetStr, pOpts)
			if rErr != nil {
				return &diag.Report{
					SchemaVersion: diag.SchemaVersion,
					Target:        diag.TargetSummary{Raw: targetStr},
					Verdict:       diag.VerdictFail,
					ExitCode:      diag.ExitUsage,
					RootCauseCode: "invalid_snapshot",
					RootCause:     rErr.Error(),
					Warnings:      []diag.Warning{},
				}
			}
			return rep
		}
		if !initSnap1 {
			initPrimary = nil
		}
		if !initSnap2 {
			initSecondary = nil
		}
		model := tui.NewModel(rawTarget, f.compareURL, opts, tuiProbe, initPrimary, initSecondary, noColor)
		p := tea.NewProgram(model)
		if _, err := p.Run(); err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		return nil
	}

	ctx := context.Background()

	if f.compareURL != "" {
		var (
			primary, secondary *diag.Report
			err1, err2         error
			wg                 sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			primary, err1 = resolveReport(ctx, rawTarget, opts)
		}()
		go func() {
			defer wg.Done()
			secondary, err2 = resolveReport(ctx, f.compareURL, opts)
		}()
		wg.Wait()
		if err1 != nil {
			return exitError{code: diag.ExitUsage, err: err1}
		}
		if err2 != nil {
			return exitError{code: diag.ExitUsage, err: err2}
		}

		cmp := diag.Compare(primary, secondary)
		if f.outputFile != "" {
			if err := diag.SaveJSON(f.outputFile, cmp); err != nil {
				return exitError{code: diag.ExitUsage, err: err}
			}
		}
		switch {
		case f.jsonOut:
			data, err := render.RenderCompareJSON(cmp)
			if err != nil {
				return exitError{code: diag.ExitUsage, err: err}
			}
			_, _ = os.Stdout.Write(data)
		case f.mdOut:
			fmt.Print(render.RenderCompareMarkdown(cmp))
		default:
			fmt.Print(render.RenderCompare(cmp, noColor))
		}
		if cmp.ExitCode != diag.ExitOK {
			return exitError{code: cmp.ExitCode}
		}
		return nil
	}

	rep, err := resolveReport(ctx, rawTarget, opts)
	if err != nil {
		return exitError{code: diag.ExitUsage, err: err}
	}
	if f.outputFile != "" {
		if err := diag.SaveJSON(f.outputFile, rep); err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
	}
	switch {
	case f.jsonOut:
		data, err := render.RenderJSON(rep)
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		_, _ = os.Stdout.Write(data)
	case f.mdOut:
		fmt.Print(render.RenderMarkdown(rep))
	case f.shortOut:
		fmt.Print(render.RenderShort(rep, noColor))
	default:
		fmt.Print(render.RenderCLI(rep, noColor))
	}

	if rep.ExitCode != diag.ExitOK {
		return exitError{code: rep.ExitCode}
	}
	return nil
}

func validateFlags(f cliFlags) error {
	modeCount := 0
	if f.jsonOut {
		modeCount++
	}
	if f.shortOut {
		modeCount++
	}
	if f.mdOut {
		modeCount++
	}
	if f.tuiMode {
		modeCount++
	}
	if modeCount > 1 {
		return errors.New("--json, --short, --md, and --tui are mutually exclusive")
	}
	if f.ipv4Only && f.ipv6Only {
		return errors.New("-4/--ipv4 and -6/--ipv6 cannot be used together")
	}
	if f.proxyURL != "" && f.noProxy {
		return errors.New("--proxy and --no-proxy cannot be used together")
	}
	if (f.clientCertFile != "") != (f.clientKeyFile != "") {
		return errors.New("both --cert and --key must be specified together")
	}
	if f.timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	if f.concurrency < 1 {
		return errors.New("--concurrency must be at least 1")
	}
	if f.outputFile != "" && f.tuiMode {
		return errors.New("-o/--output cannot be combined with --tui")
	}
	normStartTLS := strings.ToLower(strings.TrimSpace(f.startTLS))
	switch normStartTLS {
	case "", "auto", "smtp", "imap", "postgres", "postgresql":
	default:
		return fmt.Errorf("unsupported --starttls protocol %q (expected auto, smtp, imap, or postgres)", f.startTLS)
	}
	if f.checkHTTP3 && normStartTLS != "" && normStartTLS != "auto" {
		return errors.New("--http3 cannot be combined with --starttls")
	}
	return nil
}

func resolveReport(ctx context.Context, rawTarget string, opts probe.Options) (*diag.Report, error) {
	if snap, isSnap, err := diag.LoadSnapshot(rawTarget); isSnap {
		if err != nil {
			return nil, err
		}
		return snap, nil
	}
	return probe.Run(ctx, rawTarget, opts), nil
}

func collectTargets(posArgs []string, inputFile string) ([]string, error) {
	targets := make([]string, 0, len(posArgs))
	for _, a := range posArgs {
		if trimmed := strings.TrimSpace(a); trimmed != "" {
			targets = append(targets, trimmed)
		}
	}
	if inputFile == "" {
		return targets, nil
	}

	var r io.Reader
	if inputFile == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(inputFile)
		if err != nil {
			return nil, fmt.Errorf("failed to open --input %q: %w", inputFile, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed reading --input %q: %w", inputFile, err)
	}
	return targets, nil
}

func emitJSONUsageError(err error) {
	msg := "invalid arguments"
	if err != nil {
		msg = err.Error()
	}
	rep := &diag.Report{
		SchemaVersion: diag.SchemaVersion,
		Verdict:       diag.VerdictFail,
		ExitCode:      diag.ExitUsage,
		RootCauseCode: "invalid_usage",
		RootCause:     msg,
		Remediation:   "Run 'whyhttps --help' for usage and flags.",
		Warnings:      []diag.Warning{},
	}
	if data, mErr := render.RenderJSON(rep); mErr == nil {
		_, _ = os.Stdout.Write(data)
	}
}

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func printZeroArgQuickstart(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Usage:
  whyhttps <url-or-host[:port]> [flags]

Quickstart:
  whyhttps https://api.example.com
  whyhttps api.example.com:8443 --short
  whyhttps https://api.example.com --compare https://staging.example.com
  whyhttps demo

Run 'whyhttps --help' for all flags, subcommands, and exit codes.`)
}

type flagGroup struct {
	title string
	names []string
}

var rootFlagGroups = []flagGroup{
	{
		title: "Output Flags",
		names: []string{"short", "json", "md", "tui", "output", "no-color"},
	},
	{
		title: "TLS & Protocol Flags",
		names: []string{"cacert", "cert", "key", "sni", "ocsp", "http3", "starttls", "warn-days"},
	},
	{
		title: "Network, HTTP & CORS Flags",
		names: []string{
			"ipv4", "ipv6", "resolve", "proxy", "no-proxy",
			"method", "header", "max-redirects", "no-redirects", "timeout",
			"origin", "cors-method", "cors-headers", "cors-credentials",
		},
	},
	{
		title: "Compare, Batch & General Flags",
		names: []string{"compare", "input", "concurrency", "help", "version"},
	},
}

func installGroupedRootUsage(rootCmd *cobra.Command) {
	defaultUsage := rootCmd.UsageFunc()
	rootCmd.SetUsageFunc(func(cmd *cobra.Command) error {
		if cmd != rootCmd {
			return defaultUsage(cmd)
		}
		cmd.InitDefaultHelpFlag()
		out := cmd.OutOrStdout()
		_, _ = fmt.Fprintf(out, "Usage:\n  %s\n  %s [command]\n", cmd.UseLine(), cmd.CommandPath())
		writeAvailableCommands(out, cmd.Commands())
		writeGroupedFlags(out, cmd)
		_, _ = fmt.Fprintf(out, "\nUse \"%s [command] --help\" for more information about a command.\n", cmd.CommandPath())
		return nil
	})
}

func writeAvailableCommands(out io.Writer, cmds []*cobra.Command) {
	var avail []*cobra.Command
	maxName := 0
	for _, c := range cmds {
		if c.IsAvailableCommand() || c.Name() == "help" {
			avail = append(avail, c)
			if len(c.Name()) > maxName {
				maxName = len(c.Name())
			}
		}
	}
	if len(avail) == 0 {
		return
	}
	_, _ = fmt.Fprintln(out, "\nAvailable Commands:")
	for _, c := range avail {
		_, _ = fmt.Fprintf(out, "  %-*s  %s\n", maxName, c.Name(), c.Short)
	}
}

func writeGroupedFlags(out io.Writer, cmd *cobra.Command) {
	for _, grp := range rootFlagGroups {
		fs := pflag.NewFlagSet(grp.title, pflag.ContinueOnError)
		fs.SortFlags = false
		for _, name := range grp.names {
			if fl := lookupCommandFlag(cmd, name); fl != nil {
				fs.AddFlag(fl)
			}
		}
		_, _ = fmt.Fprintf(out, "\n%s:\n%s", grp.title, fs.FlagUsages())
	}
}

func lookupCommandFlag(cmd *cobra.Command, name string) *pflag.Flag {
	if fl := cmd.PersistentFlags().Lookup(name); fl != nil {
		return fl
	}
	return cmd.Flags().Lookup(name)
}

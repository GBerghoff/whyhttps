package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"github.com/GBerghoff/whyhttps/internal/demo"
	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
	"github.com/GBerghoff/whyhttps/internal/render"
	"github.com/GBerghoff/whyhttps/internal/tui"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

func newDemoCmd(f *cliFlags) *cobra.Command {
	var serveMode bool

	cmd := &cobra.Command{
		Use:   "demo [scenario]",
		Short: "Run a self-contained offline diagnostic lab across 9 real loopback scenarios",
		Long: `Starts an ephemeral in-memory PKI and 9 loopback HTTPS endpoints covering
healthy TLS 1.3 + HTTP/2, missing intermediate (with working AIA URL), expired cert,
wrong SAN, mTLS, redirect loop, broken CORS preflight, OCSP revocation, and
corporate TLS MITM interception.

Modes:
  whyhttps demo                 Run all scenarios plus a compare and print verdicts
  whyhttps demo <scenario>      Inspect one scenario in detail
  whyhttps demo --tui [name]    Open the interactive TUI (use '[' and ']' to cycle scenarios)
  whyhttps demo --serve         Keep all 9 endpoints running until Ctrl+C`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, posArgs []string) error {
			return runDemo(posArgs, *f, serveMode)
		},
	}

	cmd.Flags().BoolVar(&serveMode, "serve", false, "Keep demo endpoints running until Ctrl+C and print CLI commands")
	return cmd
}

func runDemo(posArgs []string, f cliFlags, serveMode bool) error {
	if err := validateFlags(f); err != nil {
		return exitError{code: diag.ExitUsage, err: err}
	}
	if serveMode && (f.tuiMode || f.jsonOut || f.shortOut || f.mdOut) {
		return exitError{code: diag.ExitUsage, err: errors.New("--serve cannot be combined with --tui, --json, --short, or --md")}
	}
	if serveMode && len(posArgs) > 0 {
		return exitError{code: diag.ExitUsage, err: errors.New("--serve does not accept a single scenario argument")}
	}

	lab, err := demo.NewLab()
	if err != nil {
		return exitError{code: diag.ExitUsage, err: fmt.Errorf("failed to start demo lab: %w", err)}
	}
	defer func() { _ = lab.Close() }()

	noColor := ui.ShouldDisableColor(f.noColor, os.Stdout)

	if serveMode {
		return runDemoServe(lab)
	}

	if f.tuiMode {
		if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
			return exitError{
				code: diag.ExitUsage,
				err:  errors.New("interactive TUI requires a terminal (TTY) on stdin and stdout"),
			}
		}
		tuiScenarios, startIdx, err := buildDemoTUIScenarios(lab, posArgs)
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		model := tui.NewDemoModel(tuiScenarios, startIdx, probe.Run, noColor)
		p := tea.NewProgram(model)
		if _, err := p.Run(); err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		return nil
	}

	ctx := context.Background()

	if len(posArgs) == 1 {
		rep, err := lab.RunScenario(ctx, posArgs[0])
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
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
		return nil
	}

	showcase, err := lab.RunAll(ctx)
	if err != nil {
		return exitError{code: diag.ExitUsage, err: err}
	}

	switch {
	case f.jsonOut:
		type jsonScenario struct {
			Scenario string       `json:"scenario"`
			Report   *diag.Report `json:"report"`
		}
		doc := struct {
			Scenarios []jsonScenario      `json:"scenarios"`
			Compare   *diag.CompareReport `json:"compare,omitempty"`
		}{
			Scenarios: make([]jsonScenario, 0, len(showcase.Results)),
			Compare:   showcase.Compare,
		}
		for _, res := range showcase.Results {
			doc.Scenarios = append(doc.Scenarios, jsonScenario{
				Scenario: res.Scenario.Name,
				Report:   res.Report,
			})
		}
		data, err := render.JSON(doc)
		if err != nil {
			return exitError{code: diag.ExitUsage, err: err}
		}
		_, _ = os.Stdout.Write(data)

	case f.mdOut:
		fmt.Print(renderDemoMarkdown(showcase))

	case f.shortOut:
		fmt.Print(renderDemoShort(showcase))

	default:
		fmt.Print(renderDemoCLI(showcase, noColor))
	}

	return nil
}

func buildDemoTUIScenarios(lab *demo.Lab, posArgs []string) ([]tui.DemoScenario, int, error) {
	all := lab.Scenarios()
	healthy, _ := lab.FindScenario("healthy")
	missing, _ := lab.FindScenario("missing-intermediate")

	tuiList := make([]tui.DemoScenario, 0, len(all)+1)
	tuiList = append(tuiList, tui.DemoScenario{
		Name:          "healthy vs missing-intermediate",
		PrimaryTarget: healthy.URL,
		CompareTarget: missing.URL,
		Opts:          healthy.Options,
	})
	for _, sc := range all {
		tuiList = append(tuiList, tui.DemoScenario{
			Name:          sc.Name,
			PrimaryTarget: sc.URL,
			Opts:          sc.Options,
		})
	}

	startIdx := 0
	if len(posArgs) == 1 {
		targetName := posArgs[0]
		found := false
		for i, item := range tuiList {
			if item.Name == targetName {
				startIdx = i
				found = true
				break
			}
		}
		if !found {
			return nil, 0, fmt.Errorf("unknown demo scenario %q (valid: %s)", targetName, strings.Join(lab.ScenarioNames(), ", "))
		}
	}
	return tuiList, startIdx, nil
}

func runDemoServe(lab *demo.Lab) error {
	_, caPath, clientCertPath, clientKeyPath, err := lab.WriteTempCerts()
	if err != nil {
		return err
	}

	binName := os.Args[0]
	if binName == "" {
		binName = "whyhttps"
	}

	fmt.Printf("whyhttps demo lab running (%d loopback endpoints + AIA + OCSP)\n", len(lab.Scenarios()))
	fmt.Printf("  Root CA:     %s\n", caPath)
	fmt.Printf("  Client cert: %s\n", clientCertPath)
	fmt.Printf("  Client key:  %s\n", clientKeyPath)
	fmt.Printf("  AIA server:  %s\n", lab.AIAURL)
	fmt.Printf("  OCSP server: %s\n\n", lab.OCSPURL)
	fmt.Println("Try these commands from another terminal:")

	var healthyURL, missingURL string
	for _, sc := range lab.Scenarios() {
		if sc.Name == "healthy" {
			healthyURL = sc.URL
		}
		if sc.Name == "missing-intermediate" {
			missingURL = sc.URL
		}
		extra := ""
		if len(sc.ExtraArgs) > 0 {
			extra = " " + strings.Join(sc.ExtraArgs, " ")
		}
		fmt.Printf("  # %-20s %s\n", sc.Name, sc.Description)
		fmt.Printf("  %s %s --cacert %q%s\n", binName, sc.URL, caPath, extra)
		if sc.Name == "mtls" {
			fmt.Printf("  %s %s --cacert %q --cert %q --key %q\n", binName, sc.URL, caPath, clientCertPath, clientKeyPath)
		}
	}
	if healthyURL != "" && missingURL != "" {
		fmt.Printf("  # compare healthy vs missing-intermediate\n")
		fmt.Printf("  %s %s --compare %s --cacert %q\n", binName, healthyURL, missingURL, caPath)
	}

	fmt.Println("\nPress Ctrl+C to stop and clean up temporary files.")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	fmt.Println("\nStopping demo lab and cleaning up temporary certs...")
	return nil
}

func renderDemoCLI(showcase *demo.DemoShowcase, noColor bool) string {
	th := ui.NewTheme(noColor)
	var b strings.Builder

	fmt.Fprintf(&b, "%s  offline diagnostic lab (%d loopback scenarios)\n\n",
		th.Title.Render("whyhttps demo"), len(showcase.Results))
	fmt.Fprintf(&b, "  %-22s %-14s %-28s %8s  %s\n", "SCENARIO", "VERDICT", "CODE", "TOTAL", "CAUSE")
	fmt.Fprintf(&b, "  %s\n", th.Divider.Render(strings.Repeat("-", 104)))

	for _, res := range showcase.Results {
		r := res.Report
		label := fmt.Sprintf("[%s exit=%d]", strings.ToUpper(r.Verdict), r.ExitCode)
		switch r.Verdict {
		case diag.VerdictOK:
			label = th.Pass.Render(label)
		case diag.VerdictWarn:
			label = th.Warn.Render(label)
		default:
			label = th.Fail.Render(label)
		}
		fmt.Fprintf(&b, "  %-22s %-14s %-28s %6.1fms  %s\n",
			res.Scenario.Name, label, r.RootCauseCode, r.TimingsMs.Total, truncateDemo(r.RootCause, 44))
	}

	if showcase.Compare != nil {
		b.WriteString("\n" + render.RenderCompare(showcase.Compare, noColor))
	}

	b.WriteString("\nTry:\n")
	b.WriteString("  whyhttps demo missing-intermediate\n")
	b.WriteString("  whyhttps demo --tui\n")
	b.WriteString("  whyhttps demo --serve\n")
	return b.String()
}

func renderDemoShort(showcase *demo.DemoShowcase) string {
	var b strings.Builder
	for _, res := range showcase.Results {
		fmt.Fprintf(&b, "%-22s exit=%d %-28s %.1fms\n",
			res.Scenario.Name, res.Report.ExitCode, res.Report.RootCauseCode, res.Report.TimingsMs.Total)
	}
	return b.String()
}

func renderDemoMarkdown(showcase *demo.DemoShowcase) string {
	var b strings.Builder
	b.WriteString("## whyhttps demo\n\n")
	b.WriteString("| Scenario | Verdict | Exit | Code | Cause |\n")
	b.WriteString("|---|---|---:|---|---|\n")
	for _, res := range showcase.Results {
		r := res.Report
		fmt.Fprintf(&b, "| `%s` | `%s` | %d | `%s` | %s |\n",
			res.Scenario.Name, strings.ToUpper(r.Verdict), r.ExitCode, r.RootCauseCode, strings.ReplaceAll(r.RootCause, "|", "\\|"))
	}
	if showcase.Compare != nil {
		b.WriteString("\n")
		b.WriteString(render.RenderCompareMarkdown(showcase.Compare))
	}
	return b.String()
}

func truncateDemo(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

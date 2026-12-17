// Package tui provides the interactive Bubble Tea v2 diagnostic inspector.
package tui

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
	"github.com/GBerghoff/whyhttps/internal/render"
	"github.com/GBerghoff/whyhttps/internal/ui"
)

// ProbeFunc executes a diagnostic probe for one target.
type ProbeFunc func(ctx context.Context, rawTarget string, opts probe.Options) *diag.Report

// Tab identifies one view in the TUI inspector.
type Tab int

const (
	TabOverview Tab = iota
	TabEnv
	TabDNS
	TabTLS
	TabHTTP
	TabCompare
)

type probeDoneMsg struct {
	seq       int
	primary   *diag.Report
	secondary *diag.Report
}

// DemoScenario defines a switchable endpoint preset in demo TUI mode.
type DemoScenario struct {
	Name          string
	PrimaryTarget string
	CompareTarget string
	Opts          probe.Options
}

// Model implements the Bubble Tea v2 model for whyhttps.
type Model struct {
	primaryTarget string
	compareTarget string
	opts          probe.Options
	probeFn       ProbeFunc

	scenarios   []DemoScenario
	scenarioIdx int
	probeSeq    int

	primary   *diag.Report
	secondary *diag.Report
	compared  *diag.CompareReport

	activeTab    Tab
	scrollOffset int
	showHelp     bool
	probing      bool
	width        int
	height       int
	theme        ui.Theme
}

// NewModel creates a TUI model, optionally seeded with already-probed reports.
func NewModel(
	primaryTarget string,
	compareTarget string,
	opts probe.Options,
	probeFn ProbeFunc,
	initialPrimary *diag.Report,
	initialSecondary *diag.Report,
	noColor bool,
) Model {
	if probeFn == nil {
		probeFn = probe.Run
	}
	m := Model{
		primaryTarget: primaryTarget,
		compareTarget: compareTarget,
		opts:          opts,
		probeFn:       probeFn,
		primary:       initialPrimary,
		secondary:     initialSecondary,
		activeTab:     TabOverview,
		width:         100,
		height:        30,
		theme:         ui.NewTheme(noColor),
	}
	if initialPrimary == nil || (compareTarget != "" && initialSecondary == nil) {
		m.probing = true
	} else if compareTarget != "" {
		m.compared = diag.Compare(initialPrimary, initialSecondary)
	}
	return m
}

// NewDemoModel creates a TUI model preloaded with switchable demo scenarios ('[' and ']').
func NewDemoModel(scenarios []DemoScenario, startIdx int, probeFn ProbeFunc, noColor bool) Model {
	if len(scenarios) == 0 {
		return NewModel("", "", probe.Options{}, probeFn, nil, nil, noColor)
	}
	idx := 0
	if startIdx > 0 && startIdx < len(scenarios) {
		idx = startIdx
	}
	sc := scenarios[idx] // #nosec G602 -- idx is bounded to [0, len(scenarios)-1]
	m := NewModel(sc.PrimaryTarget, sc.CompareTarget, sc.Opts, probeFn, nil, nil, noColor)
	m.scenarios = scenarios
	m.scenarioIdx = idx
	if sc.CompareTarget != "" {
		m.activeTab = TabCompare
	}
	return m
}

// Init starts the initial probe when reports were not supplied upfront.
func (m Model) Init() tea.Cmd {
	if m.probing {
		return m.runProbeCmd()
	}
	return nil
}

// Update processes window resize, async probe completion, and keyboard navigation.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case probeDoneMsg:
		if msg.seq != m.probeSeq {
			return m, nil
		}
		m.probing = false
		m.primary = msg.primary
		m.secondary = msg.secondary
		if m.compareTarget != "" && m.primary != nil && m.secondary != nil {
			m.compared = diag.Compare(m.primary, m.secondary)
		}
		m.scrollOffset = 0
		return m, nil

	case tea.KeyPressMsg:
		switch msg.String() {
		case "ctrl+c", "q":
			return m, tea.Quit
		case "?":
			m.showHelp = !m.showHelp
			return m, nil
		case "esc":
			if m.showHelp {
				m.showHelp = false
				return m, nil
			}
		case "r":
			if !m.probing {
				m.probing = true
				m.probeSeq++
				return m, m.runProbeCmd()
			}
		case "[":
			if len(m.scenarios) > 1 {
				return m.switchScenario(-1)
			}
		case "]":
			if len(m.scenarios) > 1 {
				return m.switchScenario(1)
			}
		case "tab", "right", "l":
			m.activeTab = m.nextTab(1)
			m.scrollOffset = 0
		case "shift+tab", "left", "h":
			m.activeTab = m.nextTab(-1)
			m.scrollOffset = 0
		case "1":
			m.activeTab = TabOverview
			m.scrollOffset = 0
		case "2":
			m.activeTab = TabEnv
			m.scrollOffset = 0
		case "3":
			m.activeTab = TabDNS
			m.scrollOffset = 0
		case "4":
			m.activeTab = TabTLS
			m.scrollOffset = 0
		case "5":
			m.activeTab = TabHTTP
			m.scrollOffset = 0
		case "6", "c":
			if m.compareTarget != "" {
				m.activeTab = TabCompare
				m.scrollOffset = 0
			}
		case "down", "j":
			m.scrollOffset++
		case "up", "k":
			if m.scrollOffset > 0 {
				m.scrollOffset--
			}
		case "pgdown":
			m.scrollOffset += 10
		case "pgup":
			m.scrollOffset = max(0, m.scrollOffset-10)
		}
	}
	return m, nil
}

// View renders the active tab, stage details, and keybinding bar.
func (m Model) View() tea.View {
	v := tea.NewView(m.renderContent())
	v.AltScreen = true
	return v
}

func (m Model) renderContent() string {
	header := m.renderHeader()
	tabs := m.renderTabs()
	footer := m.renderFooter()

	chromeLines := strings.Count(header, "\n") + strings.Count(tabs, "\n") + strings.Count(footer, "\n") + 3
	bodyHeight := max(6, m.height-chromeLines)

	var body string
	if m.showHelp {
		body = m.renderHelp()
	} else if m.probing && m.primary == nil {
		body = fmt.Sprintf("Probing %s ...", m.primaryTarget)
	} else {
		body = m.renderActiveTab()
	}

	clipped := m.clipLines(body, bodyHeight)
	return lipgloss.JoinVertical(lipgloss.Left, header, tabs, "", clipped, footer)
}

func (m Model) renderHeader() string {
	status := "READY"
	if m.probing {
		status = m.theme.Warn.Render("PROBING...")
	} else if m.primary != nil {
		label := fmt.Sprintf("%s (exit=%d)", strings.ToUpper(m.primary.Verdict), m.primary.ExitCode)
		switch m.primary.Verdict {
		case diag.VerdictOK:
			status = m.theme.Pass.Render(label)
		case diag.VerdictWarn:
			status = m.theme.Warn.Render(label)
		default:
			status = m.theme.Fail.Render(label)
		}
	}

	targetDisplay := m.primaryTarget
	if m.primary != nil && m.primary.Target.URL != "" {
		targetDisplay = m.primary.Target.URL
	}
	demoTag := ""
	if len(m.scenarios) > 0 {
		sc := m.scenarios[m.scenarioIdx]
		demoTag = "  " + m.theme.Dim.Render(fmt.Sprintf("[demo: %s (%d/%d)]", sc.Name, m.scenarioIdx+1, len(m.scenarios)))
	}
	return fmt.Sprintf("%s  %s  %s%s", m.theme.Title.Render("whyhttps"), m.theme.Value.Render(targetDisplay), status, demoTag)
}

func (m Model) renderTabs() string {
	defs := m.tabDefinitions()
	rendered := make([]string, 0, len(defs))
	for _, d := range defs {
		label := fmt.Sprintf("%d:%s", int(d.tab)+1, d.name)
		if d.tab == m.activeTab {
			rendered = append(rendered, m.theme.TabActive.Render(label))
		} else {
			rendered = append(rendered, m.theme.TabInactive.Render(label))
		}
	}
	return strings.Join(rendered, " ")
}

func (m Model) renderFooter() string {
	parts := []string{"tab/1-5: stage"}
	if m.compareTarget != "" {
		parts[0] = "tab/1-6/c: stage"
	}
	if len(m.scenarios) > 1 {
		parts = append(parts, "[ / ]: scenario")
	}
	parts = append(parts, "j/k: scroll", "r: re-probe", "?: help", "q: quit")
	return m.theme.Dim.Render(strings.Join(parts, " | "))
}

func (m Model) renderHelp() string {
	lines := []string{
		"Keyboard Shortcuts",
		"",
		"  tab / shift+tab / h / l   Switch stage tabs",
		"  1..6                      Jump directly to a tab (6 = Compare)",
		"  c                         Jump to Compare tab (when --compare is set)",
		"  [ / ]                     Cycle demo scenarios (in demo --tui)",
		"  j / k / up / down         Scroll current stage output",
		"  pgup / pgdown             Page up/down",
		"  r                         Re-run live diagnostic probe",
		"  ? / esc                   Close this help view",
		"  q / ctrl+c                Quit",
	}
	return strings.Join(lines, "\n")
}

func (m Model) renderActiveTab() string {
	if m.primary == nil {
		return "No diagnostic report available."
	}
	switch m.activeTab {
	case TabOverview:
		return render.RenderCLI(m.primary, m.theme.NoColor)
	case TabEnv:
		return m.renderEnvDetail()
	case TabDNS:
		return m.renderDNSTCPDetail()
	case TabTLS:
		return m.renderTLSDetail()
	case TabHTTP:
		return m.renderHTTPCORSDetail()
	case TabCompare:
		if m.compared == nil {
			return "Comparison not configured. Pass --compare <url> to compare two endpoints."
		}
		return render.RenderCompare(m.compared, m.theme.NoColor)
	default:
		return render.RenderCLI(m.primary, m.theme.NoColor)
	}
}

func (m Model) renderEnvDetail() string {
	env := m.primary.Stages.Env
	if env == nil {
		return "No environment stage data."
	}
	var b strings.Builder
	b.WriteString("ENV & PROXY\n\n")
	fmt.Fprintf(&b, "Hosts file: %s\n", env.HostsFile)
	if len(env.HostsMatches) == 0 {
		b.WriteString("Hosts matches: none\n")
	} else {
		for _, hm := range env.HostsMatches {
			fmt.Fprintf(&b, "  line %d: %s -> %s\n", hm.Line, hm.Host, hm.IP)
		}
	}
	fmt.Fprintf(&b, "Proxy active: %v\n", env.ProxyActive)
	if env.ProxyURL != "" {
		fmt.Fprintf(&b, "Proxy URL: %s (%s)\n", env.ProxyURL, env.ProxyEnvVar)
	}
	if env.NoProxyMatched {
		fmt.Fprintf(&b, "NO_PROXY matched: %s\n", env.NoProxyRule)
	}
	if env.SSLCertFile != "" {
		fmt.Fprintf(&b, "SSL_CERT_FILE: %s (exists=%v)\n", env.SSLCertFile, env.SSLCertFileExists)
	}
	if env.SSLCertDir != "" {
		fmt.Fprintf(&b, "SSL_CERT_DIR: %s (exists=%v)\n", env.SSLCertDir, env.SSLCertDirExists)
	}
	for k, v := range env.OtherCAEnvVars {
		fmt.Fprintf(&b, "%s: %s\n", k, v)
	}
	return b.String()
}

func (m Model) renderDNSTCPDetail() string {
	var b strings.Builder
	b.WriteString("DNS & TCP\n\n")
	if d := m.primary.Stages.DNS; d != nil {
		fmt.Fprintf(&b, "DNS status: %s (%.1f ms)\n", d.Status, d.DurationMs)
		if d.QueryHost != "" {
			fmt.Fprintf(&b, "Query host: %s (via_proxy=%v)\n", d.QueryHost, d.ViaProxy)
		}
		if d.CNAME != "" {
			fmt.Fprintf(&b, "CNAME: %s\n", d.CNAME)
		}
		fmt.Fprintf(&b, "IPv4: %s\n", strings.Join(d.IPv4, ", "))
		fmt.Fprintf(&b, "IPv6: %s\n", strings.Join(d.IPv6, ", "))
		if len(d.Hints) > 0 {
			fmt.Fprintf(&b, "Hints: %s\n", strings.Join(d.Hints, ", "))
		}
		if d.Error != "" {
			fmt.Fprintf(&b, "DNS error (%s): %s\n", d.ErrorKind, d.Error)
		}
	}
	b.WriteString("\n")
	if t := m.primary.Stages.TCP; t != nil {
		fmt.Fprintf(&b, "TCP status: %s (%.1f ms)\n", t.Status, t.DurationMs)
		if t.ConnectedIP != "" {
			fmt.Fprintf(&b, "Connected: %s (%s)\n", t.ConnectedIP, t.ConnectedFamily)
		}
		if t.IPv4 != nil {
			fmt.Fprintf(&b, "IPv4 probe (%s): reachable=%v (%.1f ms) %s\n", t.IPv4.IP, t.IPv4.Reachable, t.IPv4.DurationMs, t.IPv4.Error)
		}
		if t.IPv6 != nil {
			fmt.Fprintf(&b, "IPv6 probe (%s): reachable=%v (%.1f ms) %s\n", t.IPv6.IP, t.IPv6.Reachable, t.IPv6.DurationMs, t.IPv6.Error)
		}
		if t.IPv6Blackhole {
			b.WriteString("Alert: IPv6 blackhole detected (AAAA returned, IPv6 TCP failed while IPv4 succeeded)\n")
		}
		if t.Error != "" {
			fmt.Fprintf(&b, "TCP error (%s): %s\n", t.ErrorKind, t.Error)
		}
	}
	return b.String()
}

func (m Model) renderTLSDetail() string {
	t := m.primary.Stages.TLS
	if t == nil {
		return "No TLS stage data."
	}
	var b strings.Builder
	b.WriteString("TLS & CERTIFICATE CHAIN\n\n")
	fmt.Fprintf(&b, "Status: %s (%.1f ms)\n", t.Status, t.DurationMs)
	if t.Skipped {
		fmt.Fprintf(&b, "Skipped: %s\n", t.SkipReason)
		return b.String()
	}
	if t.StartTLSProtocol != "" {
		fmt.Fprintf(&b, "STARTTLS: %s (%s)\n", t.StartTLSProtocol, t.StartTLSBanner)
	}
	fmt.Fprintf(&b, "Version: %s | Cipher: %s | ALPN: %s\n", t.Version, t.CipherSuite, t.ALPN)
	fmt.Fprintf(&b, "SNI: %s | Verified: %v | OCSP Stapled: %v\n", t.ServerName, t.Verified, t.OCSPStapled)
	if t.ClientCertRequested {
		fmt.Fprintf(&b, "mTLS requested: true (sent=%v)\n", t.ClientCertSent)
		if len(t.AcceptableCAs) > 0 {
			fmt.Fprintf(&b, "Acceptable client CAs: %s\n", strings.Join(t.AcceptableCAs, "; "))
		}
	}
	if t.CorporateMITM != nil && t.CorporateMITM.Detected {
		fmt.Fprintf(&b, "Corporate MITM: %s (%s, trusted=%v)\n", t.CorporateMITM.Vendor, t.CorporateMITM.Issuer, t.CorporateMITM.Trusted)
	}
	if t.PQFallback {
		b.WriteString("PQ fallback: server reset ML-KEM ClientHello; fell back to classical curves\n")
	}
	if t.Error != "" {
		fmt.Fprintf(&b, "Error (%s): %s\n", t.ErrorKind, t.Error)
	}
	b.WriteString("\nCertificates sent by server:\n")
	for _, c := range t.Certificates {
		fmt.Fprintf(&b, "  [%d] (%s) %s\n", c.Index, c.Role, c.Subject)
		fmt.Fprintf(&b, "      Issuer: %s\n", c.Issuer)
		fmt.Fprintf(&b, "      Valid:  %s .. %s (%d days left)\n", c.NotBefore.UTC().Format("2006-01-02"), c.NotAfter.UTC().Format("2006-01-02"), c.DaysRemaining)
		fmt.Fprintf(&b, "      Key:    %s %d-bit | Sig: %s\n", c.KeyAlgorithm, c.KeyBits, c.SignatureAlgorithm)
		if len(c.SANs) > 0 {
			fmt.Fprintf(&b, "      SANs:   %s\n", strings.Join(c.SANs, ", "))
		}
		if len(c.AIAIssuingURLs) > 0 {
			fmt.Fprintf(&b, "      AIA:    %s\n", strings.Join(c.AIAIssuingURLs, ", "))
		}
		fmt.Fprintf(&b, "      SHA256: %s\n", c.SHA256Fingerprint)
	}
	if len(t.PresentationIssues) > 0 {
		b.WriteString("\nChain presentation findings:\n")
		for _, issue := range t.PresentationIssues {
			fmt.Fprintf(&b, "  - [%s] %s\n", issue.Code, issue.Detail)
		}
	}
	if t.OCSP != nil {
		method := strings.ToUpper(t.OCSP.Method)
		if method == "" {
			method = "OCSP"
		}
		fmt.Fprintf(&b, "\n%s revocation check (%s): %s\n", method, t.OCSP.ResponderURL, t.OCSP.Status)
		if t.OCSP.RevocationReason != "" {
			fmt.Fprintf(&b, "  Reason: %s\n", t.OCSP.RevocationReason)
		}
		if t.OCSP.Error != "" {
			fmt.Fprintf(&b, "  Error:  %s\n", t.OCSP.Error)
		}
	}
	return b.String()
}

func (m Model) renderHTTPCORSDetail() string {
	var b strings.Builder
	b.WriteString("HTTP & CORS\n\n")
	if h := m.primary.Stages.HTTP; h != nil {
		fmt.Fprintf(&b, "HTTP status: %s (%.1f ms)\n", h.Status, h.DurationMs)
		if h.Skipped {
			fmt.Fprintf(&b, "Skipped: %s\n", h.SkipReason)
		} else {
			if h.ProbedInsecure {
				b.WriteString("Probed insecurely after TLS failure\n")
			}
			fmt.Fprintf(&b, "Method: %s | Protocol: %s | Code: %d (%s)\n", h.Method, h.Protocol, h.StatusCode, h.HTTPStatus)
			fmt.Fprintf(&b, "Final URL: %s\n", h.FinalURL)
			if h.AltSvc != "" {
				fmt.Fprintf(&b, "Alt-Svc: %s (http3_advertised=%v)\n", h.AltSvc, h.HTTP3Advertised)
			}
			for i, hop := range h.Hops {
				fmt.Fprintf(&b, "  hop %d: %d %s -> %s\n", i+1, hop.StatusCode, hop.URL, hop.Location)
			}
			if h.Error != "" {
				fmt.Fprintf(&b, "HTTP error (%s): %s\n", h.ErrorKind, h.Error)
			}
		}
	}
	if c := m.primary.Stages.CORS; c != nil && c.Enabled {
		b.WriteString("\nCORS PREFLIGHT\n")
		fmt.Fprintf(&b, "Passed: %v (HTTP %d)\n", c.Passed, c.StatusCode)
		fmt.Fprintf(&b, "Origin: %s | Method: %s | Credentials: %v\n", c.Origin, c.RequestMethod, c.Credentials)
		fmt.Fprintf(&b, "Access-Control-Allow-Origin: %q\n", c.AllowOrigin)
		fmt.Fprintf(&b, "Access-Control-Allow-Methods: %q\n", c.AllowMethods)
		fmt.Fprintf(&b, "Access-Control-Allow-Headers: %q\n", c.AllowHeaders)
		fmt.Fprintf(&b, "Access-Control-Allow-Credentials: %q\n", c.AllowCredentials)
		if c.FailureReason != "" {
			fmt.Fprintf(&b, "Failure [%s]: %s\n", c.FailureCode, c.FailureReason)
		}
	}
	if h3 := m.primary.Stages.HTTP3; h3 != nil && h3.Enabled {
		b.WriteString("\nHTTP/3 (QUIC/UDP)\n")
		fmt.Fprintf(&b, "Status: %s (%.1f ms)\n", h3.Status, h3.DurationMs)
		if h3.Skipped {
			fmt.Fprintf(&b, "Skipped: %s\n", h3.SkipReason)
		} else {
			fmt.Fprintf(&b, "UDP Target: %s | QUIC Handshake: %.1f ms | Verified: %v | ALPN: %s\n",
				h3.ConnectedIP, h3.QUICMs, h3.Verified, h3.ALPN)
			if h3.StatusCode > 0 {
				fmt.Fprintf(&b, "Response: %d (%s) | %s\n", h3.StatusCode, h3.Protocol, h3.TLSVersion)
			}
			if h3.Error != "" {
				fmt.Fprintf(&b, "Error (%s): %s\n", h3.ErrorKind, h3.Error)
			}
		}
	}
	return b.String()
}

func (m Model) clipLines(content string, maxLines int) string {
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	if maxLines <= 0 {
		return ""
	}
	start := m.scrollOffset
	if start >= len(lines) {
		start = max(0, len(lines)-1)
	}
	end := min(len(lines), start+maxLines)
	return strings.Join(lines[start:end], "\n")
}

type tabDef struct {
	tab  Tab
	name string
}

func (m Model) tabDefinitions() []tabDef {
	defs := []tabDef{
		{TabOverview, "Overview"},
		{TabEnv, "Env & Proxy"},
		{TabDNS, "DNS & TCP"},
		{TabTLS, "TLS & Chain"},
		{TabHTTP, "HTTP & CORS"},
	}
	if m.compareTarget != "" {
		defs = append(defs, tabDef{TabCompare, "Compare"})
	}
	return defs
}

func (m Model) nextTab(delta int) Tab {
	defs := m.tabDefinitions()
	for i, d := range defs {
		if d.tab == m.activeTab {
			nextIdx := (i + delta + len(defs)) % len(defs)
			return defs[nextIdx].tab
		}
	}
	return TabOverview
}

func (m Model) switchScenario(delta int) (Model, tea.Cmd) {
	m.scenarioIdx = (m.scenarioIdx + delta + len(m.scenarios)) % len(m.scenarios)
	sc := m.scenarios[m.scenarioIdx]
	m.primaryTarget = sc.PrimaryTarget
	m.compareTarget = sc.CompareTarget
	m.opts = sc.Opts
	m.primary = nil
	m.secondary = nil
	m.compared = nil
	m.scrollOffset = 0
	m.probing = true
	m.probeSeq++
	if m.compareTarget != "" {
		m.activeTab = TabCompare
	} else if m.activeTab == TabCompare {
		m.activeTab = TabOverview
	}
	return m, m.runProbeCmd()
}

func (m Model) runProbeCmd() tea.Cmd {
	seq := m.probeSeq
	primaryTarget := m.primaryTarget
	compareTarget := m.compareTarget
	opts := m.opts
	probeFn := m.probeFn
	return func() tea.Msg {
		ctx := context.Background()
		p := probeFn(ctx, primaryTarget, opts)
		var s *diag.Report
		if compareTarget != "" {
			s = probeFn(ctx, compareTarget, opts)
		}
		return probeDoneMsg{seq: seq, primary: p, secondary: s}
	}
}

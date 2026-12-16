package tui

import (
	"context"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/GBerghoff/whyhttps/internal/diag"
	"github.com/GBerghoff/whyhttps/internal/probe"
)

func fixtureReport(url string, exitCode int, causeCode string) *diag.Report {
	verdict := diag.VerdictOK
	if exitCode == diag.ExitWarn {
		verdict = diag.VerdictWarn
	} else if exitCode >= diag.ExitUsage {
		verdict = diag.VerdictFail
	}
	return &diag.Report{
		SchemaVersion: diag.SchemaVersion,
		Target:        diag.TargetSummary{Raw: url, URL: url, Scheme: "https", Host: "example.com", Port: "443"},
		Verdict:       verdict,
		ExitCode:      exitCode,
		RootCauseCode: causeCode,
		RootCause:     "Diagnosis for " + url,
		Remediation:   "Fix for " + url,
		Stages: diag.Stages{
			Env:  &diag.EnvStage{Status: diag.StatusOK, HostsFile: "/etc/hosts"},
			DNS:  &diag.DNSStage{Status: diag.StatusOK, IPv4: []string{"127.0.0.1"}},
			TCP:  &diag.TCPStage{Status: diag.StatusOK, ConnectedIP: "127.0.0.1", ConnectedFamily: "ipv4"},
			TLS:  &diag.TLSStage{Status: diag.StatusOK, Version: "TLS 1.3", ALPN: "h2", Verified: true, Certificates: []diag.CertInfo{{Index: 0, Role: "leaf", Subject: "CN=example.com", Issuer: "CN=Root CA", DaysRemaining: 45}}},
			HTTP: &diag.HTTPStage{Status: diag.StatusOK, Method: "GET", StatusCode: 200, HTTPStatus: "200 OK", Protocol: "HTTP/2.0", FinalURL: url},
		},
	}
}

func TestModelNavigationReprobeAndCompare(t *testing.T) {
	probeCalls := 0
	stubProbe := func(_ context.Context, raw string, _ probe.Options) *diag.Report {
		probeCalls++
		if strings.Contains(raw, "broken") {
			return fixtureReport(raw, diag.ExitTLS, "missing_intermediate")
		}
		return fixtureReport(raw, diag.ExitOK, "healthy")
	}

	p := fixtureReport("https://healthy.internal", diag.ExitOK, "healthy")
	s := fixtureReport("https://broken.internal", diag.ExitTLS, "missing_intermediate")

	m := NewModel("https://healthy.internal", "https://broken.internal", probe.Options{}, stubProbe, p, s, true)

	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m = updated.(Model)

	view := m.View()
	if !view.AltScreen {
		t.Fatal("expected AltScreen=true")
	}
	if !strings.Contains(view.Content, "DIAGNOSIS") {
		t.Fatalf("Overview tab missing DIAGNOSIS:\n%s", view.Content)
	}

	// Switch to TLS tab via '4'.
	updated, _ = m.Update(tea.KeyPressMsg{Code: '4', Text: "4"})
	m = updated.(Model)
	if m.activeTab != TabTLS {
		t.Fatalf("activeTab = %v, want TabTLS", m.activeTab)
	}
	if !strings.Contains(m.View().Content, "TLS & CERTIFICATE CHAIN") {
		t.Fatalf("TLS tab view unexpected:\n%s", m.View().Content)
	}

	// Switch to Compare tab via 'c'.
	updated, _ = m.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	m = updated.(Model)
	if m.activeTab != TabCompare {
		t.Fatalf("activeTab = %v, want TabCompare", m.activeTab)
	}
	if !strings.Contains(m.View().Content, "whyhttps compare") {
		t.Fatalf("Compare tab view unexpected:\n%s", m.View().Content)
	}

	// Toggle help overlay with '?'.
	updated, _ = m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	m = updated.(Model)
	if !strings.Contains(m.View().Content, "Keyboard Shortcuts") {
		t.Fatalf("Help view missing shortcuts:\n%s", m.View().Content)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = updated.(Model)

	// Trigger re-probe with 'r' and run returned cmd.
	updated, cmd := m.Update(tea.KeyPressMsg{Code: 'r', Text: "r"})
	m = updated.(Model)
	if !m.probing || cmd == nil {
		t.Fatal("expected probing=true and non-nil re-probe cmd")
	}
	msg := cmd()
	updated, _ = m.Update(msg)
	m = updated.(Model)
	if m.probing || probeCalls != 2 {
		t.Fatalf("probing=%v probeCalls=%d, want false / 2", m.probing, probeCalls)
	}

	// Quit with 'q'.
	_, quitCmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if quitCmd == nil {
		t.Fatal("expected quit cmd on 'q'")
	}
}

func TestDemoModelScenarioCycling(t *testing.T) {
	stubProbe := func(_ context.Context, raw string, _ probe.Options) *diag.Report {
		if strings.Contains(raw, "bad") {
			return fixtureReport(raw, diag.ExitTLS, "missing_intermediate")
		}
		return fixtureReport(raw, diag.ExitOK, "healthy")
	}

	scenarios := []DemoScenario{
		{Name: "compare", PrimaryTarget: "https://ok.local", CompareTarget: "https://bad.local"},
		{Name: "expired", PrimaryTarget: "https://bad.local"},
	}

	m := NewDemoModel(scenarios, 0, stubProbe, true)
	initCmd := m.Init()
	if initCmd == nil {
		t.Fatal("expected initial probe cmd")
	}
	updated, _ := m.Update(initCmd())
	m = updated.(Model)
	if !strings.Contains(m.View().Content, "[demo: compare (1/2)]") {
		t.Fatalf("missing demo header tag:\n%s", m.View().Content)
	}

	// Cycle forward with ']'.
	updated, nextCmd := m.Update(tea.KeyPressMsg{Code: ']', Text: "]"})
	m = updated.(Model)
	if nextCmd == nil || m.scenarioIdx != 1 || m.activeTab != TabOverview {
		t.Fatalf("expected scenario 1 on TabOverview, got idx=%d tab=%v", m.scenarioIdx, m.activeTab)
	}
	updated, _ = m.Update(nextCmd())
	m = updated.(Model)
	if !strings.Contains(m.View().Content, "[demo: expired (2/2)]") {
		t.Fatalf("missing cycled demo header:\n%s", m.View().Content)
	}

	// Cycle back with '['.
	updated, prevCmd := m.Update(tea.KeyPressMsg{Code: '[', Text: "["})
	m = updated.(Model)
	if prevCmd == nil || m.scenarioIdx != 0 || m.activeTab != TabCompare {
		t.Fatalf("expected wrap back to scenario 0 on TabCompare, got idx=%d tab=%v", m.scenarioIdx, m.activeTab)
	}
}

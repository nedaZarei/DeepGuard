package reporting

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/Neda-Zarei/deep-guard/internal/report"
)

type fakeModel struct {
	reply   string
	err     error
	systems []string
	prompts []string
}

func (m *fakeModel) Complete(_ context.Context, system, user string) (string, error) {
	m.systems = append(m.systems, system)
	m.prompts = append(m.prompts, user)
	return m.reply, m.err
}

func judgeFixture(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for i := 1; i <= 40; i++ {
		b.WriteString("line\n")
	}
	p := filepath.Join(t.TempDir(), "app.py")
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJudge_UncontestedSitePassesThroughWithoutCall(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{}
	out, st := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "sql_injection", Confidence: 0.9},
		{File: p, Line: 30, Type: "xss", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if len(m.prompts) != 0 || len(out) != 2 || st.SitesUncontested != 2 || st.SitesContested != 0 {
		t.Fatalf("prompts=%d out=%d stats=%+v", len(m.prompts), len(out), st)
	}
}

func TestJudge_KeepsOnlySelectedTypeAndSnapsLine(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"weakness": "user input in query", "selected_types": ["sql_injection"], "line": 12, "confidence": 0.9}`}
	out, st := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "sql_injection", Confidence: 0.8, Message: "concat"},
		{File: p, Line: 10, Type: "xss", Confidence: 0.9, Message: "reflect"},
		{File: p, Line: 11, Type: "auth_issue", Confidence: 0.7, Message: "no check"},
	}, "", m, zerolog.New(io.Discard))
	if len(out) != 1 || out[0].Type != "sql_injection" || out[0].Line != 12 || out[0].ReportedLine != 10 {
		t.Fatalf("out=%+v", out)
	}
	if st.Calls != 1 || st.SelectedOne != 1 || st.Removed != 2 {
		t.Fatalf("stats=%+v", st)
	}
	if !strings.Contains(m.prompts[0], "- xss: reflect") || !strings.Contains(m.prompts[0], "10: line") {
		t.Fatalf("prompt missing candidates or code:\n%s", m.prompts[0])
	}
}

func TestJudge_HighestConfidencePerTypeIsTheCandidate(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"selected_types": ["xss"], "line": null}`}
	out, _ := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.6, Message: "weak"},
		{File: p, Line: 11, Type: "xss", Confidence: 0.95, Message: "strong"},
		{File: p, Line: 10, Type: "sql_injection", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if len(out) != 1 || out[0].Message != "strong" || out[0].Line != 11 {
		t.Fatalf("out=%+v", out)
	}
}

func TestJudge_SelectingNoneRemovesSite(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"selected_types": [], "line": null}`}
	out, st := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.9},
		{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if len(out) != 0 || st.SelectedNone != 1 || st.Removed != 2 {
		t.Fatalf("out=%d stats=%+v", len(out), st)
	}
}

func TestJudge_UnknownTypeNameIgnoredAndAlphabeticallyFirstNameKept(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"selected_types": ["code_injection", "xss", "ssrf"], "line": "12: code"}`}
	out, _ := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.9},
		{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if len(out) != 1 || out[0].Type != "ssrf" || out[0].Line != 12 {
		t.Fatalf("out=%+v", out)
	}
}

func TestJudge_FailedCallKeepsSite(t *testing.T) {
	p := judgeFixture(t)
	for _, m := range []*fakeModel{{err: errors.New("boom")}, {reply: "not json"}} {
		out, st := JudgeSites(context.Background(), []report.Finding{
			{File: p, Line: 10, Type: "xss", Confidence: 0.9},
			{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
		}, "", m, zerolog.New(io.Discard))
		if len(out) != 2 || st.Errors != 1 || st.Calls != 0 {
			t.Fatalf("out=%d stats=%+v", len(out), st)
		}
	}
}

func TestJudge_LineSnapRejectedWhenFarFromSite(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"selected_types": ["xss"], "line": 25}`}
	out, _ := JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.9},
		{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if out[0].Line != 10 || out[0].ReportedLine != 0 {
		t.Fatalf("line should stay 10, got %+v", out[0])
	}
}

func TestJudge_UnreadableFileKeepsSite(t *testing.T) {
	m := &fakeModel{}
	out, st := JudgeSites(context.Background(), []report.Finding{
		{File: "/nonexistent/x.py", Line: 10, Type: "xss"},
		{File: "/nonexistent/x.py", Line: 10, Type: "ssrf"},
	}, "", m, zerolog.New(io.Discard))
	if len(out) != 2 || st.Errors != 1 || len(m.prompts) != 0 {
		t.Fatalf("out=%d stats=%+v prompts=%d", len(out), st, len(m.prompts))
	}
}

func TestJudge_PromptSplitsSystemAndShowsPathRelativeToRoot(t *testing.T) {
	p := judgeFixture(t)
	m := &fakeModel{reply: `{"selected_types": ["xss"], "line": null}`}
	JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.9, Message: strings.Repeat("a", 250)},
		{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
	}, filepath.Dir(p), m, zerolog.New(io.Discard))
	if !strings.HasPrefix(m.systems[0], "You are a senior application-security reviewer") || strings.Contains(m.prompts[0], "You are") {
		t.Fatalf("system/user split wrong:\n%s", m.prompts[0])
	}
	if !strings.Contains(m.prompts[0], "Code (app.py, lines 1-25;") {
		t.Fatalf("path not relative:\n%s", m.prompts[0])
	}
	if !strings.Contains(m.prompts[0], "- xss: "+strings.Repeat("a", 200)+"\n") {
		t.Fatalf("note not cut to 200 characters:\n%s", m.prompts[0])
	}
	if !strings.Contains(m.prompts[0], "\n 1: line\n") {
		t.Fatalf("line numbers not padded:\n%s", m.prompts[0])
	}
}

func TestJudge_CRLFFileShowsNoCarriageReturns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.py")
	if err := os.WriteFile(p, []byte(strings.Repeat("line\r\n", 40)), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &fakeModel{reply: `{"selected_types": ["xss"], "line": null}`}
	JudgeSites(context.Background(), []report.Finding{
		{File: p, Line: 10, Type: "xss", Confidence: 0.9},
		{File: p, Line: 10, Type: "ssrf", Confidence: 0.9},
	}, "", m, zerolog.New(io.Discard))
	if strings.Contains(m.prompts[0], "\r") {
		t.Fatalf("prompt contains carriage returns:\n%q", m.prompts[0])
	}
}

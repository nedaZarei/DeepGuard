package reporting

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"

	"github.com/Neda-Zarei/deep-guard/internal/chunker"
	"github.com/Neda-Zarei/deep-guard/internal/report"
)

func TestSinkGate_KeepsFindingNearItsSink(t *testing.T) {
	p := writeSnapFixture(t)
	out, st := GateOnSinks([]report.Finding{find(p, 5, "sql_injection", "", 0.9)}, zerolog.Nop())
	if len(out) != 1 || st.Checked != 1 || st.Removed != 0 {
		t.Fatalf("expected kept, got %d findings, stats=%+v", len(out), st)
	}
}

func TestSinkGate_DropsFindingWithoutSinkNearby(t *testing.T) {
	p := writeSnapFixture(t)
	out, st := GateOnSinks([]report.Finding{find(p, 10, "sql_injection", "", 0.9)}, zerolog.Nop())
	if len(out) != 0 || st.Removed != 1 {
		t.Fatalf("expected dropped, got %d findings, stats=%+v", len(out), st)
	}
}

func TestSinkGate_DropsFindingWhoseSinkIsAnotherType(t *testing.T) {
	p := writeSnapFixture(t)
	out, _ := GateOnSinks([]report.Finding{find(p, 6, "command_injection", "", 0.9)}, zerolog.Nop())
	if len(out) != 0 {
		t.Fatalf("expected dropped, got %d findings", len(out))
	}
}

func TestSinkGate_PassesNonPythonFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app.js")
	if err := os.WriteFile(p, []byte("const x = 1;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, st := GateOnSinks([]report.Finding{find(p, 1, "sql_injection", "", 0.9)}, zerolog.Nop())
	if len(out) != 1 || st.Checked != 0 {
		t.Fatalf("expected passed through, got %d findings, stats=%+v", len(out), st)
	}
}

func TestSinkGate_PassesUnreadableFiles(t *testing.T) {
	out, st := GateOnSinks([]report.Finding{find("/no/such/file.py", 1, "xss", "", 0.9)}, zerolog.Nop())
	if len(out) != 1 || st.FileUnreadable != 1 {
		t.Fatalf("expected passed through, got %d findings, stats=%+v", len(out), st)
	}
}

func TestSinkInChunk_OnlyRejectsPythonChunksWithoutTheTypesSink(t *testing.T) {
	py := chunker.CodeChunk{FilePath: "/app/db.py", Source: "def get(i):\n    cur.execute(q + i)\n"}
	js := chunker.CodeChunk{FilePath: "/app/db.js", Source: "function get(i) { return 1 }\n"}
	for _, tc := range []struct {
		vulnType string
		chunk    chunker.CodeChunk
		want     bool
	}{
		{"sql_injection", py, true},
		{"command_injection", py, false},
		{"command_injection", js, true},
		{"general", py, true},
	} {
		if got := SinkInChunk(tc.vulnType, tc.chunk); got != tc.want {
			t.Errorf("SinkInChunk(%s, %s) = %v, want %v", tc.vulnType, tc.chunk.FilePath, got, tc.want)
		}
	}
}

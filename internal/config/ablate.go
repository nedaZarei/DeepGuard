package config

import (
	"os"
	"strings"
)

// Ablated reports whether a pipeline component is switched off for an ablation
// run via DEEPGUARD_ABLATE (comma-separated: rag, frameworks, ast, file, types).
// file sends whole files instead of functions; types sends one general prompt
// instead of the nine per-type prompts.
func Ablated(component string) bool {
	for _, c := range strings.Split(os.Getenv("DEEPGUARD_ABLATE"), ",") {
		if strings.TrimSpace(c) == component {
			return true
		}
	}
	return false
}

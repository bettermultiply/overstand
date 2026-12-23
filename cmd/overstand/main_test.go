package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"reflect"
	"strings"
	"testing"
)

func TestReorderFlagsFirst(t *testing.T) {
	boolFlags := map[string]bool{"--no-wait": true}
	got := reorderFlagsFirst([]string{"./my-ebpf-repo", "--cpus", "4", "--no-wait", "--memory=4096"}, boolFlags)
	want := []string{"--cpus", "4", "--no-wait", "--memory=4096", "./my-ebpf-repo"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPrintUsageIncludesImageAndSessionRouting(t *testing.T) {
	var buf bytes.Buffer
	printUsage(&buf)
	out := buf.String()
	for _, want := range []string{"--image", "OVERSTAND_IMAGE", "OVERSTAND_SESSION", "PI_SESSION_ID", "CODEX_THREAD_ID", "CLAUDE_CODE_SESSION_ID"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected top-level usage to mention %q, got:\n%s", want, out)
		}
	}
}

func TestUpHelpReturnsErrHelp(t *testing.T) {
	err := runUp(context.Background(), []string{"--help"})
	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("expected flag.ErrHelp from `up --help`, got %v", err)
	}
}

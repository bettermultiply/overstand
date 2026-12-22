package main

import (
	"reflect"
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

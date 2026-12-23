//go:build linux

package sandbox

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func currentProcessAncestors() []ProcessAnchor {
	var chain []ProcessAnchor
	seen := make(map[int]struct{})
	pid := os.Getppid()
	for len(chain) < 32 && pid > 1 {
		if _, dup := seen[pid]; dup {
			break
		}
		seen[pid] = struct{}{}
		anchor, ppid, err := readProcStat(pid)
		if err != nil {
			break
		}
		chain = append(chain, anchor)
		if ppid <= 1 {
			break
		}
		pid = ppid
	}
	return chain
}

func processAnchorAlive(a ProcessAnchor) bool {
	if a.PID <= 1 {
		return false
	}
	cur, _, err := readProcStat(a.PID)
	if err != nil {
		return false
	}
	return cur.StartTime == a.StartTime
}

// readProcStat parses /proc/<pid>/stat and returns ProcessAnchor and ppid.
// Format: pid (comm) state ppid pgrp session tty_nr tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime ...
func readProcStat(pid int) (ProcessAnchor, int, error) {
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ProcessAnchor{}, 0, err
	}
	return parseProcStat(pid, string(raw))
}

func parseProcStat(pid int, stat string) (ProcessAnchor, int, error) {
	lp := strings.IndexByte(stat, '(')
	rp := strings.LastIndexByte(stat, ')')
	if lp < 0 || rp <= lp || rp+2 >= len(stat) {
		return ProcessAnchor{}, 0, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	comm := stat[lp+1 : rp]
	fields := strings.Fields(stat[rp+2:])
	// fields[0]=state, fields[1]=ppid, ..., fields[19]=starttime (field 22 overall)
	if len(fields) < 20 {
		return ProcessAnchor{}, 0, fmt.Errorf("short /proc/%d/stat (%d fields)", pid, len(fields))
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return ProcessAnchor{}, 0, err
	}
	startTime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return ProcessAnchor{}, 0, err
	}
	return ProcessAnchor{
		PID:       pid,
		StartTime: startTime,
		Comm:      comm,
	}, ppid, nil
}

package main

import (
	"os"
	"strings"
)

func gateways() []string {
	raw, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	var out []string
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" && f[2] != "00000000" {
			out = append(out, f[0]+":"+f[2]+":"+f[6])
		}
	}
	return out
}

// Command xeldump is a validation helper for the native .xel reader. It reads
// one .xel file with the same code the parser uses and writes the reader
// protocol v1 (header, event rows, final) as JSONL to stdout, so the output
// can be compared like-for-like with the XELite helper's output. It never
// writes next to the input and never executes evidence content.
package main

import (
	"context"
	"fmt"
	"os"

	"tracefall/internal/parsers/mssqlxe"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: xeldump FILE.xel > out.jsonl")
		os.Exit(2)
	}
	if err := mssqlxe.DumpNativeXEL(context.Background(), os.Args[1], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "xeldump:", err)
		os.Exit(1)
	}
}

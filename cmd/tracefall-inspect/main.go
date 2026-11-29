// tracefall-inspect is a Linux read-only native NTFS image inspection tool.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"tracefall/internal/imageinspect"
)

func run(args []string, stderr io.Writer) error {
	var c imageinspect.Config
	flags := flag.NewFlagSet("tracefall-inspect", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&c.Image, "image", "", "source image first segment (read-only)")
	flags.StringVar(&c.Output, "output", "", "new output directory; parents must exist, no symlinks; existing target rejected")
	flags.IntVar(&c.Partition, "partition", 1, "partition.Read index (bare NTFS is 1)")
	flags.BoolVar(&c.Inventory, "inventory", true, "write full native named-record inventory JSONL; false for metadata/export only")
	flags.StringVar(&c.Selection, "selection", "", "external JSON {records:[IDs],paths:[exact paths],prefixes:[directory paths]}; exports all streams")
	flags.BoolVar(&c.Sparse, "sparse", false, "extent-only sparse export; preserve logical offsets, cap allocated bytes, no logical-stream SHA256")
	flags.Int64Var(&c.MaxBytes, "max-bytes", 64<<20, "maximum bytes per exported stream; over-cap is an error, never truncated")
	if e := flags.Parse(args); e != nil {
		return e
	}
	if c.Image == "" || c.Output == "" || c.Partition < 1 || c.MaxBytes < 1 || flags.NArg() != 0 {
		return fmt.Errorf("require -image and -output, positive -partition and -max-bytes, no positional arguments")
	}
	return imageinspect.Run(c)
}
func main() {
	if e := run(os.Args[1:], os.Stderr); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}

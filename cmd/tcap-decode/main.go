// Command tcap-decode offline-decodes captured gRPC traffic into JSON: one line per
// gRPC message, decoded via runtime-loaded .proto descriptors (no code generation).
//
// Usage:
//
//	tcap-decode --in <file|glob> --from records|raw --proto-path DIR [--well-known-path DIR] --out <file|->
//
// --from records reads tcap-rendered goreplay request records (files from gor
// --output-file, or the internal dump script's dumps). --from raw reads legacy gor
// binary-mode dumps, parsed by grpcdecode's legacy parser and driven through the
// adapter.
//
// This binary (and internal/grpcdecode, which it alone imports) is the only place in
// this module grpcurl, protoreflect and golang/snappy may be imported: the
// live-capture binary, cmd/tcap, must never depend on them (see
// TestTcapBinaryHasNoDecodeDeps).
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/sumanthkumarc/traffic-capture/internal/grpcdecode"
)

// wellKnownBaseURL is where --fetch-well-known downloads from (a test seam).
var wellKnownBaseURL = grpcdecode.DefaultWellKnownBaseURL

// hiddenFlags are registered but left out of --help: maintenance flags, not part of the
// decode interface.
var hiddenFlags = map[string]bool{"fetch-well-known": true}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Exit codes: 0 success, or --help/-h (usage to stdout); 1 the run completed but decoded nothing from a non-empty
// input, or the output destination (--out) failed partway through a write -- a
// decompression bomb or corrupt message in the input is never fatal (counted in the
// summary line instead), but a broken --out can never produce correct output for
// anything after the failure, so it stops immediately; 2 a usage/setup error (bad
// flags, no matching input, protos/well-known protos failed to load).
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tcap-decode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "input file or glob (required)")
	from := fs.String("from", "records", `input format: "records" or "raw"`)
	protoPath := fs.String("proto-path", "", "directory of .proto files (required)")
	wellKnownPath := fs.String("well-known-path", "", "directory of well-known .proto files (if unset: the well-known/ dir next to this binary, else downloaded to /tmp/well-known-protos; if missing: downloaded)")
	outPath := fs.String("out", "-", `output file, or "-" for stdout`)
	maxMessageBytes := fs.Int64("max-message-bytes", grpcdecode.DefaultMaxMessageBytes,
		"maximum size, in bytes, a single gRPC message may decompress to; captured traffic is untrusted, so a larger decompressed result is refused (counted as decompressErr) rather than allocated")
	// Hidden maintenance flag, used by build.sh to bundle the well-known protos into the
	// image: download them into DIR and exit, no capture input needed.
	fetchWellKnown := fs.String("fetch-well-known", "", "download the well-known protos into DIR and exit")
	// The usage is printed here rather than by the flag package, so --help/-h can send
	// it to stdout with exit 0 (same as tcap), while a bad flag gets the error and the
	// usage on stderr with exit 2.
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(fs, stdout)
			return 0
		}
		printUsage(fs, stderr)
		return 2
	}

	if *fetchWellKnown != "" {
		if err := grpcdecode.FetchWellKnown(*fetchWellKnown, wellKnownBaseURL); err != nil {
			fmt.Fprintf(stderr, "tcap-decode: fetch well-known protos: %v\n", err)
			return 2
		}
		fmt.Fprintf(stderr, "tcap-decode: fetched %d well-known protos into %s\n", len(grpcdecode.WellKnownFiles()), *fetchWellKnown)
		return 0
	}

	if *in == "" || *protoPath == "" {
		fmt.Fprintln(stderr, "tcap-decode: --in and --proto-path are required")
		return 2
	}
	if *from != "records" && *from != "raw" {
		fmt.Fprintf(stderr, "tcap-decode: --from must be \"records\" or \"raw\", got %q\n", *from)
		return 2
	}

	matches, err := inputFiles(*in)
	if err != nil {
		fmt.Fprintf(stderr, "tcap-decode: bad --in: %v\n", err)
		return 2
	}
	if len(matches) == 0 {
		fmt.Fprintf(stderr, "tcap-decode: --in %q matched no files\n", *in)
		return 2
	}

	wellKnownDir, err := grpcdecode.ResolveWellKnown(*wellKnownPath)
	if err != nil {
		fmt.Fprintf(stderr, "tcap-decode: well-known protos: %v\n", err)
		return 2
	}

	source, err := grpcdecode.LoadDescriptorSource(*protoPath, wellKnownDir)
	if err != nil {
		fmt.Fprintf(stderr, "tcap-decode: load protos: %v\n", err)
		return 2
	}

	var out io.Writer = stdout
	if *outPath != "-" {
		f, err := os.Create(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "tcap-decode: %v\n", err)
			return 2
		}
		defer f.Close()
		out = f
	}

	registry := grpcdecode.Default()
	var total grpcdecode.Counters
	nonEmpty := false

	for _, path := range matches {
		if fi, statErr := os.Stat(path); statErr == nil && fi.Size() > 0 {
			nonEmpty = true
		}
		f, err := os.Open(path)
		if err != nil {
			fmt.Fprintf(stderr, "tcap-decode: %v\n", err)
			return 2
		}
		var c grpcdecode.Counters
		if *from == "raw" {
			c, err = grpcdecode.DecodeRaw(f, source, registry, *maxMessageBytes, out)
		} else {
			c, err = grpcdecode.DecodeRecords(f, source, registry, *maxMessageBytes, out)
		}
		f.Close()
		total.Add(c)
		if err != nil {
			if errors.Is(err, grpcdecode.ErrOutputWrite) {
				fmt.Fprintf(stderr, "tcap-decode: %v\n", err)
				return 1
			}
			fmt.Fprintf(stderr, "tcap-decode: %s: %v\n", path, err)
			return 2
		}
	}

	fmt.Fprintf(stderr, "decoded=%d skipped=%d badEnvelope=%d unknownMethod=%d decompressErr=%d\n",
		total.Decoded, total.Skipped, total.BadEnvelope, total.UnknownMethod, total.DecompressErr)

	if total.Decoded == 0 && nonEmpty {
		return 1
	}
	return 0
}

// printUsage is the flag set's usage text minus hiddenFlags.
func printUsage(fs *flag.FlagSet, w io.Writer) {
	visible := flag.NewFlagSet(fs.Name(), flag.ContinueOnError)
	visible.SetOutput(w)
	fs.VisitAll(func(f *flag.Flag) {
		if !hiddenFlags[f.Name] {
			visible.Var(f.Value, f.Name, f.Usage)
			visible.Lookup(f.Name).DefValue = f.DefValue
		}
	})
	fmt.Fprintf(w, "Usage of %s:\n", fs.Name())
	visible.PrintDefaults()
}

// inputFiles expands --in as a glob; a literal path with no glob metacharacters that
// doesn't match (filepath.Glob never errors on "no matches") is tried directly, so a
// single exact filename works without relying on Glob's own matching semantics.
func inputFiles(in string) ([]string, error) {
	matches, err := filepath.Glob(in)
	if err != nil {
		return nil, err
	}
	if len(matches) == 0 {
		if _, statErr := os.Stat(in); statErr == nil {
			return []string{in}, nil
		}
	}
	return matches, nil
}

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/hdhw/pem-watch/internal/checker"
)

type fileReport struct {
	Path string `json:"path"`
	checker.Bundle
	Error string `json:"error,omitempty"`
}

type report struct {
	CheckedAt   time.Time    `json:"checked_at"`
	WarningDays int          `json:"warning_days"`
	OK          bool         `json:"ok"`
	Files       []fileReport `json:"files"`
}

func run(args []string, stdout, stderr io.Writer, now time.Time) int {
	flags := flag.NewFlagSet("pem-watch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	days := flags.Int("days", 30, "warn when expiry is within this many 24-hour days (0..36500)")
	jsonOutput := flags.Bool("json", false, "print public certificate metadata as JSON")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "pem-watch - a little offline certificate date lookout")
		fmt.Fprintln(stderr, "Usage: pem-watch [--days 30] [--json] file.pem [more.pem ...]")
		fmt.Fprintln(stderr, "Place options before filenames; use -- before a name starting with a dash.")
		flags.PrintDefaults()
		fmt.Fprintln(stderr, "Exit codes: 0 healthy, 1 certificate date findings, 2 input or usage error.")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if err := checker.ValidateDays(*days); err != nil {
		fmt.Fprintf(stderr, "pem-watch: %s\n", err)
		return 2
	}
	if flags.NArg() == 0 {
		flags.Usage()
		return 2
	}

	result := report{CheckedAt: now.UTC(), WarningDays: *days, OK: true, Files: []fileReport{}}
	exitCode := 0
	for _, filename := range flags.Args() {
		file := fileReport{Path: filename, Bundle: checker.Bundle{Certificates: []checker.Certificate{}}}
		data, err := os.ReadFile(filename)
		if err != nil {
			switch {
			case errors.Is(err, os.ErrNotExist):
				file.Error = "file not found"
			case errors.Is(err, os.ErrPermission):
				file.Error = "permission denied"
			default:
				file.Error = "unable to read file"
			}
		} else {
			file.Bundle, err = checker.Inspect(data, now, *days)
			if err != nil {
				file.Error = err.Error()
			}
		}
		if file.Error != "" {
			exitCode = 2
			result.OK = false
		}
		for _, certificate := range file.Certificates {
			if certificate.Status != "valid" {
				result.OK = false
				if exitCode == 0 {
					exitCode = 1
				}
			}
		}
		result.Files = append(result.Files, file)
	}

	if *jsonOutput {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(result); err != nil {
			fmt.Fprintln(stderr, "pem-watch: unable to write report")
			return 2
		}
	} else {
		fmt.Fprintf(stdout, "Checked at %s; warning window %d days\n", result.CheckedAt.Format(time.RFC3339), *days)
		for _, file := range result.Files {
			fmt.Fprintf(stdout, "\n%q\n", file.Path)
			for _, certificate := range file.Certificates {
				fmt.Fprintf(stdout, "  block %d: %s | subject %q | expires %s | %.2f days remaining\n",
					certificate.Block, certificate.Status, certificate.Subject,
					certificate.NotAfter.Format(time.RFC3339), certificate.DaysRemaining)
			}
			if file.IgnoredBlocks > 0 {
				fmt.Fprintf(stdout, "  %d noncertificate PEM block(s) ignored\n", file.IgnoredBlocks)
			}
			if file.Error != "" {
				fmt.Fprintf(stdout, "  error: %s\n", file.Error)
			}
		}
	}
	return exitCode
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now()))
}

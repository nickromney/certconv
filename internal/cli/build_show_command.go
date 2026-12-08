package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/spf13/cobra"
)

func buildShowCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	password := secretFlag{name: "password"}
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "show FILE",
		Short: "Show certificate summary",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedArgs, err := resolveInputArgs(cmd, args, 1, pathInput)
			if err != nil {
				return err
			}
			args = resolvedArgs

			if err := password.load(cmd); err != nil {
				return err
			}
			password.warnIfInline()

			path := resolvePath(args[0])
			if err := requireFile(path); err != nil {
				return err
			}

			s, err := fastSummary(path, password.value)
			if err != nil || s == nil {
				s, err = engine.Summary(context.Background(), path, password.value)
				if err != nil {
					return err
				}
			}

			if jsonOut {
				return writeJSON(cmd, s)
			}

			printSummaryHuman(s)
			return nil
		},
	}
	password.register(cmd, "p", "PFX password", "PFX password")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func fastSummary(path, password string) (*cert.CertSummary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	s, err := cert.SummaryFromBytesWithPassword(path, data, password)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, nil
	}
	if s.FileType == cert.FileTypeP7B {
		return nil, nil
	}

	s.File = path
	s.NotBefore = formatSummaryTimestamp(s.NotBefore)
	s.NotAfter = formatSummaryTimestamp(s.NotAfter)
	return s, nil
}

func formatSummaryTimestamp(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return t.UTC().Format("Jan _2 15:04:05 2006 GMT")
}

func printSummaryHuman(s *cert.CertSummary) {
	fmt.Fprintln(outStdout)
	kv("File", s.File)
	kv("Type", string(s.FileType))
	fmt.Fprintln(outStdout)

	if s.FileType == cert.FileTypeKey {
		kv("Key Type", string(s.KeyType))
	} else {
		if s.Subject != "" {
			kv("Subject", s.Subject)
		}
		if s.Issuer != "" {
			kv("Issuer", s.Issuer)
		}
		if s.NotBefore != "" {
			kv("Not Before", s.NotBefore)
		}
		if s.NotAfter != "" {
			kv("Not After", s.NotAfter)
		}
		// Keep the dates as they are for scripts; flag problems on their own line.
		if status := validityStatus(s, time.Now()); status != "" {
			kv("Status", status)
		}
		if s.Serial != "" {
			kv("Serial", s.Serial)
		}
	}
	fmt.Fprintln(outStdout)
}

// validityStatus describes a problem with the certificate's validity dates, or
// returns "" if there is none.
func validityStatus(s *cert.CertSummary, now time.Time) string {
	before, after := s.Validity(now)
	note := after
	if before.Invalid && !after.Invalid {
		note = before
	}
	if note.Text == "" {
		return ""
	}
	color := "\033[0;33m"
	if note.Invalid {
		color = "\033[0;31m"
	}
	return colorSeq(color) + note.Text + colorSeq("\033[0m")
}

func buildShowFullCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	password := secretFlag{name: "password"}
	cmd := &cobra.Command{
		Use:   "show-full FILE",
		Short: "Show full certificate details",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedArgs, err := resolveInputArgs(cmd, args, 1, pathInput)
			if err != nil {
				return err
			}
			args = resolvedArgs

			if err := password.load(cmd); err != nil {
				return err
			}
			password.warnIfInline()

			path := resolvePath(args[0])
			if err := requireFile(path); err != nil {
				return err
			}

			d, err := engine.Details(context.Background(), path, password.value)
			if err != nil {
				return err
			}

			fmt.Fprint(outStdout, d.RawText)
			return nil
		},
	}
	password.register(cmd, "p", "PFX password", "PFX password")
	return cmd
}

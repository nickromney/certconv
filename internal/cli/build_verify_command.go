package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/spf13/cobra"
)

func buildVerifyCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "verify CERT CA",
		Short: "Verify certificate chain",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedArgs, err := resolveInputArgs(cmd, args, 2, pathInput)
			if err != nil {
				return err
			}
			args = resolvedArgs

			certPath := resolvePath(args[0])
			caPath := resolvePath(args[1])
			if err := requireFile(certPath); err != nil {
				return err
			}
			if err := requireFile(caPath); err != nil {
				return err
			}

			if !jsonOut {
				step("Verifying certificate chain...")
			}
			result, err := engine.VerifyChain(context.Background(), certPath, caPath)
			if err != nil {
				return err
			}

			if jsonOut {
				return writeJSONVerdict(cmd, result, result.Valid)
			}

			if result.Valid {
				success("Certificate chain verified")
				return nil
			}

			errMsg("Chain verification failed")
			fmt.Fprintln(outStdout)
			printBlock("  " + result.Output + "\n")
			if result.Details != "" {
				fmt.Fprintln(outStdout)
				warn(result.Details)
			}
			return fmt.Errorf("verification failed")
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildMatchCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	keyPassword := secretFlag{name: "key-password"}
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "match CERT KEY",
		Short: "Check if key matches certificate",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedArgs, err := resolveInputArgs(cmd, args, 2, pathInput)
			if err != nil {
				return err
			}
			args = resolvedArgs

			if err := keyPassword.load(cmd); err != nil {
				return err
			}
			keyPassword.warnIfInline()

			certPath := resolvePath(args[0])
			keyPath := resolvePath(args[1])
			if err := requireFile(certPath); err != nil {
				return err
			}
			if err := requireFile(keyPath); err != nil {
				return err
			}

			if !jsonOut {
				step("Checking if key matches certificate...")
			}
			result, err := engine.MatchKeyToCert(context.Background(), certPath, keyPath, keyPassword.value)
			if err != nil {
				return err
			}

			if jsonOut {
				return writeJSONVerdict(cmd, result, result.Match)
			}

			if result.Match {
				success("Private key matches certificate")
				return nil
			}
			errMsg("Private key does NOT match certificate")
			return fmt.Errorf("key mismatch")
		},
	}
	keyPassword.register(cmd, "", "Private key password (for encrypted keys)", "private key password")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildExpiryCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	var days int
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "expiry CERT",
		Short: "Check certificate expiration",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedArgs, err := resolveInputArgs(cmd, args, 1, pathInput)
			if err != nil {
				return err
			}
			args = resolvedArgs
			if days < 0 {
				return &ExitError{Code: 2, Msg: "--days cannot be negative"}
			}

			path := resolvePath(args[0])
			if err := requireFile(path); err != nil {
				return err
			}

			result, err := engine.Expiry(context.Background(), path, days)
			if err != nil {
				return err
			}

			if jsonOut {
				return writeJSONVerdict(cmd, result, result.Valid)
			}

			info("Expiration: " + result.ExpiryDate)
			if result.Valid {
				success("Certificate valid for at least " + strconv.Itoa(days) + " more days")
				return nil
			}
			if result.NotYetValid {
				warn("Certificate is not valid yet")
				return fmt.Errorf("certificate not yet valid")
			}
			warn("Certificate expires within " + strconv.Itoa(days) + " days (or already expired)")
			return fmt.Errorf("certificate expiring")
		},
	}
	cmd.Flags().IntVar(&days, "days", 30, "Number of days to check")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

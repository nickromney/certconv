package cli

import (
	"context"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/spf13/cobra"
)

func buildToPFXCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	password := secretFlag{name: "password"}
	keyPassword := secretFlag{name: "key-password"}
	var ca string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "to-pfx CERT KEY OUTPUT",
		Short: "Convert PEM cert + key to PFX",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := resolveInputArgs(cmd, args, 3, pathInput)
			if err != nil {
				return err
			}

			// stdin can only be consumed once. Disallow sourcing both secrets from stdin.
			if password.fromStdin() && keyPassword.fromStdin() {
				return &ExitError{Code: 2, Msg: "only one secret may be read from stdin; use --password-file for one secret and --key-password-file for the other"}
			}
			if err := password.load(cmd); err != nil {
				return err
			}
			if err := keyPassword.load(cmd); err != nil {
				return err
			}
			// An unset variable or an empty file, most likely. The PFX would hold
			// the key with nothing to protect it.
			if password.given(cmd) && password.value == "" {
				return &ExitError{Code: 2, Msg: "the export password is empty (leave out the --password options to create a PFX with an empty password)"}
			}
			password.warnIfInline()
			keyPassword.warnIfInline()

			certPath, err := resolveFile(args[0])
			if err != nil {
				return err
			}
			keyPath, err := resolveFile(args[1])
			if err != nil {
				return err
			}
			caPath, err := resolveOptionalFile(ca)
			if err != nil {
				return err
			}
			output := args[2]

			if !jsonOut {
				step("Creating PFX...")
			}
			if err := engine.ToPFX(context.Background(), certPath, keyPath, output, password.value, caPath, keyPassword.value); err != nil {
				return err
			}
			noticeLeftOut(keyPath, true)
			return reportCreated(cmd, jsonOut, output)
		},
	}
	password.register(cmd, "p", "Export password (without any password option: an empty password)", "export password")
	keyPassword.register(cmd, "", "Private key password (for encrypted keys)", "private key password")
	cmd.Flags().StringVarP(&ca, "ca", "a", "", "CA bundle file")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildFromPFXCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	password := secretFlag{name: "password"}
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "from-pfx INPUT OUTDIR",
		Short: "Extract PEM from PFX",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := resolveInputArgs(cmd, args, 2, pathInput)
			if err != nil {
				return err
			}
			if err := password.load(cmd); err != nil {
				return err
			}
			password.warnIfInline()

			input, err := resolveFile(args[0])
			if err != nil {
				return err
			}

			if !jsonOut {
				step("Extracting from PFX...")
			}
			result, err := engine.FromPFX(context.Background(), input, args[1], password.value)
			if err != nil {
				return err
			}
			if jsonOut {
				return writeJSON(cmd, result)
			}
			success("Certificate: " + result.CertFile)
			success("Private key: " + result.KeyFile)
			if result.CAFile != "" {
				success("CA bundle: " + result.CAFile)
			}
			return nil
		},
	}
	password.register(cmd, "p", "PFX password", "PFX password")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildToDERCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	return buildDERConversion("to-der INPUT OUTPUT", "Convert PEM to DER", "Converting to DER...", engine.ToDER, pathInput)
}

func buildFromDERCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	return buildDERConversion("from-der INPUT OUTPUT", "Convert DER to PEM", "Converting to PEM...", engine.FromDER, pathInput)
}

// buildDERConversion builds the to-der/from-der pair, which differ only in
// their text and the engine call.
func buildDERConversion(
	use, short, progress string,
	convert func(ctx context.Context, input, output string, isKey bool, keyPassword string) error,
	pathInput *pathInputOptions,
) *cobra.Command {
	keyPassword := secretFlag{name: "key-password"}
	var isKey, jsonOut bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := resolveInputArgs(cmd, args, 2, pathInput)
			if err != nil {
				return err
			}
			if err := keyPassword.load(cmd); err != nil {
				return err
			}
			if isKey {
				keyPassword.warnIfInline()
			}

			input, err := resolveFile(args[0])
			if err != nil {
				return err
			}
			output := args[1]

			if !jsonOut {
				step(progress)
			}
			if err := convert(context.Background(), input, output, isKey, keyPassword.value); err != nil {
				return err
			}
			noticeLeftOut(input, isKey)
			return reportCreated(cmd, jsonOut, output)
		},
	}
	cmd.Flags().BoolVar(&isKey, "key", false, "Input is a private key")
	cmd.Flags().StringVar(&keyPassword.value, "key-password", "", "Private key password (for encrypted keys; only used with --key)")
	cmd.Flags().BoolVar(&keyPassword.stdin, "key-password-stdin", false, "Read private key password from stdin (only used with --key)")
	cmd.Flags().StringVar(&keyPassword.file, "key-password-file", "", "Read private key password from file (use '-' for stdin; only used with --key)")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildToBase64Command(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	return buildBase64Conversion("to-base64 INPUT OUTPUT", "Encode file to Base64", "Encoding to Base64...", engine.ToBase64, pathInput)
}

func buildFromBase64Command(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	return buildBase64Conversion("from-base64 INPUT OUTPUT", "Decode Base64 to file", "Decoding Base64...", engine.FromBase64, pathInput)
}

// buildBase64Conversion builds the to-base64/from-base64 pair.
func buildBase64Conversion(
	use, short, progress string,
	convert func(ctx context.Context, input, output string) error,
	pathInput *pathInputOptions,
) *cobra.Command {
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := resolveInputArgs(cmd, args, 2, pathInput)
			if err != nil {
				return err
			}
			input, err := resolveFile(args[0])
			if err != nil {
				return err
			}
			output := args[1]

			if !jsonOut {
				step(progress)
			}
			if err := convert(context.Background(), input, output); err != nil {
				return err
			}
			return reportCreated(cmd, jsonOut, output)
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

func buildCombineCommand(engine *cert.Engine, pathInput *pathInputOptions) *cobra.Command {
	keyPassword := secretFlag{name: "key-password"}
	var ca string
	var jsonOut bool
	cmd := &cobra.Command{
		Use:   "combine CERT KEY OUTPUT",
		Short: "Combine cert + key into single PEM",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			args, err := resolveInputArgs(cmd, args, 3, pathInput)
			if err != nil {
				return err
			}
			if err := keyPassword.load(cmd); err != nil {
				return err
			}
			keyPassword.warnIfInline()

			certPath, err := resolveFile(args[0])
			if err != nil {
				return err
			}
			keyPath, err := resolveFile(args[1])
			if err != nil {
				return err
			}
			caPath, err := resolveOptionalFile(ca)
			if err != nil {
				return err
			}
			output := args[2]

			if !jsonOut {
				step("Creating combined PEM...")
			}
			if err := engine.CombinePEM(context.Background(), certPath, keyPath, output, caPath, keyPassword.value); err != nil {
				return err
			}
			noticeNotCopied(certPath, keyPath, caPath)
			return reportCreated(cmd, jsonOut, output)
		},
	}
	cmd.Flags().StringVarP(&ca, "ca", "a", "", "CA bundle file")
	keyPassword.register(cmd, "", "Private key password (for encrypted keys)", "private key password")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output JSON")
	return cmd
}

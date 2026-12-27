package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/nickromney/certconv/internal/cert"
	"github.com/spf13/cobra"
)

type BuildInfo struct {
	Version   string
	BuildTime string
	GitCommit string
}

type pathInputOptions struct {
	pathStdin  bool
	path0Stdin bool
}

// NewRootCmd creates the cobra root command with all subcommands.
// The runTUI function is called when no subcommand is given.
func NewRootCmd(engine *cert.Engine, runTUI func(startDir string) error, buildInfo BuildInfo) *cobra.Command {
	var (
		flagTUI                 bool
		flagNoColor             bool
		flagASCII               bool
		flagPlain               bool
		flagQuiet               bool
		flagNoWarnInlineSecrets bool
		pathInput               pathInputOptions
		quickDER                bool
		quickPassword           = secretFlag{name: "password"}
		quickKeyPassword        = secretFlag{name: "key-password"}
	)

	root := &cobra.Command{}
	root.Use = "certconv [FILE]"
	root.Short = "Non-invasive certificate inspection and format conversion tool"
	root.Long = "certconv is a local-first certificate toolkit with an interactive TUI and a script-friendly CLI. Inspect certificate/key files, verify chains, and convert between PEM, DER, PFX/P12, and Base64. It does not generate new certificates or call remote services."
	root.Args = cobra.MaximumNArgs(1)
	root.RunE = func(cmd *cobra.Command, args []string) error {
		if quickDER {
			if flagTUI {
				return &ExitError{Code: 2, Msg: "--der cannot be used with --tui"}
			}
			return runQuickDER(cmd, engine, args, &quickPassword, &quickKeyPassword)
		}

		if len(args) > 0 {
			startPath, err := resolveTUIArg(args)
			if err != nil {
				return err
			}
			if flagTUI || isInteractiveTTY() {
				if !isInteractiveTTY() {
					return &ExitError{Code: 2, Msg: "TUI requires a TTY (interactive stdin/stdout)"}
				}
				if runTUI != nil {
					return runTUI(startPath)
				}
				return fmt.Errorf("TUI is not available")
			}
			return runAutoPathAction(cmd, engine, startPath)
		}

		if flagTUI {
			if !isInteractiveTTY() {
				return &ExitError{Code: 2, Msg: "TUI requires a TTY (interactive stdin/stdout)"}
			}
			if runTUI != nil {
				return runTUI("")
			}
			return fmt.Errorf("TUI is not available")
		}

		// No subcommand: only auto-launch TUI when interactive.
		if !isInteractiveTTY() {
			_ = cmd.Help()
			return &ExitError{Code: 2, Silent: true}
		}
		if runTUI != nil {
			return runTUI("")
		}
		return cmd.Help()
	}
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		// Treat --tui as an alias for `certconv tui`. If a subcommand is used,
		// error rather than silently ignoring it.
		if flagTUI && cmd != root {
			return &ExitError{Code: 2, Msg: "--tui cannot be used with subcommands (use: certconv tui)"}
		}
		if quickDER && cmd != root {
			return &ExitError{Code: 2, Msg: "--der is only valid without subcommands"}
		}
		if pathInput.pathStdin && pathInput.path0Stdin {
			return &ExitError{Code: 2, Msg: "use only one of --path-stdin or --path0-stdin"}
		}
		// Default to human-friendly output when interactive, and sane/log-friendly
		// output when piped.
		isTTY := isTerminalFn(os.Stdout)
		color := isTTY
		if flagNoColor || flagPlain {
			color = false
		}
		if strings.TrimSpace(os.Getenv("NO_COLOR")) != "" {
			color = false
		}
		if strings.TrimSpace(os.Getenv("TERM")) == "dumb" {
			color = false
		}

		unicode := isTTY
		if flagASCII || flagPlain {
			unicode = false
		}
		setOutputOptions(cmd.OutOrStdout(), cmd.ErrOrStderr(), outputOptions{color: color, unicode: unicode, quiet: flagQuiet})
		setInlineSecretWarnings(!flagNoWarnInlineSecrets)
		return nil
	}
	root.Version = buildInfo.Version + "\nbuild_time: " + buildInfo.BuildTime + "\ngit_commit: " + buildInfo.GitCommit
	root.SetVersionTemplate("certconv {{.Version}}\n")
	root.SilenceUsage = true
	root.SilenceErrors = true
	defaultHelp := root.HelpTemplate()
	root.SetHelpTemplate(defaultHelp + `
Running certconv with no arguments launches the interactive TUI when
stdin and stdout are a TTY. Use subcommands for scripting and pipelines.
`)

	root.PersistentFlags().BoolVar(&flagTUI, "tui", false, "Launch the interactive TUI")
	root.PersistentFlags().BoolVar(&flagNoColor, "no-color", false, "Disable ANSI color output")
	root.PersistentFlags().BoolVar(&flagASCII, "ascii", false, "Use ASCII-only output (no Unicode glyphs)")
	root.PersistentFlags().BoolVarP(&flagQuiet, "quiet", "q", false, "Suppress status output (errors still print)")
	root.PersistentFlags().BoolVar(&flagPlain, "plain", false, "Plain output (implies --no-color and --ascii)")
	root.PersistentFlags().BoolVar(&flagNoWarnInlineSecrets, "no-warn-inline-secrets", false, "Disable warnings for inline secret flags")
	root.PersistentFlags().BoolVar(&pathInput.pathStdin, "path-stdin", false, "Read missing path args from stdin (newline-delimited)")
	root.PersistentFlags().BoolVar(&pathInput.path0Stdin, "path0-stdin", false, "Read missing path args from stdin (NUL-delimited)")
	root.Flags().BoolVarP(&quickDER, "der", "d", false, "Quick convert FILE to DER and write bytes to stdout")
	quickPassword.register(root, "", "Password for quick conversion when reading PFX input", "quick-conversion password")
	quickKeyPassword.register(root, "", "Private key password for quick conversion when reading key input", "quick-conversion key password")

	root.AddCommand(
		buildTUICommand(runTUI),
		buildShowCommand(engine, &pathInput),
		buildShowFullCommand(engine, &pathInput),
		buildVerifyCommand(engine, &pathInput),
		buildMatchCommand(engine, &pathInput),
		buildExpiryCommand(engine, &pathInput),
		buildToPFXCommand(engine, &pathInput),
		buildFromPFXCommand(engine, &pathInput),
		buildToDERCommand(engine, &pathInput),
		buildFromDERCommand(engine, &pathInput),
		buildToBase64Command(engine, &pathInput),
		buildFromBase64Command(engine, &pathInput),
		buildCombineCommand(engine, &pathInput),
		buildFromP7BCommand(engine, &pathInput),
		buildLintCommand(&pathInput),
		buildChainCommand(&pathInput),
		buildDoctorCommand(),
		buildLocalCACommand(),
		buildVersionCommand(buildInfo),
	)

	return root
}

// runQuickDER implements "certconv --der FILE": DER bytes to stdout.
func runQuickDER(cmd *cobra.Command, engine *cert.Engine, args []string, password, keyPassword *secretFlag) error {
	if len(args) != 1 {
		return &ExitError{Code: 2, Msg: "certconv --der requires exactly 1 FILE argument"}
	}
	stdout := cmd.OutOrStdout()
	if f, ok := stdout.(*os.File); ok && isTerminalFn(f) {
		return &ExitError{Code: 2, Msg: "--der writes binary data, which can corrupt a terminal (redirect it: certconv FILE --der > out.der)"}
	}
	if err := password.load(cmd); err != nil {
		return err
	}
	if err := keyPassword.load(cmd); err != nil {
		return err
	}
	password.warnIfInline()
	keyPassword.warnIfInline()

	input, err := resolveFile(args[0])
	if err != nil {
		return err
	}
	out, err := engine.DERBytes(context.Background(), input, password.value, keyPassword.value)
	if err != nil {
		return err
	}
	_, err = stdout.Write(out)
	return err
}

func buildTUICommand(runTUI func(startDir string) error) *cobra.Command {
	return &cobra.Command{
		Use:   "tui [PATH]",
		Short: "Launch the interactive TUI",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !isInteractiveTTY() {
				return &ExitError{Code: 2, Msg: "TUI requires a TTY (interactive stdin/stdout)"}
			}
			if runTUI == nil {
				return fmt.Errorf("TUI is not available")
			}
			startPath, err := resolveTUIArg(args)
			if err != nil {
				return err
			}
			return runTUI(startPath)
		},
	}
}

func buildVersionCommand(buildInfo BuildInfo) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show build information",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printBlock("certconv " + buildInfo.Version + "\n" +
				"build_time: " + buildInfo.BuildTime + "\n" +
				"git_commit: " + buildInfo.GitCommit + "\n")
		},
	}
}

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

// rootOptions holds the flags declared on the root command.
type rootOptions struct {
	tui                 bool
	noColor             bool
	ascii               bool
	plain               bool
	quiet               bool
	noWarnInlineSecrets bool
	pathInput           pathInputOptions
	quickDER            bool
	quickPassword       secretFlag
	quickKeyPassword    secretFlag
}

// check refuses flags that do not go together. onRoot is false when a subcommand
// is running.
func (o *rootOptions) check(onRoot bool) error {
	switch {
	case o.tui && !onRoot:
		// --tui is an alias for `certconv tui`: say so rather than ignore it.
		return &ExitError{Code: 2, Msg: "--tui cannot be used with subcommands (use: certconv tui)"}
	case o.quickDER && !onRoot:
		return &ExitError{Code: 2, Msg: "--der is only valid without subcommands"}
	case o.pathInput.pathStdin && o.pathInput.path0Stdin:
		return &ExitError{Code: 2, Msg: "use only one of --path-stdin or --path0-stdin"}
	}
	return nil
}

// output defaults to human-friendly output when interactive, and sane/log-friendly
// output when piped.
func (o *rootOptions) output() outputOptions {
	isTTY := isTerminalFn(os.Stdout)
	return outputOptions{
		color:   isTTY && !o.noColor && !o.plain && !envRefusesColor(),
		unicode: isTTY && !o.ascii && !o.plain,
		quiet:   o.quiet,
	}
}

func envRefusesColor() bool {
	return strings.TrimSpace(os.Getenv("NO_COLOR")) != "" || strings.TrimSpace(os.Getenv("TERM")) == "dumb"
}

// run is certconv without a subcommand.
func (o *rootOptions) run(cmd *cobra.Command, engine *cert.Engine, runTUI func(startDir string) error, args []string) error {
	if o.quickDER {
		if o.tui {
			return &ExitError{Code: 2, Msg: "--der cannot be used with --tui"}
		}
		return runQuickDER(cmd, engine, args, &o.quickPassword, &o.quickKeyPassword)
	}

	if len(args) > 0 {
		startPath, err := resolveTUIArg(args)
		if err != nil {
			return err
		}
		if o.tui || isInteractiveTTY() {
			return launchTUI(runTUI, startPath)
		}
		return runAutoPathAction(cmd, engine, startPath)
	}

	if o.tui {
		return launchTUI(runTUI, "")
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

// checkTUI reports why the TUI cannot start, if it cannot.
func checkTUI(runTUI func(startDir string) error) error {
	if !isInteractiveTTY() {
		return &ExitError{Code: 2, Msg: "TUI requires a TTY (interactive stdin/stdout)"}
	}
	if runTUI == nil {
		return fmt.Errorf("TUI is not available")
	}
	return nil
}

func launchTUI(runTUI func(startDir string) error, startPath string) error {
	if err := checkTUI(runTUI); err != nil {
		return err
	}
	return runTUI(startPath)
}

// NewRootCmd creates the cobra root command with all subcommands.
// The runTUI function is called when no subcommand is given.
func NewRootCmd(engine *cert.Engine, runTUI func(startDir string) error, buildInfo BuildInfo) *cobra.Command {
	opts := &rootOptions{
		quickPassword:    secretFlag{name: "password"},
		quickKeyPassword: secretFlag{name: "key-password"},
	}

	root := &cobra.Command{}
	root.Use = "certconv [FILE]"
	root.Short = "Non-invasive certificate inspection and format conversion tool"
	root.Long = "certconv is a local-first certificate toolkit with an interactive TUI and a script-friendly CLI. Inspect certificate/key files, verify chains, and convert between PEM, DER, PFX/P12, and Base64. It does not generate new certificates or call remote services."
	root.Args = cobra.MaximumNArgs(1)
	root.RunE = func(cmd *cobra.Command, args []string) error {
		return opts.run(cmd, engine, runTUI, args)
	}
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		if err := opts.check(cmd == root); err != nil {
			return err
		}
		setOutputOptions(cmd.OutOrStdout(), cmd.ErrOrStderr(), opts.output())
		setInlineSecretWarnings(!opts.noWarnInlineSecrets)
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

	root.PersistentFlags().BoolVar(&opts.tui, "tui", false, "Launch the interactive TUI")
	root.PersistentFlags().BoolVar(&opts.noColor, "no-color", false, "Disable ANSI color output")
	root.PersistentFlags().BoolVar(&opts.ascii, "ascii", false, "Use ASCII-only output (no Unicode glyphs)")
	root.PersistentFlags().BoolVarP(&opts.quiet, "quiet", "q", false, "Suppress status output (errors still print)")
	root.PersistentFlags().BoolVar(&opts.plain, "plain", false, "Plain output (implies --no-color and --ascii)")
	root.PersistentFlags().BoolVar(&opts.noWarnInlineSecrets, "no-warn-inline-secrets", false, "Disable warnings for inline secret flags")
	root.PersistentFlags().BoolVar(&opts.pathInput.pathStdin, "path-stdin", false, "Read missing path args from stdin (newline-delimited)")
	root.PersistentFlags().BoolVar(&opts.pathInput.path0Stdin, "path0-stdin", false, "Read missing path args from stdin (NUL-delimited)")
	root.Flags().BoolVarP(&opts.quickDER, "der", "d", false, "Quick convert FILE to DER and write bytes to stdout")
	opts.quickPassword.register(root, "", "Password for quick conversion when reading PFX input", "quick-conversion password")
	opts.quickKeyPassword.register(root, "", "Private key password for quick conversion when reading key input", "quick-conversion key password")

	root.AddCommand(
		buildTUICommand(runTUI),
		buildShowCommand(engine, &opts.pathInput),
		buildShowFullCommand(engine, &opts.pathInput),
		buildVerifyCommand(engine, &opts.pathInput),
		buildMatchCommand(engine, &opts.pathInput),
		buildExpiryCommand(engine, &opts.pathInput),
		buildToPFXCommand(engine, &opts.pathInput),
		buildFromPFXCommand(engine, &opts.pathInput),
		buildToDERCommand(engine, &opts.pathInput),
		buildFromDERCommand(engine, &opts.pathInput),
		buildToBase64Command(engine, &opts.pathInput),
		buildFromBase64Command(engine, &opts.pathInput),
		buildCombineCommand(engine, &opts.pathInput),
		buildFromP7BCommand(engine, &opts.pathInput),
		buildLintCommand(&opts.pathInput),
		buildChainCommand(&opts.pathInput),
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
	if ft, err := cert.DetectType(input); err == nil {
		switch ft {
		case cert.FileTypeCert, cert.FileTypeCombined:
			noticeLeftOut(input, false)
		case cert.FileTypeKey:
			noticeLeftOut(input, true)
		}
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
			if err := checkTUI(runTUI); err != nil {
				return err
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

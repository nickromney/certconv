package tui

import (
	"github.com/nickromney/certconv/internal/cert"
)

// FileSelectedMsg is sent when a file is activated/selected (enter, or external picker).
type FileSelectedMsg struct {
	Path string
}

// FileFocusedMsg is sent when the cursor moves onto a file in the file pane.
// The app may debounce this to avoid doing expensive work on every key repeat.
type FileFocusedMsg struct {
	Path string
}

// FileFocusDebouncedMsg is sent after the debounce timer fires.
type FileFocusDebouncedMsg struct {
	Path string
	Seq  int
}

// CertSummaryMsg carries the parsed cert summary.
type CertSummaryMsg struct {
	Path      string
	Selection int    // which selection of the file it was loaded for
	Password  string // the PFX password it was loaded with
	Summary   *cert.CertSummary
	Err       error
}

// StatusMsg sets a temporary status message in the status bar.
type StatusMsg struct {
	Text  string
	IsErr bool
}

// ActionResultMsg is sent when an action completes.
type ActionResultMsg struct {
	Path      string
	Selection int // which selection of the file it was run for
	Message   string
	IsErr     bool
	Details   string
}

// ToastMsg shows a centred overlay. Sticky toasts stay visible until dismissed.
type ToastMsg struct {
	Text   string
	Sticky bool
}

// ToastDismissMsg clears the toast overlay.
type ToastDismissMsg struct{}

// RefreshFilesMsg tells the file pane to refresh its listing.
type RefreshFilesMsg struct{}

// AutoKeyMatchMsg carries the result of opportunistic key matching.
type AutoKeyMatchMsg struct {
	CertPath  string
	Selection int    // which selection of the certificate the search was for
	KeyPath   string // empty if no match found
	Err       error
}

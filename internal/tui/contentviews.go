package tui

// The content pane's views, one row each.
//
// Model calls selectFile, cycle, invalidate and finish. Everything about a view
// is in its row of contentViews; everything about its load is in its viewState.
// A load takes a snapshot of what it is made from (viewInputs) and is numbered,
// so a result that arrives after its view was invalidated is dropped.

import (
	"context"
	"path/filepath"
	"slices"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/nickromney/certconv/internal/cert"
)

// viewInputs is a snapshot of what a view is made from. Model takes it anew for
// each call, so loads never read Model state while Update changes it.
type viewInputs struct {
	ctx           context.Context
	engine        *cert.Engine
	path          string
	fileType      cert.FileType
	password      string
	passwordKnown bool // password was entered, even if empty
	emptyRejected bool
	keyPath       string
	wrapWidth     int
}

type viewNeeds uint8

const (
	needsPassword viewNeeds = 1 << iota
	needsKey
)

// viewBody is a loaded view. With a note, the text is wrapped for display and
// the note shown below it; copying always gives the text alone.
type viewBody struct{ text, note string }

type viewSpec struct {
	title     string
	copyLabel string
	types     []cert.FileType                           // file types that offer it; nil means all
	when      func(cp *contentPane, in viewInputs) bool // further condition for offering it
	preload   bool                                      // load it before it is visited
	needs     viewNeeds                                 // what invalidates it
	load      func(in viewInputs) (viewBody, error)
	command   func(in viewInputs) (string, error)

	// Only the Details pair uses these.
	preloadTypes []cert.FileType // narrows preload; nil means every type that offers it
	from         contentPaneMode // with derive: the view this one is made from
	derive       func(string) string
	lastAction   bool // the last action's output is appended
}

var pemCertTypes = []cert.FileType{cert.FileTypeCert, cert.FileTypeCombined}

// contentViews is in cycling order.
var contentViews = [contentPaneModeCount]viewSpec{
	contentPaneModeContent: {
		title: "Content", copyLabel: "File content",
		load:    loadRawView,
		command: func(in viewInputs) (string, error) { return rawContentOutputCommand(in.path), nil },
	},
	contentPaneModeDetails: {
		title: "Details", copyLabel: "Details",
		preload:      true,
		preloadTypes: []cert.FileType{cert.FileTypeCert, cert.FileTypeCombined, cert.FileTypeDER, cert.FileTypePublicKey},
		needs:        needsPassword,
		load:         loadDetailsView,
		command:      opensslDetailsCommand,
		lastAction:   true,
	},
	contentPaneModeDetailsNoBag: {
		title: "Details (No Bag Attributes)", copyLabel: "Details (no bag attributes)",
		// Only offered when it differs from Details.
		when: func(cp *contentPane, _ viewInputs) bool {
			details := cp.views[contentPaneModeDetails].body.text
			return stripBagAttributes(details) != details
		},
		command:    opensslDetailsNoBagCommand,
		from:       contentPaneModeDetails,
		derive:     stripBagAttributes,
		lastAction: true,
	},
	contentPaneModeParsed: {
		title: "Parsed Certificate", copyLabel: "Parsed certificate",
		types:   []cert.FileType{cert.FileTypeCert, cert.FileTypeCombined, cert.FileTypeDER, cert.FileTypePFX},
		needs:   needsPassword,
		load:    loadParsedView,
		command: opensslDetailsCommand,
	},
	contentPaneModeModulus: {
		title: "RSA Modulus", copyLabel: "RSA modulus",
		types:   []cert.FileType{cert.FileTypeCert, cert.FileTypeCombined, cert.FileTypeDER, cert.FileTypeKey},
		needs:   needsKey,
		load:    loadModulusView,
		command: opensslModulusCommand,
	},
	contentPaneModeOneLine: {
		title: "Content (One Line)", copyLabel: "One-line content",
		preload: true,
		load:    loadOneLineView,
		command: func(in viewInputs) (string, error) { return oneLineOutputCommand(in.path), nil },
	},
	contentPaneModeBase64: {
		title: "Content (Base64)", copyLabel: "Base64",
		preload: true,
		load:    loadBase64View,
		command: opensslBase64Command,
	},
	contentPaneModeDERBase64: {
		title: "DER (Base64)", copyLabel: "DER base64",
		types:   pemCertTypes,
		preload: true,
		load:    loadDERBase64View,
		command: opensslDERBase64Command,
	},
	contentPaneModePFXBase64: {
		title: "PFX (Base64)", copyLabel: "PFX base64",
		types:   pemCertTypes,
		when:    func(_ *contentPane, in viewInputs) bool { return in.keyPath != "" },
		preload: true,
		needs:   needsKey,
		load:    loadPFXBase64View,
		command: opensslPFXBase64Command,
	},
}

type viewStatus int

const (
	viewMissing viewStatus = iota
	viewLoading
	viewReady
	viewFailed // loaded again on the next visit
)

type viewState struct {
	status viewStatus
	load   int // the load whose result this view is waiting for
	body   viewBody
	err    error
}

// viewLoadedMsg carries the outcome of one load of one view.
type viewLoadedMsg struct {
	view contentPaneMode
	load int
	body viewBody
	err  error
}

// loadedBy gives the view whose load fills m: itself, except for a derived view.
func (m contentPaneMode) loadedBy() contentPaneMode {
	if contentViews[m].derive != nil {
		return contentViews[m].from
	}
	return m
}

func (cp *contentPane) offers(mode contentPaneMode, in viewInputs) bool {
	v := &contentViews[mode]
	return (v.types == nil || slices.Contains(v.types, in.fileType)) && (v.when == nil || v.when(cp, in))
}

func (cp *contentPane) preloads(mode contentPaneMode, in viewInputs) bool {
	v := &contentViews[mode]
	return v.preload && cp.offers(mode, in) && (v.preloadTypes == nil || slices.Contains(v.preloadTypes, in.fileType))
}

// start loads a view. A result still on its way for the same view is ignored.
func (cp *contentPane) start(mode contentPaneMode, in viewInputs) tea.Cmd {
	cp.loads++
	id, load := cp.loads, contentViews[mode].load
	cp.views[mode] = viewState{status: viewLoading, load: id}
	if cp.mode.loadedBy() == mode {
		cp.refreshViewport(true)
	}
	return func() tea.Msg {
		body, err := load(in)
		return viewLoadedMsg{view: mode, load: id, body: body, err: err}
	}
}

// selectFile forgets the previous file and loads the new one's content, and
// with preload the views that are prepared before they are visited.
func (cp *contentPane) selectFile(in viewInputs, preload bool) tea.Cmd {
	cp.views = [contentPaneModeCount]viewState{}
	cp.lastActionText, cp.lastActionIsErr = "", false
	cp.fileName = filepath.Base(in.path)
	cp.mode = contentPaneModeContent
	cmds := []tea.Cmd{cp.start(contentPaneModeContent, in)}
	for mode := range contentPaneModeCount {
		if preload && cp.preloads(mode, in) {
			cmds = append(cmds, cp.start(mode, in))
		}
	}
	return tea.Batch(cmds...)
}

// cycle shows the next or previous view the file offers, loading it if needed.
func (cp *contentPane) cycle(next bool, in viewInputs) tea.Cmd {
	var modes []contentPaneMode
	for mode := range contentPaneModeCount {
		if cp.offers(mode, in) {
			modes = append(modes, mode)
		}
	}
	step := 1
	if !next {
		step = len(modes) - 1
	}
	at := max(0, slices.Index(modes, cp.mode))
	cp.SetMode(modes[(at+step)%len(modes)])

	mode := cp.mode.loadedBy()
	if s := cp.views[mode].status; s == viewReady || s == viewLoading {
		return nil
	}
	return cp.start(mode, in)
}

// invalidate forgets the views made from something that has changed, and loads
// again the visible one and any that are prepared before they are visited.
func (cp *contentPane) invalidate(changed viewNeeds, in viewInputs) tea.Cmd {
	var cmds []tea.Cmd
	for mode := range contentPaneModeCount {
		if contentViews[mode].needs&changed == 0 {
			continue
		}
		cp.views[mode] = viewState{}
		if cp.preloads(mode, in) || cp.mode.loadedBy() == mode {
			cmds = append(cmds, cp.start(mode, in))
		}
	}
	return tea.Batch(cmds...)
}

// finish stores a load's outcome. It reports false for one that no longer
// matters: another file is selected, or the view was invalidated meanwhile.
func (cp *contentPane) finish(msg viewLoadedMsg) bool {
	st := &cp.views[msg.view]
	if st.status != viewLoading || st.load != msg.load {
		return false
	}
	st.status, st.body, st.err = viewReady, msg.body, msg.err
	if msg.err != nil {
		st.status = viewFailed
	}
	if cp.mode.loadedBy() == msg.view {
		cp.refreshViewport(true)
	}
	return true
}

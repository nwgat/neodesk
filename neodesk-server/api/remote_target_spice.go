package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"image"
	"image/png"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/neodeskapp/neodesk/neodesk-server/db"
	"github.com/neodeskapp/neodesk/neodesk-server/internal/spice"
)

const (
	spiceFrameInterval = 33 * time.Millisecond // ~30 fps max push rate
	spiceBlobChunkSize = 6000                  // base64 characters per Guacamole blob instruction
	spiceCursorLayer   = -1
)

// spiceGuacArgs are advertised to the browser during the Guacamole handshake.
var spiceGuacArgs = []string{
	"VERSION_1_5_0",
	"hostname",
	"port",
	"password",
	"width",
	"height",
	"dpi",
	"read-only",
	"disable-copy",
	"disable-paste",
}

// handleRemoteTargetSPICE bridges a browser WebSocket speaking Guacamole text
// instructions to a SPICE server using the pure-Go client in internal/spice.
// It runs inside neodesk-server without guacd or CGO dependencies.
func (s *Server) handleRemoteTargetSPICE(w http.ResponseWriter, r *http.Request, target *db.RemoteTarget, originalHost, resolvedHost string, limits remoteTargetLimits) {
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return
	}
	defer ws.CloseNow()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	bridge := newSPICEGuacBridge(ctx, ws, target, originalHost, resolvedHost, limits, s.remoteTargetPassword)
	defer bridge.Close()

	if err := bridge.Run(); err != nil {
		log.Printf("[remote-target] spice session to %s ended: %v", target.ID, err)
	}
	_ = ws.Close(websocket.StatusNormalClosure, "session ended")
}

type spiceConnector struct {
	pinnedAddr string
	serverName string
	tlsMode    string
	certFP     string
}

func (c *spiceConnector) SpiceConnect(_ bool) (net.Conn, error) {
	if c.tlsMode == "disabled" {
		if c.certFP != "" {
			return nil, &remoteTargetCertificateError{reason: "TLS encryption is off for this target, so its trusted certificate can't be checked."}
		}
		return net.DialTimeout("tcp", c.pinnedAddr, remoteTargetDialTimeout)
	}
	conn, err := c.dialTLS()
	if err != nil {
		if c.tlsMode == "preferred" && c.certFP == "" {
			return net.DialTimeout("tcp", c.pinnedAddr, remoteTargetDialTimeout)
		}
		return nil, err
	}
	return conn, nil
}

func (c *spiceConnector) dialTLS() (net.Conn, error) {
	dialer := &net.Dialer{Timeout: remoteTargetDialTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", c.pinnedAddr, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         c.serverName,
		InsecureSkipVerify: true, //nolint:gosec // verified immediately below against fingerprint or system CAs
	})
	if err != nil {
		return nil, fmt.Errorf("TLS with the computer failed: %w", err)
	}
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("the computer shows no certificate")
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	if c.certFP != "" {
		want := strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.ToLower(c.certFP))
		if fingerprint != want {
			_ = conn.Close()
			return nil, &remoteTargetCertificateError{reason: "The computer's certificate is not the trusted one."}
		}
		return conn, nil
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: c.serverName, Intermediates: intermediates}); err != nil {
		_ = conn.Close()
		return nil, &remoteTargetCertificateError{reason: "The computer's certificate is not trusted.", fingerprint: fingerprint}
	}
	return conn, nil
}

type spiceGuacBridge struct {
	ctx        context.Context
	cancel     context.CancelFunc
	ws         *websocket.Conn
	writeMu    sync.Mutex
	target     *db.RemoteTarget
	limits     remoteTargetLimits
	connector  *spiceConnector
	loadSecret func(*db.RemoteTarget) (string, error)

	streamSeq atomic.Uint64

	mu         sync.Mutex
	client     *spice.Client
	inputs     *spice.ChInputs
	main       *spice.ChMain
	lastBtn    int
	screen     image.Image
	lastWidth  int
	lastHeight int
	dirty      atomic.Bool
	frameCh    chan struct{}
	clipText   string
	clipStream map[string]*strings.Builder
	started    bool
}

func newSPICEGuacBridge(
	ctx context.Context,
	ws *websocket.Conn,
	target *db.RemoteTarget,
	originalHost, resolvedHost string,
	limits remoteTargetLimits,
	loadSecret func(*db.RemoteTarget) (string, error),
) *spiceGuacBridge {
	cctx, cancel := context.WithCancel(ctx)
	return &spiceGuacBridge{
		ctx:    cctx,
		cancel: cancel,
		ws:     ws,
		target: target,
		limits: limits,
		connector: &spiceConnector{
			pinnedAddr: net.JoinHostPort(resolvedHost, strconv.Itoa(target.Port)),
			serverName: originalHost,
			tlsMode:    target.TLSMode,
			certFP:     target.CertFingerprint,
		},
		loadSecret: loadSecret,
		frameCh:    make(chan struct{}, 1),
		clipStream: make(map[string]*strings.Builder),
	}
}

func (b *spiceGuacBridge) Close() {
	b.cancel()
	b.mu.Lock()
	cl := b.client
	b.client = nil
	b.inputs = nil
	b.main = nil
	b.mu.Unlock()
	if cl != nil {
		_ = cl.Close()
	}
}

func (b *spiceGuacBridge) send(opcode string, args ...string) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(b.ctx, remoteTargetCheckTimeout)
	defer cancel()
	return b.ws.Write(wctx, websocket.MessageText, encodeGuacInstruction(guacInstruction{opcode: opcode, args: args}))
}

func (b *spiceGuacBridge) sendError(message string) {
	_ = b.send("error", message, "515")
}

func (b *spiceGuacBridge) Run() error {
	parser := &guacInstructionParser{}
	go b.frameLoop()

	for {
		msgType, data, err := b.ws.Read(b.ctx)
		if err != nil {
			return err
		}
		if msgType != websocket.MessageText || len(data) > remoteTargetMaxMessage {
			return fmt.Errorf("invalid Guacamole message")
		}
		instructions, err := parser.Feed(data)
		if err != nil {
			return err
		}
		for _, inst := range instructions {
			if err := b.handleInstruction(inst); err != nil {
				return err
			}
		}
	}
}

func (b *spiceGuacBridge) handleInstruction(inst guacInstruction) error {
	switch inst.opcode {
	case "select":
		return b.send("args", spiceGuacArgs...)
	case "connect":
		return b.handleConnect(inst.args)
	case "mouse":
		return b.handleMouse(inst.args)
	case "key":
		return b.handleKey(inst.args)
	case "size":
		return b.handleSize(inst.args)
	case "clipboard":
		if !b.limits.noClipboard && len(inst.args) >= 1 {
			b.clipStream[inst.args[0]] = &strings.Builder{}
		}
	case "blob":
		if !b.limits.noClipboard && len(inst.args) >= 2 {
			if buf, ok := b.clipStream[inst.args[0]]; ok && buf.Len() < 1<<20 {
				buf.WriteString(inst.args[1])
			}
		}
	case "end":
		if len(inst.args) >= 1 {
			if buf, ok := b.clipStream[inst.args[0]]; ok {
				delete(b.clipStream, inst.args[0])
				if raw, err := base64.StdEncoding.DecodeString(buf.String()); err == nil {
					b.setClipboard(string(raw))
				}
			}
		}
	case "sync", "nop":
		// Keepalive / frame pacing acknowledgement.
	case "disconnect":
		return fmt.Errorf("client disconnected")
	}
	return nil
}

func (b *spiceGuacBridge) handleConnect(values []string) error {
	b.mu.Lock()
	already := b.started
	b.started = true
	b.mu.Unlock()
	if already {
		return nil
	}

	// Extract browser-supplied password when credential_mode is prompt.
	password := ""
	for i, name := range spiceGuacArgs {
		if name == "password" && i < len(values) {
			password = values[i]
		}
	}
	if b.loadSecret != nil {
		saved, err := b.loadSecret(b.target)
		if err != nil {
			b.sendError(err.Error())
			return err
		}
		if saved != "" {
			password = saved
		}
	}

	cl, err := spice.New(b.connector, b, password)
	if err != nil {
		b.sendError(err.Error())
		return err
	}
	b.mu.Lock()
	b.client = cl
	b.mu.Unlock()

	if err := b.send("ready", b.target.ID); err != nil {
		return err
	}
	// Trigger an initial sync if DisplayInit already ran during handshake.
	b.signalFrame()
	return nil
}

func (b *spiceGuacBridge) handleMouse(args []string) error {
	if b.limits.readOnly || len(args) < 3 {
		return nil
	}
	x, err1 := strconv.Atoi(args[0])
	y, err2 := strconv.Atoi(args[1])
	mask, err3 := strconv.Atoi(args[2])
	if err1 != nil || err2 != nil || err3 != nil || x < 0 || y < 0 {
		return nil
	}
	b.mu.Lock()
	in := b.inputs
	prev := b.lastBtn
	b.lastBtn = mask
	b.mu.Unlock()
	if in == nil {
		return nil
	}
	in.MousePosition(uint32(x), uint32(y))
	syncMouseButtons(in, prev, mask, uint32(x), uint32(y))
	return nil
}

// syncMouseButtons maps Guacamole's button bitmask (1=left, 2=middle, 4=right,
// 8=wheel up, 16=wheel down) to SPICE button indices (1..5).
func syncMouseButtons(in *spice.ChInputs, prev, curr int, x, y uint32) {
	buttons := []struct {
		mask int
		btn  uint8
	}{
		{1, 1},  // left
		{2, 2},  // middle
		{4, 3},  // right
		{8, 4},  // wheel up
		{16, 5}, // wheel down
	}
	for _, b := range buttons {
		wasDown := prev&b.mask != 0
		isDown := curr&b.mask != 0
		if isDown && !wasDown {
			in.MouseDown(b.btn, x, y)
		} else if !isDown && wasDown {
			in.MouseUp(b.btn, x, y)
		}
	}
}

func (b *spiceGuacBridge) handleKey(args []string) error {
	if b.limits.readOnly || len(args) < 2 {
		return nil
	}
	keysym, err1 := strconv.Atoi(args[0])
	pressed, err2 := strconv.Atoi(args[1])
	if err1 != nil || err2 != nil {
		return nil
	}
	sc := keysymToXTScancode(keysym)
	if len(sc) == 0 {
		return nil
	}
	b.mu.Lock()
	in := b.inputs
	b.mu.Unlock()
	if in == nil {
		return nil
	}
	if pressed != 0 {
		in.OnKeyDown(sc)
	} else {
		in.OnKeyUp(sc)
	}
	return nil
}

func (b *spiceGuacBridge) handleSize(args []string) error {
	if b.limits.readOnly || len(args) < 2 {
		return nil
	}
	w, err1 := strconv.Atoi(args[0])
	h, err2 := strconv.Atoi(args[1])
	if err1 != nil || err2 != nil || w < 320 || h < 200 || w > 8192 || h > 8192 {
		return nil
	}
	b.mu.Lock()
	cl := b.client
	b.mu.Unlock()
	if cl != nil {
		cl.UpdateView(w, h)
	}
	return nil
}

func (b *spiceGuacBridge) setClipboard(text string) {
	b.mu.Lock()
	b.clipText = text
	m := b.main
	b.mu.Unlock()
	if m != nil && !b.limits.noClipboard {
		_ = m.SendGrabClipboard(spice.VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD, []spice.SpiceClipboardFormat{spice.VD_AGENT_CLIPBOARD_UTF8_TEXT})
	}
}

func (b *spiceGuacBridge) signalFrame() {
	b.dirty.Store(true)
	select {
	case b.frameCh <- struct{}{}:
	default:
	}
}

func (b *spiceGuacBridge) frameLoop() {
	ticker := time.NewTicker(spiceFrameInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-b.frameCh:
			b.flushFrame()
		case <-ticker.C:
			if b.dirty.Load() {
				b.flushFrame()
			}
		}
	}
}

func (b *spiceGuacBridge) flushFrame() {
	if !b.dirty.Swap(false) {
		return
	}
	b.mu.Lock()
	img := b.screen
	started := b.started
	b.mu.Unlock()
	if !started || img == nil {
		return
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w <= 0 || h <= 0 {
		return
	}
	if w != b.lastWidth || h != b.lastHeight {
		b.lastWidth, b.lastHeight = w, h
		if err := b.send("size", "0", strconv.Itoa(w), strconv.Itoa(h)); err != nil {
			return
		}
	}
	streamID := strconv.FormatUint(b.streamSeq.Add(1), 10)
	// Channel mask 12 = copy (replaces layer 0 with the full PNG frame).
	if err := b.send("img", streamID, "12", "0", "image/png", "0", "0"); err != nil {
		return
	}
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
	for i := 0; i < len(encoded); i += spiceBlobChunkSize {
		end := i + spiceBlobChunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		if err := b.send("blob", streamID, encoded[i:end]); err != nil {
			return
		}
	}
	if err := b.send("end", streamID); err != nil {
		return
	}
	_ = b.send("sync", strconv.FormatInt(time.Now().UnixMilli(), 10))
}

// --- spice.Driver implementation ---

func (b *spiceGuacBridge) DisplayInit(img image.Image) {
	b.mu.Lock()
	b.screen = img
	b.mu.Unlock()
	b.signalFrame()
}

func (b *spiceGuacBridge) DisplayRefresh() {
	b.signalFrame()
}

func (b *spiceGuacBridge) SetEventsTarget(in *spice.ChInputs) {
	b.mu.Lock()
	b.inputs = in
	b.mu.Unlock()
}

func (b *spiceGuacBridge) SetMainTarget(m *spice.ChMain) {
	b.mu.Lock()
	b.main = m
	b.mu.Unlock()
}

func (b *spiceGuacBridge) SetCursor(img image.Image, x, y uint16) {
	if img == nil {
		return
	}
	bounds := img.Bounds()
	w, h := bounds.Dx(), bounds.Dy()
	if w <= 0 || h <= 0 || w > 256 || h > 256 {
		return
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return
	}
	layer := strconv.Itoa(spiceCursorLayer)
	if err := b.send("size", layer, strconv.Itoa(w), strconv.Itoa(h)); err != nil {
		return
	}
	streamID := strconv.FormatUint(b.streamSeq.Add(1), 10)
	if err := b.send("img", streamID, "12", layer, "image/png", "0", "0"); err != nil {
		return
	}
	encoded := base64.StdEncoding.EncodeToString(buf.Bytes())
	for i := 0; i < len(encoded); i += spiceBlobChunkSize {
		end := i + spiceBlobChunkSize
		if end > len(encoded) {
			end = len(encoded)
		}
		if err := b.send("blob", streamID, encoded[i:end]); err != nil {
			return
		}
	}
	if err := b.send("end", streamID); err != nil {
		return
	}
	_ = b.send("cursor", strconv.Itoa(int(x)), strconv.Itoa(int(y)), layer, "0", "0", strconv.Itoa(w), strconv.Itoa(h))
}

func (b *spiceGuacBridge) ClipboardGrabbed(selection spice.SpiceClipboardSelection, types []spice.SpiceClipboardFormat) {
	if b.limits.noClipboard {
		return
	}
	for _, t := range types {
		if t == spice.VD_AGENT_CLIPBOARD_UTF8_TEXT {
			b.mu.Lock()
			m := b.main
			b.mu.Unlock()
			if m == nil {
				return
			}
			go func() {
				data, err := m.RequestClipboard(selection, spice.VD_AGENT_CLIPBOARD_UTF8_TEXT)
				if err != nil || len(data) == 0 {
					return
				}
				streamID := strconv.FormatUint(b.streamSeq.Add(1), 10)
				if err := b.send("clipboard", streamID, "text/plain"); err != nil {
					return
				}
				encoded := base64.StdEncoding.EncodeToString(data)
				for i := 0; i < len(encoded); i += spiceBlobChunkSize {
					end := i + spiceBlobChunkSize
					if end > len(encoded) {
						end = len(encoded)
					}
					if err := b.send("blob", streamID, encoded[i:end]); err != nil {
						return
					}
				}
				_ = b.send("end", streamID)
			}()
			return
		}
	}
}

func (b *spiceGuacBridge) ClipboardFetch(_ spice.SpiceClipboardSelection, clType spice.SpiceClipboardFormat) ([]byte, error) {
	if b.limits.noClipboard || clType != spice.VD_AGENT_CLIPBOARD_UTF8_TEXT {
		return nil, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return []byte(b.clipText), nil
}

func (b *spiceGuacBridge) ClipboardRelease(_ spice.SpiceClipboardSelection) {}

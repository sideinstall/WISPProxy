package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/sideinstall/WISPProxy/wisp"
)

const (
	writeTimeout     = 60 * time.Second // one WebSocket message to the client
	pingInterval     = 30 * time.Second
	pingTimeout      = 20 * time.Second
	handshakeTimeout = 15 * time.Second // Wisp v2: waiting for the client's INFO
	flushTimeout     = 10 * time.Second // after the client's CLOSE, for data it sent before it
)

// session is one WebSocket: a Wisp connection carrying many streams.
type session struct {
	srv    *Server
	ws     *websocket.Conn
	remote string
	v2     bool
	buffer uint32 // packets per stream, advertised in the initial CONTINUE

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	streams map[uint32]*stream
	opened  int

	// New-stream rate limit (token bucket). Read loop only.
	tokens   float64
	lastFill time.Time
}

func newSession(srv *Server, ws *websocket.Conn, remote string, v2 bool) *session {
	ctx, cancel := context.WithCancel(context.Background())
	return &session{
		srv:     srv,
		ws:      ws,
		remote:  remote,
		v2:      v2,
		buffer:  srv.opts.BufferPackets,
		ctx:     ctx,
		cancel:  cancel,
		streams: map[uint32]*stream{},
	}
}

func (s *session) run() {
	s.srv.sessions.Add(1)
	defer s.srv.sessions.Add(-1)
	defer s.shutdown()

	version := 1
	if s.v2 {
		version = 2
	}
	s.srv.logf("connection from %s (Wisp v%d)", s.remote, version)
	if s.v2 {
		if err := s.handshakeV2(); err != nil {
			s.srv.logf("connection from %s: Wisp v2 handshake: %v", s.remote, err)
			return
		}
	}
	// Stream 0: the buffer size every stream starts with.
	if err := s.write(wisp.MarshalContinue(0, s.buffer)); err != nil {
		return
	}
	go s.keepalive()

	for {
		typ, msg, err := s.ws.Read(s.ctx)
		if err != nil {
			if status := websocket.CloseStatus(err); status == -1 && s.ctx.Err() == nil && !errors.Is(err, io.EOF) {
				s.srv.vlogf("connection from %s: %v", s.remote, err)
			}
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		p, err := wisp.Parse(msg)
		if err != nil {
			continue
		}
		switch p.Type {
		case wisp.TypeConnect:
			s.handleConnect(p)
		case wisp.TypeData:
			s.handleData(p)
		case wisp.TypeClose:
			s.handleClose(p)
		default:
			// CONTINUE and INFO from a client mean nothing here.
		}
	}
}

// handshakeV2 runs the Wisp v2 handshake: our INFO, the client's INFO.
// The initial CONTINUE follows in run.
func (s *session) handshakeV2() error {
	info := wisp.Info{Major: 2, Minor: 0, Extensions: []wisp.Extension{
		{ID: wisp.ExtStreamOpenConfirm, Data: []byte{}},
	}}
	if err := s.write(wisp.MarshalInfo(info)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, handshakeTimeout)
	defer cancel()
	for {
		typ, msg, err := s.ws.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageBinary {
			continue
		}
		p, err := wisp.Parse(msg)
		if err != nil {
			continue
		}
		switch p.Type {
		case wisp.TypeInfo:
			theirs, err := wisp.ParseInfo(p.Payload)
			if err != nil {
				_ = s.write(wisp.MarshalClose(0, wisp.ReasonInvalid))
				return err
			}
			if theirs.Major != 2 {
				_ = s.write(wisp.MarshalClose(0, wisp.ReasonIncompatible))
				return fmt.Errorf("client speaks Wisp %d.%d", theirs.Major, theirs.Minor)
			}
			return nil
		case wisp.TypeClose:
			return errors.New("client rejected the handshake")
		default:
			_ = s.write(wisp.MarshalClose(0, wisp.ReasonInvalid))
			return fmt.Errorf("packet type 0x%02x before the client's INFO", p.Type)
		}
	}
}

func (s *session) keepalive() {
	t := time.NewTicker(pingInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(s.ctx, pingTimeout)
		err := s.ws.Ping(ctx)
		cancel()
		if err != nil {
			if s.ctx.Err() == nil {
				s.srv.logf("connection from %s: no answer to ping, closing", s.remote)
			}
			s.cancel()
			return
		}
	}
}

// write sends one packet. Any failure ends the session.
func (s *session) write(msg []byte) error {
	ctx, cancel := context.WithTimeout(s.ctx, writeTimeout)
	defer cancel()
	if err := s.ws.Write(ctx, websocket.MessageBinary, msg); err != nil {
		s.cancel()
		return err
	}
	return nil
}

func (s *session) shutdown() {
	s.cancel()
	_ = s.ws.CloseNow()
	s.mu.Lock()
	streams := make([]*stream, 0, len(s.streams))
	for _, st := range s.streams {
		streams = append(streams, st)
	}
	opened := s.opened
	s.mu.Unlock()
	for _, st := range streams {
		st.end(0, false)
	}
	s.srv.logf("connection from %s closed (%d streams opened)", s.remote, opened)
}

func (s *session) lookup(id uint32) *stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

// allowNewStream applies max_new_streams_per_second (0: no limit).
func (s *session) allowNewStream() bool {
	rate := float64(s.srv.cfg.Limits.MaxNewStreamsPerSecond)
	if rate == 0 {
		return true
	}
	now := time.Now()
	if s.lastFill.IsZero() {
		s.tokens = rate
	} else {
		s.tokens = min(rate, s.tokens+now.Sub(s.lastFill).Seconds()*rate)
	}
	s.lastFill = now
	if s.tokens < 1 {
		return false
	}
	s.tokens--
	return true
}

func (s *session) handleConnect(p wisp.Packet) {
	id := p.Stream
	if id == 0 {
		return // stream 0 is the connection itself
	}
	c, err := wisp.ParseConnect(p.Payload)
	if err != nil {
		_ = s.write(wisp.MarshalClose(id, wisp.ReasonInvalid))
		return
	}
	target := targetString(c)

	s.mu.Lock()
	if old, ok := s.streams[id]; ok {
		s.mu.Unlock()
		// A client bug: the ID is still in use. End both.
		old.end(wisp.ReasonInvalid, true)
		return
	}
	limits := s.srv.cfg.Limits
	if limits.MaxStreams > 0 && len(s.streams) >= int(limits.MaxStreams) {
		s.mu.Unlock()
		s.srv.logf("throttled %s from %s: %d streams open (max_streams)", target, s.remote, limits.MaxStreams)
		_ = s.write(wisp.MarshalClose(id, wisp.ReasonThrottled))
		return
	}
	if !s.allowNewStream() {
		s.mu.Unlock()
		s.srv.vlogf("throttled %s from %s (max_new_streams_per_second)", target, s.remote)
		_ = s.write(wisp.MarshalClose(id, wisp.ReasonThrottled))
		return
	}
	st := newStream(s, id, target)
	s.streams[id] = st
	s.opened++
	s.mu.Unlock()

	s.srv.streams.Add(1)
	go st.open(c)
}

func (s *session) handleData(p wisp.Packet) {
	st := s.lookup(p.Stream)
	if st == nil {
		return // already closed
	}
	// The queue holds several times the advertised buffer, so a client that
	// follows CONTINUE never blocks here.
	select {
	case st.queue <- p.Payload:
	case <-st.done:
	case <-s.ctx.Done():
	}
}

func (s *session) handleClose(p wisp.Packet) {
	reason, _ := wisp.ParseClose(p.Payload)
	s.mu.Lock()
	st := s.streams[p.Stream]
	if st != nil {
		delete(s.streams, p.Stream)
	}
	s.mu.Unlock()
	if st == nil {
		return
	}
	s.srv.vlogf("stream %d (%s) closed by client: %s", st.id, st.target, wisp.ReasonString(reason))
	st.clientClose()
}

func targetString(c wisp.Connect) string {
	proto := "tcp"
	if c.StreamType == wisp.StreamUDP {
		proto = "udp"
	} else if c.StreamType != wisp.StreamTCP {
		proto = fmt.Sprintf("type%d", c.StreamType)
	}
	return fmt.Sprintf("%s %s", proto, net.JoinHostPort(c.Host, fmt.Sprint(c.Port)))
}

// stream is one Wisp stream and its TCP connection.
type stream struct {
	id     uint32
	sess   *session
	target string

	ctx    context.Context // canceled when the stream ends or the client closes it
	cancel context.CancelFunc

	// queue carries the client's DATA to the destination. Only the read
	// loop sends on it, and only the read loop closes it (on the client's
	// CLOSE), after removing the stream from the session's map.
	queue        chan []byte
	done         chan struct{} // closed by end
	endOnce      sync.Once
	clientClosed atomic.Bool

	mu   sync.Mutex
	conn net.Conn

	sinceContinue uint32 // packets written since the last CONTINUE; writer only
}

func newStream(s *session, id uint32, target string) *stream {
	ctx, cancel := context.WithCancel(s.ctx)
	return &stream{
		id:     id,
		sess:   s,
		target: target,
		ctx:    ctx,
		cancel: cancel,
		queue:  make(chan []byte, 4*int(s.buffer)),
		done:   make(chan struct{}),
	}
}

// credit is the buffer space to advertise in a CONTINUE.
func (st *stream) credit() uint32 {
	queued := uint32(len(st.queue))
	if queued >= st.sess.buffer {
		return 0
	}
	return st.sess.buffer - queued
}

// open dials the destination and then pumps data both ways.
func (st *stream) open(c wisp.Connect) {
	srv := st.sess.srv
	conn, reason, detail := srv.dial(st.ctx, c)
	if conn == nil {
		if !st.clientClosed.Load() {
			if reason == wisp.ReasonBlocked {
				srv.logf("blocked %s from %s: %s", st.target, st.sess.remote, detail)
			} else {
				srv.vlogf("stream %d %s: %s (%s)", st.id, st.target, wisp.ReasonString(reason), detail)
			}
		}
		st.end(reason, true)
		return
	}

	st.mu.Lock()
	select {
	case <-st.done: // the session ended while dialing
		st.mu.Unlock()
		conn.Close()
		return
	default:
	}
	st.conn = conn
	if st.clientClosed.Load() {
		_ = conn.SetWriteDeadline(time.Now().Add(flushTimeout))
	}
	st.mu.Unlock()
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}

	srv.vlogf("stream %d %s: open", st.id, st.target)
	if !st.clientClosed.Load() {
		// Shows the client the stream is up: Wisp v2's stream-open
		// confirmation, and a harmless extra CONTINUE in v1.
		if err := st.sess.write(wisp.MarshalContinue(st.id, st.credit())); err != nil {
			return
		}
	}
	go st.pumpToClient(conn)
	st.pumpToDestination(conn)
}

// pumpToDestination writes the client's DATA to the TCP connection and
// hands out more buffer with CONTINUE as it drains.
func (st *stream) pumpToDestination(conn net.Conn) {
	threshold := max(1, st.sess.buffer/2)
	for {
		select {
		case b, ok := <-st.queue:
			if !ok {
				st.end(0, false) // closed by the client; everything it sent is written
				return
			}
			if _, err := conn.Write(b); err != nil {
				if !st.clientClosed.Load() {
					st.sess.srv.vlogf("stream %d %s: write: %v", st.id, st.target, err)
				}
				st.end(wisp.ReasonNetworkError, true)
				return
			}
			st.sinceContinue++
			if st.sinceContinue >= threshold && !st.clientClosed.Load() {
				st.sinceContinue = 0
				if err := st.sess.write(wisp.MarshalContinue(st.id, st.credit())); err != nil {
					return
				}
			}
		case <-st.done:
			return
		}
	}
}

// pumpToClient sends what the destination sends as DATA, then CLOSE when it
// closes.
func (st *stream) pumpToClient(conn net.Conn) {
	buf := make([]byte, wisp.HeaderLen+readChunk)
	for {
		n, err := conn.Read(buf[wisp.HeaderLen:])
		if n > 0 {
			if st.clientClosed.Load() || st.isDone() {
				return
			}
			wisp.PutHeader(buf, wisp.TypeData, st.id)
			if st.sess.write(buf[:wisp.HeaderLen+n]) != nil {
				return
			}
		}
		if err != nil {
			if st.clientClosed.Load() {
				return // the writer ends the stream once it has flushed
			}
			reason := wisp.ReasonVoluntary
			if !errors.Is(err, io.EOF) {
				reason = wisp.ReasonNetworkError
				if !st.isDone() {
					st.sess.srv.vlogf("stream %d %s: read: %v", st.id, st.target, err)
				}
			}
			st.end(reason, true)
			return
		}
	}
}

func (st *stream) isDone() bool {
	select {
	case <-st.done:
		return true
	default:
		return false
	}
}

// clientClose handles the client's CLOSE: stop dialing, flush what the
// client already sent, then close. Called by the read loop after removing
// the stream from the map.
func (st *stream) clientClose() {
	st.clientClosed.Store(true)
	close(st.queue)
	st.cancel()
	st.mu.Lock()
	if st.conn != nil {
		_ = st.conn.SetWriteDeadline(time.Now().Add(flushTimeout))
	}
	st.mu.Unlock()
}

// end tears the stream down once; notify sends CLOSE with reason unless the
// client closed the stream itself.
func (st *stream) end(reason byte, notify bool) {
	st.endOnce.Do(func() {
		s := st.sess
		s.mu.Lock()
		if s.streams[st.id] == st {
			delete(s.streams, st.id)
		}
		s.mu.Unlock()
		close(st.done)
		st.cancel()
		st.mu.Lock()
		if st.conn != nil {
			st.conn.Close()
		}
		st.mu.Unlock()
		s.srv.streams.Add(-1)
		if notify && !st.clientClosed.Load() {
			_ = s.write(wisp.MarshalClose(st.id, reason))
		}
	})
}

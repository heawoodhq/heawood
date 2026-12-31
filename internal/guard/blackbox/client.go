// Package blackbox runs the guard protocol fixtures against an installed
// executable and provides a small stdio client for lifecycle checks.
package blackbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/heawoodhq/heawood/internal/guard/wire"
)

const (
	defaultStartupTimeout = 5 * time.Second
	defaultEvalTimeout    = 2 * time.Second
	defaultDrainTimeout   = time.Second
	defaultMaxOutstanding = 64
)

// ClientOptions configures one worker process client.
type ClientOptions struct {
	Binary         string
	Args           []string
	StartupTimeout time.Duration
	EvalTimeout    time.Duration
	DrainTimeout   time.Duration
	MaxOutstanding int
	Stderr         io.Writer
}

// Client is a small JSON-RPC stdio client with bounded pending work, one
// writer, one reader and explicit worker cleanup.
type Client struct {
	binary         string
	args           []string
	startupTimeout time.Duration
	evalTimeout    time.Duration
	drainTimeout   time.Duration
	maxOutstanding int

	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	procDone chan struct{}
	procErr  error
	waitOnce sync.Once

	mu           sync.Mutex
	pending      map[string]chan callResult
	canceled     map[string]bool
	seenIDs      map[string]bool
	failed       error
	closing      bool
	closed       bool
	shutdownDone bool
	nextID       atomic.Uint64
	writeCh      chan writeJob
	writerDone   chan struct{}
	readerDone   chan struct{}
}

type callResult struct {
	result any
	err    error
}

type writeJob struct {
	data []byte
	done chan error
}

// RPCError is a typed JSON-RPC error reply.
type RPCError struct {
	Code      int
	Message   string
	Retryable bool
	RuleIDs   []string
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("guard client: rpc error %d %s", e.Code, e.Message)
}

// MissingBinaryError means the configured executable could not be launched.
type MissingBinaryError struct{ Path string }

func (e *MissingBinaryError) Error() string { return "guard client: worker executable not found" }

// LaunchError means starting the worker failed.
type LaunchError struct{ Err error }

func (e *LaunchError) Error() string { return "guard client: launch failed" }
func (e *LaunchError) Unwrap() error { return e.Err }

// ProtocolError means the worker output was malformed or violated the contract.
type ProtocolError struct{ Err error }

func (e *ProtocolError) Error() string { return "guard client: protocol error" }
func (e *ProtocolError) Unwrap() error { return e.Err }

// WorkerError means the worker exited or its pipe failed.
type WorkerError struct{ Err error }

func (e *WorkerError) Error() string { return "guard client: worker stopped" }
func (e *WorkerError) Unwrap() error { return e.Err }

// TimeoutError means a call did not finish in time and the session was abandoned.
type TimeoutError struct{}

func (e *TimeoutError) Error() string { return "guard client: timeout" }

// ClosedError means work was attempted after close or a failed session.
type ClosedError struct{}

func (e *ClosedError) Error() string { return "guard client: closed" }

// OverloadedError means too many calls are outstanding on the client.
type OverloadedError struct{}

func (e *OverloadedError) Error() string { return "guard client: too many outstanding calls" }

// Start launches the worker by absolute path with no shell.
func Start(opts ClientOptions) (*Client, error) {
	if opts.Binary == "" {
		return nil, &MissingBinaryError{}
	}
	abs, err := filepath.Abs(opts.Binary)
	if err != nil {
		return nil, &MissingBinaryError{Path: opts.Binary}
	}
	if info, err := os.Stat(abs); err != nil || info.IsDir() {
		return nil, &MissingBinaryError{Path: abs}
	}
	if opts.StartupTimeout <= 0 {
		opts.StartupTimeout = defaultStartupTimeout
	}
	if opts.EvalTimeout <= 0 {
		opts.EvalTimeout = defaultEvalTimeout
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = defaultDrainTimeout
	}
	if opts.MaxOutstanding <= 0 {
		opts.MaxOutstanding = defaultMaxOutstanding
	}
	cmd := exec.Command(abs, opts.Args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, &LaunchError{Err: err}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, &LaunchError{Err: err}
	}
	if opts.Stderr != nil {
		cmd.Stderr = opts.Stderr
	}
	if err := cmd.Start(); err != nil {
		return nil, &LaunchError{Err: err}
	}
	c := &Client{
		binary:         abs,
		args:           append([]string(nil), opts.Args...),
		startupTimeout: opts.StartupTimeout,
		evalTimeout:    opts.EvalTimeout,
		drainTimeout:   opts.DrainTimeout,
		maxOutstanding: opts.MaxOutstanding,
		cmd:            cmd,
		stdin:          stdin,
		stdout:         stdout,
		procDone:       make(chan struct{}),
		pending:        map[string]chan callResult{},
		canceled:       map[string]bool{},
		seenIDs:        map[string]bool{},
		writeCh:        make(chan writeJob, opts.MaxOutstanding+1),
		writerDone:     make(chan struct{}),
		readerDone:     make(chan struct{}),
	}
	go func() {
		c.procErr = cmd.Wait()
		close(c.procDone)
	}()
	go c.writeLoop()
	go c.readLoop()
	return c, nil
}

// Pending returns the number of calls awaiting a reply.
func (c *Client) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// PID returns the worker process ID, or 0 after start failed.
func (c *Client) PID() int {
	if c.cmd == nil || c.cmd.Process == nil {
		return 0
	}
	return c.cmd.Process.Pid
}

func (c *Client) writeLoop() {
	defer close(c.writerDone)
	for job := range c.writeCh {
		if len(job.data) > 0 && job.data[len(job.data)-1] != '\n' {
			job.data = append(job.data, '\n')
		}
		_, err := c.stdin.Write(job.data)
		job.done <- err
		if err != nil {
			return
		}
	}
}

func (c *Client) readLoop() {
	defer close(c.readerDone)
	br := bufio.NewReaderSize(c.stdout, 64*1024)
	for {
		raw, err := readClientFrame(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.mu.Lock()
				failed := c.failed != nil
				closing := c.closing
				c.mu.Unlock()
				if !failed && !closing {
					c.abandon(&WorkerError{Err: io.EOF})
				}
				return
			}
			c.abandon(&ProtocolError{Err: err})
			return
		}
		if err := c.handleReply(raw); err != nil {
			c.abandon(&ProtocolError{Err: err})
			return
		}
	}
}

func readClientFrame(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			if len(buf)+len(chunk) > wire.MaxFrameBytes {
				return nil, errors.New("frame too large")
			}
			buf = append(buf, chunk...)
			continue
		}
		if err == io.EOF {
			if len(buf) == 0 && len(chunk) == 0 {
				return nil, io.EOF
			}
			return nil, errors.New("truncated frame")
		}
		if err != nil {
			return nil, err
		}
		frameLen := len(buf) + len(chunk) - 1
		if frameLen > wire.MaxFrameBytes {
			return nil, errors.New("frame too large")
		}
		buf = append(buf, chunk[:len(chunk)-1]...)
		return buf, nil
	}
}

func (c *Client) handleReply(raw []byte) error {
	value, f := wire.ParseFrame(raw)
	if f != nil {
		return errors.New("malformed reply frame")
	}
	obj, ok := wire.AsObject(value)
	if !ok {
		return errors.New("reply is not an object")
	}
	version, _ := wire.AsString(obj["jsonrpc"])
	if version != "2.0" {
		return errors.New("invalid jsonrpc version")
	}
	idVal, hasID := obj["id"]
	id, idOK := wire.AsString(idVal)
	if !hasID || (!idOK && idVal != nil) {
		return errors.New("invalid reply id")
	}
	_, hasResult := obj["result"]
	_, hasError := obj["error"]
	if hasResult == hasError {
		return errors.New("reply must carry exactly one of result or error")
	}
	if !idOK {
		return errors.New("error reply without request id")
	}
	c.mu.Lock()
	ch := c.pending[id]
	if ch == nil {
		discard := c.canceled[id]
		c.mu.Unlock()
		if discard {
			return nil
		}
		return errors.New("reply for unknown id")
	}
	delete(c.pending, id)
	c.mu.Unlock()
	if hasError {
		rpcErr := parseRPCError(obj["error"])
		if rpcErrorIsFatal(rpcErr) {
			ch <- callResult{err: rpcErr}
			c.abandon(rpcErr)
			return nil
		}
		ch <- callResult{err: rpcErr}
		return nil
	}
	ch <- callResult{result: obj["result"]}
	return nil
}

func rpcErrorIsFatal(rpcErr error) bool {
	var re *RPCError
	if !errors.As(rpcErr, &re) {
		return false
	}
	return re.Code == -32700 || re.Code == -32600 || re.Code == -32603
}

func parseRPCError(raw any) error {
	e, ok := wire.AsObject(raw)
	if !ok {
		return errors.New("malformed error reply")
	}
	code64, ok := int64Value(e["code"])
	if !ok {
		return errors.New("malformed error code")
	}
	msg, _ := wire.AsString(e["message"])
	data, _ := wire.AsObject(e["data"])
	retryable, _ := data["retryable"].(bool)
	rpc := &RPCError{Code: int(code64), Message: msg, Retryable: retryable}
	if arr, ok := wire.AsArray(data["rule_ids"]); ok {
		for _, v := range arr {
			if s, ok := wire.AsString(v); ok {
				rpc.RuleIDs = append(rpc.RuleIDs, s)
			}
		}
	}
	return rpc
}

func int64Value(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

// Do sends one complete request object and waits for its reply.
func (c *Client) Do(ctx context.Context, req map[string]any) (any, error) {
	return c.do(ctx, req, false, c.evalTimeout)
}

// DoTimeout sends one request with an explicit timeout.
func (c *Client) DoTimeout(ctx context.Context, req map[string]any, timeout time.Duration) (any, error) {
	return c.do(ctx, req, false, timeout)
}

func (c *Client) do(ctx context.Context, req map[string]any, allowClosing bool, timeout time.Duration) (any, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return nil, &ProtocolError{Err: err}
	}
	if len(raw) > wire.MaxFrameBytes {
		return nil, &ProtocolError{Err: errors.New("request frame too large")}
	}
	id, _ := wire.AsString(req["id"])
	if id == "" {
		return nil, &ProtocolError{Err: errors.New("request id required")}
	}
	ch := make(chan callResult, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, &ClosedError{}
	}
	if c.failed != nil {
		err := c.failed
		c.mu.Unlock()
		return nil, err
	}
	if c.closing && !allowClosing {
		c.mu.Unlock()
		return nil, &ClosedError{}
	}
	if len(c.pending) >= c.maxOutstanding {
		c.mu.Unlock()
		return nil, &OverloadedError{}
	}
	if c.seenIDs[id] {
		c.mu.Unlock()
		return nil, errors.New("duplicate request id")
	}
	c.seenIDs[id] = true
	c.pending[id] = ch
	c.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	writeDone := make(chan error, 1)
	select {
	case c.writeCh <- writeJob{data: raw, done: writeDone}:
	case <-callCtx.Done():
		c.cancelPending(id, callCtx.Err())
		return nil, c.contextErr(callCtx.Err())
	case <-c.procDone:
		c.cancelPending(id, &WorkerError{Err: io.EOF})
		return nil, &WorkerError{Err: io.EOF}
	}
	select {
	case err := <-writeDone:
		if err != nil {
			c.abandon(&WorkerError{Err: err})
			return nil, &WorkerError{Err: err}
		}
	case <-callCtx.Done():
		c.cancelPending(id, callCtx.Err())
		return nil, c.contextErr(callCtx.Err())
	}
	select {
	case r := <-ch:
		if r.err == nil && req["method"] == "shutdown" {
			if obj, ok := r.result.(map[string]any); ok {
				if closed, _ := obj["closed"].(bool); closed {
					c.mu.Lock()
					c.shutdownDone = true
					c.mu.Unlock()
				}
			}
		}
		return r.result, r.err
	case <-callCtx.Done():
		c.mu.Lock()
		_, stillPending := c.pending[id]
		if stillPending {
			delete(c.pending, id)
			c.canceled[id] = true
		}
		c.mu.Unlock()
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			c.abandon(&TimeoutError{})
			return nil, &TimeoutError{}
		}
		return nil, c.contextErr(callCtx.Err())
	case <-c.procDone:
		c.cancelPending(id, &WorkerError{Err: io.EOF})
		c.mu.Lock()
		failed := c.failed
		c.mu.Unlock()
		if failed != nil {
			return nil, failed
		}
		return nil, &WorkerError{Err: io.EOF}
	}
}

func (c *Client) contextErr(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return &TimeoutError{}
	}
	return &ClosedError{}
}

func (c *Client) cancelPending(id string, err error) {
	c.mu.Lock()
	c.canceled[id] = true
	if ch, ok := c.pending[id]; ok {
		delete(c.pending, id)
		c.mu.Unlock()
		ch <- callResult{err: err}
		return
	}
	c.mu.Unlock()
}

func (c *Client) abandon(err error) {
	c.mu.Lock()
	if c.failed != nil {
		c.mu.Unlock()
		return
	}
	c.failed = err
	pending := c.pending
	c.pending = map[string]chan callResult{}
	c.closing = true
	c.mu.Unlock()
	for _, ch := range pending {
		ch <- callResult{err: err}
	}
	_ = c.stdin.Close()
	c.killAndReap()
}

func (c *Client) killAndReap() {
	c.waitOnce.Do(func() {
		if c.cmd != nil && c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
	})
	<-c.procDone
}

// Close drains and shuts down the worker, then reaps it. It is idempotent.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closing = true
	failed := c.failed != nil
	c.mu.Unlock()

	if failed {
		_ = c.stdin.Close()
		c.killAndReap()
		close(c.writeCh)
		<-c.writerDone
		<-c.readerDone
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		return nil
	}

	c.mu.Lock()
	shutdownDone := c.shutdownDone
	c.mu.Unlock()
	var err error
	if !shutdownDone {
		shutdown := map[string]any{
			"jsonrpc": "2.0",
			"id":      fmt.Sprintf("close-%d", c.nextID.Add(1)),
			"method":  "shutdown",
			"params":  map[string]any{},
		}
		_, err = c.do(context.Background(), shutdown, true, c.drainTimeout)
	}
	_ = c.stdin.Close()
	if err != nil {
		c.killAndReap()
	} else {
		select {
		case <-c.procDone:
		case <-time.After(c.drainTimeout):
			c.killAndReap()
		}
	}
	close(c.writeCh)
	<-c.writerDone
	<-c.readerDone
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return nil
}

// Wait waits for the worker process to exit.
func (c *Client) Wait(ctx context.Context) error {
	select {
	case <-c.procDone:
		return c.procErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// DoesProcessExist reports whether pid still responds to signal 0.
func DoesProcessExist(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscallSignalZero(pid)
	return err == nil
}

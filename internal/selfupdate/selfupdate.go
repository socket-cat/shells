// SPDX-License-Identifier: AGPL-3.0-or-later
// Shells — socket.cat. Author: Carles Ortega Ragull <ragull@socket.cat>

// Package selfupdate makes the binary update itself. The binary runs a child
// copy of itself so a verified self-update can be applied in place — no
// external scripts, works for binary-only deployments.
//
// Flow: the server child stages a verified new binary and exits with code 42;
// the parent pre-flights the staged binary, swaps it in, and restarts,
// rolling back to <binary>.previous after repeated crashes. SIGTERM/SIGINT
// stop cleanly (forward to the child, no restart, no rollback).
//
// The child is marked with the internal SHELLS_SELFUPDATE_CHILD=1 so it never
// spawns its own child (recursion guard).
package selfupdate

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"shells/internal/config"
)

// restartCode is the exit code the server uses to signal "a verified update is
// staged — swap and restart". Matches exitCodeRestart in internal/api.
const restartCode = 42

// PortBusyCode is the exit code the server child reports when it cannot bind
// its port (another instance already holds it). The supervisor treats it as
// "stop cleanly" instead of a crash, so a duplicate launch exits instead of
// crash-looping forever.
const PortBusyCode = 3

// Enabled reports whether the current process should run its own child for
// self-update: true for every process except the child itself (marked with the
// internal SHELLS_SELFUPDATE_CHILD=1).
func Enabled() bool {
	return os.Getenv("SHELLS_SELFUPDATE_CHILD") != "1"
}

// Run manages the server child so the binary can apply its own updates. It
// never returns.
func Run() {
	// Prefer SHELLS_BINARY_PATH (the documented override, also what the child
	// uses) so the parent and child always agree on where updates stage.
	binary := envOr("SHELLS_BINARY_PATH", envOr("BINARY", mustExecutable()))
	// Resolve a symlinked install path so swap() operates on the real file and
	// never replaces the symlink itself.
	if resolved, err := filepath.EvalSymlinks(binary); err == nil {
		binary = resolved
	}
	logPath := envOr("SHELLS_LOG", os.Getenv("LOG")) // empty → child inherits stdio, parent logs to stderr
	crashLimit := config.FirstEnvInt([]string{"SHELLS_CRASH_LIMIT", "CRASH_LIMIT"}, 3)
	testPort := config.FirstEnvInt([]string{"SHELLS_TEST_PORT", "TEST_PORT"}, 0) // 0: a free port per pre-flight

	logf := makeLogger(logPath)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, stopSignals()...)

	// pause sits between attempts, when no child runs: a stop signal there
	// ends the supervisor at once.
	pause := func() {
		select {
		case <-sigCh:
			logf("stop requested")
			os.Exit(0)
		case <-time.After(500 * time.Millisecond):
		}
	}

	crashes := 0
	startFails := 0
	refused := false // last update was rejected; tell the next child (→ /api/health)
	for {
		child, err := startChild(binary, logPath, refused)
		refused = false
		if err != nil {
			startFails++
			logf("failed to start %s (%d/%d): %v", binary, startFails, crashLimit, err)
			if startFails >= crashLimit && fileExists(binary+".previous") {
				rollback(binary, logf)
				startFails = 0
			}
			pause()
			continue
		}
		startFails = 0
		logf("started %s (pid %d)", binary, child.Process.Pid)

		started := time.Now()
		rc, stop := waitOrSignal(child, sigCh)
		if stop { // signal received: stop cleanly — must exit, NOT fall
			// through to the server code below in main().
			logf("stop requested")
			_ = child.Process.Signal(syscall.SIGTERM)
			_, _ = child.Process.Wait()
			os.Exit(0)
		}
		logf("child exited rc=%d", rc)

		switch rc {
		case PortBusyCode:
			// Another instance already owns the port: nothing to restart, and
			// retrying would just burn the loop forever. Exit cleanly.
			logf("port already in use — another instance is running, exiting")
			os.Exit(0)
		case restartCode:
			// Re-verify the staged binary against its sidecar digest before we
			// ever execute or install it (rejects symlinks and tampering).
			if !verifyStaged(binary) {
				logf("staged binary failed verification; keeping current")
				removeStaged(binary)
				refused = true
			} else if preflight(binary+".new", testPort, logPath) {
				swap(binary, logf)
				_ = os.Remove(binary + ".new.sha256")
				crashes = 0
			} else {
				logf("staged binary failed pre-flight; keeping current")
				removeStaged(binary)
				refused = true
			}
		case 0:
			crashes = 0
		default:
			crashes = crashCount(crashes, time.Since(started))
			logf("crash %d/%d", crashes, crashLimit)
			if crashes >= crashLimit && fileExists(binary+".previous") {
				rollback(binary, logf)
				crashes = 0
			}
		}

		pause()
	}
}

// healthyRun is how long a child must have served for its crash to start
// the count over: crashes spaced by good service never add up to a rollback.
const healthyRun = 60 * time.Second

// crashCount is the crash counter after a crash of a child that ran for ran.
func crashCount(crashes int, ran time.Duration) int {
	if ran >= healthyRun {
		crashes = 0
	}
	return crashes + 1
}

// startChild launches the server child: same env minus the child marker, with
// SHELLS_BINARY_PATH set so the child stages updates next to the right binary.
func startChild(binary, logPath string, refused bool) (*exec.Cmd, error) {
	cmd := exec.Command(binary)
	cmd.Env = childEnv(binary)
	if refused {
		cmd.Env = append(cmd.Env, "SHELLS_UPDATE_REFUSED=1")
	}
	var logf *os.File
	if logPath != "" {
		logf = openLog(cmd, logPath)
	} else {
		// No LOG: inherit the parent's stdio. (Leaving Stdout/Stderr nil
		// would silence the child entirely — nil means /dev/null in os/exec,
		// not inherit — losing startup output like the generated E2E secret.)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
	}
	if err := startClosing(cmd, logf); err != nil {
		return nil, err
	}
	return cmd, nil
}

// openLog points cmd's stdout and stderr at logPath (append); nil if it can't.
func openLog(cmd *exec.Cmd, logPath string) *os.File {
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil
	}
	cmd.Stdout, cmd.Stderr = f, f
	return f
}

// startClosing starts cmd with stdin on /dev/null, then closes the parent's
// copies of logf and /dev/null: the child holds its own, and a supervisor
// that restarts children would otherwise leak two fds per start.
func startClosing(cmd *exec.Cmd, logf *os.File) error {
	devnull, err := os.Open(os.DevNull)
	if err == nil {
		cmd.Stdin = devnull
		defer devnull.Close()
	}
	if logf != nil {
		defer logf.Close()
	}
	return cmd.Start()
}

func childEnv(binary string) []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SHELLS_SELFUPDATE_CHILD=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "SHELLS_SELFUPDATE_CHILD=1", "SHELLS_BINARY_PATH="+binary)
}

// stopSignals stop the supervisor and, through it, the child: TERM, INT
// and HUP (a closed terminal), unless the launch ignored HUP (nohup): then
// it stays ignored, and the child inherits that.
func stopSignals() []os.Signal {
	s := []os.Signal{syscall.SIGTERM, syscall.SIGINT}
	if !signal.Ignored(syscall.SIGHUP) {
		s = append(s, syscall.SIGHUP)
	}
	return s
}

// stopGrace is how long a child killed by TERM/INT/HUP waits for that stop
// to reach the supervisor too: a group stop (Ctrl+C, a closed terminal,
// systemd) can kill a child still starting up before our own signal handler
// has queued the signal.
// ponytail: a timing bound; a supervisor descheduled longer than this counts
// that stop as a crash (upgrade: none short of signalfd, which is Linux-only).
const stopGrace = 200 * time.Millisecond

// waitOrSignal waits for the child. stop: a stop signal reached the
// supervisor; it wins over a child exit that raced it. Otherwise rc is the
// child's exit code, 1 when a signal killed it that the supervisor did not
// receive (OOM, kill -9, a stray TERM): a crash, not a stop.
func waitOrSignal(child *exec.Cmd, sigCh chan os.Signal) (rc int, stop bool) {
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case <-sigCh:
		return 0, true
	case err := <-done:
		select {
		case <-sigCh:
			return 0, true
		default:
		}
		var ee *exec.ExitError
		switch {
		case err == nil:
			return 0, false
		case errors.As(err, &ee) && ee.ExitCode() >= 0:
			return ee.ExitCode(), false
		}
		if ee != nil {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				switch ws.Signal() {
				case syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP:
					select {
					case <-sigCh:
						return 0, true
					case <-time.After(stopGrace):
					}
				}
			}
		}
		return 1, false
	}
}

// verifyStaged checks binary.new against its .sha256 sidecar (written by
// release.Apply after verification) and rejects symlinks, so the parent never
// executes or installs anything it did not verify.
func verifyStaged(binary string) bool {
	newBin := binary + ".new"
	fi, err := os.Lstat(newBin)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	wantHex, err := os.ReadFile(newBin + ".sha256")
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(strings.TrimSpace(string(wantHex)))
	if err != nil || len(want) != sha256.Size {
		return false
	}
	f, err := os.Open(newBin)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(h.Sum(nil), want) == 1
}

func removeStaged(binary string) {
	_ = os.Remove(binary + ".new")
	_ = os.Remove(binary + ".new.sha256")
}

// preflight boots the staged binary on testPort (0 = a free port picked now:
// any fixed default eventually collides with something else on the host) and
// probes /api/health for up to ~10s, then stops it. True only if health is OK.
func preflight(newBin string, testPort int, logPath string) bool {
	if !fileExists(newBin) {
		return false
	}
	if testPort == 0 {
		testPort = freePort()
	}
	cmd := exec.Command(newBin)
	cmd.Env = childEnv(newBin)
	portStr := strconv.Itoa(testPort)
	cmd.Env = setEnv(setEnv(cmd.Env, "SHELLS_PORT", portStr), "PORT", portStr)
	var logf *os.File
	if logPath != "" {
		logf = openLog(cmd, logPath+".preflight")
	}
	if err := startClosing(cmd, logf); err != nil {
		return false
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	scheme := "http"
	client := &http.Client{Timeout: 2 * time.Second}
	// Resolved exactly as the staged child does (it inherits this env): a
	// probe on another scheme would fail every update and roll back forever.
	if config.TLSOn() {
		scheme = "https"
		// Loopback-only preflight against the staged binary's self-signed
		// cert, so certificate verification is intentionally skipped.
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}
	host := config.ListenHost() // the staged child inherits our env, so it binds here
	switch host {
	case "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	url := fmt.Sprintf("%s://%s/api/health", scheme, net.JoinHostPort(host, portStr))
	for i := 0; i < 20; i++ {
		resp, err := client.Get(url)
		if err == nil {
			// Our own health JSON, not just any 200: another server that
			// happens to answer on the port must never pass for the new binary.
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && bytes.Contains(body, []byte(`"status":"healthy"`)) {
				return true
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// freePort asks the OS for an unused TCP port (released immediately; the
// staged child binds it a moment later).
func freePort() int {
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		return 8099
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func swap(binary string, logf func(string, ...any)) {
	_ = os.Remove(binary + ".previous")
	_ = os.Rename(binary, binary+".previous")
	if err := os.Rename(binary+".new", binary); err != nil {
		logf("swap failed: %v", err)
		return
	}
	_ = os.Chmod(binary, 0o755)
	logf("swapped new binary into place")
}

func rollback(binary string, logf func(string, ...any)) {
	_ = os.Remove(binary + ".broken")
	_ = os.Rename(binary, binary+".broken")
	if err := os.Rename(binary+".previous", binary); err == nil {
		_ = os.Chmod(binary, 0o755)
	}
	logf("rolled back to previous binary")
}

func makeLogger(logPath string) func(string, ...any) {
	return func(format string, args ...any) {
		line := fmt.Sprintf("[selfupdate] %s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
		if logPath != "" {
			if f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
				_, _ = f.WriteString(line)
				_ = f.Close()
				return
			}
		}
		fmt.Fprint(os.Stderr, line)
	}
}

func setEnv(env []string, key, value string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, key+"=") {
			out = append(out, kv)
		}
	}
	return append(out, key+"="+value)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func mustExecutable() string {
	if p, err := os.Executable(); err == nil {
		return p
	}
	return "/tmp/shells"
}

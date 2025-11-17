package main

// This example is an SSH client that uses the ZModem filter.
// When a file send request is received, the client prompts the user for a local file to send.
// When a file transfer is complete, the client prints the file name and some stats.
// When a file receive request is received, the client prompts the user for a local path to save the file to.

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	"github.com/drunlade/go-zmodem/zmodem"
)

type cliFlags struct {
	host       string
	port       int
	user       string
	password   string
	keyPath    string
	passphrase string
	knownHosts string
	insecureHK bool
	command    string
	debug      int
	sendFile   string // local file to send when remote runs `rz`
}

func parseFlags() cliFlags {
	var f cliFlags
	flag.StringVar(&f.host, "host", "", "SSH server host (required)")
	flag.IntVar(&f.port, "port", 22, "SSH server port")
	flag.StringVar(&f.user, "user", os.Getenv("USER"), "SSH username (default: $USER)")
	flag.StringVar(&f.password, "password", "", "Password for password auth (optional). If omitted, you'll be securely prompted when needed.")
	flag.StringVar(&f.keyPath, "key", "", "Path to private key (PEM) for key auth (optional)")
	flag.StringVar(&f.passphrase, "passphrase", "", "Passphrase for encrypted private key (optional). If omitted and required, you'll be securely prompted.")
	flag.StringVar(&f.knownHosts, "known_hosts", filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts"), "known_hosts file path (optional)")
	flag.BoolVar(&f.insecureHK, "insecure", false, "Disable host key verification (NOT recommended)")
	flag.StringVar(&f.command, "cmd", "", "Run a single remote command instead of interactive shell (optional)")
	flag.IntVar(&f.debug, "debug", 0, "Debug level for zmodem (0-3)")
	flag.StringVar(&f.sendFile, "send-file", "", "Local file to send automatically when remote starts rz; disables prompts")
	flag.Parse()

	if f.host == "" {
		fmt.Fprintln(os.Stderr, "--host is required")
		flag.Usage()
		os.Exit(2)
	}
	if f.user == "" {
		fmt.Fprintln(os.Stderr, "--user is required or set $USER")
		flag.Usage()
		os.Exit(2)
	}
	return f
}

// readSecret prompts the user for a secret without echoing input when possible.
// If stdin is not a terminal, it falls back to visible input with a warning.
func readSecret(prompt string) (string, error) {
	// Try to use the real terminal (stderr for prompt, stdin for input)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	// Fallback: not a terminal
	fmt.Fprint(os.Stderr, prompt+" (warning: input will be echoed): ")
	reader := bufio.NewReader(os.Stdin)
	s, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func hostKeyCallback(f cliFlags) (ssh.HostKeyCallback, error) {
	if f.insecureHK {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	// known_hosts file may not exist; if so, fall back to ask/deny simple behavior.
	if _, err := os.Stat(f.knownHosts); err == nil {
		return knownhosts.New(f.knownHosts)
	}
	// If no known_hosts, still require a key and warn; accept all (like -o StrictHostKeyChecking=no)
	log.Printf("known_hosts not found at %s — proceeding without verification (use --insecure to suppress this message)", f.knownHosts)
	return ssh.InsecureIgnoreHostKey(), nil
}

func authMethods(f cliFlags) ([]ssh.AuthMethod, error) {
	methods := []ssh.AuthMethod{}
	if f.password != "" {
		// If provided via flag, use it directly (note: flags may be visible in process list)
		methods = append(methods, ssh.Password(f.password))
	} else {
		// Prompt interactively only if the server requests a password
		methods = append(methods, ssh.PasswordCallback(func() (string, error) {
			return readSecret("SSH Password: ")
		}))
	}
	if f.keyPath != "" {
		keyBytes, err := os.ReadFile(f.keyPath)
		if err != nil {
			return nil, fmt.Errorf("read key: %w", err)
		}
		var signer ssh.Signer
		if f.passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(f.passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
			if err != nil && strings.Contains(err.Error(), "passphrase protected") {
				// Prompt for passphrase interactively
				pw, perr := readSecret("Key passphrase: ")
				if perr != nil {
					return nil, fmt.Errorf("prompt passphrase: %w", perr)
				}
				signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(pw))
			}
		}
		if err != nil {
			return nil, fmt.Errorf("parse key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	// Optional: try SSH agent if available. On Windows this may fail; ignore errors.
	if len(methods) == 0 {
		if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
			if conn, err := sshAgentDial(sock); err == nil {
				ag := ssh.PublicKeysCallback(agent.NewClient(conn).Signers)
				methods = append(methods, ag)
			}
		}
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("no authentication method provided — set --password or --key")
	}
	return methods, nil
}

func buildClientConfig(f cliFlags) (*ssh.ClientConfig, error) {
	cb, err := hostKeyCallback(f)
	if err != nil {
		return nil, err
	}
	auth, err := authMethods(f)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:            f.user,
		Auth:            auth,
		HostKeyCallback: cb,
		Timeout:         15 * time.Second,
	}, nil
}

func connectSSH(f cliFlags) (*ssh.Client, error) {
	cfg, err := buildClientConfig(f)
	if err != nil {
		return nil, err
	}
	addr := fmt.Sprintf("%s:%d", f.host, f.port)
	return ssh.Dial("tcp", addr, cfg)
}

// sshAgentDial attempts to connect to the local SSH agent socket path.
// On Unix systems, this is a Unix domain socket (SSH_AUTH_SOCK).
// On Windows, this usually won't work; we simply return an error.
func sshAgentDial(sock string) (net.Conn, error) {
	return net.Dial("unix", sock)
}

// directWriter writes directly to the underlying writer without any buffering.
// This is used for the SSH stdin pipe where we want immediate transmission
// of ZModem packets without any application-level buffering (the SSH library
// and TCP stack handle their own buffering).
type directWriter struct {
	w io.Writer
}

func (d *directWriter) Write(p []byte) (n int, err error) {
	return d.w.Write(p)
}

func (d *directWriter) Flush() error {
	// Check if the underlying writer supports flushing
	type flusher interface {
		Flush() error
	}
	if f, ok := d.w.(flusher); ok {
		return f.Flush()
	}
	return nil
}

func runInteractive(client *ssh.Client, f cliFlags, logger *log.Logger) error {
	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	// Request a basic PTY; Windows terminals vary, but vt100 should be fine.
	if f.command == "" {
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := sess.RequestPty("xterm", 40, 120, modes); err != nil {
			// Not fatal for command mode; for shell mode, it's needed.
			logger.Printf("warning: PTY request failed: %v", err)
		}
	}

	stdinPipe, err := sess.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return err
	}

	// Don't use bufio.Writer at all - write directly to SSH pipe
	// The SSH library handles its own buffering
	var stdinWriter io.Writer = stdinPipe
	// Create a no-op flusher wrapper that implements Flush()
	stdinBuf := &directWriter{w: stdinWriter}
	defer stdinBuf.Flush()

	// Put local terminal into raw mode for interactive shells so local echo/line editing
	// does not interfere (prevents double-echo). Restore on exit.
	var (
		stdinFD   = int(os.Stdin.Fd())
		haveTTY   = term.IsTerminal(stdinFD)
		origState *term.State
	)
	if f.command == "" && haveTTY {
		if st, err := term.MakeRaw(stdinFD); err == nil {
			origState = st
			defer func() {
				_ = term.Restore(stdinFD, origState)
			}()
		} else {
			logger.Printf("warning: failed to set raw mode: %v", err)
		}
	}

	// Wrap ZModem filter around the SSH pipes. Our middleware currently exposes Start/Close and callbacks.
	// We pass through when idle.
	// Note: middleware uses pointer-to-interface fields; provide addresses of local variables implementing io.Reader/Writer.
	var inReader = stdout
	var outWriter io.Writer = stdinBuf
	// wrapped allows us to still read/write raw data if no transfer active.
	// Pass the LOCAL stdio so middleware can handle pass-through correctly.
	var wrappedIn io.Writer = os.Stdout // where remote output should go when idle
	var wrappedOut io.Reader = os.Stdin // where local input comes from when idle

	cfg := *zmodem.DefaultConfig
	cfg.DebugLevel = zmodem.LogLevel(f.debug)
	zm := zmodem.NewZModem(&inReader, &outWriter, &wrappedIn, &wrappedOut, &cfg)
	zm.SetLogger(logger)
	// Callbacks: non-interactive per requirements.
	// OnSendRequest: if --send-file is set, open and send that file; otherwise cancel.
	zm.SetOnSendRequest(func() ([]zmodem.File, error) {
		if f.sendFile == "" {
			return nil, fmt.Errorf("no --send-file specified")
		}
		p := f.sendFile
		fi, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		fileHandle, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		return []zmodem.File{{
			Name:    filepath.Base(p),
			Path:    p,
			Handle:  fileHandle,
			Size:    int32(fi.Size()),
			Mode:    int(fi.Mode()),
			ModTime: fi.ModTime(),
		}}, nil
	})
	// OnReceiveRequest: always save to current directory.
	zm.SetOnReceiveRequest(func(files []zmodem.File) (string, error) {
		logger.Printf("receive request: %v", files)
		return ".", nil
	})
	zm.SetOnProgress(func(progress int) { logger.Printf("zmodem progress: %d%%", progress) })
	zm.SetOnSendComplete(func(r zmodem.SendResult) { logger.Printf("send complete: %s err=%v", r.File.Name, r.Err) })
	zm.SetOnReceiveComplete(func(r zmodem.ReceiveResult) { logger.Printf("receive complete: %s", r.File.Name) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = zm.Start(&ctx) }()
	defer zm.Close()

	// wire stderr directly (not part of zmodem)
	go io.Copy(os.Stderr, stderr)

	if f.command == "" {
		if err := sess.Shell(); err != nil {
			return err
		}
		return sess.Wait()
	} else {
		return sess.Run(f.command)
	}
}

func main() {
	f := parseFlags()
	logger := log.New(os.Stderr, "ssh-zmodem: ", log.LstdFlags)

	client, err := connectSSH(f)
	if err != nil {
		logger.Fatalf("connect: %v", err)
	}
	defer client.Close()

	// Handle Ctrl+C gracefully
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = client.Close()
		os.Exit(130)
	}()

	if err := runInteractive(client, f, logger); err != nil {
		logger.Fatalf("error: %v", err)
	}
}

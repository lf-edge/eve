// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lf-edge/eve/evetest/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	uuid "github.com/satori/go.uuid"
	"golang.org/x/crypto/ssh"
)

type watchdogWriter struct {
	dst        io.Writer
	activityCh chan struct{}
}

func (w *watchdogWriter) Write(p []byte) (int, error) {
	select {
	case w.activityCh <- struct{}{}:
	default:
	}
	return w.dst.Write(p)
}

// runScriptOnEVEOverSSH executes the provided shellScript on the target EVE device
// over SSH.
func (th *TestHarness) runScriptOnEVEOverSSH(ctx context.Context, devName string,
	shellScript string, stdout, stderr io.Writer,
	stdoutWatchdogTimeout time.Duration) error {

	keyPEM, err := os.ReadFile("/root/.ssh/eve_rsa")
	if err != nil {
		return fmt.Errorf("failed to read EVE SSH key: %w", err)
	}
	auth := ClientCertAuth{KeyPEM: string(keyPEM)}

	return th.withEVESSHHost(ctx, devName, isSSHDialError, func(eveIP string) error {
		return th.runScriptOverSSH(ctx, net.JoinHostPort(eveIP, "22"), auth,
			shellScript, stdout, stderr, stdoutWatchdogTimeout)
	})
}

// dialViaSSH opens an SSH connection to the given EVE device and tunnels a
// TCP connection to remoteAddr through it (an SSH direct-tcpip channel), as
// if network is dialed from the device itself. Useful for reaching services
// that only listen on the device's own loopback interface, e.g. the Kubevirt
// VNC proxy (see pkg/pillar/docs/vnc-workflows.md).
//
// The returned net.Conn owns the underlying SSH client: closing it also
// closes the SSH connection.
func (th *TestHarness) dialViaSSH(ctx context.Context, devName string,
	network, remoteAddr string) (net.Conn, error) {

	keyPEM, err := os.ReadFile("/root/.ssh/eve_rsa")
	if err != nil {
		return nil, fmt.Errorf("failed to read EVE SSH key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse client key: %w", err)
	}
	sshConfig := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	var tunnel net.Conn
	err = th.withEVESSHHost(ctx, devName, isSSHDialError, func(eveIP string) error {
		addr := net.JoinHostPort(eveIP, "22")
		tcpConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return &sshDialError{addr: addr, err: err}
		}
		stop := context.AfterFunc(ctx, func() { _ = tcpConn.Close() })
		sshConn, chans, reqs, err := ssh.NewClientConn(tcpConn, addr, sshConfig)
		if !stop() && err == nil {
			_ = sshConn.Close()
			err = ctx.Err()
		}
		if err != nil {
			_ = tcpConn.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return fmt.Errorf("SSH handshake with %s: %w", addr, ctxErr)
			}
			return fmt.Errorf("SSH handshake with %s failed: %w", addr, err)
		}
		client := ssh.NewClient(sshConn, chans, reqs)

		conn, err := client.Dial(network, remoteAddr)
		if err != nil {
			_ = client.Close()
			return fmt.Errorf("SSH tunnel dial to %s failed: %w", remoteAddr, err)
		}
		tunnel = &sshTunnelConn{Conn: conn, client: client}
		return nil
	})
	return tunnel, err
}

// sshTunnelConn wraps an SSH-tunneled net.Conn so that closing it also closes
// the underlying SSH client connection that carries it.
type sshTunnelConn struct {
	net.Conn
	client *ssh.Client
}

func (c *sshTunnelConn) Close() error {
	err := c.Conn.Close()
	_ = c.client.Close()
	return err
}

// runScriptOverSSH executes a shell script on a remote host over SSH
// using the Go crypto/ssh client library. It supports username/password and
// client-certificate authentication methods (see AuthMethod).
func (th *TestHarness) runScriptOverSSH(ctx context.Context,
	addr string, auth AuthMethod, script string,
	stdout, stderr io.Writer, stdoutWatchdogTimeout time.Duration) error {

	sshConfig := &ssh.ClientConfig{
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	switch a := auth.(type) {
	case UsernamePasswordAuth:
		sshConfig.User = a.Username
		sshConfig.Auth = []ssh.AuthMethod{ssh.Password(a.Password)}
	case ClientCertAuth:
		signer, err := ssh.ParsePrivateKey([]byte(a.KeyPEM))
		if err != nil {
			return fmt.Errorf("failed to parse client key: %w", err)
		}
		sshConfig.User = "root"
		sshConfig.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	default:
		return fmt.Errorf("unsupported auth method type %T", auth)
	}

	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return &sshDialError{addr: addr, err: err}
	}
	// Close the connection if the context deadline expires, which aborts
	// any step still waiting on the server: the handshake, the session
	// setup, or Run. Closing only the session would leave Run waiting for
	// an exit status the server sends when the remote command ends, which
	// a command in uninterruptible sleep (e.g. a sync stuck on writeback)
	// may not do for minutes. Addr is often a local tunnel port, which
	// accepts the TCP connection even when the device does not respond.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, sshConfig)
	if err != nil {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("SSH handshake with %s: %w", addr, ctxErr)
		}
		return fmt.Errorf("SSH handshake with %s failed: %w", addr, err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	session, err := client.NewSession()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("SSH session creation on %s: %w", addr, ctxErr)
		}
		return fmt.Errorf("SSH session creation failed: %w", err)
	}
	defer session.Close()

	session.Stdin = strings.NewReader(script)
	session.Stderr = stderr

	doneCh := make(chan struct{})
	defer close(doneCh)

	var watchdogFired atomic.Bool
	if stdoutWatchdogTimeout > 0 {
		activityCh := make(chan struct{}, 1)
		session.Stdout = &watchdogWriter{dst: stdout, activityCh: activityCh}

		go func() {
			timer := time.NewTimer(stdoutWatchdogTimeout)
			defer timer.Stop()
			for {
				select {
				case <-activityCh:
					timer.Reset(stdoutWatchdogTimeout)
				case <-timer.C:
					th.log.Errorf(
						"Killing SSH session to %s due to stdout inactivity", addr)
					watchdogFired.Store(true)
					_ = session.Signal(ssh.SIGKILL)
					// The connection, not just the session: see above.
					_ = client.Close()
					return
				case <-doneCh:
					return
				}
			}
		}()
	} else {
		session.Stdout = stdout
	}

	err = session.Run("sh -s")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("SSH command on %s: %w", addr, ctxErr)
		}
		if watchdogFired.Load() {
			return fmt.Errorf("SSH command on %s killed: no stdout for %v: %w",
				addr, stdoutWatchdogTimeout, err)
		}
	}
	return err
}

// scpFromEVE copies a file (or, when recursive is true, a directory) from the
// device to a local path. When copying a directory recursively, append "/." to
// the remote path to copy the directory contents rather than the directory itself.
func (th *TestHarness) scpFromEVE(ctx context.Context,
	devName string, remotePath string, localPath string, recursive bool) error {

	return th.withEVESSHHost(ctx, devName, isSCPConnectionError, func(eveIP string) error {
		scpArgs := append([]string{}, utils.EveSSHCommonArgs...)
		if recursive {
			scpArgs = append(scpArgs, "-r")
		}
		// Pass the remote path verbatim: scp speaks SFTP (the OpenSSH 9.x
		// default, and no -O here selects the legacy protocol), so no remote
		// shell splits it and quoting it would make the quotes part of the
		// file name. Spaces are safe because this is a single argv element --
		// exec runs scp directly, with no local shell.
		scpArgs = append(scpArgs,
			"-i", "/root/.ssh/eve_rsa",
			"root@"+scpHost(eveIP)+":"+remotePath,
			localPath,
		)
		return runSCP(ctx, scpArgs)
	})
}

// runSCP runs the scp command with args, returning scp's stderr along with
// the error on failure.
func runSCP(ctx context.Context, args []string) error {
	cmd := exec.CommandContext(ctx, "scp", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// scpHost formats a device address for use in an scp target: an IPv6 address
// must be bracketed, or scp takes everything after its first colon as the
// path.
func scpHost(eveIP string) string {
	if strings.Contains(eveIP, ":") {
		return "[" + eveIP + "]"
	}
	return eveIP
}

// scpToEVE copies a file (or, when recursive is true, a directory) from a
// local path to the device.
func (th *TestHarness) scpToEVE(ctx context.Context,
	devName string, localPath string, remotePath string, recursive bool) error {

	return th.withEVESSHHost(ctx, devName, isSCPConnectionError, func(eveIP string) error {
		scpArgs := append([]string{}, utils.EveSSHCommonArgs...)
		if recursive {
			scpArgs = append(scpArgs, "-r")
		}
		scpArgs = append(scpArgs,
			"-i", "/root/.ssh/eve_rsa",
			localPath,
			"root@"+scpHost(eveIP)+":"+remotePath,
		)
		return runSCP(ctx, scpArgs)
	})
}

// sshDialError reports that the TCP connection to an SSH server could not be
// established, as opposed to a failure after it was.
type sshDialError struct {
	addr string
	err  error
}

func (e *sshDialError) Error() string {
	return fmt.Sprintf("SSH dial to %s failed: %v", e.addr, e.err)
}

func (e *sshDialError) Unwrap() error { return e.err }

func isSSHDialError(err error) bool {
	var dialErr *sshDialError
	return errors.As(err, &dialErr)
}

// sshConnectErrors are the messages ssh prints when it cannot reach the server.
var sshConnectErrors = []string{
	"Connection refused",
	"No route to host",
	"Connection timed out",
	"Network is unreachable",
}

// isSCPConnectionError reports whether err is scp failing to reach the SSH
// server: exit status 255 with one of sshConnectErrors on stderr. Other
// failures, including exit status 255 after connecting, are not retried.
func isSCPConnectionError(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 255 {
		return false
	}
	for _, msg := range sshConnectErrors {
		if strings.Contains(err.Error(), msg) {
			return true
		}
	}
	return false
}

// withEVESSHHost calls fn with the address of the device's SSH server.
//
// The address found by getReachableEVEAddr is remembered per device and reused
// while device info still lists it, because finding it opens a TCP connection
// that closes without authenticating. OpenSSH 9.8 and later (PerSourcePenalties)
// charges every such connection against the client's address and, once the
// charges add up, drops that client's new connections, including the
// authenticated ones of later SSH calls.
//
// If fn fails with an error for which retryable returns true while using a
// remembered address, the address is forgotten and fn is called once more with
// a freshly probed one. The context's own errors are never retried.
func (th *TestHarness) withEVESSHHost(ctx context.Context, devName string,
	retryable func(error) bool, fn func(eveIP string) error) error {

	probe := func() (string, error) {
		eveIP, err := th.getReachableEVEAddr(ctx, devName, 22, "")
		if err == nil {
			th.devicesM.Lock()
			if devState, found := th.devices[devName]; found {
				devState.sshHost = eveIP
			}
			th.devicesM.Unlock()
		}
		return eveIP, err
	}
	eveIP, remembered := th.rememberedEVESSHHost(devName)
	return callWithHost(ctx, eveIP, remembered, probe, retryable, fn)
}

// rememberedEVESSHHost returns the address withEVESSHHost remembered for the
// device, provided device info still lists it among the device's IPs.
func (th *TestHarness) rememberedEVESSHHost(devName string) (string, bool) {
	var eveIP string
	th.devicesM.Lock()
	if devState, found := th.devices[devName]; found && devState.ID != uuid.Nil {
		eveIP = devState.sshHost
	}
	th.devicesM.Unlock()
	if eveIP == "" {
		return "", false
	}
	for _, ip := range GetEdgeDevice(devName).GetDeviceIPAddress("") {
		if ip.String() == eveIP {
			return eveIP, true
		}
	}
	return "", false
}

// callWithHost implements withEVESSHHost: it calls fn with rememberedHost if
// remembered is true, and otherwise with the host returned by probe.
func callWithHost(ctx context.Context, rememberedHost string, remembered bool,
	probe func() (string, error), retryable func(error) bool,
	fn func(host string) error) error {

	if remembered {
		err := fn(rememberedHost)
		if err == nil || ctx.Err() != nil || !retryable(err) {
			return err
		}
	}
	host, err := probe()
	if err != nil {
		return err
	}
	return fn(host)
}

// getReachableEVEAddr finds a reachable IP for the given device at the specified
// target port. If interfaceName is non-empty, only IPs from that interface are
// considered; otherwise all device IPs are tried.
// When interfaceName is empty, IPs from device info are tried first. If that
// fails (e.g. device info not yet available), IPs discovered via SDN are tried
// as a fallback.
func (th *TestHarness) getReachableEVEAddr(
	ctx context.Context, devName string, targetPort uint32,
	interfaceName string) (string, error) {

	portStr := fmt.Sprintf("%d", targetPort)

	// Collect IPs from device info.
	if interfaceName != "" && !th.isDeviceOnboarded(devName) {
		return "", fmt.Errorf("unknown device %q", devName)
	}
	var eveIPs []string
	if th.isDeviceOnboarded(devName) {
		dev := GetEdgeDevice(devName)
		for _, ip := range dev.GetDeviceIPAddress(interfaceName) {
			eveIPs = append(eveIPs, ip.String())
		}
	}

	if interfaceName != "" && len(eveIPs) == 0 {
		return "", fmt.Errorf(
			"no IP addresses found for device %q interface %q",
			devName, interfaceName)
	}

	if len(eveIPs) > 0 {
		addrs := make([]string, len(eveIPs))
		for i, ip := range eveIPs {
			addrs[i] = net.JoinHostPort(ip, portStr)
		}
		addr, err := th.probeReachableAddr(ctx, addrs)
		if err == nil {
			host, _, _ := net.SplitHostPort(addr)
			return host, nil
		}
	}

	// Interface was specified — do not fall back to SDN discovery.
	if interfaceName != "" {
		return "", fmt.Errorf(
			"no reachable endpoint for device %q interface %q port %d",
			devName, interfaceName, targetPort)
	}

	// Fallback: discover IPs via SDN (covers pre-onboarding or info not yet available).
	th.log.Debugf("Falling back to SDN-based IP discovery for device %q", devName)
	discoveredIPs, err := th.discoverEVEIPs(ctx, devName)
	if err != nil {
		return "", err
	}

	// Only try IPs that were not already probed via device info.
	var newAddrs []string
	for _, ip := range discoveredIPs {
		if !generics.ContainsItem(eveIPs, ip) {
			newAddrs = append(newAddrs, net.JoinHostPort(ip, portStr))
		}
	}
	if len(newAddrs) == 0 {
		return "", fmt.Errorf(
			"no reachable endpoint for device %q port %d "+
				"(SDN discovery found no additional IPs)", devName, targetPort)
	}

	addr, err := th.probeReachableAddr(ctx, newAddrs)
	if err != nil {
		return "", err
	}

	host, _, _ := net.SplitHostPort(addr)
	return host, nil
}

// probeReachableAddr tries each address in addrs (host:port format) with up to
// 3 TCP dial attempts and returns the first reachable address.
func (th *TestHarness) probeReachableAddr(ctx context.Context,
	addrs []string) (string, error) {
	const maxRetries = 3
	for _, addr := range addrs {
		for attempt := 1; attempt <= maxRetries; attempt++ {
			dialer := net.Dialer{}
			connCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			conn, dialErr := dialer.DialContext(connCtx, "tcp", addr)
			cancel()
			if dialErr != nil {
				th.log.Errorf(
					"Attempt %d/%d: failed to connect to endpoint %s: %v",
					attempt, maxRetries, addr, dialErr,
				)
				continue
			}
			_ = conn.Close()
			th.log.Debugf("Connected to endpoint %s on attempt %d/%d",
				addr, attempt, maxRetries)
			return addr, nil
		}
	}
	return "", fmt.Errorf("no reachable endpoint among %v", addrs)
}

// discoverEVEIPs discovers IP addresses of the given EVE device by querying SDN
// using the MAC addresses of its network ports.
// Returns all successfully discovered IPs or an error if none were found.
func (th *TestHarness) discoverEVEIPs(
	ctx context.Context, devName string) (eveIPs []string, err error) {
	th.netModelM.Lock()
	defer th.netModelM.Unlock()

	sdnKeyPEM, err := os.ReadFile("/root/.ssh/sdn_rsa")
	if err != nil {
		return nil, fmt.Errorf("failed to read SDN SSH key: %w", err)
	}
	sdnAddr := net.JoinHostPort(sdnTunVMIPv4.String(), "22")
	sdnAuth := ClientCertAuth{KeyPEM: string(sdnKeyPEM)}

	if th.netModel == nil {
		return nil, fmt.Errorf("network model not applied, "+
			"therefore cannot discover IP of device %q", devName)
	}

	for _, port := range th.netModel.Ports {
		if port.EveDeviceName != devName {
			continue
		}

		macAddr := port.EveMacAddress
		script := "/bin/get-eve-ip.sh " + macAddr
		var stdoutBuf, stderrBuf bytes.Buffer
		err := th.runScriptOverSSH(ctx, sdnAddr, sdnAuth, script,
			&stdoutBuf, &stderrBuf, 0)
		if err != nil {
			th.log.Warnf("Failed to detect EVE IP for device %q (port %q): %v",
				devName, port.LogicalLabel, err)
			continue
		}

		// get-eve-ip.sh can return multiple IPs, separated by a newline
		ips := strings.Split(stdoutBuf.String(), "\n")

		foundIP := false
		for _, ipStr := range ips {
			ipStr = strings.TrimSpace(ipStr)
			if ipStr == "" {
				continue
			}

			ip := net.ParseIP(ipStr)
			if ip == nil {
				th.log.Warnf(
					"Ignoring invalid EVE IP %q for device %q (port %q, MAC %s)",
					ipStr, devName, port.LogicalLabel, macAddr,
				)
				continue
			}

			// Filter non-routable addresses
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}

			foundIP = true
			th.log.Debugf(
				"Detected EVE IP %s for device %q (port %q, MAC %s)",
				ip, devName, port.LogicalLabel, macAddr,
			)
			eveIPs = append(eveIPs, ipStr)
		}

		if !foundIP {
			th.log.Warnf(
				"No EVE IP returned for device %q (port %q, MAC %s)",
				devName, port.LogicalLabel, macAddr,
			)
		}
	}

	if len(eveIPs) == 0 {
		err = fmt.Errorf("failed to detect any IP address for EVE device %q",
			devName)
		th.log.Error(err)
		return nil, err
	}
	return eveIPs, nil
}

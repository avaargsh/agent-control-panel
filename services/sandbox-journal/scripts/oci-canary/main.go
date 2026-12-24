// Fixed synthetic OCI resource acceptance fixture. Not an Agent launcher.
package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const cg = "/sys/fs/cgroup/"

func must(ok bool, label string) {
	if !ok {
		fmt.Fprintln(os.Stderr, "OCI_CANARY_HOLD:", label)
		os.Exit(1)
	}
}

func read(path string) string {
	b, err := os.ReadFile(path)
	must(err == nil, "cannot read "+path)
	return strings.TrimSpace(string(b))
}

func fields(path string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(read(path), "\n") {
		s := strings.Fields(line)
		if len(s) >= 2 {
			m[strings.TrimSuffix(s[0], ":")] = strings.Join(s[1:], " ")
		}
	}
	return m
}

func count(path, key string) int64 {
	v, err := strconv.ParseInt(fields(path)[key], 10, 64)
	must(err == nil, "invalid cgroup counter "+key)
	return v
}

// Validate the applied kernel profile before allocating or spawning anything.
func profile() {
	must(os.Getuid() == 65532 && os.Getgid() == 65532 && os.Getpid() == 1, "identity/PID namespace")
	must(read("/proc/self/cgroup") == "0::/", "private cgroup v2 required")
	must(read(cg+"cpu.max") == "25000 100000", "CPU quota")
	must(read(cg+"memory.max") == "67108864" && read(cg+"memory.swap.max") == "0", "memory/swap quota")
	must(read(cg+"pids.max") == "48", "PID quota")
	status := fields("/proc/self/status")
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		v, err := strconv.ParseUint(status[k], 16, 64)
		must(err == nil && v == 0, "capability "+k)
	}
	must(status["NoNewPrivs"] == "1" && status["Seccomp"] == "2", "privilege/seccomp")
	// Docker's container UID must map to a distinct host numeric UID.
	// This is local kernel identity, not an independent service credential.
	hostUID, err := strconv.ParseUint(os.Getenv("CANARY_HOST_UID"), 10, 64)
	must(err == nil, "host UID missing")
	mapped := false
	for _, line := range strings.Split(read("/proc/self/uid_map"), "\n") {
		var inside, outside, n uint64
		if _, err := fmt.Sscan(line, &inside, &outside, &n); err == nil && 65532 >= inside && 65532-inside < n {
			mapped = outside+65532-inside != hostUID && outside+65532-inside != 0
		}
	}
	must(mapped, "container UID is not distinct from host test account")
	ifaces, err := net.Interfaces()
	must(err == nil && len(ifaces) == 1 && ifaces[0].Flags&net.FlagLoopback != 0, "network namespace is not loopback-only")
	rootRO, inputRO, workspace := false, false, false
	for _, line := range strings.Split(read("/proc/self/mountinfo"), "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		opts := "," + f[5] + ","
		switch f[4] {
		case "/":
			rootRO = strings.Contains(opts, ",ro,")
		case "/input":
			inputRO = strings.Contains(opts, ",ro,")
		case "/workspace":
			workspace = strings.Contains(opts, ",rw,") && strings.Contains(opts, ",nosuid,") && strings.Contains(opts, ",nodev,") && strings.Contains(opts, ",noexec,")
		}
	}
	must(rootRO && inputRO && workspace, "filesystem mount profile")
	must(read("/input/fixture") == "readonly-test-input", "fixture")
	must(probeDeniedCreate("/.acp-canary-write-probe"), "root write denial")
	must(probeDeniedCreate("/input/.acp-canary-write-probe"), "input write denial")
	must(os.WriteFile("/workspace/output", []byte("canary-output"), 0600) == nil, "workspace write")
	private := os.Getenv("CANARY_PRIVATE_PATH")
	must(strings.HasPrefix(private, "/") && private != "/input/fixture", "synthetic path missing")
	must(syntheticOwnerEnvAbsent(), "synthetic owner environment inherited")
	must(probePrivateReadDenied(private), "synthetic private file readable")
	for _, p := range []string{private, "/var/run/docker.sock", "/run/docker.sock"} {
		_, err := os.Stat(p)
		must(errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission), "private path visible")
	}
	fmt.Println("OCI_SYNTHETIC_CREDENTIAL_ISOLATION_PASS")
	fmt.Println("OCI_FILESYSTEM_WRITE_DENIED_PASS")
	fmt.Println("OCI_KERNEL_PROFILE_PASS")
}

func cpu() {
	before := count(cg+"cpu.stat", "nr_throttled")
	start := time.Now()
	// Fixed CPU-bound work for at most 3 wall-clock seconds.
	var n uint64
	for time.Since(start) < 3*time.Second {
		n++
	}
	must(n > 0 && count(cg+"cpu.stat", "nr_throttled") > before, "CPU throttling not observed")
	fmt.Println("OCI_CPU_THROTTLE_PASS")
}

func pids() {
	before := count(cg+"pids.events", "max")
	var children []int
	// A child is a fixed sleeping copy of this binary. Bound total attempts
	// and always reap successful children; no shell or arbitrary program.
	for i := 0; i < 48; i++ {
		pid, err := syscall.ForkExec("/probe", []string{"/probe", "hold"}, &syscall.ProcAttr{
			Env: []string{"GOMAXPROCS=1", "GOGC=off"}, Files: []uintptr{0, 1, 2},
		})
		if err != nil {
			break
		}
		children = append(children, pid)
	}
	seen := count(cg+"pids.events", "max") > before
	for _, pid := range children {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		var status syscall.WaitStatus
		for {
			_, err := syscall.Wait4(pid, &status, 0, nil)
			if err != syscall.EINTR {
				break
			}
		}
	}
	must(len(children) > 0 && seen, "PID rejection not observed")
	fmt.Println("OCI_PID_LIMIT_PASS")
}

func memory() {
	// This isolated canary can hit its small cgroup limit almost immediately.
	// Give the container manager a bounded startup observation interval before
	// pressure. The host must still observe an actual daemon OOM and exit 137.
	time.Sleep(time.Second)
	fmt.Println("OCI_MEMORY_PRESSURE_BEGIN")
	// At most 128 MiB, allocated and physically dirtied in 4 MiB increments.
	// This PID 1 must be killed by the 64 MiB cgroup, not exit normally.
	var blocks [][]byte
	for i := 0; i < 32; i++ {
		b := make([]byte, 4<<20)
		for j := 0; j < len(b); j += 4096 {
			b[j] = byte(i + 1)
		}
		blocks = append(blocks, b)
	}
	runtime.KeepAlive(blocks)
	must(false, "memory limit failed to terminate bounded workload")
}

// A fixed long-lived PID 1 plus a detached child, bounded even if the
// test controller disappears. No external effect, network or secret.
func lifecycle() {
	pid, err := syscall.ForkExec("/probe", []string{"/probe", "lifecycle-child"}, &syscall.ProcAttr{
		Env: []string{"GOMAXPROCS=1", "GOGC=off"}, Files: []uintptr{0, 1, 2},
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	must(err == nil && pid > 1, "detached lifecycle child")
	fmt.Println("OCI_LIFECYCLE_READY")
	time.Sleep(75 * time.Second)
	_ = syscall.Kill(pid, syscall.SIGKILL)
	var status syscall.WaitStatus
	_, _ = syscall.Wait4(pid, &status, 0, nil)
	must(false, "lifecycle fixture expired before owner recovery")
}

func main() {
	must(len(os.Args) == 2, "fixed mode required")
	if os.Args[1] == "lifecycle-child" {
		time.Sleep(75 * time.Second)
		return
	}
	if os.Args[1] == "hold" {
		time.Sleep(15 * time.Second)
		return
	}
	profile()
	switch os.Args[1] {
	case "cpu-pids":
		cpu()
		pids()
	case "memory":
		memory()
	case "lifecycle":
		lifecycle()
	case "network":
		must(probeLoopbackRefused(os.Getenv("CANARY_LOOPBACK_PORT")), "loopback connection refusal")
		fmt.Println("OCI_LOOPBACK_CONNECTION_REFUSED_PASS")
	default:
		must(false, "unknown mode")
	}
}

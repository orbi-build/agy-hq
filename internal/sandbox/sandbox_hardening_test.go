package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSandboxTestDir(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}
}

func hasArgTriple(args []string, a, b, c string) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == a && args[i+1] == b && args[i+2] == c {
			return true
		}
	}
	return false
}

func hasArgPair(args []string, a, b string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return true
		}
	}
	return false
}

func TestBuildBwrapArgsBindsVaultMemoryReadOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "notes", "memory", "inbox")

	args := BuildBwrapArgs(vaultDir, vaultDir, false, []string{"sh", "-c", "true"})
	memoryDir := filepath.Join(vaultDir, "memory")
	notesDir := filepath.Join(vaultDir, "notes")
	inboxDir := filepath.Join(vaultDir, "inbox")

	if !hasArgTriple(args, "--ro-bind", memoryDir, memoryDir) {
		t.Fatalf("expected read-only bind of memory dir %s in bwrap args:\n%v", memoryDir, args)
	}
	if hasArgTriple(args, "--bind", memoryDir, memoryDir) || hasArgPair(args, "--bind", memoryDir) {
		t.Fatalf("memory dir %s must not be mounted read-write in bwrap args:\n%v", memoryDir, args)
	}
	if !hasArgTriple(args, "--bind", notesDir, notesDir) {
		t.Fatalf("expected writable bind of notes dir %s in bwrap args:\n%v", notesDir, args)
	}
	if !hasArgTriple(args, "--bind", inboxDir, inboxDir) {
		t.Fatalf("expected writable bind of inbox dir %s in bwrap args:\n%v", inboxDir, args)
	}
}

func TestBuildBwrapArgsMasksCLICredentialDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "private", "notes", "memory", "inbox")
	makeSandboxTestDir(t, home,
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	)

	args := BuildBwrapArgs(vaultDir, vaultDir, false, []string{"sh", "-c", "true"})
	for _, rel := range []string{
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	} {
		maskDir := filepath.Join(home, rel)
		if !hasArgPair(args, "--tmpfs", maskDir) {
			t.Fatalf("expected --tmpfs mask for %s in bwrap args:\n%v", maskDir, args)
		}
	}
}

func TestBuildSeatbeltProfileMasksCredentialsAndReadOnlyMemory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "private", "memory")
	makeSandboxTestDir(t, home,
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	)

	profile := BuildSeatbeltProfile(vaultDir, false)

	for _, rel := range []string{
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	} {
		maskDir := filepath.Join(home, rel)
		want := "(deny file-read* file-write* (subpath " + strconvQuote(maskDir) + "))"
		if !strings.Contains(profile, want) {
			t.Fatalf("expected Seatbelt deny rule %q, got profile:\n%s", want, profile)
		}
	}

	memoryDir := filepath.Join(vaultDir, "memory")
	wantRead := "(allow file-read* (subpath " + strconvQuote(memoryDir) + "))"
	wantWriteDeny := "(deny file-write* (subpath " + strconvQuote(memoryDir) + "))"
	if !strings.Contains(profile, wantRead) {
		t.Fatalf("expected Seatbelt file-read* allow for memory %s, got profile:\n%s", memoryDir, profile)
	}
	if !strings.Contains(profile, wantWriteDeny) {
		t.Fatalf("expected Seatbelt file-write* deny for memory %s, got profile:\n%s", memoryDir, profile)
	}
	for _, line := range strings.Split(profile, "\n") {
		if strings.Contains(line, "(deny file-read*") && strings.Contains(line, memoryDir) {
			t.Fatalf("memory dir %s must remain readable in Seatbelt profile, found deny line %q", memoryDir, line)
		}
	}
}

func TestBuildSeatbeltProfileSkipsMemoryAllowInsideMaskedCredentialDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := filepath.Join(home, ".ssh", "vault")
	makeSandboxTestDir(t, vaultDir, "private", "memory")

	profile := BuildSeatbeltProfile(vaultDir, false)

	sshDir := filepath.Join(home, ".ssh")
	wantDeny := "(deny file-read* file-write* (subpath " + strconvQuote(sshDir) + "))"
	if !strings.Contains(profile, wantDeny) {
		t.Fatalf("expected Seatbelt deny rule %q for masked credential dir, got profile:\n%s", wantDeny, profile)
	}

	memoryDir := filepath.Join(vaultDir, "memory")
	for _, line := range strings.Split(profile, "\n") {
		if strings.Contains(line, "(allow file-read*") && strings.Contains(line, strconvQuote(memoryDir)) {
			t.Fatalf("memory %s lies inside masked credential dir %s and must not get an allow file-read* rule, got line %q in profile:\n%s", memoryDir, sshDir, line, profile)
		}
	}
}

func strconvQuote(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func argPairIndex(args []string, a, b string) int {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return i
		}
	}
	return -1
}

func argTripleIndex(args []string, a, b, c string) int {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == a && args[i+1] == b && args[i+2] == c {
			return i
		}
	}
	return -1
}

func TestBuildBwrapArgsProtectsMissingVaultMemory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := t.TempDir()
	vaultDir := filepath.Join(root, "vault")
	makeSandboxTestDir(t, vaultDir, "notes", "inbox")
	memoryPath := filepath.Join(vaultDir, "memory")

	cases := []struct {
		name    string
		workDir string
	}{
		{name: "workDirIsVault", workDir: vaultDir},
		{name: "workDirIsWritableParent", workDir: root},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := BuildBwrapArgs(vaultDir, tc.workDir, false, []string{"sh", "-c", "true"})
			bindIdx := argTripleIndex(args, "--bind", tc.workDir, tc.workDir)
			if bindIdx < 0 {
				t.Fatalf("expected writable bind of workDir %s in bwrap args:\n%v", tc.workDir, args)
			}
			tmpfsIdx := argPairIndex(args, "--tmpfs", memoryPath)
			remountIdx := argPairIndex(args, "--remount-ro", memoryPath)
			if tmpfsIdx < 0 || remountIdx < 0 || remountIdx < tmpfsIdx {
				t.Fatalf("expected read-only placeholder (--tmpfs then --remount-ro) for missing memory %s in bwrap args:\n%v", memoryPath, args)
			}
			if tmpfsIdx < bindIdx {
				t.Fatalf("memory read-only placeholder must be layered after writable workDir bind %s:\n%v", tc.workDir, args)
			}
			if argTripleIndex(args, "--bind", memoryPath, memoryPath) >= 0 {
				t.Fatalf("missing memory %s must not be mounted read-write:\n%v", memoryPath, args)
			}
			if _, err := os.Stat(memoryPath); !os.IsNotExist(err) {
				t.Fatalf("expected missing memory %s to stay absent on host (stat err=%v)", memoryPath, err)
			}
		})
	}
}

func TestBuildBwrapArgsProtectsRegularFileVaultMemory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := t.TempDir()
	vaultDir := filepath.Join(root, "vault")
	makeSandboxTestDir(t, vaultDir, "notes", "inbox")
	memoryPath := filepath.Join(vaultDir, "memory")
	if err := os.WriteFile(memoryPath, []byte("existing-memory\n"), 0o600); err != nil {
		t.Fatalf("write memory file: %v", err)
	}

	cases := []struct {
		name    string
		workDir string
	}{
		{name: "workDirIsVault", workDir: vaultDir},
		{name: "workDirIsWritableParent", workDir: root},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := BuildBwrapArgs(vaultDir, tc.workDir, false, []string{"sh", "-c", "true"})
			bindIdx := argTripleIndex(args, "--bind", tc.workDir, tc.workDir)
			if bindIdx < 0 {
				t.Fatalf("expected writable bind of workDir %s in bwrap args:\n%v", tc.workDir, args)
			}
			roBindIdx := argTripleIndex(args, "--ro-bind", memoryPath, memoryPath)
			if roBindIdx < 0 {
				t.Fatalf("expected read-only bind of regular-file memory %s in bwrap args:\n%v", memoryPath, args)
			}
			if roBindIdx < bindIdx {
				t.Fatalf("memory read-only bind must be layered after writable workDir bind %s:\n%v", tc.workDir, args)
			}
			if argTripleIndex(args, "--bind", memoryPath, memoryPath) >= 0 {
				t.Fatalf("regular-file memory %s must not be mounted read-write:\n%v", memoryPath, args)
			}
			data, err := os.ReadFile(memoryPath)
			if err != nil || string(data) != "existing-memory\n" {
				t.Fatalf("expected regular-file memory %s to stay untouched, got %q (err=%v)", memoryPath, string(data), err)
			}
		})
	}
}
